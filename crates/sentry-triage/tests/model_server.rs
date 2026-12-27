#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use sentry_core::{
    DigestCheck, DigestStore, ModelConfig,
    http::{HttpError, RetryPolicy},
};
use sentry_triage::{
    ClientError, ClientOptions, ModelClient, PreloadError, check_health, preload, watch,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path},
};

const MODEL: &str = "hf.co/example/model:Q8_0";
const WAIT: Duration = Duration::from_millis(300);

struct Setup {
    server: MockServer,
    client: ModelClient,
    digests: DigestStore,
    _dir: TempDir,
}

async fn setup() -> Setup {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    Setup {
        client: client(&server.uri()),
        digests: DigestStore::new(dir.path()),
        server,
        _dir: dir,
    }
}

fn client(url: &str) -> ModelClient {
    let config = ModelConfig {
        server_url: url.to_owned(),
        model: MODEL.to_owned(),
    };
    let options = ClientOptions {
        request_timeout: Duration::from_millis(500),
        load_timeout: Duration::from_millis(500),
        pull_timeout: Duration::from_secs(2),
        retry: RetryPolicy {
            attempts: 3,
            backoff_start: Duration::from_millis(5),
            backoff_max: Duration::from_millis(20),
        },
        ..ClientOptions::default()
    };
    ModelClient::new(&config, options).unwrap()
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

fn installed(digest: &str) -> Value {
    json!({ "models": [{ "name": MODEL, "digest": digest, "size": 1000 }] })
}

fn loaded(digest: &str) -> Value {
    json!({ "models": [{
        "name": MODEL, "digest": digest, "size": 1000, "size_vram": 750, "context_length": 8192
    }] })
}

fn nothing() -> Value {
    json!({ "models": [] })
}

impl Setup {
    async fn get(&self, route: &str, body: Value) {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ok(body))
            .mount(&self.server)
            .await;
    }

    async fn get_once(&self, route: &str, body: Value) {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ok(body))
            .up_to_n_times(1)
            .mount(&self.server)
            .await;
    }

    /// Accepts only the exact load request, `times` times.
    async fn expect_loads(&self, times: u64) {
        Mock::given(method("POST"))
            .and(path("/api/generate"))
            .and(body_json(json!({
                "model": MODEL,
                "stream": false,
                "keep_alive": -1,
                "options": { "num_ctx": 8192 },
            })))
            .respond_with(ok(json!({ "model": MODEL, "response": "", "done": true })))
            .expect(times)
            .mount(&self.server)
            .await;
    }

    async fn pull_returns(&self, response: ResponseTemplate, times: u64) {
        Mock::given(method("POST"))
            .and(path("/api/pull"))
            .respond_with(response)
            .expect(times)
            .mount(&self.server)
            .await;
    }

    async fn version(&self) {
        self.get("/api/version", json!({ "version": "1.0" })).await;
    }
}

#[tokio::test]
async fn loads_an_installed_model_without_downloading() {
    let s = setup().await;
    s.version().await;
    s.get("/api/tags", installed("aaa")).await;
    s.get("/api/ps", loaded("aaa")).await;
    s.pull_returns(ResponseTemplate::new(500), 0).await;
    s.expect_loads(1).await;

    let outcome = preload(&s.client, &s.digests, WAIT, false).await.unwrap();

    assert_eq!(outcome.model.size_vram, 750);
    assert_eq!(outcome.digest, DigestCheck::Unrecorded);
    assert_eq!(s.digests.check(MODEL, "aaa").unwrap(), DigestCheck::Matches);
}

#[tokio::test]
async fn downloads_a_missing_model() {
    let s = setup().await;
    s.version().await;
    s.get_once("/api/tags", nothing()).await;
    s.get("/api/tags", installed("aaa")).await;
    s.get("/api/ps", loaded("aaa")).await;
    let stream =
        "{\"status\":\"pulling\",\"total\":10,\"completed\":5}\n{\"status\":\"success\"}\n";
    s.pull_returns(ResponseTemplate::new(200).set_body_string(stream), 1)
        .await;
    s.expect_loads(1).await;

    preload(&s.client, &s.digests, WAIT, false).await.unwrap();
}

#[tokio::test]
async fn retries_a_failed_download_a_limited_number_of_times() {
    for stream in [
        "{\"status\":\"pulling\"}\n{\"error\":\"disk full\"}\n",
        "{\"status\":\"pulling\"}\n",
    ] {
        let s = setup().await;
        s.pull_returns(ResponseTemplate::new(200).set_body_string(stream), 3)
            .await;
        assert!(matches!(s.client.pull().await, Err(ClientError::Pull(_))));
    }
}

#[tokio::test]
async fn explains_when_the_server_cannot_download() {
    let s = setup().await;
    s.pull_returns(ResponseTemplate::new(404), 1).await;
    assert!(matches!(
        s.client.pull().await,
        Err(ClientError::PullUnsupported(_))
    ));
}

#[tokio::test]
async fn waits_for_the_server_to_start() {
    let s = setup().await;
    Mock::given(path("/api/version"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(4)
        .mount(&s.server)
        .await;
    s.version().await;
    s.get("/api/tags", installed("aaa")).await;
    s.get("/api/ps", loaded("aaa")).await;
    s.expect_loads(1).await;

    preload(&s.client, &s.digests, WAIT, false).await.unwrap();
}

#[tokio::test]
async fn gives_up_when_the_server_never_starts() {
    let s = setup().await;
    // Nothing listens on port 1.
    let offline = client("http://127.0.0.1:1");
    let result = tokio::time::timeout(
        Duration::from_secs(20),
        preload(&offline, &s.digests, WAIT, false),
    )
    .await
    .unwrap();
    assert!(matches!(result, Err(PreloadError::NotReady { .. })));
}

#[tokio::test]
async fn retries_server_errors_but_not_client_errors() {
    for (status, tries) in [(500, 3), (429, 3), (400, 1)] {
        let s = setup().await;
        Mock::given(path("/api/ps"))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({ "error": "no" })))
            .expect(tries)
            .mount(&s.server)
            .await;
        let error = s.client.loaded().await.unwrap_err();
        assert!(error.to_string().ends_with(": no"), "{error}");
    }
}

#[tokio::test]
async fn times_out_when_the_server_hangs() {
    let s = setup().await;
    Mock::given(path("/api/ps"))
        .respond_with(ok(nothing()).set_delay(Duration::from_secs(30)))
        .expect(3)
        .mount(&s.server)
        .await;
    match s.client.loaded().await {
        Err(ClientError::Http(HttpError::Transport(error))) => assert!(error.is_timeout()),
        other => unreachable!("expected a timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn keeps_reporting_a_changed_digest_until_it_is_accepted() {
    let s = setup().await;
    s.version().await;
    s.get("/api/tags", installed("new")).await;
    s.get("/api/ps", loaded("new")).await;
    s.expect_loads(3).await;
    s.digests.record(MODEL, "old").unwrap();
    let changed = DigestCheck::Changed {
        recorded: "old".into(),
    };

    for _ in 0..2 {
        let outcome = preload(&s.client, &s.digests, WAIT, false).await.unwrap();
        assert_eq!(outcome.digest, changed);
    }
    let health = check_health(&s.client, &s.digests).await.unwrap().unwrap();
    assert_eq!(health.digest, changed);

    preload(&s.client, &s.digests, WAIT, true).await.unwrap();
    let health = check_health(&s.client, &s.digests).await.unwrap().unwrap();
    assert_eq!(health.digest, DigestCheck::Matches);
}

#[tokio::test]
async fn health_reports_a_model_that_is_not_loaded() {
    let s = setup().await;
    s.get("/api/ps", nothing()).await;
    assert!(check_health(&s.client, &s.digests).await.unwrap().is_none());
}

#[tokio::test]
async fn watch_loads_the_model_again_after_a_restart() {
    let s = setup().await;
    s.version().await;
    s.get("/api/tags", installed("aaa")).await;
    s.get_once("/api/ps", loaded("aaa")).await;
    s.get_once("/api/ps", nothing()).await;
    s.get("/api/ps", loaded("aaa")).await;
    s.expect_loads(1).await;

    let watching = watch(&s.client, &s.digests, Duration::from_millis(20), WAIT);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), watching)
            .await
            .is_err()
    );
}
