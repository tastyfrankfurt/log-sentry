#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path, time::Duration};

use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use sentry_alert::{
    Alert, AlertError, AlertKind, Dispatcher, FileOutput, Output, OutputFuture, StreamOutput,
};
use sentry_core::{Assessment, Case, Severity, Verdict, http::RetryPolicy};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{basic_auth, method, path},
};

fn client(url: &str) -> OpenObserveClient {
    let config = OpenObserveConfig {
        url: url.into(),
        org: "home".into(),
        credentials: Credentials {
            user: "writer".into(),
            password: "example-password".into(),
        },
    };
    let options = OpenObserveOptions {
        retry: RetryPolicy {
            attempts: 2,
            backoff_start: Duration::from_millis(5),
            backoff_max: Duration::from_millis(5),
        },
        ..OpenObserveOptions::default()
    };
    OpenObserveClient::new(&config, options).unwrap()
}

fn alert(key: &str) -> Alert {
    let case = Case {
        detector: "ips_alert",
        key: key.into(),
        device: None,
        last_seen: 5,
        lines: vec![],
        ..Case::default()
    };
    let assessment = Assessment {
        verdict: Verdict::Malicious,
        severity: Severity::High,
        confidence: 0.75,
        evidence: vec!["0|Ubiquiti|UniFi Network|1|200|Threat Detected|7|".into()],
        explanation: "first\nsecond".into(),
        next_checks: vec!["a".into(), "b".into()],
    };
    Alert::assessed(&case, &assessment, 9)
}

async fn answer(server: &MockServer, response: ResponseTemplate, times: u64) {
    Mock::given(method("POST"))
        .and(path("/api/home/log_sentry_alerts/_json"))
        .and(basic_auth("writer", "example-password"))
        .respond_with(response)
        .up_to_n_times(times)
        .expect(times)
        .mount(server)
        .await;
}

fn accepted(failed: u64) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
        "code": 200, "status": [{ "name": "log_sentry_alerts", "successful": 1, "failed": failed }]
    }))
}

fn waiting(state: &Path) -> Value {
    serde_json::from_slice(&fs::read(state.join("alerts.json")).unwrap()).unwrap()
}

#[tokio::test]
async fn writes_a_row_to_the_stream() {
    let server = MockServer::start().await;
    answer(&server, accepted(0), 1).await;
    let output = StreamOutput::new(client(&server.uri()), "log_sentry_alerts").unwrap();
    output.send(&[alert("k")]).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    let rows: Value = serde_json::from_slice(&requests[0].body).unwrap();
    let row = &rows[0];
    assert_eq!(row["kind"], "malicious");
    assert_eq!(row["severity"], "high");
    assert_eq!(row["created_at"], 9);
    assert_eq!(row["explanation"], "first second");
    assert_eq!(row["next_checks"], "a\nb");
    // The time of sending, because OpenObserve rejects old rows.
    assert!(row["_timestamp"].as_i64().unwrap() > 1_700_000_000_000_000);
}

#[tokio::test]
async fn a_rejected_row_is_an_error() {
    let server = MockServer::start().await;
    answer(&server, accepted(1), 1).await;
    let output = StreamOutput::new(client(&server.uri()), "log_sentry_alerts").unwrap();
    assert!(output.send(&[alert("k")]).await.is_err());
}

#[test]
fn alerts_cannot_go_to_a_stream_that_is_searched() {
    for stream in ["unifi", "PiHole", "unbound", "llm_triage", "", "a/b", "a?b"] {
        let result = StreamOutput::new(client("http://127.0.0.1:1"), stream);
        assert!(matches!(result, Err(AlertError::Config(_))), "{stream}");
    }
}

#[tokio::test]
async fn each_alert_is_one_json_line_in_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("alerts.jsonl");
    let output = FileOutput::new(&file);
    output.send(&[alert("1"), alert("2")]).await.unwrap();
    output.send(&[alert("3")]).await.unwrap();

    let text = fs::read_to_string(&file).unwrap();
    let keys: Vec<String> = text
        .lines()
        .map(|line| serde_json::from_str::<Alert>(line).unwrap().case_key)
        .collect();
    assert_eq!(keys, ["1", "2", "3"]);
    // The IPS check looks for messages that start with CEF text, so a line
    // cannot be found as a new alert even if it holds a copy of one.
    assert!(text.contains("0|Ubiquiti|UniFi Network|"));
    assert!(text.lines().all(|line| line.starts_with('{')));
}

struct Broken;

impl Output for Broken {
    fn name(&self) -> &'static str {
        "broken"
    }

    fn send<'a>(&'a self, _: &'a [Alert]) -> OutputFuture<'a> {
        Box::pin(async { Err(AlertError::Config("broken".into())) })
    }
}

#[tokio::test]
async fn a_broken_output_does_not_stop_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("alerts.jsonl");
    let outputs: Vec<Box<dyn Output>> = vec![Box::new(Broken), Box::new(FileOutput::new(&file))];
    let dispatcher = Dispatcher::new(outputs, dir.path());
    dispatcher.queue(&[alert("k")]).unwrap();
    assert!(!dispatcher.deliver().await.unwrap());
    assert!(!dispatcher.deliver().await.unwrap());

    assert_eq!(fs::read_to_string(&file).unwrap().lines().count(), 1);
    assert_eq!(waiting(dir.path())["broken"].as_array().unwrap().len(), 1);
    assert!(waiting(dir.path()).get("file").is_none());
}

#[tokio::test]
async fn waiting_alerts_are_sent_once_the_output_works() {
    let server = MockServer::start().await;
    answer(&server, ResponseTemplate::new(503), 2).await;
    answer(&server, accepted(0), 1).await;
    let dir = tempfile::tempdir().unwrap();
    let start = || {
        let output = StreamOutput::new(client(&server.uri()), "log_sentry_alerts").unwrap();
        Dispatcher::new(vec![Box::new(output)], dir.path())
    };

    let dispatcher = start();
    dispatcher.queue(&[alert("1")]).unwrap();
    assert!(!dispatcher.deliver().await.unwrap());

    // After a restart, the same case can be queued again.
    let dispatcher = start();
    dispatcher.queue(&[alert("1"), alert("2")]).unwrap();
    assert!(dispatcher.deliver().await.unwrap());
    assert!(dispatcher.deliver().await.unwrap());

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 3);
    let rows: Value = serde_json::from_slice(&requests[2].body).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
}

#[test]
fn old_alerts_are_dropped_when_too_many_wait() {
    let dir = tempfile::tempdir().unwrap();
    let dispatcher = Dispatcher::new(vec![Box::new(Broken)], dir.path());
    let alerts: Vec<Alert> = (0..501).map(|key| alert(&key.to_string())).collect();
    dispatcher.queue(&alerts).unwrap();
    let state = waiting(dir.path());
    let kept = state["broken"].as_array().unwrap();
    assert_eq!(kept.len(), 500);
    assert_eq!(kept[0]["case_key"], "1");
}

#[test]
fn nothing_is_saved_without_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let dispatcher = Dispatcher::new(vec![], dir.path());
    dispatcher.queue(&[alert("k")]).unwrap();
    assert!(!dir.path().join("alerts.json").exists());
    assert_eq!(alert("k").kind, AlertKind::Malicious);
}
