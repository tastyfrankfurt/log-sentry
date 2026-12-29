#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use log_sentry_detection::CheckLogs;
use log_sentry_openobserve::{
    Credentials, OpenObserve, OpenObserveClient, OpenObserveConfig, OpenObserveOptions, SearchError,
};
use sentry_core::{
    TimeRange,
    http::{HttpError, RetryPolicy},
};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{basic_auth, body_json, method, path},
};

const RANGE: TimeRange = TimeRange { start: 10, end: 20 };

fn config(url: &str) -> OpenObserveConfig {
    OpenObserveConfig {
        url: url.to_owned(),
        org: "home".into(),
        credentials: Credentials {
            user: "reader".into(),
            password: "example-password".into(),
        },
    }
}

fn client(url: &str) -> OpenObserveClient {
    let options = OpenObserveOptions {
        search_timeout: Duration::from_millis(500),
        retry: RetryPolicy {
            attempts: 3,
            backoff_start: Duration::from_millis(5),
            backoff_max: Duration::from_millis(20),
        },
        ..OpenObserveOptions::default()
    };
    OpenObserveClient::new(&config(url), options).unwrap()
}

async fn answer(server: &MockServer, response: ResponseTemplate, times: u64) {
    Mock::given(method("POST"))
        .and(path("/api/home/_search"))
        .respond_with(response)
        .expect(times)
        .mount(server)
        .await;
}

fn hits(rows: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({ "took": 1, "hits": rows, "total": 0 }))
}

#[tokio::test]
async fn sends_the_query_and_credentials() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/home/_search"))
        .and(basic_auth("reader", "example-password"))
        .and(body_json(json!({ "query": {
            "sql": "SELECT 1", "start_time": 10, "end_time": 20, "from": 0, "size": 3
        }})))
        .respond_with(hits(json!([{ "a": 1 }, { "a": 2 }])))
        .expect(1)
        .mount(&server)
        .await;

    let result = client(&server.uri())
        .search("SELECT 1", RANGE, 2)
        .await
        .unwrap();
    assert_eq!(result.rows.len(), 2);
    assert!(!result.truncated);
}

#[tokio::test]
async fn reports_when_the_limit_cut_rows_off() {
    let server = MockServer::start().await;
    answer(&server, hits(json!([{ "a": 1 }, { "a": 2 }])), 1).await;
    let result = client(&server.uri())
        .search("SELECT 1", RANGE, 1)
        .await
        .unwrap();
    assert_eq!(result.rows.len(), 1);
    assert!(result.truncated);
}

#[tokio::test]
async fn does_not_retry_a_rejected_sign_in() {
    let server = MockServer::start().await;
    let denied = ResponseTemplate::new(401)
        .set_body_json(json!({ "code": 401, "message": "Unauthorized Access" }));
    answer(&server, denied, 1).await;
    let error = client(&server.uri())
        .search("SELECT 1", RANGE, 1)
        .await
        .unwrap_err();
    assert!(error.to_string().ends_with(": Unauthorized Access"));
}

#[tokio::test]
async fn partial_results_are_an_error() {
    let server = MockServer::start().await;
    let partial =
        ResponseTemplate::new(200).set_body_json(json!({ "hits": [], "is_partial": true }));
    answer(&server, partial, 3).await;
    let result = client(&server.uri()).search("SELECT 1", RANGE, 1).await;
    assert!(matches!(result, Err(SearchError::Partial)));
}

#[tokio::test]
async fn a_slow_search_times_out() {
    let server = MockServer::start().await;
    answer(
        &server,
        hits(json!([])).set_delay(Duration::from_secs(30)),
        3,
    )
    .await;
    let result = client(&server.uri()).search("SELECT 1", RANGE, 1).await;
    assert!(
        matches!(result, Err(SearchError::Http(HttpError::Transport(error))) if error.is_timeout())
    );
}

#[test]
fn debug_output_hides_the_password() {
    let text = format!("{:?}", client("http://127.0.0.1:1"));
    assert!(text.contains("reader"));
    assert!(!text.contains("example-password"));
}

#[test]
fn the_org_cannot_change_the_path() {
    let config = OpenObserveConfig {
        org: "../other?x=".into(),
        ..config("http://host/base")
    };
    let client = OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap();
    assert!(format!("{client:?}").contains("/base/api/..%2Fother%3Fx=/_search"));
}

#[tokio::test]
async fn writes_rows_and_notices_rejected_ones() {
    for (failed, accepted) in [(0, true), (1, false)] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/home/results/_json"))
            .and(basic_auth("reader", "example-password"))
            .and(body_json(json!([{ "a": 1 }])))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "code": 200, "status": [{ "name": "results", "successful": 1, "failed": failed }]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let result = client(&server.uri())
            .write("results", &[json!({ "a": 1 })])
            .await;
        assert_eq!(result.is_ok(), accepted);
    }
}

/// Most people have no Unbound, and that must not stop anything.
#[tokio::test]
async fn works_without_logs_of_unbound() {
    let server = MockServer::start().await;
    let missing = json!({ "code": 20002, "message": "Search stream not found: unbound" });
    answer(
        &server,
        ResponseTemplate::new(404).set_body_json(missing),
        2,
    )
    .await;

    let found = client(&server.uri())
        .direct_lookups(&[], RANGE, 10)
        .await
        .unwrap();
    assert!(found.rows.is_empty() && !found.truncated);
    let mut module = OpenObserve::new(&config(&server.uri()), RetryPolicy::default()).unwrap();
    assert!(!module.add_unbound(Vec::new(), RANGE).await.unwrap());
}
