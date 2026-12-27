#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{path::Path, time::Duration};

use sentry_core::{
    Case, TimeRange,
    http::{HttpError, RetryPolicy},
};
use sentry_detect::{
    Credentials, Detector, DetectorFuture, OpenObserveClient, OpenObserveConfig,
    OpenObserveOptions, ScanOptions, Scanner, SearchError,
};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{basic_auth, body_json, method, path},
};

const RANGE: TimeRange = TimeRange { start: 10, end: 20 };
const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const NOW: i64 = 1_000 * HOUR;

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

/// Turns each row into a case.
struct RowDetector(&'static str);

impl Detector for RowDetector {
    fn name(&self) -> &'static str {
        self.0
    }

    fn detect<'a>(&'a self, client: &'a OpenObserveClient, range: TimeRange) -> DetectorFuture<'a> {
        Box::pin(async move {
            let result = client.search(self.0, range, 10).await?;
            Ok(result
                .rows
                .iter()
                .map(|row| Case {
                    detector: self.0,
                    key: row["key"].as_str().unwrap().to_owned(),
                    device: None,
                    last_seen: row["time"].as_i64().unwrap(),
                    lines: vec![],
                    ..Case::default()
                })
                .collect())
        })
    }
}

fn scanner(url: &str, dir: &Path, names: &[&'static str]) -> Scanner {
    let detectors = names
        .iter()
        .map(|name| Box::new(RowDetector(name)) as Box<dyn Detector>)
        .collect();
    Scanner::new(client(url), detectors, ScanOptions::default(), dir)
}

/// The time range of each search the server received, in minutes before `NOW`.
async fn searched(server: &MockServer) -> Vec<(i64, i64)> {
    let minutes = |value: &Value| (NOW - value.as_i64().unwrap()) / MINUTE;
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|request| {
            let body: Value = request.body_json().unwrap();
            let query = &body["query"];
            (minutes(&query["start_time"]), minutes(&query["end_time"]))
        })
        .collect()
}

#[tokio::test]
async fn each_scan_continues_from_the_last_committed_one() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    answer(&server, hits(json!([])), 4).await;
    let scanner = scanner(&server.uri(), dir.path(), &["a"]);

    let scan = scanner.scan(NOW - 48 * HOUR).await.unwrap();
    scanner.commit(&scan).unwrap();
    // Two days have passed, so this is cut to the 24 hour limit.
    scanner.scan(NOW).await.unwrap();
    // The last scan was not committed, so its range is searched again.
    let scan = scanner.scan(NOW).await.unwrap();
    scanner.commit(&scan).unwrap();
    scanner.scan(NOW + 5 * MINUTE).await.unwrap();

    let day = 24 * 60;
    assert_eq!(
        searched(&server).await,
        [
            (2 * day + 62, 2 * day + 2),
            (day + 2, 2),
            (day + 2, 2),
            (2, -3)
        ]
    );
}

#[tokio::test]
async fn reports_repeated_activity_once_a_day() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut reported = Vec::new();
    for hour in [0, 1, 23, 24, 25] {
        let time = NOW + hour * HOUR;
        server.reset().await;
        let row = json!({ "key": "device", "time": time - 5 * MINUTE });
        answer(&server, hits(json!([row, row])), 1).await;
        // A new scanner each time shows that the record survives a restart.
        let scanner = scanner(&server.uri(), dir.path(), &["a"]);
        let scan = scanner.scan(time).await.unwrap();
        scanner.commit(&scan).unwrap();
        reported.push(scan.cases.len());
    }
    assert_eq!(reported, [1, 0, 0, 1, 0]);
}

#[tokio::test]
async fn one_failing_detector_does_not_stop_the_others() {
    let server = MockServer::start().await;
    let dir = tempfile::tempdir().unwrap();
    Mock::given(path("/api/home/_search"))
        .respond_with(|request: &wiremock::Request| {
            let body: Value = request.body_json().unwrap();
            if body["query"]["sql"] == "bad" {
                ResponseTemplate::new(400).set_body_json(json!({ "message": "no such field" }))
            } else {
                hits(json!([{ "key": "device", "time": NOW }]))
            }
        })
        .mount(&server)
        .await;
    let scanner = scanner(&server.uri(), dir.path(), &["bad", "good"]);

    let scan = scanner.scan(NOW).await.unwrap();
    scanner.commit(&scan).unwrap();
    assert_eq!(scan.cases.len(), 1);
    assert_eq!(scan.failures.len(), 1);
    assert_eq!(scan.failures[0].detector, "bad");

    // The failed detector starts from the same place; the other one moves on.
    scanner.scan(NOW + MINUTE).await.unwrap();
    assert_eq!(searched(&server).await, [(62, 2), (62, 2), (61, 1), (2, 1)]);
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
