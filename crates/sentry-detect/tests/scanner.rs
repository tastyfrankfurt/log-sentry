#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::Path;

use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use sentry_core::{Case, TimeRange};
use sentry_detect::{Detector, DetectorFuture, ScanOptions, Scanner};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const NOW: i64 = 1_000 * HOUR;

fn client(url: &str) -> OpenObserveClient {
    let config = OpenObserveConfig {
        url: url.to_owned(),
        org: "home".into(),
        credentials: Credentials {
            user: "reader".into(),
            password: "example-password".into(),
        },
    };
    OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap()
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

/// Turns each row into a case.
struct RowDetector {
    name: &'static str,
    logs: OpenObserveClient,
}

impl Detector for RowDetector {
    fn name(&self) -> &'static str {
        self.name
    }

    fn detect(&self, range: TimeRange) -> DetectorFuture<'_> {
        Box::pin(async move {
            let result = self.logs.search(self.name, range, 10).await?;
            Ok(result
                .rows
                .iter()
                .map(|row| Case {
                    detector: self.name,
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
        .map(|name| {
            let logs = client(url);
            Box::new(RowDetector { name, logs }) as Box<dyn Detector>
        })
        .collect();
    Scanner::new(detectors, ScanOptions::default(), dir)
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
