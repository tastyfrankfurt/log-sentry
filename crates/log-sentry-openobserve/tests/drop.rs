#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use log_sentry_detection::DropCheck;
use log_sentry_openobserve::OpenObserve;
use sentry_core::http::RetryPolicy;
use sentry_detect::{Credentials, OpenObserveConfig};
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

const NOW: i64 = 1_800_000_000_000_000;
const HOUR: i64 = 3_600_000_000;

#[derive(Default)]
struct World {
    offline: bool,
    downloads: usize,
    written: Vec<Value>,
}

fn connection(src: &str, dst: &str, action: &str) -> Value {
    json!({ "src_ip": src, "dst_ip": dst, "dst_port": 443, "action": action,
        "times": 3, "first_seen": 1, "last_seen": 2 })
}

fn answer(world: &mut World, request: &Request) -> ResponseTemplate {
    let end = r#"{"type":"metadata","timestamp":5,"copyright":"(c) S"}"#;
    let ok = |body: Value| ResponseTemplate::new(200).set_body_json(body);
    match request.url.path() {
        path if path.starts_with("/drop/") => {
            // No sign-in, and nothing about the logs.
            assert!(!request.headers.contains_key("authorization"));
            assert!(request.body.is_empty() && request.url.query().is_none());
            world.downloads += 1;
            if world.offline {
                return ResponseTemplate::new(503);
            }
            let cidr = if path.contains("v4") {
                "203.0.113.0/24"
            } else {
                "2001:db8::/32"
            };
            let line = json!({ "cidr": cidr, "sblid": "SBL1", "rir": "x" });
            ResponseTemplate::new(200).set_body_string(format!("{line}\n{end}\n"))
        }
        "/api/default/_search" => ok(json!({ "hits": [
            connection("192.168.1.20", "203.0.113.9", "denied"),
            connection("192.168.1.20", "198.51.100.1", "allowed"),
            connection("192.168.1.21", "2001:db8::9", "allowed"),
            connection("203.0.113.9", "192.168.1.5", "denied"),
            connection("203.0.113.8", "192.168.1.5", "allowed"),
            connection("unclear", "203.0.113.7", "denied"),
        ] })),
        _ => {
            let rows: Vec<Value> = request.body_json().unwrap();
            world.written.extend(rows);
            ok(json!({ "status": [{ "failed": 0 }] }))
        }
    }
}

#[tokio::test]
async fn compares_connections_with_the_last_good_list() {
    let world = Arc::new(Mutex::new(World::default()));
    let server = MockServer::start().await;
    let shared = Arc::clone(&world);
    Mock::given(any())
        .respond_with(move |request: &Request| answer(&mut shared.lock().unwrap(), request))
        .mount(&server)
        .await;
    let state = tempfile::tempdir().unwrap();
    let uri = server.uri();
    let config = OpenObserveConfig {
        url: uri.clone(),
        org: "default".into(),
        // The mock server does not check the sign-in, so any text will do.
        credentials: Credentials {
            user: uri.clone(),
            password: uri.as_str().into(),
        },
    };
    let module = OpenObserve::new(&config, RetryPolicy::default()).unwrap();
    let check = DropCheck::new(format!("{uri}/drop/"), Arc::new(module), state.path());

    assert_eq!(check.run(NOW).await.unwrap(), 4);
    let found: Vec<_> = world
        .lock()
        .unwrap()
        .written
        .iter()
        .map(|row| {
            (
                row["rule_level"].clone(),
                row["device"].clone(),
                row["detail"].clone(),
            )
        })
        .collect();
    assert_eq!(
        json!(found),
        json!([
            [
                "high",
                "192.168.1.21",
                "allowed to port 443, in 2001:db8::/32 SBL1"
            ],
            [
                "high",
                "192.168.1.5",
                "allowed from port 443, in 203.0.113.0/24 SBL1"
            ],
            [
                "medium",
                "192.168.1.20",
                "blocked to port 443, in 203.0.113.0/24 SBL1"
            ],
            [
                "medium",
                null,
                "blocked to port 443, in 203.0.113.0/24 SBL1"
            ],
        ])
    );

    // Not due yet, so there is no search and no download.
    assert_eq!(check.run(NOW + HOUR / 4).await.unwrap(), 0);
    assert_eq!(world.lock().unwrap().downloads, 2);

    // A day later the download fails, and is not tried again for an hour.
    world.lock().unwrap().offline = true;
    assert_eq!(check.run(NOW + 24 * HOUR).await.unwrap(), 4);
    assert_eq!(check.run(NOW + 24 * HOUR + HOUR / 2).await.unwrap(), 0);
    assert_eq!(world.lock().unwrap().downloads, 3);
    assert_eq!(check.state().unwrap().list.len(), 2);
}
