#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use log_sentry_control::{Audit, AuditError, CONTROL_STREAM, Config, Mode};
use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use log_sentry_unifi::{UniFi, UniFiConfig};
use log_sentry_unifi_sim::{Simulator, State};
use sentry_core::http::RetryPolicy;
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

const MINUTE: i64 = 60_000_000;
const NOW: i64 = 1_800_000_000_000_000;

const CONTROL_STREAM_END: &str = "log_sentry_control/_json";

struct Setup {
    logs: MockServer,
    simulator: Simulator,
    audit: Audit,
    _state: tempfile::TempDir,
}

fn retry() -> RetryPolicy {
    RetryPolicy {
        attempts: 1,
        ..RetryPolicy::default()
    }
}

async fn setup(status: u16, answer: Value) -> Setup {
    let logs = MockServer::start().await;
    Mock::given(path("/api/default/_search"))
        .respond_with(ResponseTemplate::new(status).set_body_json(answer))
        .mount(&logs)
        .await;
    Mock::given(path(format!("/api/default/{CONTROL_STREAM}/_json")))
        .and(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "status": [] })))
        .mount(&logs)
        .await;
    let config = OpenObserveConfig {
        url: logs.uri(),
        org: "default".into(),
        credentials: Credentials {
            user: "u".into(),
            password: "p".into(),
        },
    };
    let options = OpenObserveOptions {
        retry: retry(),
        ..OpenObserveOptions::default()
    };
    let simulator = Simulator::start("k", State::home()).await;
    let unifi = UniFi::new(UniFiConfig {
        url: simulator.url(),
        key: "k".into(),
        fingerprint: None,
        site: None,
        retry: retry(),
    })
    .unwrap();
    let state = tempfile::tempdir().unwrap();
    let client = OpenObserveClient::new(&config, options).unwrap();
    Setup {
        audit: Audit::new(client, Box::new(unifi), state.path()),
        logs,
        simulator,
        _state: state,
    }
}

impl Setup {
    /// The bodies that were sent to a path that ends like this.
    async fn sent(&self, end: &str) -> Vec<Value> {
        let requests = self.logs.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.url.path().ends_with(end))
            .map(|request| request.body_json().unwrap())
            .collect()
    }
}

fn connection(device: &str, target: &str) -> Value {
    json!({
        "first_seen": NOW - 60 * MINUTE, "last_seen": NOW - 50 * MINUTE,
        "device": device, "target": target, "lists": "spamhaus,firehol",
        "direction": "outgoing", "action": "allowed", "dst_port": 443, "matches": 3,
    })
}

fn config() -> Config {
    Config::parse("lists: [firehol]\nzones: {Internal: {safe: [localhost.localdomain]}}").unwrap()
}

#[tokio::test]
async fn stores_what_it_would_block_and_only_reads_the_firewall() {
    let hits = [
        connection("192.168.1.5", "203.0.113.4"),
        connection("192.168.20.5", "203.0.113.4"),
    ];
    let setup = setup(200, json!({ "hits": hits })).await;

    let dry = setup
        .audit
        .run(&config(), Mode::Audit, NOW, true)
        .await
        .unwrap();
    assert_eq!(dry.decisions["would_block"], 1);
    assert!(setup.sent(CONTROL_STREAM_END).await.is_empty());

    let report = setup
        .audit
        .run(&config(), Mode::Audit, NOW, false)
        .await
        .unwrap();
    assert_eq!(report.decisions["would_block"], 1);
    assert_eq!(report.decisions["zone_off"], 1);
    let stored = setup.sent(CONTROL_STREAM_END).await;
    assert_eq!(stored, [Value::from(report.rows)]);
    let row = &stored[0][0];
    assert_eq!(row["zone"], "Internal");
    assert_eq!(row["mode"], "audit");
    assert_eq!(row["dst_port"], 443);

    // The next run starts where this one stopped. The dry run did not count.
    setup
        .audit
        .run(&config(), Mode::Audit, NOW + 60 * MINUTE, false)
        .await
        .unwrap();
    let ranges: Vec<(i64, i64)> = setup
        .sent("_search")
        .await
        .iter()
        .map(|body| {
            let time = |name: &str| body["query"][name].as_i64().unwrap();
            (time("start_time"), time("end_time"))
        })
        .collect();
    let end = NOW - 30 * MINUTE;
    let first = (end - 24 * 60 * MINUTE, end);
    assert_eq!(ranges, [first, first, (end, end + 60 * MINUTE)]);

    let received = setup.simulator.received();
    assert!(!received.is_empty());
    assert!(received.iter().all(|request| request.method == "GET"));
}

#[tokio::test]
async fn nothing_was_found_yet() {
    for error in [
        "Search stream not found: sigma_alerts",
        "unknown field 'lists'",
        "unknown field 'dst_port'",
    ] {
        let setup = setup(400, json!({ "error": error })).await;
        let report = setup
            .audit
            .run(&config(), Mode::Audit, NOW, false)
            .await
            .unwrap();
        assert!(report.rows.is_empty());
        assert!(setup.sent(CONTROL_STREAM_END).await.is_empty());
    }
    let setup = setup(400, json!({ "error": "unknown field 'device'" })).await;
    let error = setup.audit.run(&config(), Mode::Audit, NOW, false).await;
    assert!(matches!(error, Err(AuditError::Logs(_))));
}

#[tokio::test]
async fn an_unreachable_firewall_loses_nothing() {
    let hits = [connection("192.168.1.5", "203.0.113.4")];
    let setup = setup(200, json!({ "hits": hits })).await;
    setup.simulator.with(|state| state.zone_based = false);
    let error = setup
        .audit
        .run(&config(), Mode::Audit, NOW, false)
        .await
        .unwrap_err();
    assert!(matches!(error, AuditError::Firewall(_)));
    setup.simulator.with(|state| state.zone_based = true);
    let report = setup
        .audit
        .run(&config(), Mode::Audit, NOW, false)
        .await
        .unwrap();
    assert_eq!(report.rows.len(), 1);
}
