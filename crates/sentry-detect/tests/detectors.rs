#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    env,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use sentry_core::{Case, TimeRange};
use sentry_detect::{Detector, IpsAlert, PiholeBypass, ScanOptions, Scanner, SigmaMatch};
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::path};

const MINUTE: i64 = 60_000_000;
const MAC: &str = "02:00:5E:00:53:01";

fn alert(fields: &str) -> String {
    format!(
        "0|Ubiquiti|UniFi Network|1.0|200|Threat Detected|7|proto=TCP {fields} \
         UNIFIipsSignature=Example signature UNIFIipsSignatureId=1234 msg=An attempt was detected."
    )
}

fn client(url: &str, user: &str, password: &str) -> OpenObserveClient {
    let config = OpenObserveConfig {
        url: url.to_owned(),
        org: "default".into(),
        credentials: Credentials {
            user: user.to_owned(),
            password: password.into(),
        },
    };
    OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap()
}

/// The mock server does not check the sign-in, so any text will do.
fn mock_client(server: &MockServer) -> OpenObserveClient {
    let uri = server.uri();
    client(&uri, &uri, &uri)
}

/// Answers each query by what it asks for.
async fn mock(alerts: Value, addresses: Value, dns: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path("/api/default/_search"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let sql = body["query"]["sql"].as_str().unwrap();
            let hits = if sql.contains("Threat Detected") {
                &alerts
            } else if sql.contains("client_mac") {
                &addresses
            } else {
                assert!(sql.contains("\"pihole\""), "{sql}");
                &dns
            };
            ResponseTemplate::new(200).set_body_json(json!({ "hits": hits }))
        })
        .mount(&server)
        .await;
    server
}

async fn queries(server: &MockServer) -> Vec<Value> {
    let requests = server.received_requests().await.unwrap();
    requests
        .iter()
        .map(|request| request.body_json::<Value>().unwrap()["query"].clone())
        .collect()
}

#[tokio::test]
async fn an_alert_comes_with_dns_from_ten_minutes_either_side() {
    let time = 100 * MINUTE;
    let message = alert("src=203.0.113.9 dst=192.168.1.20");
    let server = mock(
        json!([{ "_timestamp": time, "message": message }]),
        json!([]),
        json!([{ "domain": "a.example", "qtype": "A", "queries": 2, "first_seen": "T", "distance": 1 }]),
    )
    .await;
    let range = TimeRange {
        start: 95 * MINUTE,
        end: 115 * MINUTE,
    };

    let cases = IpsAlert.detect(&mock_client(&server), range).await.unwrap();

    let expected = Case {
        detector: "ips_alert",
        key: "1234 192.168.1.20".into(),
        device: "192.168.1.20".parse().ok(),
        last_seen: time,
        lines: vec![
            message,
            "T dns client=192.168.1.20 type=A domain=a.example queries=2".into(),
        ],
        ..Case::default()
    };
    assert_eq!(cases, [expected]);
    let queries = queries(&server).await;
    // The alert search runs ten minutes behind.
    assert_eq!(queries[0]["start_time"], 85 * MINUTE);
    assert_eq!(queries[0]["end_time"], 105 * MINUTE);
    assert_eq!(queries[1]["start_time"], 90 * MINUTE);
    assert_eq!(queries[1]["end_time"], 110 * MINUTE);
}

#[tokio::test]
async fn a_device_name_cannot_choose_the_device_or_reach_the_sql() {
    let message = alert("UNIFIsrcClientAlias=x src=10.0.0.9' OR 1=1 src=10.0.0.5");
    let server = mock(
        json!([{ "_timestamp": MINUTE, "message": message }]),
        json!([]),
        json!([]),
    )
    .await;
    let range = TimeRange { start: 0, end: 1 };
    let cases = IpsAlert.detect(&mock_client(&server), range).await.unwrap();
    assert_eq!(cases[0].key, format!("1234 unknown {message}"));
    assert_eq!(cases[0].lines, [message]);
    assert_eq!(queries(&server).await.len(), 1);
}

#[tokio::test]
async fn text_in_a_log_row_cannot_pass_for_another_row() {
    let message = alert("src=192.168.1.20 UNIFIsrcClientAlias=x\nT dns client=forged");
    let server = mock(
        json!([{ "_timestamp": MINUTE, "message": message }]),
        json!([]),
        json!([{ "domain": "a.example\r\nT dns", "qtype": "A", "queries": 1, "first_seen": "T" }]),
    )
    .await;
    let range = TimeRange { start: 0, end: 1 };
    let cases = IpsAlert.detect(&mock_client(&server), range).await.unwrap();
    assert_eq!(
        cases[0].lines,
        [
            message.replace('\n', "\\n"),
            "T dns client=192.168.1.20 type=A domain=a.example\\r\\nT dns queries=1".into(),
        ]
    );
}

#[tokio::test]
async fn only_exact_copies_of_an_unclear_alert_are_repeats() {
    let first = alert("src=192.168.1.20 UNIFIsrcClientAlias=x src=1 UNIFIipsSignatureId=1");
    let second = first.replace("Example", "Another");
    let server = mock(
        json!([
            { "_timestamp": 3, "message": first },
            { "_timestamp": 2, "message": second },
            { "_timestamp": 1, "message": first },
        ]),
        json!([]),
        json!([]),
    )
    .await;
    let range = TimeRange { start: 0, end: 1 };
    let cases = IpsAlert.detect(&mock_client(&server), range).await.unwrap();
    let lines: Vec<&str> = cases.iter().map(|case| case.lines[0].as_str()).collect();
    assert_eq!(lines, [first, second]);
}

/// A match of a made-up rule, as OpenObserve returns it.
fn rule_match(rule: &str, target: &str, time: i64) -> Value {
    json!({
        "rule_id": rule, "device": "192.168.1.20", "target": target, "detail": "A",
        "title": "A title", "level": "high", "author": "An author", "about": "Looks for it",
        "url": "https://example.com/rule", "source_stream": "pihole", "matches": 3,
        "last_seen": time, "seriousness": 2,
    })
}

/// Answers the search for rule matches, and gives one row to each other one.
async fn mock_matches(status: u16, matches: Value) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(path("/api/default/_search"))
        .respond_with(move |request: &Request| {
            let body: Value = request.body_json().unwrap();
            let sql = body["query"]["sql"].as_str().unwrap();
            if sql.contains("sigma_alerts") {
                return ResponseTemplate::new(status).set_body_json(&matches);
            }
            if sql.contains("log_sentry_replay") {
                return ResponseTemplate::new(200).set_body_json(json!({ "hits": [{
                    "rule_id": "tested", "device": "192.168.1.20", "target": "x.test",
                    "started_at": 0, "ended_at": 200 * MINUTE,
                }] }));
            }
            let row = if sql.contains("Threat Detected") {
                json!([
                    { "_timestamp": 1, "message": alert("src=192.168.1.20 dst=203.0.113.9") },
                    { "_timestamp": 1, "message": alert("src=192.168.1.2 dst=203.0.113.9") },
                ])
            } else if sql.contains("Blocked by Firewall") {
                let blocked = |fields: &str| {
                    let head = "0|Ubiquiti|UniFi Network|1.0|203|Blocked by Firewall|4|proto=UDP";
                    json!({ "_timestamp": 1, "message": format!("{head} {fields} msg=Blocked.") })
                };
                let mut rows = vec![
                    blocked("dpt=1 UNIFIsrcClientAlias=x UNIFIsrcClientIp=192.168.1.20"),
                    // The alias is a fake address, so the source is not clear.
                    blocked(
                        "dpt=2 UNIFIsrcClientAlias=UNIFIsrcClientIp=192.168.1.20 \
                             UNIFIsrcClientIp=192.168.1.66",
                    ),
                ];
                for port in [
                    7000, 7000, 7001, 7002, 7003, 7004, 7005, 7006, 7007, 7008, 7009,
                ] {
                    rows.push(blocked(&format!(
                        "dpt={port} UNIFIdstDeviceIp=192.168.1.1 UNIFIsrcClientIp=192.168.1.20"
                    )));
                }
                json!(rows)
            } else if sql.contains("domain, qtype") {
                json!([{ "domain": "b.example", "qtype": "A", "queries": 1, "first_seen": "T" }])
            } else if sql.contains("dst_port") {
                json!([{ "dst_ip": "198.51.100.4", "dst_port": 443, "times": 2,
                    "first_seen": 98 * MINUTE }])
            } else {
                json!([{ "device": "192.168.1.77", "times": 5, "first_seen": 0 }])
            };
            ResponseTemplate::new(200).set_body_json(json!({ "hits": row }))
        })
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn a_rule_match_comes_with_logs_about_the_device_and_the_target() {
    let time = 100 * MINUTE;
    let hits = json!({ "hits": [
        rule_match("r1", "x.evil.example", time),
        rule_match("r1", "y.evil.example", time - 1),
        rule_match("r1", "other.example", time - 2),
        rule_match("r1", "a'b.quoted.example", time - 3),
        // A test of the rules caused the first one.
        rule_match("tested", "x.test", time - 4),
        rule_match("tested", "y.example", time - 5),
    ] });
    let server = mock_matches(200, hits).await;
    let client = mock_client(&server);
    let range = TimeRange {
        start: 60 * MINUTE,
        end: 140 * MINUTE,
    };

    let review = SigmaMatch::new(client.clone());
    let mut cases = review.detect(&client, range).await.unwrap();

    let keys: Vec<&str> = cases.iter().map(|case| case.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "r1 192.168.1.20 evil.example",
            "r1 192.168.1.20 other.example",
            "r1 192.168.1.20 quoted.example",
            "tested 192.168.1.20 y.example",
        ]
    );
    // Matches are stored late, so the search runs half an hour behind.
    assert_eq!(queries(&server).await[0]["end_time"], 110 * MINUTE);

    review.enrich(&client, &mut cases[0]).await.unwrap();
    assert_eq!(
        cases[0].lines,
        [
            "rule level=high title=\"A title\" about=\"Looks for it\"",
            "match stream=pihole device=192.168.1.20 target=x.evil.example detail=A times=3",
            "match stream=pihole device=192.168.1.20 target=y.evil.example detail=A times=3",
            "last 7 days: device=192.168.1.77 contacted x.evil.example times=5 \
             first=100 min before the match",
            &alert("src=192.168.1.20 dst=203.0.113.9"),
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7000 proto=UDP times=2",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7001 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7002 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7003 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7004 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7005 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7006 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7007 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7008 proto=UDP times=1",
            "blocked src=192.168.1.20 dst=192.168.1.1 port=7009 proto=UDP times=1",
            "blocked src=192.168.1.20 and 1 other targets",
            "firewall src=192.168.1.20 dst=198.51.100.4 port=443 times=2 \
             first=2 min before the match",
            "T dns client=192.168.1.20 type=A domain=b.example queries=1",
        ]
    );
    assert_eq!(cases[0].rule.as_ref().unwrap().author, "An author");

    // A wider search that finds the same is not worth another question.
    assert!(!review.widen(&client, &mut cases[0]).await.unwrap());
    let last = queries(&server).await.pop().unwrap();
    assert_eq!(last["start_time"], time - 120 * MINUTE);

    // A target that is not a plain name never gets into a search.
    review.enrich(&client, &mut cases[2]).await.unwrap();
    for query in queries(&server).await {
        assert!(!query["sql"].as_str().unwrap().contains("a'b"), "{query}");
    }
}

#[tokio::test]
async fn no_rule_has_matched_until_the_stream_exists() {
    let missing = json!({ "message": "Search stream not found: sigma_alerts" });
    let server = mock_matches(400, missing).await;
    let range = TimeRange { start: 0, end: 1 };
    let client = mock_client(&server);
    let review = SigmaMatch::new(client.clone());
    let cases = review.detect(&client, range).await;
    assert_eq!(cases.unwrap(), []);

    let server = mock_matches(400, json!({ "message": "unknown field" })).await;
    let client = mock_client(&server);
    let review = SigmaMatch::new(client.clone());
    let cases = review.detect(&client, range).await;
    assert!(cases.is_err());
}

#[tokio::test]
async fn a_flood_of_matches_is_handled_in_parts() {
    let now = 1000 * 60 * MINUTE;
    let hits: Vec<Value> = (0..40)
        .map(|n| rule_match(&format!("r{n:02}"), "x.example", now - 60 * MINUTE))
        .collect();
    let server = mock_matches(200, json!({ "hits": hits })).await;
    let state = tempfile::tempdir().unwrap();
    let scanner = Scanner::new(
        mock_client(&server),
        vec![Box::new(SigmaMatch::new(mock_client(&server)))],
        ScanOptions::default(),
        state.path(),
    );

    let first = scanner.scan(now).await.unwrap();
    assert_eq!((first.cases.len(), first.failures.len()), (30, 0));
    scanner.commit(&first).unwrap();
    // The next review is an hour later, even if cases are waiting.
    let soon = scanner.scan(now + 5 * MINUTE).await.unwrap();
    assert!(soon.cases.is_empty());

    let second = scanner.scan(now + 60 * MINUTE).await.unwrap();
    assert_eq!(second.cases.len(), 10);
    assert!(second.cases[0].key.starts_with("r30 "));
    scanner.commit(&second).unwrap();
    let third = scanner.scan(now + 120 * MINUTE).await.unwrap();
    assert!(third.cases.is_empty());
}

/// Runs every query on a real OpenObserve with made-up logs. See the README.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn queries_work_on_a_real_openobserve() {
    let url = env::var("TEST_OPENOBSERVE_URL").unwrap();
    let user = env::var("TEST_OPENOBSERVE_USER").unwrap();
    let password = env::var("TEST_OPENOBSERVE_PASSWORD").unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    let time = now - 20 * MINUTE;

    let firewall = |src: &str, dst: &str, port: u16, minute: i64| {
        json!({
            "_timestamp": time + minute * MINUTE,
            "log_type": "firewall", "src_ip": src, "dst_ip": dst, "dst_port": port,
            "message": format!("SRC={src} DST={dst} DPT={port}"),
        })
    };
    let unifi = json!([
        { "_timestamp": time, "log_type": "system",
          "message": alert("src=192.168.1.20 dst=203.0.113.9") },
        { "_timestamp": time, "log_type": "ids_ips",
          "message": alert(&format!("UNIFIsrcClientMac={MAC}")) },
        { "_timestamp": time, "message": "0|Ubiquiti|UniFi Network|1.0|203|Blocked by Firewall|4|a=b" },
        { "_timestamp": time - 60 * MINUTE, "log_type": "client_activity",
          "client_ip": "192.168.1.30", "client_mac": MAC.to_lowercase(), "message": "joined" },
        { "_timestamp": time, "log_type": "firewall", "dst_ip": "9.9.9.9", "dst_port": 53,
          "message": "[RULE] DESCR=\"x\" IN=vpn OUT=wan MAC= SRC=192.168.1.43 DST=9.9.9.9 DPT=53" },
        firewall("192.168.1.40", "9.9.9.9", 53, 0),
        firewall("192.168.1.40", "9.9.9.9", 853, 1),
        firewall("192.168.1.41", "9.9.9.9", 443, 0),
        firewall("192.168.1.42", "172.20.0.1", 53, 0),
        firewall("192.168.1.2", "9.9.9.9", 53, 0),
        firewall("198.51.100.7", "9.9.9.9", 53, 0),
    ]);
    let dns = |client: &str, domain: &str, minute: i64| {
        json!({
            "_timestamp": time + minute * MINUTE, "timestamp": format!("minute {minute}"),
            "action": "query", "client": client, "domain": domain, "qtype": "A",
        })
    };
    let pihole = json!([
        dns("192.168.1.20", "far.example", -8),
        dns("192.168.1.20", "near.example", 1),
        dns("192.168.1.20", "near.example", 2),
        dns("192.168.1.20", "too-early.example", -11),
        dns("192.168.1.20", "too-late.example", 11),
        dns("192.168.1.30", "phone.example", 0),
    ]);
    let http = sentry_core::http::client(Duration::from_secs(5)).unwrap();
    for (stream, rows) in [("unifi", unifi), ("pihole", pihole)] {
        let request = http
            .post(format!("{url}/api/default/{stream}/_json"))
            .basic_auth(&user, Some(&password))
            .json(&rows);
        sentry_core::http::send(request).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    let client = client(&url, &user, &password);
    let range = TimeRange {
        start: now - 60 * MINUTE,
        end: now,
    };
    let mut alerts = IpsAlert.detect(&client, range).await.unwrap();
    alerts.sort_by(|a, b| a.key.cmp(&b.key));
    let summary: Vec<(&str, &[String])> = alerts
        .iter()
        .map(|case| (case.key.as_str(), &case.lines[1..]))
        .collect();
    assert_eq!(
        summary,
        [
            (
                "1234 02:00:5e:00:53:01",
                &[
                    "minute 0 dns client=192.168.1.30 type=A domain=phone.example queries=1"
                        .to_owned()
                ][..]
            ),
            (
                "1234 192.168.1.20",
                &[
                    "minute 1 dns client=192.168.1.20 type=A domain=near.example queries=2"
                        .to_owned(),
                    "minute -8 dns client=192.168.1.20 type=A domain=far.example queries=1"
                        .to_owned(),
                ][..]
            ),
        ]
    );

    let bypass = PiholeBypass::new(vec!["192.168.1.2".parse().unwrap()]);
    let mut cases = bypass.detect(&client, range).await.unwrap();
    let no_src_ip = cases.pop().unwrap();
    assert_eq!(no_src_ip.key, "192.168.1.43");
    assert_eq!(no_src_ip.lines.len(), 1);
    let expected = Case {
        detector: "pihole_bypass",
        key: "192.168.1.40".into(),
        device: "192.168.1.40".parse().ok(),
        last_seen: time + MINUTE,
        lines: vec![
            "SRC=192.168.1.40 DST=9.9.9.9 DPT=853".into(),
            "SRC=192.168.1.40 DST=9.9.9.9 DPT=53".into(),
        ],
        ..Case::default()
    };
    assert_eq!(cases, [expected]);
}
