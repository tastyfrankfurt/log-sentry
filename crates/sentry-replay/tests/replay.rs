#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use log_sentry_detection::{Archive, Rule, RuleFile, RuleSet, State, convert};
use log_sentry_openobserve::{Credentials, OpenObserve, OpenObserveConfig, SqlConverter};
use sentry_core::http::RetryPolicy;
use sentry_replay::{Options, Outcome, Replay, ReplayError, Timing};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

fn id(number: usize) -> String {
    format!("00000000-0000-4000-8000-00000000000{number}")
}

/// One rule for each detection.
fn rules(detections: &[&str]) -> Vec<Rule> {
    let files = detections.iter().enumerate().map(|(number, detection)| {
        let text = format!(
            "title: Rule {number}\nid: {}\nstatus: test\nlogsource:\n    category: dns\n\
             detection:\n    a:\n        {detection}\nlevel: high\n",
            id(number)
        );
        RuleFile {
            path: format!("rules/{number}.yml"),
            text,
        }
    });
    let archive = Archive {
        commit: String::new(),
        files: files.collect(),
    };
    convert(&archive, &SqlConverter::new().unwrap()).rules
}

/// What the resolver and OpenObserve have seen.
#[derive(Default)]
struct World {
    lookups: Vec<String>,
    stored: Vec<Value>,
    /// The address that the log shows. The log stays empty without one.
    client: Option<&'static str>,
    /// The rules that store a match, and those that would match if searched.
    alerts: Vec<Value>,
    in_logs: bool,
    pipelines: Vec<Value>,
}

impl World {
    fn answer(&mut self, request: &Request) -> ResponseTemplate {
        let path = request.url.path();
        if path.ends_with("/pipelines") {
            return ResponseTemplate::new(200).set_body_json(json!({ "list": self.pipelines }));
        }
        let body: Value = request.body_json().unwrap();
        if path == "/api/default/log_sentry_replay/_json" {
            self.stored.extend(body.as_array().unwrap().clone());
            return ResponseTemplate::new(200)
                .set_body_json(json!({ "status": [{ "failed": 0 }] }));
        }
        let sql = body["query"]["sql"].as_str().unwrap();
        let hits = if sql.contains("GROUP BY rule_id, device") && sql.contains("stored_at") {
            json!([
                { "rule_id": id(0), "device": "192.168.0.9", "matches": 2, "stored_at": 5 },
                { "rule_id": id(0), "device": "192.168.0.250", "matches": 1, "stored_at": 9 },
                { "rule_id": "hagezi_threats", "rule_title": "A list", "device": null,
                    "matches": 4, "stored_at": 7 },
            ])
        } else if sql.contains("FROM \"log_sentry_replay\"") {
            json!([{ "device": "192.168.0.250" }])
        } else if sql.contains("\"NetworkDirection\" AS direction") {
            json!([{ "direction": "Inbound", "result": "Failure", "times": 30 }])
        } else if sql.contains("FROM \"sigma_alerts\"") {
            json!(self.alerts)
        } else if sql.starts_with("SELECT client") {
            assert!(sql.contains(&self.lookups[0]), "{sql}");
            json!(Vec::from_iter(
                self.client.map(|client| json!({ "client": client }))
            ))
        } else if self.in_logs {
            // The one for b.test is from before the test.
            let mut old = alert(1, "b.test");
            old["last_seen"] = 0.into();
            json!([old, alert(2, "c.test")])
        } else {
            json!([])
        };
        ResponseTemplate::new(200).set_body_json(json!({ "hits": hits }))
    }
}

fn alert(rule: usize, target: &str) -> Value {
    json!({
        "rule_id": id(rule), "device": "127.0.0.1", "target": target,
        "last_seen": i64::MAX / 2,
    })
}

/// Reads the name from a DNS question.
fn name(packet: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut rest = &packet[12..];
    while rest[0] > 0 {
        let (label, more) = rest[1..].split_at(rest[0].into());
        labels.push(String::from_utf8(label.to_vec()).unwrap());
        rest = more;
    }
    labels.join(".")
}

async fn run(
    world: World,
    rules: Vec<Rule>,
) -> (Result<sentry_replay::Report, ReplayError>, World) {
    let mut world = world;
    if world.pipelines.is_empty() {
        world.pipelines = rules.iter().map(pipeline).collect();
    }
    let world = Arc::new(Mutex::new(world));
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = resolver.local_addr().unwrap();
    let seen = Arc::clone(&world);
    tokio::spawn(async move {
        let mut packet = [0; 512];
        while let Ok((length, from)) = resolver.recv_from(&mut packet).await {
            seen.lock().unwrap().lookups.push(name(&packet[..length]));
            resolver.send_to(&packet[..length], from).await.unwrap();
        }
    });
    let server = MockServer::start().await;
    let state = Arc::clone(&world);
    Mock::given(any())
        .respond_with(move |request: &Request| state.lock().unwrap().answer(request))
        .mount(&server)
        .await;

    let folder = tempfile::tempdir().unwrap();
    save(folder.path(), rules);
    let replay = replay(&server.uri(), dns);
    let plan = replay
        .plan(folder.path(), &Options::default())
        .await
        .unwrap();
    let report = replay.run(plan).await;
    let world = std::mem::take(&mut *world.lock().unwrap());
    (report, world)
}

fn pipeline(rule: &Rule) -> Value {
    json!({
        "pipeline_id": rule.id, "name": format!("log_sentry_sigma_{}", rule.id),
        "version": 1, "enabled": true,
        "source": {
            "query_condition": { "sql": format!("{} ORDER BY matches DESC LIMIT 100", rule.search) },
            "trigger_condition": { "period": rule.period_minutes },
        },
    })
}

fn save(folder: &Path, rules: Vec<Rule>) {
    let state = State {
        installed: RuleSet {
            rules,
            ..RuleSet::default()
        },
        ..State::default()
    };
    let text = serde_json::to_string(&state).unwrap();
    std::fs::write(folder.join("rules.json"), text).unwrap();
}

fn replay(url: &str, dns: SocketAddr) -> Replay {
    let config = OpenObserveConfig {
        url: url.into(),
        org: "default".into(),
        credentials: Credentials {
            user: "u".into(),
            password: "p".into(),
        },
    };
    let timing = Timing {
        gap: Duration::ZERO,
        poll: Duration::from_millis(10),
        log_wait: Duration::from_millis(50),
        match_wait: Some(Duration::from_millis(50)),
    };
    let module = OpenObserve::new(&config, RetryPolicy::default()).unwrap();
    Replay::new(Arc::new(module), dns, timing)
}

const NAMES: [&str; 3] = [
    "query: a.test\n    condition: a",
    "query: b.test\n    condition: a",
    "query: c.test\n    condition: a",
];
const FLOOD: &str =
    "record_type: TXT\n    timeframe: 1m\n    condition: a | count() by src_ip > 50";

#[tokio::test]
async fn reports_which_rules_reacted() {
    let world = World {
        client: Some("127.0.0.1"),
        // The second is about a name that the test did not look up.
        alerts: vec![alert(0, "A.test"), alert(1, "other.test")],
        in_logs: true,
        ..World::default()
    };
    let (report, world) = run(world, rules(&NAMES)).await;
    let report = report.unwrap();
    assert_eq!(world.lookups[1..], ["a.test", "b.test", "c.test"]);
    assert!(!report.is_success());
    assert!(!report.false_alarm);
    let outcomes: Vec<&Outcome> = report.tests.iter().map(|test| &test.outcome).collect();
    assert_eq!(outcomes[0], &Outcome::Passed);
    for (outcome, expected) in [
        (outcomes[1], "does not find the traffic"),
        (outcomes[2], "stored no match"),
    ] {
        assert!(matches!(outcome, Outcome::Failed(reason) if reason.contains(expected)));
    }

    let results: Vec<&str> = world
        .stored
        .iter()
        .map(|row| row["result"].as_str().unwrap())
        .collect();
    let running = ["running"; 3];
    assert_eq!(results[..3], running);
    assert_eq!(results[3..], ["passed", "failed", "failed"]);
    assert_eq!(world.stored[0]["target"], "a.test");
    assert!(
        report
            .to_string()
            .starts_with("1 passed, 2 failed, 0 not tested")
    );
}

#[tokio::test]
async fn sends_nothing_more_if_the_first_lookup_is_not_logged() {
    let (report, world) = run(World::default(), rules(&NAMES)).await;
    assert!(matches!(report, Err(ReplayError::NotLogged { .. })));
    assert_eq!(world.lookups.len(), 1);
    assert_eq!(world.stored, Vec::<Value>::new());
}

#[tokio::test]
async fn does_not_flood_from_an_address_that_others_use() {
    let world = World {
        client: Some("192.0.2.1"),
        ..World::default()
    };
    let (report, world) = run(world, rules(&[FLOOD])).await;
    let report = report.unwrap();
    assert_eq!(world.lookups.len(), 1);
    let outcome = &report.tests[0].outcome;
    assert!(matches!(outcome, Outcome::NotTested(reason) if reason.contains("192.0.2.1")));
}

#[tokio::test]
async fn a_pipeline_that_is_gone_or_changed_fails_without_traffic() {
    let rules = rules(&NAMES);
    let mut changed = pipeline(&rules[1]);
    changed["source"]["query_condition"]["sql"] = "SELECT 1".into();
    let mut off = pipeline(&rules[2]);
    off["enabled"] = false.into();
    let world = World {
        client: Some("127.0.0.1"),
        pipelines: vec![changed, off],
        ..World::default()
    };
    let (report, world) = run(world, rules).await;
    let report = report.unwrap();
    assert_eq!(world.lookups.len(), 1);
    let outcomes: Vec<&Outcome> = report.tests.iter().map(|test| &test.outcome).collect();
    assert!(matches!(outcomes[0], Outcome::Failed(reason) if reason.contains("is not in")));
    assert!(matches!(outcomes[1], Outcome::Failed(reason) if reason.contains("is not the one")));
    assert!(matches!(outcomes[2], Outcome::NotTested(reason) if reason.contains("turned off")));
}

#[tokio::test]
async fn shows_what_was_stored_without_sending_anything() {
    let rules = rules(&NAMES);
    let mut off = pipeline(&rules[1]);
    off["enabled"] = false.into();
    let world = Arc::new(Mutex::new(World {
        pipelines: vec![pipeline(&rules[0]), off, pipeline(&rules[2])],
        ..World::default()
    }));
    let server = MockServer::start().await;
    let state = Arc::clone(&world);
    Mock::given(any())
        .respond_with(move |request: &Request| state.lock().unwrap().answer(request))
        .mount(&server)
        .await;
    let folder = tempfile::tempdir().unwrap();
    save(folder.path(), rules);
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    let replay = replay(&server.uri(), resolver.local_addr().unwrap());
    let past = replay.past(folder.path()).await.unwrap();
    assert_eq!(
        resolver.try_recv(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    assert_eq!(world.lock().unwrap().stored, Vec::<Value>::new());

    let found: Vec<_> = past
        .rules
        .iter()
        .map(|rule| (rule.matches, rule.from_tests, rule.last))
        .collect();
    assert_eq!(
        found,
        [(3, 1, Some(9)), (0, 0, None), (0, 0, None), (4, 0, Some(7))]
    );
    assert_eq!(past.rules[3].title, "A list");
    let text = past.to_string();
    assert!(
        text.contains("30  blocked, from the internet to a home device"),
        "{text}"
    );
    assert!(
        text.contains("PROBLEM: its pipeline is turned off"),
        "{text}"
    );
}
