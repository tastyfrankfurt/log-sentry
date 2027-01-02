//! Installs rules in a real OpenObserve. See the README.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    env,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use log_sentry_detection::{
    Archive, Blocked, CheckLogs, ConnectionCount, DetectionModule, Direction, Domain, LookupCount,
    LookupName, ModuleError, Origin, ReplayLogs, ReviewLogs, Rule, RuleFile, RuleStatus, Target,
    TestRecord, TestResult, Traffic, convert, convert_sentinel,
};
use log_sentry_openobserve::{
    Credentials, OpenObserve, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
    SqlConverter,
};
use sentry_core::{TimeRange, http::RetryPolicy};
use serde_json::json;

const MINUTE: i64 = 60_000_000;
const HOUR: i64 = 60 * MINUTE;
const DEVICE: &str = "192.168.7.1";

fn id(number: u8) -> String {
    format!("00000000-0000-4000-8000-0000000000{number:02x}")
}

fn sigma(number: u8, category: &str, detection: &str) -> RuleFile {
    let id = id(number);
    RuleFile {
        path: format!("rules/{number}.yml"),
        text: format!(
            "title: Rule {number}\nid: {id}\nstatus: test\nauthor: An author\nlevel: high\n\
             logsource:\n  category: {category}\ndetection:\n{detection}"
        ),
    }
}

/// Rules of each kind, which are made up.
fn rules() -> Vec<Rule> {
    let converter = SqlConverter::new().unwrap();
    let archive = Archive {
        commit: "c".into(),
        files: vec![
            sigma(
                1,
                "dns",
                "  selection:\n    query|contains: o'real\n  condition: selection\n",
            ),
            sigma(
                2,
                "firewall",
                "  selection:\n    action: denied\n    dst_port: 4444\n  condition: selection\n",
            ),
            sigma(
                3,
                "dns",
                "  selection:\n    record_type: 'NULL'\n  timeframe: 1m\n  \
                 condition: selection | count() by src_ip > 2\n",
            ),
            sigma(
                9,
                "dns",
                "  selection:\n    answer|contains: real answer\n  condition: selection\n",
            ),
        ],
    };
    let mut conversion = convert(&archive, &converter);
    let microsoft = |number: u8, query: &str| RuleFile {
        path: format!("Analytic Rules/{number}.yaml"),
        text: json!({
            "id": id(number), "name": format!("Rule {number}"), "description": "d",
            "severity": "High", "queryPeriod": "1h", "query": query, "kind": "Scheduled",
            "triggerOperator": "gt", "triggerThreshold": 0,
        })
        .to_string(),
    };
    let files = [
        microsoft(
            4,
            "_Im_NetworkSession\n| where DstPortNumber == 4444\n\
             | summarize Count = count() by SrcIpAddr, DstIpAddr\n| where Count > 0",
        ),
        microsoft(
            10,
            "_Im_Dns(responsecodename='NXDOMAIN')\n| where DnsQuery has_any ('no-such')\n\
             | summarize Names = make_set(DnsQuery) by SrcIpAddr\n\
             | join kind=inner (_Im_Dns | summarize Times = count() by SrcIpAddr) on SrcIpAddr\n\
             | mv-expand Names",
        ),
    ];
    let (rules, skipped) = convert_sentinel("c", &files, &converter);
    conversion.rules.extend(rules);
    conversion.skipped.extend(skipped);
    assert_eq!(conversion.skipped, []);
    conversion.rules
}

fn config() -> OpenObserveConfig {
    OpenObserveConfig {
        url: env::var("TEST_OPENOBSERVE_URL").unwrap(),
        org: "default".into(),
        credentials: Credentials {
            user: env::var("TEST_OPENOBSERVE_USER").unwrap(),
            password: env::var("TEST_OPENOBSERVE_PASSWORD").unwrap().into(),
        },
    }
}

/// Held by the tests that install rules, because each removes those of the other.
static INSTALLED: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn rules_run_in_a_real_openobserve() {
    let _installed = INSTALLED.lock().await;
    let config = config();
    let logs = OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    // All in the same minute on the clock.
    let time = (now / MINUTE - 5) * MINUTE;

    let lookup = |name: &str, record: &str, offset: i64| {
        json!({ "_timestamp": time + offset, "action": "query", "client": DEVICE,
            "domain": name, "qtype": record })
    };
    let mut lookups = vec![lookup("a.o'real.example", "A", 0)];
    lookups.extend((1..=3).map(|n| lookup("many.example", "NULL", n)));
    lookups.push(
        json!({ "_timestamp": time, "action": "reply", "domain": "many.example",
        "reply": "a real answer" }),
    );
    lookups.push(lookup("no-such.example", "A", 4));
    lookups.push(
        json!({ "_timestamp": time, "action": "nxdomain", "domain": "no-such.example",
        "reply": "NXDOMAIN" }),
    );
    logs.write("pihole", &lookups).await.unwrap();
    let blocked = format!(
        "0|Ubiquiti|UniFi Network|1.0|203|Blocked by Firewall|4|proto=TCP spt=5000 dpt=4444 \
         UNIFIsrcClientIp={DEVICE} UNIFIdstDeviceIp=198.51.100.9 end=1"
    );
    let connections = [
        json!({ "_timestamp": time, "log_type": "system", "message": blocked }),
        json!({ "_timestamp": time, "log_type": "firewall", "src_ip": DEVICE,
            "dst_ip": "198.51.100.9", "dst_port": 443, "message": "allowed" }),
    ];
    logs.write("unifi", &connections).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let module = OpenObserve::new(&config, RetryPolicy::default()).unwrap();
    let rules = rules();
    module.install(&rules).await.unwrap();
    // Installing the same again must not touch or double anything.
    module.install(&rules).await.unwrap();
    let status = module.status(&rules).await.unwrap();
    assert_eq!(status, vec![RuleStatus::Running; rules.len()]);

    let range = TimeRange {
        start: now - HOUR,
        end: now,
    };
    for rule in &rules {
        let found = module.search(rule, range, 10).await.unwrap();
        assert_eq!(found.len(), 1, "{}", rule.title);
        assert_eq!(found[0]["device"], DEVICE, "{}", rule.title);
    }
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.origin == Origin::Sentinel)
            .count(),
        2
    );

    let connections = module.connections(range, 10).await.unwrap();
    assert!(!connections.rows.is_empty());
    let lookups = module.lookups(range, 10).await.unwrap();
    assert!(!lookups.rows.is_empty());

    // Another test can have written more to the same OpenObserve.
    let traffic = module.traffic(range).await.unwrap();
    for blocked in [true, false] {
        let expected =
            |row: &Traffic| row.direction == Direction::Outbound && row.blocked == blocked;
        assert!(traffic.iter().any(expected), "{traffic:?}");
    }

    let broken = Rule {
        search: "SELECT nothing FROM \"pihole\"".into(),
        ..rules[0].clone()
    };
    let error = module.search(&broken, range, 10).await.unwrap_err();
    assert!(matches!(error, ModuleError::Rejected(_)), "{error}");

    module.install(&[]).await.unwrap();
    let status = module.status(&rules).await.unwrap();
    assert_eq!(status, vec![RuleStatus::Missing; rules.len()]);
}

/// All of Pi-hole's logs go through the real-time pipeline, so none may get lost
/// or change.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn lookups_are_checked_as_they_arrive() {
    const PHONE: &str = "192.168.7.9";
    let _installed = INSTALLED.lock().await;
    let config = config();
    let logs = OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    let time = now - 3 * HOUR;
    let range = TimeRange {
        start: now - 4 * HOUR,
        end: now + HOUR,
    };

    let converter = SqlConverter::new().unwrap();
    let selection = |value: &str| format!("  a:\n    {value}\n  condition: a\n");
    let mut files = vec![
        sigma(20, "dns", &selection("query|endswith: .live.example")),
        sigma(21, "dns", &selection("query|contains: 'x\"{{ .client }}'")),
        sigma(22, "dns", &selection("query|contains: both.live")),
    ];
    // Text that means something in the function's language.
    files[0].text = files[0]
        .text
        .replace("Rule 20", "'It''s \"{{ .client }}\" \\ # \u{e9}'");
    let archive = Archive {
        commit: "c".into(),
        files,
    };
    let rules = convert(&archive, &converter).rules;
    assert_eq!(rules.len(), 3);

    // The same lines, with the pipeline and without it.
    let rows = |run: &str| {
        let row = |extra: serde_json::Value| {
            let mut row = json!({ "_timestamp": time, "action": "query", "client": PHONE,
                "domain": "plain.example", "qtype": "A", "run": run });
            row.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            row
        };
        vec![
            row(json!({ "line": 1, "domain": "A.Both.Live.example" })),
            row(json!({ "line": 2, "domain": "x\"{{ .client }}.example" })),
            row(json!({ "line": 3 })),
            row(json!({ "line": 4, "action": "reply", "domain": "b.live.example" })),
            row(json!({ "line": 5, "domain": null })),
            row(json!({ "line": 6, "client": null, "nested": { "a": [1, { "b": 2.5 }] } })),
            row(json!({ "line": 7, "domain": "", "qtype": "\u{e9} 'x' {{ .a }}" })),
        ]
    };
    logs.write("pihole", &rows("before")).await.unwrap();
    let module = OpenObserve::new(&config, RetryPolicy::default())
        .unwrap()
        .with_real_time(true);
    module.install(&rules).await.unwrap();
    module.install(&rules).await.unwrap();
    assert_eq!(module.other_real_time_pipeline().await.unwrap(), None);
    let status = module.status(&rules).await.unwrap();
    assert_eq!(status, vec![RuleStatus::Running; 3]);
    // OpenObserve takes a moment to use a new pipeline.
    tokio::time::sleep(Duration::from_secs(2)).await;
    logs.write("pihole", &rows("during")).await.unwrap();
    // A sender can leave out the time.
    let mut without_time = rows("no time");
    without_time.truncate(1);
    without_time[0]
        .as_object_mut()
        .unwrap()
        .remove("_timestamp");
    logs.write("pihole", &without_time).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let stored = async |run: &str| {
        let sql = format!("SELECT * FROM \"pihole\" WHERE run = '{run}' ORDER BY line");
        let mut rows = logs.search(&sql, range, 50).await.unwrap().rows;
        for row in &mut rows {
            row.remove("run");
        }
        rows
    };
    let before = stored("before").await;
    assert_eq!(before.len(), 7);
    assert_eq!(stored("during").await, before);
    assert_eq!(stored("no time").await.len(), 1);

    let sql = format!("SELECT * FROM \"sigma_alerts\" WHERE device = '{PHONE}'");
    let found = logs.search(&sql, range, 50).await.unwrap().rows;
    let of = |rule: u8, old: bool| {
        found
            .iter()
            .filter(|row| row["rule_id"] == id(rule))
            .filter(|row| (row["_timestamp"] == time) == old)
            .collect::<Vec<_>>()
    };
    // One line can match two rules.
    for rule in [20, 22] {
        assert_eq!((of(rule, true).len(), of(rule, false).len()), (1, 1));
        let late = of(rule, false)[0]["last_seen"].as_i64().unwrap();
        assert!(late >= now, "{late}");
    }
    assert_eq!((of(21, true).len(), of(21, false).len()), (1, 0));
    // They look like the matches of the scheduled search.
    for rule in &rules {
        let wanted = module.search(
            rule,
            TimeRange {
                end: now - HOUR,
                ..range
            },
            50,
        );
        let wanted = wanted.await.unwrap();
        let wanted: Vec<_> = wanted.iter().filter(|row| row["device"] == PHONE).collect();
        let number = rule.id[34..].to_owned();
        let live = of(u8::from_str_radix(&number, 16).unwrap(), true);
        assert_eq!(wanted.len(), 1);
        for (key, value) in wanted[0] {
            // The lines from before the pipeline are counted here too.
            if key != "matches" {
                assert_eq!(&live[0][key], value, "{key}");
            }
        }
    }

    // Without the setting, the rules go back to their schedule.
    let scheduled = OpenObserve::new(&config, RetryPolicy::default()).unwrap();
    scheduled.install(&rules).await.unwrap();
    let status = scheduled.status(&rules).await.unwrap();
    assert_eq!(status, vec![RuleStatus::Running; 3]);
    scheduled.install(&[]).await.unwrap();
    let status = scheduled.status(&rules).await.unwrap();
    assert_eq!(status, vec![RuleStatus::Missing; 3]);
}

/// The lines of a firewall rule only say in the rule's name what happened.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn dropped_firewall_lines_count_as_blocked() {
    const SCANNER: &str = "192.168.7.4";
    const TARGET: &str = "198.51.100.44";
    let module = OpenObserve::new(&config(), RetryPolicy::default()).unwrap();
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    let time = (now / MINUTE - 5) * MINUTE;

    let line = |start: &str, source_port: u16, port: u16| {
        json!({ "_timestamp": time, "log_type": "firewall", "src_ip": SCANNER,
            "dst_ip": TARGET, "dst_port": port,
            "message": format!("{start} IN=br0 OUT=eth8 MAC=aa SRC={SCANNER} DST={TARGET} LEN=60 \
                PROTO=UDP SPT={source_port} DPT={port} LEN=40") })
    };
    let mut lines: Vec<_> = (1..=10)
        .map(|port| line("[LAN_WAN-D-10000] DESCR=\"Block\"", 5000, port))
        .collect();
    lines.extend([
        line("[LAN_WAN-R-10001] DESCR=\"Block\"", 5000, 11),
        // The description looks like the name of a rule that drops.
        line("[LAN_WAN-A-10002] DESCR=\"[X-D-1] Allow\"", 5000, 12),
        // An answer to mDNS.
        line("[LAN_WAN-D-10000] DESCR=\"Block\"", 5353, 13),
        line("no name", 5000, 14),
    ]);
    logs.write("unifi", &lines).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let range = TimeRange {
        start: now - HOUR,
        end: now,
    };
    let rows = module.connections(range, 1000).await.unwrap().rows;
    let mut found: Vec<_> = rows
        .iter()
        .filter(|row| row.src_ip.as_deref() == Some(SCANNER))
        .map(|row| (row.dst_port.unwrap(), row.action.as_str()))
        .collect();
    found.sort_unstable();
    let mut expected: Vec<_> = (1..=11).map(|port| (port, "denied")).collect();
    expected.extend([(12, "allowed"), (14, "allowed")]);
    assert_eq!(found, expected);

    let scan = sigma(
        5,
        "firewall",
        "  selection:\n    action: denied\n  timeframe: 24h\n  \
         condition: selection | count(dst_port) by src_ip > 10\n",
    );
    let archive = Archive {
        commit: "c".into(),
        files: vec![scan],
    };
    let rules = convert(&archive, &SqlConverter::new().unwrap()).rules;
    let matches = module.search(&rules[0], range, 10).await.unwrap();
    assert!(matches.iter().any(|row| row["device"] == SCANNER));
}

/// Runs every search of the review, for a device and for an attacker.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn the_review_reads_a_real_openobserve() {
    const HOME: &str = "192.168.7.2";
    const ATTACKER: &str = "198.51.100.77";
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let time = i64::try_from(now.as_micros()).unwrap() - 5 * MINUTE;

    let cef = |class: &str, fields: &str| {
        json!({ "_timestamp": time, "log_type": "system",
            "message": format!("0|Ubiquiti|UniFi Network|1.0|{class}|4|proto=TCP {fields}") })
    };
    let blocked = |port: u16, extra: &str| {
        let fields = format!("dpt={port} UNIFIsrcClientIp={ATTACKER} UNIFIdstDeviceIp={HOME}");
        cef("203|Blocked by Firewall", &format!("{fields}{extra}"))
    };
    let connections = [
        blocked(3389, ""),
        // It has two sources, so it is not clear who it is from.
        blocked(3390, &format!(" UNIFIsrcClientIp={HOME}")),
        cef("200|Threat Detected", &format!("src={ATTACKER} dst={HOME}")),
        json!({ "_timestamp": time, "log_type": "firewall", "src_ip": ATTACKER,
            "dst_ip": HOME, "dst_port": 8443, "message": "allowed" }),
        json!({ "_timestamp": time - 1, "log_type": "firewall", "src_ip": ATTACKER,
            "dst_ip": HOME, "dst_port": 23, "message": format!("[WAN_LAN-D-10000] DESCR=\"x\" \
                IN=eth8 OUT=br0 MAC=aa SRC={ATTACKER} DST={HOME} PROTO=TCP SPT=5000 DPT=23") }),
    ];
    logs.write("unifi", &connections).await.unwrap();
    let lookup = json!({ "_timestamp": time, "timestamp": "T", "action": "query",
        "client": HOME, "domain": "review.example", "qtype": "A" });
    logs.write("pihole", &[lookup]).await.unwrap();
    let found = json!({ "_timestamp": time, "rule_id": "review", "device": null,
        "target": ATTACKER, "detail": "d", "rule_title": "t", "rule_level": "high",
        "rule_author": "a", "rule_about": "b", "rule_url": "u", "source_stream": "unifi",
        "matches": 2, "first_seen": time - MINUTE, "last_seen": time });
    // A column only exists once a row has had a value in it.
    let mut other = found.clone();
    other["rule_id"] = "other".into();
    other["device"] = HOME.into();
    logs.write("sigma_alerts", &[found, other]).await.unwrap();
    let test = json!({ "_timestamp": time, "run_id": "1", "rule_id": "review", "device": HOME,
        "target": "", "started_at": time, "ended_at": time + 1, "result": "sent" });
    logs.write("log_sentry_replay", &[test]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let range = TimeRange {
        start: time - MINUTE,
        end: time + MINUTE,
    };
    let attacker = ATTACKER.parse().unwrap();
    let matches = logs.matches(range, 10).await.unwrap().rows;
    let found = matches.iter().find(|row| row.rule_id == "review").unwrap();
    assert_eq!((&found.device, found.matches), (&None, 2));
    assert_eq!(found.target.as_deref(), Some(ATTACKER));
    assert_eq!(found.first_seen, Some(time - MINUTE));
    let tests = logs.rule_tests(range, 10).await.unwrap();
    assert!(
        tests
            .iter()
            .any(|test| test.rule_id == "review" && test.device == HOME)
    );

    // One in each form that UniFi has.
    let expected = ["3389", "23"].map(|port| Blocked {
        dst_ip: Some(HOME.into()),
        dst_port: Some(port.into()),
        protocol: Some("TCP".into()),
    });
    assert_eq!(logs.blocked(attacker, range, 10).await.unwrap(), expected);
    let allowed = logs.allowed(attacker, range, 10).await.unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0].dst_ip.as_deref(), Some(HOME));
    assert_eq!(allowed[0].dst_port, Some(8443));
    let alerts = logs.intrusion_alerts(attacker, range, 10).await.unwrap();
    assert_eq!(alerts.len(), 1);

    for (target, device) in [(HOME, ATTACKER), ("review.example", HOME)] {
        let target = Target::parse(target).unwrap();
        let contacts = logs.contacts(&target, range, 10).await.unwrap();
        assert_eq!(contacts[0].device.as_deref(), Some(device));
        assert_eq!(contacts[0].times, 1);
    }
    let lookups = logs
        .lookups_near(HOME.parse().unwrap(), time, MINUTE, 10)
        .await
        .unwrap();
    assert_eq!(lookups[0].domain, "review.example");
}

/// The summary for activity that took a day, next to the days before it.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn the_history_of_a_device_is_counted_per_day() {
    const DAY: i64 = 24 * HOUR;
    const HOME: &str = "192.168.9.2";
    const TARGET: &str = "198.51.100.90";
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let time = i64::try_from(now.as_micros()).unwrap() - 5 * MINUTE;

    let lookup = |client: &str, domain: &str, time: i64| {
        json!({ "_timestamp": time, "action": "query", "client": client,
            "domain": domain, "qtype": "A" })
    };
    let missing = |domain: &str, time: i64| {
        json!({ "_timestamp": time, "action": "nxdomain", "domain": domain,
            "reply": "NXDOMAIN" })
    };
    let lookups = [
        lookup(HOME, "a.history.example", time),
        lookup(HOME, "a.history.example", time - 23 * HOUR),
        missing("a.history.example", time - 23 * HOUR),
        lookup(HOME, "b.history.example", time - HOUR),
        // The day before, when the name existed.
        lookup(HOME, "a.history.example", time - 25 * HOUR),
        lookup(HOME, "c.history.example", time - 10 * DAY + HOUR),
        // Another device, and a time that is too long ago.
        lookup("192.168.9.3", "b.history.example", time),
        lookup(HOME, "c.history.example", time - 10 * DAY - HOUR),
    ];
    logs.write("pihole", &lookups).await.unwrap();
    let connection = |dst: &str, name: &str, time: i64| {
        json!({ "_timestamp": time, "log_type": "firewall", "src_ip": HOME, "dst_ip": dst,
            "dst_port": 443, "message": format!("[LAN_WAN-{name}-10000] PROTO=TCP") })
    };
    let connections = [
        connection(TARGET, "A", time),
        connection(TARGET, "A", time - 1),
        connection(TARGET, "D", time - 2 * HOUR),
        connection("198.51.100.91", "A", time - HOUR),
        connection("198.51.100.91", "A", time - 2 * DAY - HOUR),
    ];
    logs.write("unifi", &connections).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let home = HOME.parse().unwrap();
    let range = TimeRange {
        start: time + 1 - 10 * DAY,
        end: time + 1,
    };
    let day = Duration::from_secs(86_400);
    let count = |part, lookups, names, missing| LookupCount {
        part,
        lookups,
        names,
        missing,
    };
    assert_eq!(
        logs.lookup_history(home, range, day).await.unwrap(),
        [count(0, 3, 2, 1), count(1, 1, 1, 0), count(9, 1, 1, 0)]
    );
    let names = logs.lookup_names(home, range, 2).await.unwrap();
    let name = |domain: &str, times, missing| LookupName {
        domain: domain.into(),
        times,
        missing,
    };
    assert_eq!(
        names,
        [
            name("a.history.example", 3, true),
            name("b.history.example", 1, false)
        ]
    );
    let count = |part, allowed, blocked, to_target, target_hours| ConnectionCount {
        part,
        allowed,
        blocked,
        to_target,
        target_hours,
    };
    let target = TARGET.parse().ok();
    assert_eq!(
        logs.connection_history(home, target, range, day)
            .await
            .unwrap(),
        [count(0, 3, 1, 3, 2), count(2, 1, 0, 0, 0)]
    );
    let all = logs.connection_history(home, None, range, day).await;
    assert_eq!(all.unwrap()[0], count(0, 3, 1, 0, 0));
}

/// Runs every search of a test of the rules, and records one.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn a_replay_reads_and_writes_a_real_openobserve() {
    const TESTER: &str = "192.168.7.3";
    let module = OpenObserve::new(&config(), RetryPolicy::default()).unwrap();
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let time = i64::try_from(now.as_micros()).unwrap() - MINUTE;

    let lookup = json!({ "_timestamp": time, "action": "query", "client": TESTER,
        "domain": "replay.test", "qtype": "A" });
    logs.write("pihole", &[lookup]).await.unwrap();
    let found = json!({ "_timestamp": time, "rule_id": "replayed", "device": TESTER,
        "target": "replay.test", "rule_title": "t", "matches": 1, "last_seen": time });
    logs.write("sigma_alerts", &[found]).await.unwrap();
    let record = TestRecord {
        run_id: time.to_string(),
        started_at: time,
        ended_at: time + 1,
        device: TESTER.parse().unwrap(),
        rule_id: "replayed".into(),
        rule_title: "t".into(),
        rule_level: "high",
        target: "replay.test".into(),
        result: TestResult::Passed,
        reason: String::new(),
    };
    module.store_tests(&[record]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let range = TimeRange {
        start: time - MINUTE,
        end: time + 5 * MINUTE,
    };
    let name = Domain::parse("replay.test").unwrap();
    let sender = module.looked_up_by(&name, range).await.unwrap();
    assert_eq!(sender.as_deref(), Some(TESTER));
    let device = TESTER.parse().unwrap();
    let matches = module.matches_about(device, range, 10).await.unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(
        (matches[0].rule_id.as_str(), matches[0].last_seen),
        ("replayed", time)
    );
    let stored = module.stored(range, 100).await.unwrap();
    let stored = stored.iter().find(|row| row.rule_id == "replayed").unwrap();
    assert_eq!(
        (stored.matches, stored.device.as_deref()),
        (1, Some(TESTER))
    );
    let devices = module.test_devices(range).await.unwrap();
    assert!(devices.contains(&TESTER.to_owned()), "{devices:?}");
    // The review finds the record too.
    let tests = logs.rule_tests(range, 100).await.unwrap();
    assert!(
        tests
            .iter()
            .any(|test| test.rule_id == "replayed" && test.device == TESTER)
    );
}

/// What devices ask Unbound without Pi-hole, in the check, a rule, its pipeline
/// and the lookups for the lists.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn lookups_that_skip_pi_hole_are_found() {
    const SKIPS: &str = "192.168.7.5";
    const PI_HOLE: &str = "192.168.7.6";
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    let time = now - 5 * MINUTE;

    let direct = |client: &str, name: &str| {
        json!({ "_timestamp": time, "log_type": "query", "client": client,
            "domain": name, "qtype": "A", "qclass": "IN" })
    };
    let mut answer = direct(SKIPS, "answer.example.");
    answer["log_type"] = "reply".into();
    let rows = [
        direct(SKIPS, "Direct-Ads.example."),
        direct(SKIPS, "direct-other.example."),
        direct(PI_HOLE, "direct-filtered.example."),
        direct("127.0.0.1", "direct-health.example."),
        answer,
    ];
    logs.write("unbound", &rows).await.unwrap();
    let rows = [
        // Hours before the lookup, and for another device.
        json!({ "_timestamp": time - 3 * HOUR, "action": "blocked",
            "domain": "direct-ads.example" }),
        json!({ "_timestamp": time, "action": "query", "client": DEVICE,
            "domain": "direct-filtered.example", "qtype": "A" }),
    ];
    logs.write("pihole", &rows).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let range = TimeRange {
        start: time - MINUTE,
        end: now,
    };
    let allowed = vec![PI_HOLE.parse().unwrap()];
    let found = logs.direct_lookups(&allowed, range, 10).await.unwrap().rows;
    // Something else can have written more to the same OpenObserve.
    let found: Vec<_> = found
        .iter()
        .filter(|row| row.device.to_string().starts_with("192.168.7."))
        .map(|row| (row.device.to_string(), row.domain.as_str(), row.blocked))
        .collect();
    assert_eq!(
        found,
        [
            (SKIPS.to_owned(), "Direct-Ads.example", true),
            (SKIPS.to_owned(), "direct-other.example", false),
        ]
    );

    let mut module = OpenObserve::new(&config(), RetryPolicy::default()).unwrap();
    assert!(module.add_unbound(allowed, range).await.unwrap());
    let archive = Archive {
        commit: "c".into(),
        files: vec![
            sigma(
                6,
                "dns",
                "  selection:\n    query|startswith: direct-\n  condition: selection\n",
            ),
            sigma(
                7,
                "dns",
                "  selection:\n    query|startswith: direct-\n  timeframe: 1h\n  \
                 condition: selection | count() by src_ip > 1\n",
            ),
        ],
    };
    let rules = convert(&archive, module.converter()).rules;
    let mut found: Vec<_> = module
        .search(&rules[0], range, 10)
        .await
        .unwrap()
        .iter()
        .map(|row| format!("{} {}", row["device"], row["target"]))
        .collect();
    found.sort_unstable();
    assert_eq!(
        found,
        [
            format!("\"{DEVICE}\" \"direct-filtered.example\""),
            format!("\"{SKIPS}\" \"Direct-Ads.example\""),
            format!("\"{SKIPS}\" \"direct-other.example\""),
        ]
    );
    let counted = module.search(&rules[1], range, 10).await.unwrap();
    assert_eq!(counted.len(), 1);
    assert_eq!(counted[0]["device"], SKIPS);
    assert_eq!(counted[0]["source_stream"], "pihole, unbound");

    let lookups = module.lookups(range, 1000).await.unwrap();
    let names: Vec<_> = lookups
        .rows
        .iter()
        .filter(|row| row.client.as_deref() == Some(SKIPS))
        .map(|row| row.domain.as_deref().unwrap())
        .collect();
    assert_eq!(names, ["Direct-Ads.example", "direct-other.example"]);
}

/// The line of an answer does not say who asked.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn answers_belong_to_the_devices_that_asked() {
    const ASKS: &str = "192.168.7.8";
    const ALSO_ASKS: &str = "192.168.7.9";
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let time = i64::try_from(now.as_micros()).unwrap() - 5 * MINUTE;
    let query = |client: &str, name: &str, record: &str, offset: i64| {
        json!({ "_timestamp": time + offset, "action": "query", "client": client,
            "domain": name, "qtype": record })
    };
    let reply = |action: &str, name: &str, text: &str, offset: i64| json!({ "_timestamp": time + offset, "action": action, "domain": name, "reply": text });
    let command = "it's IEX (New-Object)";
    let rows = [
        query(ASKS, "answer-one.example", "TXT", 0),
        reply("reply", "answer-one.example", command, 1000),
        reply("reply", "answer-one.example", "a second part", 1000),
        // Long before the answer, so it was about another one.
        query(ALSO_ASKS, "answer-one.example", "TXT", -2 * MINUTE),
        // Two devices at once. The second gets it from Pi-hole's memory.
        query(ASKS, "answer-two.example", "TXT", 0),
        reply("reply", "answer-two.example", command, 1000),
        query(ALSO_ASKS, "answer-two.example", "TXT", 2000),
        reply("cached", "answer-two.example", command, 3000),
        // Another type of record, and an ordinary answer.
        query(ASKS, "answer-three.example", "A", 0),
        reply("reply", "answer-three.example", command, 1000),
        query(ASKS, "answer-four.example", "TXT", 0),
        reply("reply", "answer-four.example", "v=spf1 -all", 1000),
    ];
    logs.write("pihole", &rows).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let archive = Archive {
        commit: "c".into(),
        files: vec![sigma(
            8,
            "dns",
            "  selection:\n    record_type: TXT\n    answer|contains: IEX\n  \
             condition: selection\n",
        )],
    };
    let rules = convert(&archive, &SqlConverter::new().unwrap()).rules;
    let module = OpenObserve::new(&config(), RetryPolicy::default()).unwrap();
    let range = TimeRange {
        start: time - 10 * MINUTE,
        end: time + MINUTE,
    };
    let rows = module.search(&rules[0], range, 10).await.unwrap();
    let mut found: Vec<_> = rows
        .iter()
        .map(|row| ["target", "device", "detail"].map(|name| row[name].as_str().unwrap()))
        .collect();
    found.sort_unstable();
    let shared = format!("TXT, several devices asked at that time, answer: {command}");
    assert_eq!(
        found,
        [
            [
                "answer-one.example",
                ASKS,
                &format!("TXT, answer: {command}")
            ],
            ["answer-two.example", ASKS, &shared],
            ["answer-two.example", ALSO_ASKS, &shared],
        ]
    );
}

/// The line about a missing name does not say who asked.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn many_failed_lookups_are_counted_for_each_device() {
    const FAILS: &str = "192.168.7.10";
    const PERIOD: i64 = 15 * MINUTE;
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    // The last two periods that are over.
    let second = (now / PERIOD - 1) * PERIOD;
    let first = second - PERIOD;

    let mut rows = Vec::new();
    let mut lookup = |client: &str, name: &str, time: i64, exists: bool| {
        rows.push(
            json!({ "_timestamp": time, "action": "query", "client": client,
            "domain": name, "qtype": "A" }),
        );
        let (action, reply) = if exists {
            ("reply", "192.0.2.1")
        } else {
            ("nxdomain", "NXDOMAIN")
        };
        rows.push(
            json!({ "_timestamp": time + 1, "action": action, "domain": name,
            "reply": reply }),
        );
    };
    for number in 0..5 {
        lookup(
            FAILS,
            &format!("missing-{number}.example"),
            second + number,
            false,
        );
        lookup(
            FAILS,
            &format!("there-{number}.example"),
            second + number,
            true,
        );
        // Spread over two periods, so never more than 4 in one.
        let period = if number < 3 { first } else { second };
        lookup(
            "192.168.7.11",
            &format!("slow-{number}.example"),
            period,
            false,
        );
        // Pi-hole itself.
        lookup("127.0.0.1", &format!("own-{number}.example"), second, false);
    }
    // The same name again, which counts as a lookup and not as a name.
    lookup(FAILS, "missing-0.example", second + 100, false);
    logs.write("pihole", &rows).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let range = TimeRange {
        start: first,
        end: now,
    };
    let period = Duration::from_secs(15 * 60);
    let found = logs.failed_lookups(range, period, 4, 10).await.unwrap();
    let found: Vec<_> = found
        .rows
        .iter()
        .filter(|row| row.device.to_string().starts_with("192.168.7."))
        .collect();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].device.to_string(), FAILS);
    assert_eq!((found[0].times, found[0].names), (6, 5));
    assert_eq!(found[0].last_seen, second + 100);
    assert_eq!(found[0].examples.len(), 5);
    let most = &found[0].examples[0];
    assert_eq!(
        (most.domain.as_str(), most.queries),
        ("missing-0.example", 2)
    );
}

/// The three forms of Microsoft's rules for DNS, with queries that are made up.
#[tokio::test]
#[ignore = "needs a throwaway OpenObserve"]
async fn microsofts_rules_find_failed_lookups() {
    const MANY: &str = "192.168.7.20";
    const FEW: &str = "192.168.7.21";
    const DIRECT: &str = "192.168.7.22";
    const PI_HOLE: &str = "192.168.7.23";
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    // All in the same ten minutes on the clock.
    let time = (now / (10 * MINUTE) - 1) * 10 * MINUTE;
    let query = |client: &str, name: &str, offset: i64| {
        json!({ "_timestamp": time + offset, "action": "query", "client": client,
            "domain": name, "qtype": "A" })
    };
    let missing = |name: &str, offset: i64| {
        json!({ "_timestamp": time + offset, "action": "nxdomain", "domain": name,
            "reply": "NXDOMAIN" })
    };
    let mut rows = vec![
        // Twice at the same time, and the name fails more than once.
        query(MANY, "failed-0.example", 0),
        query(MANY, "failed-0.example", 0),
        missing("failed-0.example", 1000),
        missing("failed-0.example", 2000),
        query(FEW, "failed-0.example", 3000),
        // Pi-hole's own computer.
        query("127.0.0.1", "failed-0.example", 3000),
        // Long before the name failed, so that lookup worked.
        query(FEW, "failed-1.example", -MINUTE),
        query(FEW, "x.failed-tunnel.example", 0),
        query(FEW, "notfailed-tunnel.example", 0),
        query(MANY, "failed-server.example", 0),
        query(FEW, "failed-server.example", 0),
    ];
    // Not more than four, which is the limit in the test of `failed_lookups`.
    for number in 1..=2 {
        let name = format!("failed-{number}.example");
        rows.push(query(MANY, &name, number));
        rows.push(missing(&name, 1000));
    }
    logs.write("pihole", &rows).await.unwrap();
    let unbound = |kind: &str, client: &str, name: &str, rcode: Option<&str>| {
        json!({ "_timestamp": time + 1000, "log_type": kind, "client": client,
            "domain": name, "qtype": "A", "qclass": "IN", "rcode": rcode })
    };
    let rows = [
        unbound("query", DIRECT, "failed-server.example.", None),
        unbound("reply", DIRECT, "failed-server.example.", Some("SERVFAIL")),
        unbound("reply", PI_HOLE, "failed-server.example.", Some("SERVFAIL")),
    ];
    logs.write("unbound", &rows).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let file = |number: u8, query: &str, device: &str| RuleFile {
        path: format!("Analytic Rules/{number}.yaml"),
        text: json!({
            "id": id(number), "name": format!("Rule {number}"), "description": "d",
            "severity": "Medium", "queryPeriod": "1h", "query": query, "kind": "Scheduled",
            "triggerOperator": "gt", "triggerThreshold": 0,
            "entityMappings": [{ "entityType": "IP",
                "fieldMappings": [{ "identifier": "Address", "columnName": device }] }],
        })
        .to_string(),
    };
    let failed = "_Im_Dns(starttime=ago(1h), responsecodename='NXDOMAIN')\n\
        | where DnsQuery has_any ('failed')";
    let files = [
        file(
            30,
            &format!(
                "{failed}\n| summarize Failed=count() by SrcIpAddr, bin(TimeGenerated, 10min)\n\
                 | where Failed > 3\n| join kind=inner ({failed}\n\
                 | summarize Names=makeset(DnsQuery) by SrcIpAddr) on SrcIpAddr\n\
                 | extend Limit = 3\n| project-away SrcIpAddr1"
            ),
            "SrcIpAddr",
        ),
        file(
            31,
            "let words = dynamic(['failed-tunnel', 'b.example']);\n\
             _Im_Dns(starttime=ago(1h))\n| where isnotempty(DnsQuery) and DnsQuery has_any (words)\n\
             | summarize Times=sum(EventCount) by DnsQuery, SrcIpAddr, Dvc",
            "SrcIpAddr",
        ),
        file(
            32,
            "let errors = dynamic(['NXDOMAIN', 'SERVFAIL']);\n_Im_Dns(starttime=ago(1h))\n\
             | where EventResultDetails has_any (errors) and DnsQuery has_any ('failed')\n\
             | summarize Clients=make_set(SrcIpAddr, 100) by DnsQuery, bin(TimeGenerated, 10min)\n\
             | where array_length(Clients) >= 2\n| mv-expand Clients\n\
             | extend Client = tostring(Clients), Part = strcat(split(DnsQuery, '.')[1], '!')\n\
             | extend At = toint(indexof(DnsQuery, '.'))\n\
             | extend Rest = iff(At != -1, substring(DnsQuery, At + 1), '')\n\
             | summarize count() by Client, DnsQuery, Part, Rest, Limit = 2",
            "Client",
        ),
    ];
    let mut module = OpenObserve::new(&config(), RetryPolicy::default()).unwrap();
    let range = TimeRange {
        start: time - MINUTE,
        end: time + MINUTE,
    };
    let allowed = vec![PI_HOLE.parse().unwrap()];
    assert!(module.add_unbound(allowed, range).await.unwrap());
    let (rules, skipped) = convert_sentinel("c", &files, module.converter());
    assert_eq!(skipped, []);

    let mut found = Vec::new();
    for rule in &rules {
        for row in module.search(rule, range, 100).await.unwrap() {
            assert_eq!(row["source_stream"], "pihole, unbound");
            let text = |name: &str| {
                let value = row.get(name).and_then(|value| value.as_str());
                value.unwrap_or("none").to_owned()
            };
            found.push([
                rule.title.clone(),
                text("device"),
                text("target"),
                text("detail"),
            ]);
        }
    }
    found.sort_unstable();
    let shown: Vec<_> = found
        .iter()
        .map(|row| [0, 1, 2].map(|index| row[index].as_str()))
        .collect();
    assert_eq!(
        shown,
        [
            ["Rule 30", MANY, "none"],
            ["Rule 31", FEW, "x.failed-tunnel.example"],
            ["Rule 32", MANY, "failed-0.example"],
            ["Rule 32", MANY, "failed-server.example"],
            ["Rule 32", FEW, "failed-0.example"],
            ["Rule 32", FEW, "failed-server.example"],
            ["Rule 32", DIRECT, "failed-server.example"],
        ]
    );
    let many = &found[0][3];
    assert!(many.contains("Failed=4") && many.contains("failed-2.example"));
    assert!(found[2][3].contains("Part=example! Rest=example Limit=2"));
}

#[tokio::test]
#[ignore = "needs an OpenObserve"]
async fn microsofts_rules_compare_with_earlier_days() {
    const DAY: i64 = 24 * HOUR;
    const NEW: &str = "192.168.8.1";
    const REGULAR: &str = "192.168.8.2";
    const FEW_BEFORE: &str = "192.168.8.3";
    const OTHER_NAMES: &str = "192.168.8.4";
    let logs = OpenObserveClient::new(&config(), OpenObserveOptions::default()).unwrap();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(now.as_micros()).unwrap();
    let mut rows = Vec::new();
    let mut fail = |client: &str, time: i64, names: usize, start: &str| {
        for number in 0..names {
            let name = format!("{start}{number}.Made-Up.example");
            rows.push(
                json!({ "_timestamp": time, "action": "query", "client": client,
                "domain": name, "qtype": "A" }),
            );
            rows.push(json!({ "_timestamp": time + 1000, "action": "nxdomain",
                "domain": name, "reply": "NXDOMAIN" }));
        }
    };
    let today = now - 2 * HOUR;
    let began = now - 20 * HOUR;
    for client in [NEW, REGULAR, FEW_BEFORE] {
        fail(client, today, 5, "n");
        fail(client, began, 1, "n");
    }
    fail(OTHER_NAMES, today, 5, "a/");
    // In the middle of a day, so that all are in the same one.
    let earlier = (now / DAY - 5) * DAY + DAY / 2;
    fail(REGULAR, earlier, 5, "n");
    fail(FEW_BEFORE, earlier, 2, "n");
    // Before the time that the rule compares with.
    fail(NEW, now - 11 * DAY, 5, "n");
    logs.write("pihole", &rows).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;

    let query = "let limit = 3;\n\
        let failed = (from: datetime, to: datetime) {\n\
        _Im_Dns(responsecodename='NXDOMAIN', starttime=from, endtime=to)\n\
        | where ipv4_is_match('127.0.0.1', SrcIpAddr) == False\n\
        | where DnsQuery !contains '/' and DnsQuery contains 'made-UP'\n};\n\
        failed(from=ago(1d), to=now())\n\
        | summarize StartTimeUtc=min(TimeGenerated), EndTimeUtc=max(TimeGenerated), \
        Names=dcount(DnsQuery) by SrcIpAddr\n\
        | where Names > limit\n\
        | join kind=leftanti (failed(from=ago(10d), to=ago(1d))\n\
        | summarize Names=dcount(DnsQuery) by SrcIpAddr, bin(TimeGenerated, 1d)\n\
        | where Names > limit) on SrcIpAddr\n\
        | join kind=inner (failed(from=ago(10d), to=now())\n\
        | summarize by DnsQuery, SrcIpAddr) on SrcIpAddr\n\
        | summarize StartTimeUtc=min(StartTimeUtc), EndTimeUtc=max(EndTimeUtc), \
        List=make_list(DnsQuery, 100) by SrcIpAddr, Names";
    let file = RuleFile {
        path: "Analytic Rules/40.yaml".into(),
        text: json!({
            "id": id(40), "name": "Rule 40", "description": "d", "severity": "Medium",
            "queryFrequency": "1d", "queryPeriod": "10d", "query": query, "kind": "Scheduled",
            "triggerOperator": "gt", "triggerThreshold": 0,
        })
        .to_string(),
    };
    let module = OpenObserve::new(&config(), RetryPolicy::default()).unwrap();
    let (rules, skipped) = convert_sentinel("c", &[file], module.converter());
    assert_eq!(skipped, []);
    let rule = &rules[0];
    assert!(!module.schedules(rule));

    let mut found = Vec::new();
    for row in module.search(rule, rule.range(now), 100).await.unwrap() {
        assert_eq!(
            (&row["first_seen"], &row["last_seen"]),
            (&json!(began), &json!(today))
        );
        assert!(row["detail"].as_str().unwrap().contains("Names=5"));
        found.push(row["device"].as_str().unwrap().to_owned());
    }
    found.sort_unstable();
    assert_eq!(found, [NEW, FEW_BEFORE]);
    // It also works for a time in the past.
    let past = module.search(rule, rule.range(now - DAY), 100).await;
    assert_eq!(past.unwrap(), []);
}
