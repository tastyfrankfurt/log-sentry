//! Every detector and the scanner, on log rows that an attacker could shape.
//!
//! OpenObserve is the fake server, so this covers its answers, the queries
//! built from log text, the cases, and the state that is kept between scans.
#![no_main]

use std::{
    net::IpAddr,
    sync::{Arc, LazyLock, Mutex},
};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use sentry_detect::{
    Detector, IpsAlert, MAX_CASE_LINES, ManyFailedLookups, PiholeBypass, ScanOptions, Scanner,
    SigmaMatch,
};
use sentry_fuzz::{Harness, RETRY, Reply, Request, Status, TIMEOUT};
use serde_json::{Value, json};
use tempfile::TempDir;

const ALLOWED: &str = "192.0.2.53";
/// Goes in place of `{{lookups}}`, on one line.
const DIRECT_LOOKUPS: &str = include_str!("../../log-sentry-openobserve/sql/direct_lookups.sql");
const FIREWALL_EVENTS: &str = include_str!("../../log-sentry-openobserve/sql/firewall_events.sql");
const QUERIES: [&str; 18] = [
    include_str!("../../log-sentry-openobserve/sql/ips_alerts.sql"),
    include_str!("../../log-sentry-openobserve/sql/device_addresses.sql"),
    include_str!("../../log-sentry-openobserve/sql/device_dns.sql"),
    include_str!("../../log-sentry-openobserve/sql/bypass_devices.sql"),
    include_str!("../../log-sentry-openobserve/sql/bypass_lines.sql"),
    include_str!("../../log-sentry-openobserve/sql/sigma_matches.sql"),
    include_str!("../../log-sentry-openobserve/sql/target_dns.sql"),
    include_str!("../../log-sentry-openobserve/sql/target_firewall.sql"),
    include_str!("../../log-sentry-openobserve/sql/device_firewall.sql"),
    include_str!("../../log-sentry-openobserve/sql/device_blocked.sql"),
    include_str!("../../log-sentry-openobserve/sql/replay_tests.sql"),
    include_str!("../../log-sentry-openobserve/sql/direct_devices.sql"),
    include_str!("../../log-sentry-openobserve/sql/blocked_names.sql"),
    include_str!("../../log-sentry-openobserve/sql/failed_devices.sql"),
    include_str!("../../log-sentry-openobserve/sql/failed_names.sql"),
    include_str!("../../log-sentry-openobserve/sql/lookup_history.sql"),
    include_str!("../../log-sentry-openobserve/sql/lookup_names.sql"),
    include_str!("../../log-sentry-openobserve/sql/connection_history.sql"),
];

#[derive(Debug, Arbitrary)]
struct Input {
    /// The state file, or none for a first run.
    state: Option<Vec<u8>>,
    now: i64,
    alerts: Answer<Alert>,
    addresses: Answer<Address>,
    dns: Answer<Dns>,
    devices: Answer<Device>,
    lines: Answer<Text>,
    matches: Answer<Match>,
    tests: Answer<RuleTest>,
    seen: Answer<Seen>,
    direct: Answer<Direct>,
    blocked: Answer<Dns>,
    failed: Answer<Failed>,
    lookup_history: Answer<Lookups>,
    names: Answer<Name>,
    connection_history: Answer<Connections>,
}

#[derive(Debug, Arbitrary)]
enum Answer<T> {
    Rows(Vec<T>),
    /// One row, repeated enough times to go over a limit.
    Many(T, u8),
    Raw(Status, Vec<u8>),
}

impl<T: Row> Answer<T> {
    fn reply(&self) -> Reply {
        let rows: Vec<Value> = match self {
            Self::Rows(rows) => rows.iter().map(T::json).collect(),
            Self::Many(row, count) => vec![row.json(); usize::from(*count)],
            Self::Raw(status, body) => {
                return Reply {
                    status: *status,
                    chunks: vec![body.clone()],
                };
            }
        };
        Reply {
            status: Status::Ok,
            chunks: vec![json!({ "hits": rows }).to_string().into_bytes()],
        }
    }
}

trait Row {
    fn json(&self) -> Value;
}

#[derive(Debug, Arbitrary)]
struct Alert {
    time: i64,
    message: Text,
}

#[derive(Debug, Arbitrary)]
struct Address {
    client_ip: Option<Field>,
    message: Text,
}

#[derive(Debug, Arbitrary)]
struct Dns {
    domain: String,
    qtype: String,
    queries: u64,
    first_seen: String,
}

/// A device with many failed lookups.
#[derive(Debug, Arbitrary)]
struct Failed {
    device: Field,
    part: i64,
    times: u64,
    names: u64,
    last_seen: i64,
}

/// A lookup that skipped Pi-hole.
#[derive(Debug, Arbitrary)]
struct Direct {
    device: Field,
    dns: Dns,
    last_seen: i64,
}

#[derive(Debug, Arbitrary)]
struct Device {
    src_ip: Field,
    last_seen: i64,
}

#[derive(Debug, Arbitrary)]
struct Match {
    rule: u8,
    device: Option<Field>,
    target: Option<Target>,
    text: String,
    matches: u64,
    first_seen: Option<i64>,
    last_seen: i64,
}

/// What a device looked up in one part of the time.
#[derive(Debug, Arbitrary)]
struct Lookups {
    part: u8,
    lookups: u64,
    names: u64,
    missing: u64,
}

#[derive(Debug, Arbitrary)]
struct Name {
    domain: Target,
    times: u64,
    missing: bool,
}

/// The connections in one part of the time.
#[derive(Debug, Arbitrary)]
struct Connections {
    part: u8,
    allowed: u64,
    blocked: u64,
    to_target: u64,
    target_hours: u64,
}

/// A test of a rule by `sentry-cli replay`.
#[derive(Debug, Arbitrary)]
struct RuleTest {
    rule: u8,
    device: Field,
    target: Option<Target>,
    started_at: i64,
    ended_at: i64,
}

/// What a device contacted, which is mostly up to whoever controls the device.
#[derive(Debug, Arbitrary)]
enum Target {
    Name(u8, u8),
    Quoted(String),
    Field(Field),
}

impl Target {
    fn text(&self) -> String {
        match self {
            Self::Name(host, domain) => format!("h{host}.d{domain}.example"),
            Self::Quoted(text) => format!("a.example' OR {text}"),
            Self::Field(field) => field.text(),
        }
    }
}

#[derive(Debug, Arbitrary)]
struct Seen {
    device: Option<Field>,
    port: Option<u16>,
    times: u64,
    first_seen: i64,
}

/// A value that the detectors parse. Random text is hardly ever a valid address,
/// so without the other variants the later queries would rarely run.
#[derive(Debug, Arbitrary)]
enum Field {
    Home(u8),
    Address(IpAddr),
    /// A MAC address, with text after it that should make it invalid.
    Mac(u8, String),
    Text(String),
}

impl Field {
    fn text(&self) -> String {
        match self {
            Self::Home(host) => format!("192.168.1.{host}"),
            Self::Address(address) => address.to_string(),
            Self::Mac(last, extra) => format!("02:00:5E:00:53:{last:02x}{extra}"),
            Self::Text(text) => text.clone(),
        }
    }
}

/// A log message, usually one that gets past the start of the CEF parser.
#[derive(Debug, Arbitrary)]
enum Text {
    Cef(Vec<(Key, Field)>),
    Other(String),
}

#[derive(Debug, Arbitrary)]
enum Key {
    Src,
    Dst,
    SrcClientIp,
    SrcClientMac,
    DstClientMac,
    SignatureId,
    Alias,
}

impl Text {
    fn text(&self) -> String {
        let fields = match self {
            Self::Other(text) => return text.clone(),
            Self::Cef(fields) => fields,
        };
        let mut text = "0|Ubiquiti|UniFi Network|1.0|200|Threat Detected|7|".to_owned();
        for (key, value) in fields {
            let key = match key {
                Key::Src => "src",
                Key::Dst => "dst",
                Key::SrcClientIp => "UNIFIsrcClientIp",
                Key::SrcClientMac => "UNIFIsrcClientMac",
                Key::DstClientMac => "UNIFIdstClientMac",
                Key::SignatureId => "UNIFIipsSignatureId",
                Key::Alias => "UNIFIsrcClientAlias",
            };
            text.push_str(&format!("{key}={} ", value.text()));
        }
        text
    }
}

impl Row for Text {
    fn json(&self) -> Value {
        json!({ "message": self.text() })
    }
}

impl Row for Alert {
    fn json(&self) -> Value {
        json!({ "_timestamp": self.time, "message": self.message.text() })
    }
}

impl Row for Address {
    fn json(&self) -> Value {
        json!({ "client_ip": self.client_ip.as_ref().map(Field::text), "message": self.message.text() })
    }
}

impl Row for Dns {
    fn json(&self) -> Value {
        json!({
            "domain": self.domain,
            "qtype": self.qtype,
            "queries": self.queries,
            "first_seen": self.first_seen,
        })
    }
}

impl Row for Failed {
    fn json(&self) -> Value {
        json!({
            "device": self.device.text(),
            "part": self.part,
            "times": self.times,
            "names": self.names,
            "last_seen": self.last_seen,
        })
    }
}

impl Row for Direct {
    fn json(&self) -> Value {
        json!({
            "device": self.device.text(),
            "domain": self.dns.domain,
            "qtype": self.dns.qtype,
            "queries": self.dns.queries,
            "last_seen": self.last_seen,
        })
    }
}

impl Row for Device {
    fn json(&self) -> Value {
        json!({ "src_ip": self.src_ip.text(), "last_seen": self.last_seen })
    }
}

impl Row for Match {
    fn json(&self) -> Value {
        json!({
            "rule_id": self.rule.to_string(),
            "device": self.device.as_ref().map(Field::text),
            "target": self.target.as_ref().map(Target::text),
            "detail": self.text,
            "title": self.text,
            "level": self.text,
            "author": self.text,
            "about": self.text,
            "url": self.text,
            "source_stream": self.text,
            "matches": self.matches,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        })
    }
}

impl Row for Lookups {
    fn json(&self) -> Value {
        json!({
            "part": self.part,
            "lookups": self.lookups,
            "names": self.names,
            "missing": self.missing,
        })
    }
}

impl Row for Name {
    fn json(&self) -> Value {
        json!({ "domain": self.domain.text(), "times": self.times, "missing": self.missing })
    }
}

impl Row for Connections {
    fn json(&self) -> Value {
        json!({
            "part": self.part,
            "allowed": self.allowed,
            "blocked": self.blocked,
            "to_target": self.to_target,
            "target_hours": self.target_hours,
        })
    }
}

impl Row for RuleTest {
    fn json(&self) -> Value {
        json!({
            "rule_id": self.rule.to_string(),
            "device": self.device.text(),
            "target": self.target.as_ref().map(Target::text).unwrap_or_default(),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
        })
    }
}

impl Row for Seen {
    fn json(&self) -> Value {
        json!({
            "device": self.device.as_ref().map(Field::text),
            "dst_ip": self.device.as_ref().map(Field::text),
            "dst_port": self.port,
            "times": self.times,
            "first_seen": self.first_seen,
        })
    }
}

/// Which of the `QUERIES` this is.
///
/// Log text must not be able to change a query, so apart from the filled in
/// values it has to be the same as the file, and each value has to be a number
/// or a quoted address.
fn identify(sql: &str) -> Option<usize> {
    let one_line = |sql: &str| {
        let lines: Vec<&str> = sql
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("--"))
            .collect();
        lines.join(" ")
    };
    let lookups = one_line(DIRECT_LOOKUPS);
    let events = one_line(FIREWALL_EVENTS);
    QUERIES.iter().position(|template| {
        let template: Vec<&str> = template
            .lines()
            .filter(|line| !line.starts_with("--"))
            .collect();
        let template = template
            .join("\n")
            .replace("{{lookups}}", &lookups)
            .replace("{{events}}", &events);
        let mut pieces = template.split("{{");
        let Some(mut rest) = pieces.next().and_then(|start| sql.strip_prefix(start)) else {
            return false;
        };
        for piece in pieces {
            let Some((name, text)) = piece.split_once("}}") else {
                return false;
            };
            // Whatever follows the closing quote has to be the same as in the file, so
            // a value cannot end early without anyone noticing.
            let end = match rest.strip_prefix('\'') {
                Some(quoted) => quoted.find('\'').map(|end| end + 2),
                None => rest
                    .find(|c: char| c != '-' && !c.is_ascii_digit())
                    .or(Some(rest.len())),
            };
            let Some((value, after)) = end.and_then(|end| rest.split_at_checked(end)) else {
                return false;
            };
            if !is_safe(name, value) {
                return false;
            }
            let Some(after) = after.strip_prefix(text) else {
                return false;
            };
            rest = after;
        }
        rest.is_empty()
    })
}

fn is_safe(name: &str, value: &str) -> bool {
    let quoted = value
        .strip_prefix('\'')
        .and_then(|value| value.strip_suffix('\''));
    match name {
        "alert_time" | "end" | "length" | "more_than" => value.parse::<i64>().is_ok(),
        "domain" => quoted.is_some_and(|text| {
            text.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        }),
        "device" | "address" => quoted.is_some_and(|text| text.parse::<IpAddr>().is_ok()),
        "target" => quoted.is_some_and(|text| text.is_empty() || text.parse::<IpAddr>().is_ok()),
        "allowed" => quoted == Some(ALLOWED),
        "mac" => quoted.is_some_and(|text| {
            text.len() == 17 && text.bytes().all(|b| b == b':' || b.is_ascii_hexdigit())
        }),
        // Constants that log text has no part in.
        "private" => quoted.is_some_and(|text| text.starts_with("^(10") && !text.contains('\'')),
        "dropped" => quoted.is_some_and(|text| text.starts_with("^[^=]*") && !text.contains('\'')),
        _ => false,
    }
}

struct Setup {
    harness: Harness,
    client: OpenObserveClient,
    state: TempDir,
}

static SETUP: LazyLock<Setup> = LazyLock::new(|| {
    let harness = Harness::start().expect("the fake server starts");
    let config = OpenObserveConfig {
        url: harness.url.clone(),
        org: "default".into(),
        credentials: Credentials {
            user: "user".into(),
            password: "password".into(),
        },
    };
    let options = OpenObserveOptions {
        connect_timeout: TIMEOUT,
        search_timeout: TIMEOUT,
        retry: RETRY,
    };
    Setup {
        client: OpenObserveClient::new(&config, options).expect("the client is valid"),
        harness,
        state: tempfile::tempdir().expect("a folder for the state file"),
    }
});

fuzz_target!(|input: Input| {
    let setup = &*SETUP;
    let file = setup.state.path().join("detection.json");
    match &input.state {
        Some(state) => std::fs::write(&file, state).expect("the state file is writable"),
        None => {
            // It is already gone after a run that did not save anything.
            let _ = std::fs::remove_file(&file);
        }
    }
    let now = input.now;
    let detectors: Vec<Box<dyn Detector>> = vec![
        Box::new(IpsAlert::new(setup.client.clone())),
        Box::new(PiholeBypass::new(
            setup.client.clone(),
            vec![ALLOWED.parse().expect("an address")],
        )),
        Box::new(ManyFailedLookups::new(setup.client.clone())),
        Box::new(SigmaMatch::new(setup.client.clone())),
    ];
    let scanner = Scanner::new(detectors, ScanOptions::default(), setup.state.path());

    let unexpected = Arc::new(Mutex::new(None));
    let seen = Arc::clone(&unexpected);
    let input = Arc::new(input);
    let answer = move |request: &Request| {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let sql = body["query"]["sql"].as_str().unwrap_or_default();
        match identify(sql) {
            Some(0) => input.alerts.reply(),
            Some(1) => input.addresses.reply(),
            Some(2) => input.dns.reply(),
            Some(3) => input.devices.reply(),
            Some(4) => input.lines.reply(),
            Some(5) => input.matches.reply(),
            Some(6..=8) => input.seen.reply(),
            Some(9) => input.lines.reply(),
            Some(10) => input.tests.reply(),
            Some(11) => input.direct.reply(),
            Some(12) => input.blocked.reply(),
            Some(13) => input.failed.reply(),
            Some(14) => input.dns.reply(),
            Some(15) => input.lookup_history.reply(),
            Some(16) => input.names.reply(),
            Some(17) => input.connection_history.reply(),
            _ => {
                // A panic here would only end the server's task.
                *seen.lock().expect("not poisoned") = Some(sql.to_owned());
                Reply {
                    status: Status::BadRequest,
                    chunks: Vec::new(),
                }
            }
        }
    };

    let scan = setup.harness.run(answer.clone(), scanner.scan(now));
    let changed = || unexpected.lock().expect("not poisoned").take();
    assert_eq!(changed(), None, "log text changed a query");
    let Ok(mut scan) = scan else {
        return;
    };
    for case in &scan.cases {
        assert!(case.lines.len() <= MAX_CASE_LINES);
        // Each entry stands for one log row, so text in a row must not be able
        // to look like more of them.
        for line in &case.lines {
            assert!(!line.contains(['\n', '\r']), "a log row forged a line");
        }
        serde_json::to_string(case).expect("a case can be printed");
    }
    if let Some(case) = scan.cases.last_mut() {
        // Searches again. The answers are the same, so only problems matter.
        let _ = setup.harness.run(answer, scanner.widen(case));
        assert!(case.lines.len() <= MAX_CASE_LINES);
    }
    assert_eq!(changed(), None, "log text changed a query");
    scanner.commit(&scan).expect("the state can be saved");
});
