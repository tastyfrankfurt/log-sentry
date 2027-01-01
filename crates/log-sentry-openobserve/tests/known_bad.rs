#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use log_sentry_detection::{
    DetectionModule, KnownBad, List, add_own_lists, known_lists, read_own_lists,
};
use log_sentry_openobserve::OpenObserve;
use log_sentry_openobserve::{Credentials, OpenObserveConfig};
use sentry_core::http::RetryPolicy;
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

const NOW: i64 = 1_800_000_000_000_000;
const HOUR: i64 = 3_600_000_000;

#[derive(Default)]
struct World {
    offline: bool,
    lookups_fail: bool,
    downloads: usize,
    searches: Vec<String>,
    written: Vec<Value>,
}

struct Setup {
    world: Arc<Mutex<World>>,
    check: KnownBad,
    module: Arc<dyn DetectionModule>,
    server: MockServer,
    dir: TempDir,
}

fn connection(src: &str, dst: &str, action: &str) -> Value {
    json!({ "src_ip": src, "dst_ip": dst, "dst_port": 443, "action": action,
        "times": 3, "first_seen": 1, "last_seen": 2 })
}

fn lookup(client: &str, domain: &str) -> Value {
    json!({ "client": client, "domain": domain, "times": 2, "first_seen": 1, "last_seen": 2 })
}

fn list(file: &str) -> String {
    let spamhaus = |cidr| {
        format!(
            "{}\n{}\n",
            json!({ "cidr": cidr, "sblid": "SBL1", "rir": "x" }),
            json!({ "type": "metadata", "timestamp": 5, "copyright": "(c) S" })
        )
    };
    match file {
        "drop_v4.json" => spamhaus("203.0.113.0/24"),
        "drop_v6.json" => spamhaus("2001:db8::/32"),
        "block.txt" => "Start\tEnd\tNetmask\n198.51.100.0\t198.51.100.255\t24\n".into(),
        "ci-badguys.txt" => "198.51.100.1\n".into(),
        "emerging-Block-IPs.txt" => "# Spamhaus\n203.0.113.0/24\n".into(),
        // Has home networks too, as the real one does.
        "firehol_level1.netset" => "192.168.0.0/16\n203.0.113.0/24\n".into(),
        "tif.medium-onlydomains.txt" => "# Title\nevil.example\n".into(),
        "doh-onlydomains.txt" => "# Title\ndns.example\n".into(),
        "doh.txt" => "\n9.9.9.9\n".into(),
        "own-hosts" => "127.0.0.1 localhost\n0.0.0.0 evil.example notevil.example\n".into(),
        "own-ips" => "198.51.100.1 ; note\n".into(),
        // Refused, because it is empty.
        _ => String::new(),
    }
}

fn answer(world: &mut World, request: &Request) -> ResponseTemplate {
    let ok = |body: Value| ResponseTemplate::new(200).set_body_json(body);
    let path = request.url.path();
    if let Some(file) = path.strip_prefix("/lists/") {
        // No sign-in, and nothing about the logs.
        assert!(!request.headers.contains_key("authorization"));
        assert!(request.body.is_empty() && request.url.query().is_none());
        world.downloads += 1;
        if world.offline {
            return ResponseTemplate::new(503);
        }
        return ResponseTemplate::new(200).set_body_string(list(file));
    }
    if path != "/api/default/_search" {
        assert_eq!(path, "/api/default/sigma_alerts/_json");
        let rows: Vec<Value> = request.body_json().unwrap();
        world.written.extend(rows);
        return ok(json!({ "status": [{ "failed": 0 }] }));
    }
    let body: Value = request.body_json().unwrap();
    let sql = body["query"]["sql"].as_str().unwrap().to_owned();
    let lookups = sql.contains("\"pihole\"");
    world.searches.push(sql);
    if lookups {
        if world.lookups_fail {
            return ResponseTemplate::new(400);
        }
        return ok(json!({ "hits": [
            lookup("192.168.1.30", "WWW.evil.example"),
            lookup("192.168.1.30", "notevil.example"),
            lookup("192.168.1.30", "a.dns.example"),
        ] }));
    }
    ok(json!({ "hits": [
        connection("192.168.1.20", "203.0.113.9", "denied"),
        connection("192.168.1.20", "198.51.100.1", "allowed"),
        connection("192.168.1.20", "192.0.2.1", "allowed"),
        connection("192.168.1.21", "2001:db8::9", "allowed"),
        connection("203.0.113.9", "192.168.1.5", "denied"),
        connection("203.0.113.8", "192.168.1.5", "allowed"),
        connection("unclear", "203.0.113.7", "denied"),
        connection("192.168.1.22", "9.9.9.9", "allowed"),
        connection("192.168.1.23", "9.9.9.9", "denied"),
        // A resolver that asks it, and an answer from it.
        { "src_ip": "192.168.1.2", "dst_ip": "9.9.9.9", "dst_port": 53, "action": "allowed",
          "times": 3, "first_seen": 1, "last_seen": 2 },
        connection("9.9.9.9", "192.168.1.2", "allowed"),
    ] }))
}

async fn setup() -> Setup {
    let world = Arc::new(Mutex::new(World::default()));
    let server = MockServer::start().await;
    let shared = Arc::clone(&world);
    Mock::given(any())
        .respond_with(move |request: &Request| answer(&mut shared.lock().unwrap(), request))
        .mount(&server)
        .await;
    let dir = tempfile::tempdir().unwrap();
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
    let mut lists = known_lists();
    for file in lists.iter_mut().flat_map(|list| &mut list.files) {
        let name = file.rsplit('/').next().unwrap();
        *file = format!("{uri}/lists/{name}");
    }
    let module: Arc<dyn DetectionModule> =
        Arc::new(OpenObserve::new(&config, RetryPolicy::default()).unwrap());
    Setup {
        world,
        check: KnownBad::new(lists, Arc::clone(&module), dir.path()),
        module,
        server,
        dir,
    }
}

#[tokio::test]
async fn names_each_match_after_one_list() {
    let setup = setup().await;
    assert_eq!(setup.check.run(NOW).await.unwrap(), 9);

    let world = setup.world.lock().unwrap();
    let found: Vec<_> = world
        .written
        .iter()
        .map(|row| {
            json!([
                row["rule_id"],
                row["rule_level"],
                row["device"],
                row["direction"],
                row["lists"],
                row["detail"]
            ])
        })
        .collect();
    let all = "spamhaus,emerging-threats,firehol";
    let also = "in 203.0.113.0/24 SBL1, also on Emerging Threats block list, FireHOL level 1 list";
    assert_eq!(
        json!(found),
        json!([
            [
                "spamhaus_drop",
                "high",
                "192.168.1.21",
                "outgoing",
                "spamhaus",
                "allowed to port 443, in 2001:db8::/32 SBL1"
            ],
            [
                "spamhaus_drop",
                "high",
                "192.168.1.5",
                "incoming",
                all,
                format!("allowed from port 443, {also}")
            ],
            [
                "spamhaus_drop",
                "medium",
                "192.168.1.20",
                "outgoing",
                all,
                format!("blocked to port 443, {also}")
            ],
            [
                "dshield_block",
                "medium",
                "192.168.1.20",
                "outgoing",
                "dshield,cins",
                "allowed to port 443, in 198.51.100.0/24, also on CINS Army list"
            ],
            [
                "spamhaus_drop",
                "medium",
                null,
                "outgoing",
                all,
                format!("blocked to port 443, {also}")
            ],
            [
                "hagezi_encrypted_dns_addresses",
                "low",
                "192.168.1.22",
                "outgoing",
                "hagezi-dns-addresses",
                "allowed to port 443, in 9.9.9.9/32"
            ],
            [
                "hagezi_encrypted_dns_addresses",
                "low",
                "192.168.1.23",
                "outgoing",
                "hagezi-dns-addresses",
                "blocked to port 443, in 9.9.9.9/32"
            ],
            [
                "hagezi_threats",
                "medium",
                "192.168.1.30",
                "outgoing",
                "hagezi",
                "looked up, in evil.example"
            ],
            [
                "hagezi_encrypted_dns",
                "low",
                "192.168.1.30",
                "outgoing",
                "hagezi-dns",
                "looked up, in dns.example"
            ],
        ])
    );

    // However long the lists are, they are never part of a search.
    assert_eq!(world.searches.len(), 2);
    for sql in &world.searches {
        assert!(!sql.contains("203.0.113") && !sql.contains("evil"), "{sql}");
    }

    let lists = setup.check.state().unwrap().lists;
    let counts = |id: &str| (lists[id].entries, lists[id].allowed, lists[id].blocked);
    assert_eq!(counts("spamhaus"), (2, 2, 2));
    assert_eq!(counts("firehol"), (1, 1, 2));
    assert_eq!(lists["firehol"].local, 1);
    assert_eq!(counts("hagezi"), (1, 1, 0));
    assert_eq!(counts("hagezi-dns"), (1, 1, 0));
    assert_eq!(counts("hagezi-dns-addresses"), (1, 1, 1));
}

#[tokio::test]
async fn keeps_the_last_good_lists() {
    let setup = setup().await;
    assert_eq!(setup.check.run(NOW).await.unwrap(), 9);
    let downloads = setup.world.lock().unwrap().downloads;
    assert_eq!(downloads, 9);

    // Not due yet, so there is no search and no download.
    assert_eq!(setup.check.run(NOW + HOUR / 4).await.unwrap(), 0);
    assert_eq!(setup.world.lock().unwrap().downloads, downloads);

    // A day later the downloads fail, and are not tried again for an hour. The
    // second file of a list is not tried after the first has failed.
    setup.world.lock().unwrap().offline = true;
    let day = NOW + 24 * HOUR;
    assert_eq!(setup.check.run(day).await.unwrap(), 9);
    assert_eq!(setup.check.run(day + HOUR / 2).await.unwrap(), 0);
    assert_eq!(setup.world.lock().unwrap().downloads, downloads + 8);
    assert_eq!(setup.check.state().unwrap().lists["spamhaus"].entries, 2);
}

#[tokio::test]
async fn one_failed_search_does_not_repeat_the_other() {
    let setup = setup().await;
    setup.world.lock().unwrap().lookups_fail = true;
    assert!(setup.check.run(NOW).await.is_err());
    assert_eq!(setup.world.lock().unwrap().written.len(), 7);

    setup.world.lock().unwrap().lookups_fail = false;
    assert_eq!(setup.check.run(NOW + HOUR / 4).await.unwrap(), 2);
    let world = setup.world.lock().unwrap();
    assert_eq!(world.written.len(), 9);
    assert_eq!(world.written[7]["rule_id"], "hagezi_threats");
}

/// Saves the file that a user would write, and reads it.
fn own_lists(setup: &Setup, text: &str) -> Vec<List> {
    let path = setup.dir.path().join("lists.yaml");
    std::fs::write(&path, text.replace("SERVER", &setup.server.uri())).unwrap();
    read_own_lists(&path).unwrap()
}

#[tokio::test]
async fn reports_matches_with_the_users_lists() {
    let setup = setup().await;
    let own = own_lists(
        &setup,
        "lists:
  - {name: my-hosts, url: SERVER/lists/own-hosts, format: hosts, category: games, level: critical}
  - {name: my-ips, url: SERVER/lists/own-ips, format: addresses, category: bots, level: high}",
    );
    let mut lists = setup.check.lists().to_vec();
    add_own_lists(&mut lists, own);
    let check = KnownBad::new(lists, Arc::clone(&setup.module), setup.dir.path());
    // The same connections and lookups as without them, and one more lookup.
    assert_eq!(check.run(NOW).await.unwrap(), 10);

    let world = setup.world.lock().unwrap();
    let found: Vec<_> = world
        .written
        .iter()
        .filter(|row| row["rule_id"].as_str().unwrap().starts_with("own_"))
        .map(|row| {
            json!([
                row["rule_title"],
                row["rule_level"],
                row["device"],
                row["lists"]
            ])
        })
        .collect();
    assert_eq!(
        json!(found),
        json!([
            // Higher than the level of DShield, so it is named after this one.
            [
                "Connection with a network on the my-ips list (bots)",
                "high",
                "192.168.1.20",
                "my-ips,dshield,cins"
            ],
            // The lookup of a name under it, www.evil.example, is not in here.
            [
                "Lookup of a domain on the my-hosts list (games)",
                "critical",
                "192.168.1.30",
                "my-hosts"
            ],
        ])
    );
}

#[tokio::test]
async fn a_new_address_replaces_the_old_entries() {
    let setup = setup().await;
    let run = async |file: &str, now| {
        let text = format!(
            "lists: [{{name: mine, url: SERVER/lists/{file}, format: addresses, category: x, \
             level: low}}]"
        );
        let lists = own_lists(&setup, &text);
        let check = KnownBad::new(lists, Arc::clone(&setup.module), setup.dir.path());
        let matches = check.run(now).await.unwrap();
        (matches, check.state().unwrap().lists["mine"].clone())
    };
    let (matches, state) = run("own-ips", NOW).await;
    assert_eq!((matches, state.entries, state.problem), (1, 1, None));

    // Tried at once, and the old entries are not reported under the new one.
    let (matches, state) = run("missing", NOW + HOUR).await;
    assert_eq!((matches, state.entries, state.allowed), (0, 0, 0));
    assert_eq!(state.problem.unwrap(), "the list is not valid: it is empty");

    // The mistake is corrected, so it does not wait for an hour either.
    let (matches, state) = run("own-ips", NOW + HOUR + 1).await;
    assert_eq!((matches, state.entries, state.problem), (1, 1, None));
}
