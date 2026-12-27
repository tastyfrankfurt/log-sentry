#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use sentry_core::http::RetryPolicy;
use sentry_detect::{Credentials, OpenObserveConfig};
use sentry_rules::{Archive, UpdateError, Updater, UpdaterOptions, convert};
use serde_json::{Value, json};
use tempfile::TempDir;
use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::any};

const COMMIT: &str = "7e5653f48a85fd2e12f79f2ead7451776e49dce0";
const NOW: i64 = 1_800_000_000_000_000;

fn id(number: u8) -> String {
    format!("00000000-0000-4000-8000-0000000000{number:02x}")
}

/// A DNS rule that looks for `word`.
fn rule(number: u8, level: &str, word: &str) -> (String, String) {
    let text = json!({
        "title": format!("Rule {number}"),
        "id": id(number),
        "status": "test",
        "author": "An author",
        "logsource": { "category": "dns" },
        "detection": { "selection": { "query|contains": word }, "condition": "selection" },
        "level": level,
    });
    (
        format!("rules/network/dns/{number:02}.yml"),
        text.to_string(),
    )
}

/// The same kind of archive that GitHub makes.
fn archive(files: &[(String, String)]) -> Vec<u8> {
    let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    let comment = format!("52 comment={COMMIT}\n");
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::XGlobalHeader);
    header.set_size(comment.len() as u64);
    tar.append_data(&mut header, "pax_global_header", comment.as_bytes())
        .unwrap();
    for (path, text) in files {
        let mut header = tar::Header::new_ustar();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        tar.append_data(&mut header, format!("sigma-master/{path}"), text.as_bytes())
            .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

/// What the mock server holds: the archive, and OpenObserve's pipelines.
#[derive(Default)]
struct World {
    archive: Vec<u8>,
    pipelines: Vec<Value>,
    changes: Vec<String>,
    written: Vec<Value>,
    ranges: Vec<(i64, i64)>,
    /// Searches that contain the first text get the second as an answer.
    searches: Vec<(&'static str, u16, Value)>,
    /// Pipelines with this text in the search are refused.
    refuse: Option<&'static str>,
}

impl World {
    fn answer(&mut self, request: &Request) -> ResponseTemplate {
        let path = request.url.path();
        if path == "/sigma" {
            // The download must not carry the sign-in.
            assert!(!request.headers.contains_key("authorization"));
            return ResponseTemplate::new(200).set_body_bytes(self.archive.clone());
        }
        let body: Value = request.body_json().unwrap_or_default();
        if path == "/api/default/sigma_alerts/_json" {
            self.written.extend(body.as_array().unwrap().clone());
            return ResponseTemplate::new(200)
                .set_body_json(json!({ "status": [{ "failed": 0 }] }));
        }
        if path == "/api/default/_search" {
            let time = |name: &str| body["query"][name].as_i64().unwrap();
            self.ranges.push((time("start_time"), time("end_time")));
            let sql = body["query"]["sql"].as_str().unwrap();
            let (status, answer) = self
                .searches
                .iter()
                .find(|(text, ..)| sql.contains(text))
                .map_or((200, json!({ "hits": [] })), |(_, status, answer)| {
                    (*status, answer.clone())
                });
            return ResponseTemplate::new(status).set_body_json(answer);
        }
        if request.method.as_str() == "GET" {
            return ResponseTemplate::new(200).set_body_json(json!({ "list": self.pipelines }));
        }
        let name = |pipeline: &Value| pipeline["name"].as_str().unwrap().to_owned();
        let key = body["pipeline_id"].as_str().unwrap_or_default();
        let mut stored = body.clone();
        stored["source"] = body["nodes"][0]["data"].clone();
        if self
            .refuse
            .is_some_and(|text| body.to_string().contains(text))
        {
            return ResponseTemplate::new(400).set_body_json(json!({ "message": "no" }));
        }
        match request.method.as_str() {
            "POST" => {
                self.changes.push(format!("add {}", name(&body)));
                stored["pipeline_id"] = format!("p-{}", name(&body)).into();
                self.pipelines.push(stored);
            }
            "PUT" => {
                self.changes.push(format!("change {}", name(&body)));
                let old = self.pipelines.iter_mut().find(|p| p["pipeline_id"] == key);
                *old.unwrap() = stored;
            }
            _ => {
                let key = path.rsplit('/').next().unwrap();
                self.changes.push(format!("delete {key}"));
                self.pipelines.retain(|p| p["pipeline_id"] != key);
            }
        }
        ResponseTemplate::new(200).set_body_json(json!({ "code": 200 }))
    }

    fn installed(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .pipelines
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        names
    }
}

struct Setup {
    world: Arc<Mutex<World>>,
    updater: Updater,
    _server: MockServer,
    _state: TempDir,
}

async fn setup(files: &[(String, String)]) -> Setup {
    let world = Arc::new(Mutex::new(World {
        archive: archive(files),
        ..World::default()
    }));
    let server = MockServer::start().await;
    let shared = Arc::clone(&world);
    Mock::given(any())
        .respond_with(move |request: &Request| shared.lock().unwrap().answer(request))
        .mount(&server)
        .await;
    let state = tempfile::tempdir().unwrap();
    Setup {
        world,
        updater: updater(&server.uri(), state.path()),
        _server: server,
        _state: state,
    }
}

fn updater(uri: &str, state: &Path) -> Updater {
    let config = OpenObserveConfig {
        url: uri.to_owned(),
        org: "default".into(),
        // The mock server does not check the sign-in, so any text will do.
        credentials: Credentials {
            user: uri.to_owned(),
            password: uri.into(),
        },
    };
    let options = UpdaterOptions {
        retry: RetryPolicy {
            attempts: 1,
            backoff_start: Duration::ZERO,
            backoff_max: Duration::ZERO,
        },
        ..UpdaterOptions::default()
    };
    Updater::new(format!("{uri}/sigma"), &config, options, state).unwrap()
}

fn name(number: u8) -> String {
    format!("log_sentry_sigma_{}", id(number))
}

#[tokio::test]
async fn installs_changes_and_removes_only_its_own_rules() {
    let setup = setup(&[
        rule(1, "high", "one"),
        rule(2, "high", "two"),
        rule(3, "high", "three"),
    ])
    .await;
    let foreign = json!({ "pipeline_id": "x", "name": "mine", "version": 1, "enabled": true,
        "source": { "source_type": "realtime" } });
    setup.world.lock().unwrap().pipelines.push(foreign);

    let report = setup.updater.update(NOW, true).await.unwrap();
    assert_eq!(report.added.len(), 3);
    assert!(setup.world.lock().unwrap().changes.is_empty(), "a dry run");

    setup.updater.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.installed(), [&name(1), &name(2), &name(3), "mine"]);
        let node = &world.pipelines[1]["nodes"][0]["data"];
        assert_eq!(node["trigger_condition"]["frequency"], 15);
        assert_eq!(node["trigger_condition"]["period"], 15);
        // The user turned one off in OpenObserve, which has to last.
        let second = world.pipelines.iter_mut().find(|p| p["name"] == name(2));
        second.unwrap()["enabled"] = false.into();
        world.archive = archive(&[rule(1, "high", "one"), rule(2, "high", "changed")]);
        world.changes.clear();
    }

    let report = setup.updater.update(NOW, false).await.unwrap();
    assert_eq!(
        (report.changed.len(), report.removed.len(), report.unchanged),
        (1, 1, 1)
    );
    let world = setup.world.lock().unwrap();
    assert_eq!(
        world.changes,
        [
            format!("change {}", name(2)),
            format!("delete p-{}", name(3))
        ]
    );
    assert_eq!(world.installed(), [&name(1), &name(2), "mine"]);
    let second = world.pipelines.iter().find(|p| p["name"] == name(2));
    assert_eq!(second.unwrap()["enabled"], false);
}

#[tokio::test]
async fn holds_back_rules_that_fail_or_match_too_much() {
    let setup = setup(&[
        rule(1, "medium", "noisy"),
        rule(2, "critical", "noisy too"),
        rule(3, "high", "broken"),
        rule(4, "medium", "quiet"),
    ])
    .await;
    let devices: Vec<Value> = (0..6)
        .map(|n| json!({ "device": format!("192.168.1.{n}") }))
        .collect();
    setup.world.lock().unwrap().searches = vec![
        ("broken", 400, json!({ "message": "unknown field" })),
        ("noisy", 200, json!({ "hits": devices })),
    ];

    let report = setup.updater.update(NOW, false).await.unwrap();

    let added: Vec<&str> = report.added.iter().map(|rule| rule.id.as_str()).collect();
    assert_eq!(added, [id(2), id(4)]);
    let reasons: Vec<&str> = report
        .held_back
        .iter()
        .map(|(_, reason)| reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        [
            "it matched 6 devices in the past logs",
            "OpenObserve rejects it: unknown field"
        ]
    );
}

#[tokio::test]
async fn a_problem_with_the_server_or_the_download_changes_nothing() {
    let files: Vec<_> = (1..=4).map(|n| rule(n, "high", &format!("w{n}"))).collect();
    let setup = setup(&files).await;
    setup.updater.update(NOW, false).await.unwrap();
    let before = setup.world.lock().unwrap().pipelines.clone();

    // OpenObserve is in trouble, so nothing is known about the rule.
    setup.world.lock().unwrap().searches = vec![("w2", 503, json!({}))];
    let error = setup.updater.update(NOW, false).await.unwrap_err();
    assert!(matches!(error, UpdateError::Search(_)), "{error}");

    // Most rules are gone, for example because Sigma moved its folders.
    {
        let mut world = setup.world.lock().unwrap();
        world.searches.clear();
        world.archive = archive(&files[..1]);
    }
    let error = setup.updater.update(NOW, false).await.unwrap_err();
    assert!(
        matches!(
            error,
            UpdateError::TooFewRules {
                new: 1,
                installed: 4
            }
        ),
        "{error}"
    );

    setup.world.lock().unwrap().archive = b"not an archive".to_vec();
    let error = setup.updater.update(NOW, false).await.unwrap_err();
    assert!(matches!(error, UpdateError::Archive(_)), "{error}");
    assert_eq!(setup.world.lock().unwrap().pipelines, before);
}

#[tokio::test]
async fn a_failed_install_restores_the_earlier_rules() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        world.archive = archive(&[
            rule(1, "high", "changed"),
            rule(2, "high", "two"),
            rule(3, "high", "refused"),
        ]);
        world.refuse = Some("refused");
    }

    let error = setup.updater.update(NOW, false).await.unwrap_err();

    assert!(matches!(error, UpdateError::Pipelines(_)), "{error}");
    let world = setup.world.lock().unwrap();
    assert_eq!(world.installed(), [&name(1), &name(2)]);
    let sql = world.pipelines[0]["nodes"][0]["data"]["query_condition"]["sql"].to_string();
    assert!(sql.contains("%one%"), "{sql}");
    assert_eq!(setup.updater.state().unwrap().installed.rules.len(), 2);
}

#[tokio::test]
async fn a_rollback_lasts_until_updates_resume() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    assert!(matches!(
        setup.updater.rollback().await,
        Err(UpdateError::NoPrevious)
    ));
    setup.world.lock().unwrap().archive =
        archive(&[rule(1, "high", "one"), rule(3, "high", "three")]);
    setup.updater.update(NOW, false).await.unwrap();

    setup.updater.rollback().await.unwrap();
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(2)]
    );
    assert!(matches!(
        setup.updater.update(NOW, false).await,
        Err(UpdateError::Paused)
    ));

    setup.updater.resume().unwrap();
    setup.updater.update(NOW, false).await.unwrap();
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(3)]
    );
}

#[tokio::test]
async fn a_disabled_rule_stays_off() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();

    setup.updater.disable(&id(1)).await.unwrap();
    assert_eq!(setup.world.lock().unwrap().installed(), [&name(2)]);
    setup.updater.update(NOW, false).await.unwrap();
    assert_eq!(setup.world.lock().unwrap().installed(), [&name(2)]);

    assert!(setup.updater.enable(&id(1)).unwrap());
    setup.updater.update(NOW, false).await.unwrap();
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(2)]
    );
}

#[test]
fn says_why_a_rule_cannot_be_used() {
    let edit = |number: u8, from: &str, to: &str| {
        let (path, text) = rule(number, "high", &format!("w{number}"));
        assert!(text.contains(from));
        (path, text.replace(from, to))
    };
    let files = [
        rule(1, "high", "one"),
        rule(2, "high", "one"),
        rule(3, "low", "three"),
        edit(4, "query|", "Image|"),
        edit(5, &id(5), "x'; DROP"),
        edit(6, "\"test\"", "\"deprecated\""),
        edit(7, "dns\"}", "process_creation\"}"),
        ("rules/8.yml".into(), "title: [".into()),
        (
            "rules-threat-hunting/9.yml".into(),
            rule(9, "high", "nine").1,
        ),
    ];

    let conversion = convert(&Archive::read(&archive(&files)).unwrap()).unwrap();

    let ids: Vec<&str> = conversion
        .rules
        .iter()
        .map(|rule| rule.id.as_str())
        .collect();
    assert_eq!(ids, [id(1)]);
    let reasons: Vec<&str> = conversion
        .skipped
        .iter()
        .map(|skipped| skipped.reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        [
            "cannot be read",
            "does the same as another rule",
            "is below medium level",
            "uses the field Image",
            "has no valid id",
            "is no longer supported by Sigma",
        ]
    );
}

#[test]
fn text_in_a_rule_cannot_leave_its_quotes() {
    let (path, text) = rule(1, "high", r"a'b\\' OR 1=1 --");
    let text = text
        .replace("Rule 1", r"T' AS x, '\\")
        .replace("An author", "A'; DELETE\\nFROM b")
        .replace(
            "\"status\"",
            r#""description": "It's bad.", "falsepositives": ["Unknown", "Miners"], "status""#,
        );
    let conversion = convert(&Archive::read(&archive(&[(path, text)])).unwrap()).unwrap();
    let sql = &conversion.rules[0].sql;
    for expected in [
        r"E'T'' AS x, ''\\' AS rule_title",
        "'A''; DELETE FROM b' AS rule_author",
        "'It''s bad. Known false alarms: Miners' AS rule_about",
        "a''b",
    ] {
        assert!(sql.contains(expected), "{sql}");
    }
}

/// A made-up rule in Sigma's older format, which can count matches.
fn counting_rule(number: u8, detection: &str, source: &str) -> (String, String) {
    let text = format!(
        "title: Rule {number}\nid: {}\nstatus: unsupported\nlevel: medium\n\
         logsource:\n    category: {source}\ndetection:\n{detection}\n",
        id(number)
    );
    (format!("unsupported/network/{number:02}.yml"), text)
}

#[tokio::test]
async fn a_rule_that_counts_gets_the_time_it_needs() {
    let scan = "    selection:\n        action: denied\n    timeframe: 24h\n    \
                condition: selection | count(dst_port) by src_ip > 10";
    let flood = "    selection:\n        query: '*'\n    timeframe: 1m\n    \
                 condition: selection | count() by src_ip > 1000";
    let setup = setup(&[
        counting_rule(1, scan, "firewall"),
        counting_rule(2, flood, "dns"),
        counting_rule(3, &scan.replace("denied", "drop"), "firewall"),
        counting_rule(4, &scan.replace("by src_ip", "by dst_ip"), "firewall"),
        counting_rule(5, &scan.replace("(dst_port)", "(bytes)"), "firewall"),
        counting_rule(6, &scan.replace("24h", "7d"), "firewall"),
        // Without a count, the status means what it says.
        counting_rule(
            7,
            "    selection:\n        query: a\n    condition: selection",
            "dns",
        ),
    ])
    .await;

    let report = setup.updater.update(NOW, false).await.unwrap();

    let reasons: Vec<&str> = report
        .skipped
        .iter()
        .map(|item| item.reason.as_str())
        .collect();
    assert_eq!(
        reasons,
        [
            "looks for an action that these logs do not have",
            "counts by dst_ip",
            "uses the field bytes",
            "counts over 7d, which is not supported",
            "is no longer supported by Sigma",
        ]
    );
    let world = setup.world.lock().unwrap();
    // A pipeline would run the first one only once a day.
    assert_eq!(world.installed(), [&name(2)]);
}

#[tokio::test]
async fn log_sentry_runs_the_rules_that_count_over_a_day() {
    let scan = "    selection:\n        action: denied\n    timeframe: 24h\n    \
                condition: selection | count(dst_port) by src_ip > 10";
    let setup = setup(&[counting_rule(1, scan, "firewall")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    let minute = 60_000_000;
    let row = |time: i64| json!({ "_timestamp": time, "device": "192.168.1.20" });
    setup.world.lock().unwrap().searches = vec![(
        "counted > 10",
        200,
        json!({ "hits": [row(NOW - 10 * minute), row(NOW - 60 * minute)] }),
    )];

    // The second scan ended an hour ago, so an earlier run stored it.
    assert_eq!(setup.updater.count(NOW).await.unwrap(), 1);
    let quarter = 15 * minute;
    assert_eq!(setup.updater.count(NOW + quarter).await.unwrap(), 0);

    let world = setup.world.lock().unwrap();
    assert_eq!(world.written, [row(NOW - 10 * minute)]);
    let last = world.ranges.last().unwrap();
    assert_eq!(last.1, NOW + quarter - 2 * minute);
    assert_eq!(last.1 - last.0, 1440 * minute);
}
