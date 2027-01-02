#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use flate2::{Compression, write::GzEncoder};
use log_sentry_detection::{
    Archive, Progress, Sentinel, Sources, Step, UpdateError, Updater, UpdaterOptions, convert,
};
use log_sentry_openobserve::{Credentials, OpenObserveConfig};
use log_sentry_openobserve::{OpenObserve, SqlConverter};
use sentry_core::http::RetryPolicy;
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
    /// Microsoft's files, by the end of their path.
    sentinel: Vec<(String, String)>,
    /// The functions in OpenObserve, by name.
    functions: BTreeMap<String, String>,
    changes: Vec<String>,
    written: Vec<Value>,
    ranges: Vec<(i64, i64)>,
    /// Searches that contain the first text get the second as an answer.
    searches: Vec<(&'static str, u16, Value)>,
    /// Pipelines with this text in the search are refused.
    refuse: Option<&'static str>,
    /// How long a search takes.
    delay: Duration,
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
        if path == "/commits" || path.starts_with("/files/") {
            assert!(!request.headers.contains_key("authorization"));
            let text = self
                .sentinel
                .iter()
                .find(|(known, _)| {
                    path.ends_with(known.as_str())
                        || request
                            .url
                            .query()
                            .is_some_and(|query| query.contains(known))
                })
                .map(|(_, text)| text.clone());
            return text.map_or(ResponseTemplate::new(404), |text| {
                ResponseTemplate::new(200).set_body_string(text)
            });
        }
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
            return ResponseTemplate::new(status)
                .set_body_json(answer)
                .set_delay(self.delay);
        }
        if path.starts_with("/api/default/functions") {
            return self.answer_about_functions(request, &body);
        }
        if request.method.as_str() == "GET" {
            return ResponseTemplate::new(200).set_body_json(json!({ "list": self.pipelines }));
        }
        let name = |pipeline: &Value| pipeline["name"].as_str().unwrap().to_owned();
        let key = body["pipeline_id"].as_str().unwrap_or_default();
        let mut stored = body.clone();
        if body["nodes"][0]["data"]["node_type"] == "query" {
            stored["source"] = body["nodes"][0]["data"].clone();
        }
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

    fn answer_about_functions(&mut self, request: &Request, body: &Value) -> ResponseTemplate {
        let name = body["name"].as_str().unwrap_or_default().to_owned();
        let text = body["function"].as_str().unwrap_or_default().to_owned();
        match request.method.as_str() {
            "GET" => {
                let list: Vec<Value> = self
                    .functions
                    .iter()
                    .map(|(name, text)| json!({ "name": name, "function": text }))
                    .collect();
                return ResponseTemplate::new(200).set_body_json(json!({ "list": list }));
            }
            "DELETE" => {
                let name = request.url.path().rsplit('/').next().unwrap();
                self.functions.remove(name).unwrap();
            }
            _ if self.refuse.is_some_and(|refused| text.contains(refused)) => {
                return ResponseTemplate::new(400).set_body_json(json!({ "message": "no" }));
            }
            _ => {
                self.functions.insert(name, text);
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
    server: MockServer,
    state: TempDir,
}

impl Setup {
    /// The same updater, with the setting for real-time rules on or off.
    fn with_real_time(&self, real_time: bool) -> Updater {
        updater_with(&self.server.uri(), self.state.path(), false, real_time)
    }
}

async fn setup(files: &[(String, String)]) -> Setup {
    setup_with(files, false).await
}

async fn setup_with(files: &[(String, String)], sentinel: bool) -> Setup {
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
        updater: updater(&server.uri(), state.path(), sentinel),
        server,
        state,
    }
}

fn updater(uri: &str, state: &Path, sentinel: bool) -> Updater {
    updater_with(uri, state, sentinel, false)
}

fn updater_with(uri: &str, state: &Path, sentinel: bool, real_time: bool) -> Updater {
    let config = OpenObserveConfig {
        url: uri.to_owned(),
        org: "default".into(),
        // The mock server does not check the sign-in, so any text will do.
        credentials: Credentials {
            user: uri.to_owned(),
            password: uri.into(),
        },
    };
    let sources = Sources {
        sigma: format!("{uri}/sigma"),
        sentinel: sentinel.then(|| Sentinel {
            commits: format!("{uri}/commits"),
            files: format!("{uri}/files"),
        }),
    };
    let options = UpdaterOptions {
        retry: RetryPolicy {
            attempts: 1,
            backoff_start: Duration::ZERO,
            backoff_max: Duration::ZERO,
        },
        ..UpdaterOptions::default()
    };
    let module = OpenObserve::new(&config, options.retry.clone())
        .unwrap()
        .with_real_time(real_time);
    Updater::new(sources, Arc::new(module), options, state)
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

    assert!(matches!(error, UpdateError::Install(_)), "{error}");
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

    setup.updater.resume().await.unwrap();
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

    assert!(setup.updater.enable(&id(1)).await.unwrap());
    setup.updater.update(NOW, false).await.unwrap();
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(2)]
    );
}

/// Waits until the update tries the rules on past logs.
async fn trying(world: &Mutex<World>) {
    while world.lock().unwrap().ranges.is_empty() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn an_update_keeps_what_the_user_did_in_the_meantime() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        world.archive = archive(&[
            rule(1, "high", "one"),
            rule(2, "high", "two"),
            rule(3, "high", "three"),
        ]);
        world.ranges.clear();
        world.delay = Duration::from_millis(300);
    }

    let (report, disabled) = tokio::join!(setup.updater.update(NOW, false), async {
        trying(&setup.world).await;
        setup.updater.disable(&id(1)).await
    });

    disabled.unwrap();
    let report = report.unwrap();
    assert_eq!(report.held_back.len(), 1);
    assert_eq!(report.held_back[0].1, "you turned it off");
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(2), &name(3)]
    );
    assert!(setup.updater.state().unwrap().disabled.contains(&id(1)));
}

#[tokio::test]
async fn an_update_does_not_undo_a_rollback() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    setup.world.lock().unwrap().archive =
        archive(&[rule(1, "high", "one"), rule(3, "high", "three")]);
    setup.updater.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        world.ranges.clear();
        world.delay = Duration::from_millis(300);
    }

    let (update, rollback) = tokio::join!(setup.updater.update(NOW, false), async {
        trying(&setup.world).await;
        setup.updater.rollback().await
    });

    rollback.unwrap();
    assert!(matches!(update, Err(UpdateError::Paused)));
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(2)]
    );
    assert!(setup.updater.state().unwrap().paused);
}
#[tokio::test]
async fn an_installed_rule_that_matches_too_much_stays() {
    let setup = setup(&[rule(1, "medium", "first"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    let devices: Vec<Value> = (0..6)
        .map(|n| json!({ "device": format!("192.168.1.{n}") }))
        .collect();
    let hits = json!({ "hits": devices });
    {
        let mut world = setup.world.lock().unwrap();
        world.searches = vec![("first", 200, hits.clone()), ("second", 200, hits)];
        world.changes.clear();
    }

    let report = setup.updater.update(NOW, false).await.unwrap();
    assert_eq!((report.unchanged, report.held_back.len()), (2, 0));
    assert_eq!(report.noisy[0].0.id, id(1));
    assert_eq!(report.noisy[0].1, "it matched 6 devices in the past logs");

    // A new version that matches too much does not replace it.
    setup.world.lock().unwrap().archive =
        archive(&[rule(1, "medium", "second"), rule(2, "high", "two")]);
    let report = setup.updater.update(NOW, false).await.unwrap();
    assert_eq!((report.unchanged, report.noisy.len()), (2, 1));

    // One that OpenObserve rejects cannot stay.
    setup.world.lock().unwrap().searches = vec![("second", 400, json!({ "message": "no" }))];
    let report = setup.updater.update(NOW, false).await.unwrap();
    assert_eq!((report.removed.len(), report.held_back.len()), (1, 1));
    assert!(
        setup
            .world
            .lock()
            .unwrap()
            .changes
            .iter()
            .all(|c| c.starts_with("delete"))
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

    let conversion = convert(
        &Archive::read(&archive(&files)).unwrap(),
        &SqlConverter::new().unwrap(),
    );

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
    let conversion = convert(
        &Archive::read(&archive(&[(path, text)])).unwrap(),
        &SqlConverter::new().unwrap(),
    );
    let sql = &conversion.rules[0].search;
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
    let row =
        |time: i64| json!({ "_timestamp": time, "last_seen": time, "device": "192.168.1.20" });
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
    let mut expected = row(NOW - 10 * minute);
    expected["_timestamp"] = (NOW - 2 * minute).into();
    assert_eq!(world.written, [expected]);
    let last = world.ranges.last().unwrap();
    assert_eq!(last.1, NOW + quarter - 2 * minute);
    assert_eq!(last.1 - last.0, 1440 * minute);
}

const COUNT: &str = r#"
  let threshold = 50; // A comment
  _Im_NetworkSession(eventresult='Failure')
  | where ipv4_is_private(SrcIpAddr) == False and SrcIpAddr !in ("127.0.0.1", "::1")
  | summarize Ports=dcount(DstPortNumber), make_set(DstPortNumber, 100) by SrcIpAddr, bin(TimeGenerated, 5m)
  | where Ports > threshold"#;

/// A made-up rule in the form that Microsoft uses.
fn sentinel_rule(number: u8, period: &str, query: &str) -> (String, String) {
    let text = format!(
        "id: {}\nname: Rule {number} (ASIM Network Session schema)\nseverity: Medium\n\
         description: \"'It is a rule'\"\nqueryFrequency: 1h\nqueryPeriod: {period}\n\
         triggerOperator: gt\ntriggerThreshold: 0\nkind: Scheduled\nquery: |{query}\n",
        id(number)
    );
    (format!("/Rule%20{number}.yaml"), text)
}

/// GitHub's answer about the newest commit.
fn commit(sha: &str, date: &str) -> String {
    json!([{ "sha": sha, "commit": { "committer": { "date": date } } }]).to_string()
}

fn sentinel_files(rules: Vec<(String, String)>) -> Vec<(String, String)> {
    let names: Vec<String> = rules
        .iter()
        .map(|(path, _)| format!("Analytic Rules{}", path.replace("%20", " ")))
        .collect();
    let mut files = rules;
    files.push(("/commits".into(), commit(COMMIT, "2026-01-01T00:00:00Z")));
    files.push((
        "/DNS%20Essentials/Data/Solution_DNS.json".into(),
        json!({ "Analytic Rules": [] }).to_string(),
    ));
    files.push((
        "/Data/Solution_NetworkSessionEssentials.json".into(),
        json!({ "Analytic Rules": names }).to_string(),
    ));
    files
}

#[tokio::test]
async fn microsofts_rules_are_downloaded_and_installed() {
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    let files = sentinel_files(vec![
        sentinel_rule(10, "1h", COUNT),
        sentinel_rule(11, "14d", COUNT),
        sentinel_rule(12, "1h", "\n  _Im_NetworkSession | where SrcBytes > 5"),
        sentinel_rule(13, "1h", "\n  let a = OtherTable;\n  a"),
        sentinel_rule(14, "1h", "\n  _Im_NetworkSession | where Nothing == 1"),
        sentinel_rule(
            15,
            "1h",
            "\n  _Im_NetworkSession | summarize count() by DstIpAddr",
        ),
        sentinel_rule(
            16,
            "1h",
            "\n  _Im_NetworkSession | where geo(SrcIpAddr) == 'x'",
        ),
    ]);
    setup.world.lock().unwrap().sentinel = files;

    let report = setup.updater.update(NOW, false).await.unwrap();

    assert_eq!(report.sentinel_commit.as_deref(), Some(COMMIT));
    let added: Vec<_> = report.added.iter().map(|r| r.title.as_str()).collect();
    assert_eq!(added, ["Rule 1", "Rule 10"]);
    let reasons: Vec<&str> = report.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "needs 14d of logs",
            "searches for a value that UniFi does not log",
            "builds a from other data",
            "uses the column Nothing",
            "does not say which device it is about",
            "uses the function geo",
        ]
    );
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.installed(), [&name(1), &name(10)]);
        world.sentinel.clear();
    }

    // Without the download, the installed rule stays.
    let report = setup.updater.update(NOW, false).await.unwrap();
    assert_eq!((report.unchanged, report.removed.len()), (2, 0));
    assert_eq!(report.sentinel_commit.as_deref(), Some(COMMIT));
}

#[derive(Debug, Default)]
struct Steps(Mutex<Vec<Step>>);

impl Progress for Steps {
    fn show(&self, step: Step) {
        self.0.lock().unwrap().push(step);
    }
}

#[tokio::test]
async fn an_update_says_what_it_is_doing() {
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    setup.world.lock().unwrap().sentinel = sentinel_files(vec![sentinel_rule(10, "1h", COUNT)]);
    let size = setup.world.lock().unwrap().archive.len();
    let steps = Arc::new(Steps::default());
    let updater = setup
        .updater
        .clone()
        .with_progress(Arc::<Steps>::clone(&steps));
    let trying = [0, 1].map(|done| Step::Trying { done, total: 2 });

    updater.update(NOW, true).await.unwrap();
    let mut seen = std::mem::take(&mut *steps.0.lock().unwrap());
    // How many parts the download has depends on the network.
    let parts = seen.partition_point(|step| matches!(step, Step::DownloadingSigma { .. }));
    let rest = seen.split_off(parts);
    assert_eq!(seen.first(), Some(&Step::DownloadingSigma { bytes: 0 }));
    assert_eq!(seen.last(), Some(&Step::DownloadingSigma { bytes: size }));
    let files = [0, 1].map(|files| Step::DownloadingSentinel { files });
    assert_eq!(rest, [files, trying].concat(), "a dry run installs nothing");

    updater.update(NOW, false).await.unwrap();
    assert!(
        steps
            .0
            .lock()
            .unwrap()
            .ends_with(&[trying[1], Step::Installing])
    );
}

#[tokio::test]
async fn microsofts_rules_run_as_often_as_their_counting_needs() {
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    let count = |arguments: &str, by: &str| {
        format!(
            "\n  _Im_NetworkSession({arguments}) | summarize N=count() by SrcIpAddr{by} | where N > 5"
        )
    };
    let day_before = "starttime=ago(2d), endtime=ago(1d)";
    setup.world.lock().unwrap().sentinel = sentinel_files(vec![
        sentinel_rule(10, "2d", &count(day_before, ", bin(TimeGenerated, 1h)")),
        sentinel_rule(11, "1d", &count("", "")),
        sentinel_rule(12, "1d", &count("", ", bin(TimeGenerated, 6h)")),
        sentinel_rule(13, "2d", &count("", "")),
        sentinel_rule(
            14,
            "1h",
            "\n  _Im_NetworkSession | where TimeGenerated > ago(5m)",
        ),
    ]);

    let report = setup.updater.update(NOW, false).await.unwrap();

    let reasons: Vec<&str> = report.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "needs 2d of logs at once",
            "compares with the time of the run"
        ]
    );
    {
        let world = setup.world.lock().unwrap();
        let minutes: Vec<_> = world
            .pipelines
            .iter()
            .map(|pipeline| {
                let trigger = &pipeline["source"]["trigger_condition"];
                assert_eq!(trigger["period"], trigger["frequency"]);
                (pipeline["name"].as_str().unwrap(), &trigger["period"])
            })
            .collect();
        let expected = [(1, 15), (10, 60), (11, 1440), (12, 1440)];
        for (number, period) in expected {
            assert!(minutes.contains(&(&name(number), &json!(period))));
        }
    }
    // None of them is left for this service to run.
    let searches = setup.world.lock().unwrap().ranges.len();
    setup.updater.count(NOW).await.unwrap();
    assert_eq!(setup.world.lock().unwrap().ranges.len(), searches);
}

/// Rules for DNS that are made up, in the forms that Microsoft uses.
#[tokio::test]
async fn microsofts_rules_for_dns_are_used_too() {
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    let failed = "_Im_Dns(starttime=ago(1h), responsecodename='NXDOMAIN')";
    let count = "summarize N=count() by SrcIpAddr";
    let join = |kind: &str, table: &str| {
        format!(
            "\n  {failed} | {count}, bin(TimeGenerated, 10min) | where N > 5\n  \
             | join {kind}({table} | summarize Names=makeset(DnsQuery) by SrcIpAddr) on SrcIpAddr\n  \
             | project-away SrcIpAddr1"
        )
    };
    let lookups = |stages: &str| format!("\n  _Im_Dns | {stages}");
    let mut files = sentinel_files(vec![sentinel_rule(10, "1h", COUNT)]);
    let mut names = Vec::new();
    let queries = [
        join("kind=inner ", failed),
        lookups(
            "where DnsQuery has_any ('tunnel-a.example', 'b_c') | summarize count() by SrcIpAddr, DnsQuery",
        ),
        lookups(
            "summarize Who=make_set(SrcIpAddr, 9) by DnsQuery, Limit = 2 | mv-expand Who \
             | extend Part = split(DnsQuery, '.')[1], At = indexof(DnsQuery, '.') \
             | extend Rest = iff(At != -1, substring(DnsQuery, At + 1), DnsQuery)",
        ),
        join("", failed),
        join("kind=leftouter ", failed),
        "\n  _Im_NetworkSession | join kind=inner (_Im_NetworkSession(endtime=ago(5m))) on SrcIpAddr".into(),
        lookups("where DnsQuery !has 'x'"),
        lookups("where ipv4_is_match(SrcIpAddr, '10.0.0.0/8')"),
        join("kind=inner ", "OtherTable"),
        "\n  _Im_Dns(responsecodename='SERVFAIL')".into(),
        lookups("where DnsQuery has_any ('a|b')"),
        lookups("where DnsResponseName == 'x'"),
        lookups("project-away Nothing"),
        lookups("summarize count() by Limit = 2"),
        lookups("extend Part = make(DnsQuery)[1]"),
    ];
    for (number, query) in (20..).zip(&queries) {
        let (path, mut text) = sentinel_rule(number, "1h", query);
        if number == 22 {
            text.push_str(
                "entityMappings:\n  - entityType: IP\n    fieldMappings:\n      \
                 - identifier: Address\n        columnName: Who\n",
            );
        }
        names.push(format!("Analytic Rules{}", path.replace("%20", " ")));
        files.push((format!("/DNS%20Essentials/Analytic%20Rules{path}"), text));
    }
    for (path, text) in &mut files {
        if path.ends_with("Solution_DNS.json") {
            *text = json!({ "Analytic Rules": names }).to_string();
        }
    }
    // The rules for DNS changed last.
    let newer = "c".repeat(40);
    files.insert(
        0,
        (
            "DNS+Essentials".into(),
            commit(&newer, "2026-01-03T00:00:00Z"),
        ),
    );
    setup.world.lock().unwrap().sentinel = files;

    let report = setup.updater.update(NOW, false).await.unwrap();

    assert_eq!(report.sentinel_commit, Some(newer));
    let reasons: Vec<&str> = report.skipped.iter().map(|s| s.reason.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "uses a join of the kind innerunique",
            "uses a join of the kind leftouter",
            "compares two different times",
            "uses the operator !has",
            "uses an address range that is not supported",
            "reads OtherTable",
            "looks for a result that these logs do not have",
            "looks for words that are not supported",
            "searches for a value that Pi-hole does not log",
            "uses the column Nothing",
            "groups by nothing that changes",
            "uses a place in a list that is not supported",
        ]
    );
    let world = setup.world.lock().unwrap();
    assert_eq!(
        world.installed(),
        [&name(1), &name(10), &name(20), &name(21), &name(22)]
    );
    let sql = |number: u8| {
        let pipeline = world.pipelines.iter().find(|p| p["name"] == name(number));
        let source = &pipeline.unwrap()["source"];
        assert_eq!(source["trigger_condition"]["period"], 60);
        source["query_condition"]["sql"].as_str().unwrap()
    };
    assert!(sql(20).contains(r#"ON one."SrcIpAddr" = other."SrcIpAddr""#));
    assert!(sql(20).contains("% 600000000"));
    assert!(sql(21).contains("tunnel-a[.]example|b_c"));
    // A number in GROUP BY would be the place of a column.
    assert!(sql(22).contains(r#"GROUP BY "DnsQuery")"#));
    assert!(sql(22).contains(r#""Who" AS "SrcIpAddr""#));
}

const BEACON: &str = "
  _Im_NetworkSession
  | sort by SrcIpAddr asc, TimeGenerated asc
  | extend Next = next(TimeGenerated, 1)
  | summarize N=count() by SrcIpAddr, DstIpAddr, DstPortNumber, Gap=datetime_diff('second', Next, TimeGenerated), bin(TimeGenerated, 1h)
  | where N > 15";

#[tokio::test]
async fn a_rule_for_regular_connections_also_counts_per_day() {
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    setup.world.lock().unwrap().sentinel = sentinel_files(vec![sentinel_rule(10, "2d", BEACON)]);

    setup.updater.update(NOW, false).await.unwrap();

    let daily_id = format!("{}-daily", id(10));
    {
        let world = setup.world.lock().unwrap();
        let find = |name: &str| {
            let pipeline = world.pipelines.iter().find(|p| p["name"] == name);
            let source = &pipeline.unwrap()["source"];
            let sql = source["query_condition"]["sql"].as_str().unwrap();
            (source["trigger_condition"]["period"].as_i64(), sql)
        };
        let (period, sql) = find(&name(10));
        assert_eq!(period, Some(60));
        assert!(sql.contains("% 3600000000") && !sql.contains("PARTITION BY"));
        let (period, sql) = find(&format!("{}-daily", name(10)));
        assert_eq!(period, Some(1440));
        assert!(sql.contains("% 86400000000") && !sql.contains("% 3600000000"));
        assert!(sql.contains(r#"PARTITION BY "SrcIpAddr", "DstIpAddr", "DstPortNumber""#));
        assert!(sql.contains("Changed by log-sentry"));
        // The review needs the whole day, and not only its start.
        assert!(sql.contains("max(seen) + 86400000000 AS last_seen, min(seen) AS first_seen"));
    }
    // Each version can be turned off alone.
    setup.updater.disable(&daily_id).await.unwrap();
    let world = setup.world.lock().unwrap();
    assert_eq!(world.installed(), [&name(1), &name(10)]);
}

#[tokio::test]
async fn a_daily_check_only_changes_microsofts_rules() {
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    setup.world.lock().unwrap().sentinel = sentinel_files(vec![sentinel_rule(10, "1h", COUNT)]);
    setup.updater.update(NOW, false).await.unwrap();

    // Nothing is new, so only the commit is looked up.
    setup
        .world
        .lock()
        .unwrap()
        .sentinel
        .retain(|(path, _)| path == "/commits");
    let later = NOW + 24 * 60 * 60_000_000;
    assert!(
        setup
            .updater
            .update_sentinel(later)
            .await
            .unwrap()
            .is_none()
    );
    let state = setup.updater.state().unwrap();
    assert_eq!(state.sentinel_checked_at, Some(later));
    assert_eq!(state.updated_at, Some(NOW));

    // A new commit replaces the rule. Sigma's archive is not downloaded.
    let mut files = sentinel_files(vec![sentinel_rule(11, "1h", COUNT)]);
    for (path, text) in &mut files {
        if path == "/commits" {
            *text = commit(&"b".repeat(40), "2026-01-02T00:00:00Z");
        }
    }
    {
        let mut world = setup.world.lock().unwrap();
        world.sentinel = files;
        world.archive.clear();
    }
    let report = setup.updater.update_sentinel(later).await.unwrap().unwrap();
    assert_eq!((report.added.len(), report.removed.len()), (1, 1));
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(11)]
    );

    // A failed check changes nothing.
    setup.world.lock().unwrap().sentinel.clear();
    assert!(setup.updater.update_sentinel(later + 1).await.is_err());
    let state = setup.updater.state().unwrap();
    assert_eq!(state.sentinel_checked_at, Some(later));
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(11)]
    );

    setup.updater.rollback().await.unwrap();
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(10)]
    );
    let paused = setup.updater.update_sentinel(later).await;
    assert!(matches!(paused, Err(UpdateError::Paused)));
}

/// Who made up names in the last day, but not in the nine days before.
const COMPARES: &str = "
  let limit = 3;
  let failed = (from: datetime, to: datetime) {
    _Im_Dns(responsecodename='NXDOMAIN', starttime=from, endtime=to)
    | where DnsQuery !contains '/' and DnsQuery contains 'Example'
  };
  failed(from=ago(1d), to=now())
  | summarize Names=dcount(DnsQuery) by SrcIpAddr
  | where Names > limit
  | join kind=leftanti (failed(ago(10d), ago(1d))
    | summarize Names=dcount(DnsQuery) by SrcIpAddr, bin(TimeGenerated, 1d)
    | where Names > limit) on SrcIpAddr";

#[tokio::test]
async fn a_rule_that_looks_back_runs_once_a_day() {
    const MINUTE: i64 = 60_000_000;
    const DAY: i64 = 24 * 60 * MINUTE;
    let setup = setup_with(&[rule(1, "high", "one")], true).await;
    let (path, text) = sentinel_rule(10, "10d", COMPARES);
    let anomaly = sentinel_rule(11, "14d", "\n  _Im_Dns | make-series count()");
    let files = vec![
        (path, text.replace("Frequency: 1h", "Frequency: 1d")),
        anomaly,
    ];
    setup.world.lock().unwrap().sentinel = sentinel_files(files);
    let devices: Vec<Value> = (0..6)
        .map(|n| json!({ "device": format!("192.168.1.{n}"), "last_seen": NOW - DAY / 2 }))
        .collect();
    setup.world.lock().unwrap().searches = vec![("ANTI JOIN", 200, json!({ "hits": devices }))];

    // Without older logs, everything looks new to it.
    let report = setup.updater.update(NOW, false).await.unwrap();
    assert_eq!(report.held_back, []);
    let short: Vec<_> = report.short_of_logs.iter().map(|(_, it)| it).collect();
    assert_eq!(
        short,
        ["waits for lookups from 3 earlier days, there are 0"]
    );
    assert_eq!(report.skipped[0].reason, "needs 14d of logs");
    let state = setup.updater.state().unwrap();
    let installed = state.installed.rules.iter().find(|rule| rule.id == id(10));
    let installed = installed.unwrap();
    assert_eq!(installed.period_minutes, 24 * 60);
    assert_eq!(installed.look_back_minutes, Some(10 * 24 * 60));
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.installed(), [&name(1)], "it is not a pipeline");
        assert!(world.ranges.contains(&(NOW - 10 * DAY, NOW)));
        world.ranges.clear();
    }
    assert_eq!(setup.updater.count(NOW).await.unwrap(), 0);
    // It asks again after an hour, and not each time.
    let asked = setup.world.lock().unwrap().ranges.len();
    assert_eq!(asked, 9);
    setup.updater.count(NOW + 15 * MINUTE).await.unwrap();
    assert_eq!(setup.world.lock().unwrap().ranges.len(), asked);

    let lookup = json!({ "client": "192.168.1.9", "domain": "a.example", "times": 1,
        "first_seen": NOW, "last_seen": NOW });
    {
        let mut world = setup.world.lock().unwrap();
        let hits = json!({ "hits": [lookup] });
        world.searches.push(("AS times", 200, hits));
        world.ranges.clear();
    }
    let now = NOW + 60 * MINUTE;
    assert_eq!(setup.updater.count(now).await.unwrap(), 6);
    {
        let world = setup.world.lock().unwrap();
        let end = world.written[0]["_timestamp"].as_i64().unwrap();
        assert!(world.ranges.contains(&(end - 10 * DAY, end)));
    }
    assert_eq!(setup.updater.count(now + DAY / 2).await.unwrap(), 0);
    assert_eq!(setup.updater.count(now + DAY).await.unwrap(), 6);

    // Now it can be judged like any other rule.
    let report = setup.updater.update(NOW, true).await.unwrap();
    assert!(report.short_of_logs.is_empty());
    assert_eq!(report.noisy.len(), 1);
}

const REAL_TIME: &str = "log_sentry_realtime";

#[tokio::test]
async fn serious_rules_move_to_the_real_time_pipeline_and_back() {
    let setup = setup(&[
        rule(1, "high", "one"),
        rule(2, "medium", "two"),
        rule(3, "critical", "three"),
    ])
    .await;
    setup.updater.update(NOW, false).await.unwrap();
    setup.world.lock().unwrap().changes.clear();

    let live = setup.with_real_time(true);
    live.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.installed(), [REAL_TIME, &name(2)]);
        // A rule is never without a pipeline.
        assert_eq!(world.changes[0], format!("add {REAL_TIME}"));
        let text = &world.functions[REAL_TIME];
        assert!(text.contains(&id(1)) && text.contains(&id(3)) && !text.contains(&id(2)));
        world.changes.clear();
    }

    // The same again changes nothing, and turning a rule off only changes the function.
    live.update(NOW, false).await.unwrap();
    live.disable(&id(1)).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.changes, [] as [&str; 0]);
        assert!(!world.functions[REAL_TIME].contains(&id(1)));
        // Someone removed the way back, which would lose the logs.
        let pipeline = world.pipelines.iter_mut().find(|p| p["name"] == REAL_TIME);
        pipeline.unwrap()["edges"].as_array_mut().unwrap().pop();
    }
    live.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.changes, [format!("change {REAL_TIME}")]);
        world.changes.clear();
    }

    setup.updater.update(NOW, false).await.unwrap();
    let world = setup.world.lock().unwrap();
    assert_eq!(world.installed(), [&name(2), &name(3)]);
    assert_eq!(world.changes[0], format!("add {}", name(3)));
    assert!(world.functions.is_empty());
}

#[tokio::test]
async fn rules_stay_on_their_schedule_if_real_time_is_not_possible() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    let live = setup.with_real_time(true);
    let foreign = json!({ "pipeline_id": "x", "name": "mine", "version": 1, "enabled": true,
        "source": { "source_type": "realtime", "stream_name": "pihole", "stream_type": "logs" } });
    setup.world.lock().unwrap().pipelines.push(foreign.clone());

    live.update(NOW, false).await.unwrap();
    {
        let mut world = setup.world.lock().unwrap();
        assert_eq!(world.installed(), [&name(1), &name(2), "mine"]);
        assert_eq!(world.pipelines[0], foreign);
        assert!(world.functions.is_empty());
        world.pipelines.remove(0);
        // OpenObserve does not accept the function.
        world.refuse = Some("ResultArray");
    }
    live.update(NOW, false).await.unwrap();
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [&name(1), &name(2)]
    );
}

#[tokio::test]
async fn what_the_user_turned_off_stays_off_in_real_time() {
    let setup = setup(&[rule(1, "high", "one"), rule(2, "high", "two")]).await;
    setup.updater.update(NOW, false).await.unwrap();
    let turn_off = |wanted: &str| {
        let mut world = setup.world.lock().unwrap();
        let found = world.pipelines.iter_mut().find(|p| p["name"] == wanted);
        found.unwrap()["enabled"] = false.into();
    };
    let is_on = |wanted: &str| {
        let world = setup.world.lock().unwrap();
        let found = world.pipelines.iter().find(|p| p["name"] == wanted);
        found.unwrap()["enabled"] == true
    };
    turn_off(&name(1));

    let live = setup.with_real_time(true);
    live.update(NOW, false).await.unwrap();
    assert!(!is_on(&name(1)) && is_on(REAL_TIME));
    assert!(!setup.world.lock().unwrap().functions[REAL_TIME].contains(&id(1)));

    turn_off(REAL_TIME);
    live.update(NOW, false).await.unwrap();
    assert!(!is_on(REAL_TIME));
    assert_eq!(
        setup.world.lock().unwrap().installed(),
        [REAL_TIME, &name(1)]
    );
}
