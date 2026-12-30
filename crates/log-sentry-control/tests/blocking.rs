//! Blocking, against the imitation of a UniFi gateway.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::path::Path;

use log_sentry_control::{Applied, Blocking, BlockingError, BlockingReport, Config};
use log_sentry_unifi::{UniFiConfig, UniFiEnforcer};
use log_sentry_unifi_sim::{Simulator, State};
use sentry_core::http::RetryPolicy;
use serde_json::{Value, json};

const HOUR: i64 = 3_600_000_000;
const NOW: i64 = 1_800_000_000_000_000;

struct Setup {
    simulator: Simulator,
    blocking: Blocking,
    lists: tempfile::TempDir,
    _state: tempfile::TempDir,
}

/// Stores lists like the rules service does.
fn store(dir: &Path, lists: &[(&str, i64, Vec<String>)]) {
    let info: Value = lists
        .iter()
        .map(|(id, time, entries)| {
            let info = json!({
                "entries": entries.len(), "local": 0, "downloaded_at": time, "tried_at": time,
                "allowed": 0, "blocked": 0,
            });
            ((*id).to_owned(), info)
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    let state = json!({ "lists": info, "connections_to": null, "lookups_to": null });
    std::fs::write(dir.join("lists.json"), state.to_string()).unwrap();
    for (id, _, entries) in lists {
        let path = dir.join(format!("list_{id}.json"));
        let items: Vec<_> = entries.iter().map(|entry| (entry, "")).collect();
        let list = json!({ "items": items, "local": 0 });
        std::fs::write(path, list.to_string()).unwrap();
    }
}

fn done(report: BlockingReport) -> Applied {
    let applied = match report {
        BlockingReport::Done(applied) => Some(applied),
        BlockingReport::Paused => None,
    };
    applied.unwrap()
}

fn entries(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|&text| text.to_owned()).collect()
}

async fn setup(state: State) -> Setup {
    let simulator = Simulator::start("k", state).await;
    let enforcer = UniFiEnforcer::new(UniFiConfig {
        url: simulator.url(),
        key: "k".into(),
        fingerprint: None,
        site: None,
        retry: RetryPolicy {
            attempts: 1,
            ..RetryPolicy::default()
        },
    })
    .unwrap();
    let state = tempfile::tempdir().unwrap();
    let lists = tempfile::tempdir().unwrap();
    let firehol = entries(&["203.0.113.0/24", "198.51.100.7"]);
    store(lists.path(), &[("firehol", NOW, firehol)]);
    Setup {
        blocking: Blocking::new(Box::new(enforcer), state.path(), lists.path()),
        simulator,
        lists,
        _state: state,
    }
}

fn config(more: &str) -> Config {
    let zones = "zones: {Internal: {}, IoT: {directions: [outgoing]}}";
    Config::parse(&format!("mode: block\nlists: [firehol]\n{zones}\n{more}")).unwrap()
}

impl Setup {
    async fn run(&self, config: &Config, now: i64) -> Applied {
        done(self.blocking.run(config, now, false).await.unwrap())
    }

    async fn error(&self, config: &Config) -> String {
        let error = self.blocking.run(config, NOW, false).await.unwrap_err();
        match error {
            BlockingError::Firewall(source) => source.to_string(),
            other => other.to_string(),
        }
    }

    fn writes(&self) -> usize {
        let received = self.simulator.received();
        received.iter().filter(|one| one.method != "GET").count()
    }

    /// The names of the rules between two zones, in the order of the gateway.
    fn rules(&self, from: &str, to: &str) -> Vec<String> {
        self.simulator
            .with(|state| state.policies_between(from, to))
    }

    fn list(&self, name: &str) -> Option<Vec<String>> {
        self.simulator.with(|state| state.list(name))
    }
}

const OUT: &str = "log-sentry: block Internal outgoing IPv4";
const IN: &str = "log-sentry: block Internal incoming IPv4";
const BAD: &str = "log-sentry: bad addresses IPv4";

fn home() -> State {
    let mut state = State::home();
    state.add_policy("Mine 1", "ALLOW", "Internal", "External", true);
    state.add_policy("Mine 2", "BLOCK", "Internal", "External", true);
    state.add_policy("Mine 3", "ALLOW", "Internal", "External", true);
    // Looks like one of log-sentry, but is not.
    state.add_policy("log-sentry: my own", "BLOCK", "IoT", "External", true);
    state.add_list("My printers", &["192.168.1.40"]);
    state.add_list("log-sentry: my own", &["192.168.1.41"]);
    state
}

#[tokio::test]
async fn adds_updates_and_removes_only_its_own() {
    let setup = setup(home()).await;
    let before = setup.simulator.with(|state| state.configured());

    // The preview says what the real run then does, and changes nothing.
    let config = config("");
    let preview = done(setup.blocking.run(&config, NOW, true).await.unwrap());
    assert_eq!(setup.writes(), 0);
    let applied = setup.run(&config, NOW).await;
    assert_eq!(preview, applied);
    assert_eq!(applied.warnings, Vec::<String>::new());

    let mine = ["Mine 1", "Mine 2", "Mine 3", "Allow All Traffic"];
    let expected: Vec<&str> = [OUT].into_iter().chain(mine).collect();
    assert_eq!(setup.rules("Internal", "External"), expected);
    assert_eq!(setup.rules("External", "Internal")[0], IN);
    assert_eq!(setup.list(BAD).unwrap(), ["198.51.100.7", "203.0.113.0/24"]);
    let rule = setup
        .simulator
        .with(|state| state.policy_named(OUT).unwrap());
    assert_eq!(rule["action"]["type"], "BLOCK");
    assert_eq!(rule["connectionStateFilter"], json!(["NEW"]));
    assert_eq!(rule["loggingEnabled"], true);

    // Nothing changed, so it only reads. A change of a list waits for a day.
    let writes = setup.writes();
    let list = entries(&["203.0.113.0/24"]);
    store(setup.lists.path(), &[("firehol", NOW + HOUR, list)]);
    assert_eq!(setup.run(&config, NOW + HOUR).await, Applied::default());
    assert_eq!(setup.writes(), writes);
    let applied = setup.run(&config, NOW + 24 * HOUR).await;
    assert_eq!(applied.changes.len(), 1, "{applied:?}");
    assert_eq!(setup.list(BAD).unwrap(), ["203.0.113.0/24"]);

    // A dry run first, which again changes nothing.
    let writes = setup.writes();
    let preview = setup.blocking.remove(true).await.unwrap();
    assert_eq!(setup.writes(), writes);
    let removed = setup.blocking.remove(false).await.unwrap();
    assert_eq!(removed, preview);
    let after = setup.simulator.with(|state| state.configured());
    assert_eq!(after, before);

    // It stays away until the user wants it back.
    let report = setup.blocking.run(&config, NOW + 48 * HOUR, false).await;
    assert_eq!(report.unwrap(), BlockingReport::Paused);
    setup.blocking.resume().await.unwrap();
    store(
        setup.lists.path(),
        &[("firehol", NOW + 48 * HOUR, entries(&["203.0.113.9"]))],
    );
    setup.run(&config, NOW + 48 * HOUR).await;
    assert_eq!(setup.list(BAD).unwrap(), ["203.0.113.9"]);
}

#[tokio::test]
async fn audit_mode_takes_everything_away() {
    let setup = setup(home()).await;
    let before = setup.simulator.with(|state| state.configured());
    let audit = Config::parse("lists: [firehol]\nzones: {Internal: {}}").unwrap();
    setup.run(&audit, NOW).await;
    assert_eq!(setup.writes(), 0);
    setup.run(&config(""), NOW).await;
    setup.run(&audit, NOW).await;
    assert_eq!(setup.simulator.with(|state| state.configured()), before);
}

#[tokio::test]
async fn puts_the_rules_where_the_settings_say() {
    for first in [false, true] {
        let mut state = home();
        state.new_policies_first = first;
        let setup = setup(state).await;
        for (position, at) in [("before", 0), ("10001", 1), ("after", 3), ("10002", 2)] {
            let config = config(&format!("position: {position}"));
            for run in 0..2 {
                let writes = setup.writes();
                setup.run(&config, NOW).await;
                let mut expected = vec!["Mine 1", "Mine 2", "Mine 3", "Allow All Traffic"];
                expected.insert(at, OUT);
                assert_eq!(setup.rules("Internal", "External"), expected, "{position}");
                assert!(
                    run == 0 || setup.writes() == writes,
                    "{position} is not stable"
                );
            }
        }
    }
}

#[tokio::test]
async fn says_if_the_gateway_does_not_let_it_order_its_rules() {
    let mut state = home();
    state.fixes_new_policies = true;
    let setup = setup(state).await;
    for _ in 0..2 {
        let applied = setup.run(&config(""), NOW).await;
        assert!(
            applied
                .warnings
                .iter()
                .any(|text| text.contains("Internal outgoing"))
        );
    }
    assert_eq!(setup.blocking.remove(false).await.unwrap().changes.len(), 4);
}

#[tokio::test]
async fn new_safe_entries_work_at_once() {
    let setup = setup(home()).await;
    setup.run(&config(""), NOW).await;
    let safe = config("safe: [203.0.113.0/25, 192.168.1.9]");
    setup.run(&safe, NOW + HOUR).await;
    let bad = setup.list(BAD).unwrap();
    assert_eq!(bad, ["198.51.100.7", "203.0.113.128/25"]);
    let devices = "log-sentry: safe devices IPv4 for Internal";
    assert!(setup.list(devices).unwrap().contains(&"192.168.1.9".into()));
    let rule = |name| {
        setup
            .simulator
            .with(|state| state.policy_named(name).unwrap())
    };
    let filter = "/trafficFilter/ipAddressFilter/matchOpposite";
    for (rule, home, internet) in [
        (rule(OUT), "source", "destination"),
        (rule(IN), "destination", "source"),
    ] {
        assert_eq!(rule[home].pointer(filter), Some(&json!(true)));
        assert_eq!(rule[internet].pointer(filter), Some(&json!(false)));
    }

    // And without them, the filter for devices goes too.
    setup.run(&config(""), NOW + 2 * HOUR).await;
    assert_eq!(rule(OUT)["source"].pointer(filter), None);
    assert_eq!(setup.list(devices), None);
}

#[tokio::test]
async fn finishes_after_a_failure_at_any_point() {
    let config = config("safe: [192.168.1.9]");
    let good = setup(home()).await;
    good.run(&config, NOW).await;
    let steps = good.writes();
    let wanted = good.simulator.with(|state| state.configured());
    assert!(steps >= 7, "{steps}");
    let start = good.writes();
    good.blocking.remove(false).await.unwrap();
    let removals = good.writes() - start;

    for left in 0..steps {
        let setup = setup(home()).await;
        setup
            .simulator
            .with(|state| state.changes_left = Some(left));
        setup.blocking.run(&config, NOW, false).await.unwrap_err();
        setup.simulator.with(|state| state.changes_left = None);
        setup.run(&config, NOW).await;
        let found = setup.simulator.with(|state| state.configured());
        assert_eq!(found, wanted, "after {left} changes");
    }
    let empty = setup(home())
        .await
        .simulator
        .with(|state| state.configured());
    for left in 0..removals {
        let setup = setup(home()).await;
        setup.run(&config, NOW).await;
        setup
            .simulator
            .with(|state| state.changes_left = Some(left));
        setup.blocking.remove(false).await.unwrap_err();
        setup.simulator.with(|state| state.changes_left = None);
        // The service does not put the rules back in the meantime.
        let report = setup.blocking.run(&config, NOW, false).await.unwrap();
        assert_eq!(report, BlockingReport::Paused);
        setup.blocking.remove(false).await.unwrap();
        let found = setup.simulator.with(|state| state.configured());
        assert_eq!(found, empty, "after {left} removals");
    }
}

#[tokio::test]
async fn respects_a_rule_that_was_turned_off_and_undoes_other_changes() {
    let setup = setup(home()).await;
    setup.run(&config(""), NOW).await;
    setup.simulator.with(|state| {
        state.edit_policy(OUT, "enabled", json!(false));
        state.edit_policy(IN, "action", json!({ "type": "REJECT" }));
        state.edit_policy(IN, "reportFlowEnabled", json!(false));
    });
    let applied = setup.run(&config(""), NOW + HOUR).await;
    assert_eq!(applied.changes, [format!("change the rule \"{IN}\"")]);
    assert!(applied.warnings[0].contains(OUT), "{applied:?}");
    let rule = |name| {
        setup
            .simulator
            .with(|state| state.policy_named(name).unwrap())
    };
    assert_eq!(rule(OUT)["enabled"], false);
    assert_eq!(rule(IN)["action"]["type"], "BLOCK");
    assert_eq!(rule(IN)["reportFlowEnabled"], false);
}

#[tokio::test]
async fn long_lists_fit_or_are_left_out() {
    let setup = setup(home()).await;
    // Every other address, so that nothing can be merged.
    let long = |network: u8, count: u32| -> Vec<String> {
        let address = |at: u32| format!("{network}.7.{}.{}", at * 2 / 256, at * 2 % 256);
        (0..count).map(address).collect()
    };
    store(
        setup.lists.path(),
        &[
            ("cins", NOW, long(45, 9_000)),
            ("firehol", NOW, long(46, 1_001)),
            ("dshield", NOW, long(47, 1_000)),
        ],
    );
    let zones = "zones: {Internal: {}}";
    let text = format!("mode: block\nlists: [cins, firehol, dshield]\n{zones}");
    let config = Config::parse(&text).unwrap();
    let applied = setup.run(&config, NOW).await;
    assert_eq!(applied.warnings.len(), 1, "{:?}", applied.warnings);
    assert!(applied.warnings[0].contains("10000 entries"));
    assert_eq!(setup.list(BAD).unwrap().len(), 10_000);
    // Still only one rule for a direction.
    assert_eq!(setup.rules("Internal", "External").len(), 5);
}

#[tokio::test]
async fn changes_nothing_if_something_is_unclear() {
    let setup = setup(home()).await;
    for (config, expected) in [
        (
            config("safe: [does-not-exist.invalid]"),
            "does-not-exist.invalid",
        ),
        (
            Config::parse("mode: block\nlists: [firehol]\nzones: {Internl: {}}").unwrap(),
            "Internl",
        ),
        (
            Config::parse("mode: block\nlists: [firehol, cins]\nzones: {Internal: {}}").unwrap(),
            "the list cins",
        ),
    ] {
        let error = setup.error(&config).await;
        assert!(error.contains(expected), "{error}");
    }
    // An old list blocks addresses that belong to someone else by now.
    let old = vec!["203.0.113.4".to_owned()];
    store(setup.lists.path(), &[("firehol", NOW - 8 * 24 * HOUR, old)]);
    let error = setup.error(&config("")).await;
    assert!(error.contains("more than 7 days ago"), "{error}");
    assert_eq!(setup.writes(), 0);
}

#[tokio::test]
async fn explains_a_key_that_can_only_read() {
    let mut state = home();
    state.read_only = true;
    let setup = setup(state).await;
    let error = setup.error(&config("")).await;
    assert!(error.contains("can only read"), "{error}");
}
