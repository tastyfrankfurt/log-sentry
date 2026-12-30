//! A test of the rules in a log store that has nothing to do with OpenObserve.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use log_sentry_detection::{
    Activity, Connections, DetectionModule, Direction, Domain, Level, Lookups, Match, ModuleFuture,
    Origin, ReplayLogs, Rule, RuleConverter, RuleHit, RuleSet, RuleStatus, State, StoredMatches,
    TestRecord, TestResult, Traffic, Trigger,
};
use sentry_core::TimeRange;
use sentry_replay::{Options, Outcome, Replay, Step, Timing};
use tokio::net::UdpSocket;

/// Every rule in it looks for its own id as a name.
#[derive(Debug, Default)]
struct Memory {
    records: Mutex<Vec<TestRecord>>,
}

impl DetectionModule for Memory {
    fn name(&self) -> &'static str {
        "Memory"
    }

    fn converter(&self) -> &dyn RuleConverter {
        unimplemented!("a test of the rules does not convert any")
    }

    fn schedules(&self, _: &Rule) -> bool {
        true
    }

    fn install<'a>(&'a self, _: &'a [Rule]) -> ModuleFuture<'a, ()> {
        unimplemented!("a test of the rules does not install any")
    }

    fn search<'a>(&'a self, _: &'a Rule, _: TimeRange, _: usize) -> ModuleFuture<'a, Vec<Match>> {
        unimplemented!()
    }

    fn store<'a>(&'a self, _: &'a [Match]) -> ModuleFuture<'a, ()> {
        unimplemented!("a test of the rules must not store matches")
    }

    fn connections(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Connections> {
        unimplemented!()
    }

    fn lookups(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Lookups> {
        unimplemented!()
    }
}

fn hit(rule: &str) -> RuleHit {
    RuleHit {
        rule_id: rule.into(),
        device: Some("127.0.0.1".into()),
        target: Some(rule.into()),
        last_seen: i64::MAX / 2,
    }
}

impl ReplayLogs for Memory {
    fn status<'a>(&'a self, rules: &'a [Rule]) -> ModuleFuture<'a, Vec<RuleStatus>> {
        Box::pin(async move {
            Ok(rules
                .iter()
                .map(|rule| match rule.id.as_str() {
                    "gone.test" => RuleStatus::Missing,
                    _ => RuleStatus::Running,
                })
                .collect())
        })
    }

    fn trigger(&self, rule: &Rule) -> Result<Trigger, String> {
        Ok(Trigger {
            activity: Activity::Lookup {
                name: rule.id.clone(),
                record: "A".into(),
            },
            count: None,
        })
    }

    fn looked_up_by<'a>(&'a self, _: &'a Domain, _: TimeRange) -> ModuleFuture<'a, Option<String>> {
        Box::pin(async { Ok(Some("127.0.0.1".into())) })
    }

    fn matches_about(&self, _: IpAddr, _: TimeRange, _: usize) -> ModuleFuture<'_, Vec<RuleHit>> {
        Box::pin(async { Ok(vec![hit("stored.test")]) })
    }

    fn try_rule<'a>(
        &'a self,
        rule: &'a Rule,
        _: TimeRange,
        _: usize,
    ) -> ModuleFuture<'a, Vec<RuleHit>> {
        Box::pin(async { Ok(vec![hit(&rule.id)]) })
    }

    fn stored(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Vec<StoredMatches>> {
        Box::pin(async {
            Ok(vec![StoredMatches {
                rule_id: "stored.test".into(),
                rule_title: None,
                device: Some("192.0.2.7".into()),
                matches: 3,
                stored_at: 1,
            }])
        })
    }

    fn traffic(&self, _: TimeRange) -> ModuleFuture<'_, Vec<Traffic>> {
        Box::pin(async {
            Ok(vec![Traffic {
                direction: Direction::Local,
                blocked: false,
                times: 12,
            }])
        })
    }

    fn test_devices(&self, _: TimeRange) -> ModuleFuture<'_, Vec<String>> {
        Box::pin(async { Ok(vec!["192.0.2.7".into()]) })
    }

    fn store_tests<'a>(&'a self, records: &'a [TestRecord]) -> ModuleFuture<'a, ()> {
        self.records.lock().unwrap().extend_from_slice(records);
        Box::pin(async { Ok(()) })
    }
}

#[tokio::test]
async fn the_replay_only_needs_the_module() {
    let rules = ["stored.test", "lost.test", "gone.test"].map(|id| Rule {
        id: id.into(),
        title: id.into(),
        level: Level::High,
        search: String::new(),
        period_minutes: 15,
        look_back_minutes: None,
        origin: Origin::Sigma,
    });
    let state = State {
        installed: RuleSet {
            rules: rules.into(),
            ..RuleSet::default()
        },
        ..State::default()
    };
    let folder = tempfile::tempdir().unwrap();
    let text = serde_json::to_string(&state).unwrap();
    std::fs::write(folder.path().join("rules.json"), text).unwrap();
    let resolver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = resolver.local_addr().unwrap();
    tokio::spawn(async move {
        let mut packet = [0; 512];
        while let Ok((length, from)) = resolver.recv_from(&mut packet).await {
            resolver.send_to(&packet[..length], from).await.unwrap();
        }
    });
    let module = Arc::new(Memory::default());
    let timing = Timing {
        gap: Duration::ZERO,
        poll: Duration::from_millis(10),
        log_wait: Duration::from_millis(50),
        match_wait: Some(Duration::from_millis(50)),
    };
    let store: Arc<dyn ReplayLogs> = Arc::<Memory>::clone(&module);
    let replay = Replay::new(store, server, timing);

    let plan = replay
        .plan(folder.path(), &Options::default())
        .await
        .unwrap();
    assert_eq!(
        plan.tests[2].step,
        Step::Broken("its pipeline is not in Memory".into())
    );
    let report = replay.run(plan).await.unwrap();
    assert_eq!(report.tests[0].outcome, Outcome::Passed);
    assert!(
        matches!(&report.tests[1].outcome, Outcome::Failed(why) if why.contains("stored no match"))
    );
    let results: Vec<_> = module
        .records
        .lock()
        .unwrap()
        .iter()
        .map(|record| record.result)
        .collect();
    let (running, failed) = (TestResult::Running, TestResult::Failed);
    let expected = [
        running,
        running,
        running,
        TestResult::Passed,
        failed,
        failed,
    ];
    assert_eq!(results, expected);

    let past = replay.past(folder.path()).await.unwrap();
    assert_eq!((past.rules[0].matches, past.rules[0].from_tests), (3, 3));
    let text = past.to_string();
    assert!(
        text.contains("12  allowed, inside the home network"),
        "{text}"
    );
    assert!(
        text.contains("PROBLEM: its pipeline is not in Memory"),
        "{text}"
    );
}
