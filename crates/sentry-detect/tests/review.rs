//! The review with a log store that has nothing to do with OpenObserve.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
};

use log_sentry_detection::{
    Allowed, Blocked, Contact, ModuleFuture, NearLookup, ReviewLogs, RuleMatch, RuleMatches,
    RuleTest, Target,
};
use log_sentry_openobserve::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions,
};
use sentry_core::{Case, TimeRange};
use sentry_detect::{Detector, SigmaMatch};

const MINUTE: i64 = 60_000_000;
const TIME: i64 = 1000 * MINUTE;
const RANGE: TimeRange = TimeRange {
    start: TIME - 60 * MINUTE,
    end: TIME + 60 * MINUTE,
};
const HOME: &str = "192.168.1.20";
const ATTACKER: &str = "203.0.113.9";

/// Holds one match, and knows a little about every address.
#[derive(Debug)]
struct Memory {
    device: Option<&'static str>,
    target: &'static str,
    /// The addresses whose activity was asked for.
    sources: Arc<Mutex<Vec<IpAddr>>>,
}

impl ReviewLogs for Memory {
    fn matches(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, RuleMatches> {
        let row = RuleMatch {
            rule_id: "r1".into(),
            device: self.device.map(Into::into),
            target: Some(self.target.into()),
            detail: None,
            title: "A scan".into(),
            level: "high".into(),
            author: "An author".into(),
            about: None,
            url: "https://example.com/rule".into(),
            source_stream: "memory".into(),
            matches: 60,
            last_seen: TIME,
        };
        Box::pin(async move {
            Ok(RuleMatches {
                rows: vec![row],
                truncated: false,
            })
        })
    }

    fn rule_tests(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Vec<RuleTest>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn contacts<'a>(
        &'a self,
        _: &'a Target,
        _: TimeRange,
        _: usize,
    ) -> ModuleFuture<'a, Vec<Contact>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn allowed(&self, source: IpAddr, _: TimeRange, _: usize) -> ModuleFuture<'_, Vec<Allowed>> {
        self.sources.lock().unwrap().push(source);
        Box::pin(async {
            Ok(vec![Allowed {
                dst_ip: Some(HOME.into()),
                dst_port: Some(8443),
                times: 1,
                first_seen: TIME,
            }])
        })
    }

    fn blocked(&self, source: IpAddr, _: TimeRange, _: usize) -> ModuleFuture<'_, Vec<Blocked>> {
        self.sources.lock().unwrap().push(source);
        let row = Blocked {
            dst_ip: Some(HOME.into()),
            dst_port: Some("3389".into()),
            protocol: Some("TCP".into()),
        };
        Box::pin(async move { Ok(vec![row; 30]) })
    }

    fn intrusion_alerts(
        &self,
        address: IpAddr,
        _: TimeRange,
        _: usize,
    ) -> ModuleFuture<'_, Vec<String>> {
        self.sources.lock().unwrap().push(address);
        Box::pin(async { Ok(vec!["an alert\nblocked src=forged".into()]) })
    }

    fn lookups_near(
        &self,
        _: IpAddr,
        _: i64,
        _: i64,
        _: usize,
    ) -> ModuleFuture<'_, Vec<NearLookup>> {
        Box::pin(async {
            Ok(vec![NearLookup {
                domain: "a.example".into(),
                qtype: "A".into(),
                queries: 1,
                first_seen: "T".into(),
            }])
        })
    }
}

/// The other detectors still need this. Nothing listens there.
fn unused() -> OpenObserveClient {
    let config = OpenObserveConfig {
        url: "http://127.0.0.1:9".into(),
        org: "default".into(),
        credentials: Credentials {
            user: "user".into(),
            password: "password".into(),
        },
    };
    OpenObserveClient::new(&config, OpenObserveOptions::default()).unwrap()
}

/// The finished case, and the addresses whose activity was asked for.
async fn review(device: Option<&'static str>, target: &'static str) -> (Case, Vec<IpAddr>) {
    let sources = Arc::default();
    let review = SigmaMatch::new(Memory {
        device,
        target,
        sources: Arc::clone(&sources),
    });
    let client = unused();
    let mut case = review.detect(&client, RANGE).await.unwrap().remove(0);
    review.enrich(&client, &mut case).await.unwrap();
    let sources = sources.lock().unwrap().clone();
    (case, sources)
}

#[tokio::test]
async fn an_attack_from_the_internet_comes_with_what_the_attacker_did() {
    let (case, _) = review(None, ATTACKER).await;
    // The home device is not known, so nothing may be done to one.
    assert_eq!(case.device, None);
    assert_eq!(
        case.lines[2..],
        [
            "an alert\\nblocked src=forged",
            "blocked src=203.0.113.9 dst=192.168.1.20 port=3389 proto=TCP times=30",
            "firewall src=203.0.113.9 dst=192.168.1.20 port=8443 times=1 \
             first=0 min before the match",
        ]
    );
}

#[tokio::test]
async fn only_an_internet_address_can_be_the_attacker() {
    for target in ["a.example", "192.168.1.30", "a'b"] {
        let (case, sources) = review(None, target).await;
        assert_eq!((case.lines.len(), sources), (2, vec![]), "{target}");
    }
    // With a known device, the lines are about that device.
    let (case, sources) = review(Some(HOME), ATTACKER).await;
    assert_eq!(sources, [HOME.parse::<IpAddr>().unwrap(); 3]);
    let last = case.lines.last().unwrap();
    assert!(last.contains("domain=a.example"), "{last}");
}
