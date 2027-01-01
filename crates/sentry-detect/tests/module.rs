//! The review and the checks with a log store that has nothing to do with OpenObserve.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used)]

use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use log_sentry_detection::{
    Allowed, Blocked, CheckLogs, ConnectionCount, Contact, DirectLookup, DnsSender, FailedLookups,
    FailedName, Found, IntrusionAlert, LookupCount, LookupName, Mac, ModuleFuture, NearLookup,
    ReviewLogs, RuleMatch, RuleTest, Target,
};
use sentry_core::{Case, TimeRange};
use sentry_detect::{
    Detector, IpsAlert, MAX_CASE_LINES, ManyFailedLookups, PiholeBypass, SigmaMatch,
};

const MINUTE: i64 = 60_000_000;
const DAY: i64 = 1440 * MINUTE;
const TIME: i64 = 1000 * DAY;
const RANGE: TimeRange = TimeRange {
    start: TIME - 60 * MINUTE,
    end: TIME + 60 * MINUTE,
};
const HOME: &str = "192.168.1.20";
const OTHER: &str = "192.168.1.30";
const MAC: &str = "02:00:5E:00:53:01";
const ATTACKER: &str = "203.0.113.9";

/// Holds one match, and knows a little about every address.
#[derive(Debug)]
struct Memory {
    device: Option<&'static str>,
    target: &'static str,
    /// How long the activity took.
    minutes: i64,
    /// The addresses whose activity was asked for.
    sources: Arc<Mutex<Vec<IpAddr>>>,
}

impl ReviewLogs for Memory {
    fn matches(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Found<RuleMatch>> {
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
            first_seen: Some(TIME - self.minutes * MINUTE),
            last_seen: TIME,
        };
        Box::pin(async move {
            Ok(Found {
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

    fn lookup_history(
        &self,
        _: IpAddr,
        range: TimeRange,
        part: Duration,
    ) -> ModuleFuture<'_, Vec<LookupCount>> {
        // The day of the match and nine before it, up to the match itself.
        assert_eq!((range.start, range.end), (TIME + 1 - 10 * DAY, TIME + 1));
        assert_eq!(part, Duration::from_secs(86_400));
        let count = |part, missing| LookupCount {
            part,
            lookups: 900,
            names: 400,
            missing,
        };
        Box::pin(async move { Ok(vec![count(0, 150), count(3, 2)]) })
    }

    fn lookup_names(
        &self,
        _: IpAddr,
        range: TimeRange,
        _: usize,
    ) -> ModuleFuture<'_, Vec<LookupName>> {
        assert!(range.start < TIME - self.minutes * MINUTE && range.end > TIME);
        let name = |domain: String, missing| LookupName {
            domain,
            times: 2,
            missing,
        };
        let mut rows = vec![name("odd\ndns client=forged.example".into(), true)];
        rows.extend((0..3).map(|n| name(format!("x{n}.evil.example"), true)));
        rows.extend((0..30).map(|n| name(format!("www.site{n:02}.example"), false)));
        Box::pin(async move { Ok(rows) })
    }

    fn connection_history(
        &self,
        source: IpAddr,
        target: Option<IpAddr>,
        _: TimeRange,
        _: Duration,
    ) -> ModuleFuture<'_, Vec<ConnectionCount>> {
        // The source is not a target of its own.
        assert_ne!(Some(source), target);
        let to_target = target.map_or(0, |_| 24);
        Box::pin(async move {
            Ok(vec![ConnectionCount {
                part: 0,
                allowed: 30,
                blocked: 4,
                to_target,
                target_hours: to_target,
            }])
        })
    }
}

impl CheckLogs for Memory {
    fn alerts(&self, _: TimeRange, _: usize) -> ModuleFuture<'_, Found<IntrusionAlert>> {
        let alert = |message: &str, ambiguous| IntrusionAlert {
            time: TIME,
            message: message.into(),
            signature: Some("7".into()),
            addresses: vec![ATTACKER.parse().unwrap()],
            mac: Mac::parse(MAC),
            ambiguous,
        };
        let home = IntrusionAlert {
            addresses: vec![ATTACKER.parse().unwrap(), HOME.parse().unwrap()],
            ..alert("names both", false)
        };
        let rows = vec![
            home,
            alert("has a MAC", false),
            alert("is a repeat", false),
            alert("is unclear", true),
        ];
        Box::pin(async move {
            Ok(Found {
                rows,
                truncated: false,
            })
        })
    }

    fn address_of<'a>(&'a self, mac: &'a Mac, _: TimeRange) -> ModuleFuture<'a, Option<IpAddr>> {
        assert_eq!(mac.to_string(), MAC.to_lowercase());
        Box::pin(async { Ok(OTHER.parse().ok()) })
    }

    fn dns_senders<'a>(
        &'a self,
        allowed: &'a [IpAddr],
        _: TimeRange,
        _: usize,
    ) -> ModuleFuture<'a, Found<DnsSender>> {
        let rows = [HOME, OTHER]
            .iter()
            .map(|address| address.parse().unwrap())
            .filter(|address| !allowed.contains(address))
            .map(|device| DnsSender {
                device,
                last_seen: TIME,
            })
            .collect();
        Box::pin(async {
            Ok(Found {
                rows,
                truncated: false,
            })
        })
    }

    fn sent_dns(&self, device: IpAddr, _: TimeRange, _: usize) -> ModuleFuture<'_, Vec<String>> {
        Box::pin(async move { Ok(vec![format!("{device} sent\nDNS")]) })
    }

    fn direct_lookups<'a>(
        &'a self,
        allowed: &'a [IpAddr],
        _: TimeRange,
        _: usize,
    ) -> ModuleFuture<'a, Found<DirectLookup>> {
        let row = |device: &str, domain: &str, queries, last_seen, blocked| DirectLookup {
            device: device.parse().unwrap(),
            domain: domain.into(),
            qtype: "A".into(),
            queries,
            last_seen,
            blocked,
        };
        let rows = [
            row(OTHER, "often.example", 9, TIME - 1, false),
            row(HOME, "filter.example", 1, TIME, false),
            row(OTHER, "ads.example\npihole=", 1, TIME, true),
        ];
        let rows = rows
            .into_iter()
            .filter(|row| !allowed.contains(&row.device))
            .collect();
        Box::pin(async {
            Ok(Found {
                rows,
                truncated: false,
            })
        })
    }

    fn failed_lookups(
        &self,
        range: TimeRange,
        period: Duration,
        more_than: u32,
        _: usize,
    ) -> ModuleFuture<'_, Found<FailedLookups>> {
        // A whole period fits in, also if the scan is shorter.
        assert_eq!(range.start, RANGE.start - 15 * MINUTE);
        assert_eq!((period.as_secs(), more_than), (900, 200));
        let name = FailedName {
            domain: "xkqz.example\ntimes=1".into(),
            qtype: "A".into(),
            queries: 2,
        };
        Box::pin(async {
            Ok(Found {
                rows: vec![FailedLookups {
                    device: HOME.parse().unwrap(),
                    times: 300,
                    names: 150,
                    last_seen: TIME,
                    examples: vec![name; 60],
                }],
                truncated: false,
            })
        })
    }
}

/// The finished case, and the addresses whose activity was asked for.
async fn review(device: Option<&'static str>, target: &'static str) -> (Case, Vec<IpAddr>) {
    review_after(0, device, target).await
}

/// The same for activity that took some minutes.
async fn review_after(
    minutes: i64,
    device: Option<&'static str>,
    target: &'static str,
) -> (Case, Vec<IpAddr>) {
    let sources = Arc::default();
    let review = SigmaMatch::new(Memory {
        device,
        target,
        minutes,
        sources: Arc::clone(&sources),
    });
    let mut case = review.detect(RANGE).await.unwrap().remove(0);
    review.enrich(&mut case).await.unwrap();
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

#[tokio::test]
async fn slow_activity_comes_with_its_whole_time_and_the_days_before() {
    let (case, _) = review_after(119, Some(HOME), ATTACKER).await;
    assert!(!case.lines.iter().any(|line| line.starts_with("slow")));

    let (case, _) = review_after(23 * 60, Some(HOME), ATTACKER).await;
    assert!(case.lines.len() <= MAX_CASE_LINES);
    assert_eq!(
        case.lines[2..8],
        [
            "slow activity: it took 23 h",
            "last 24 h: src=192.168.1.20 lookups=900 different_names=400 \
             names_that_do_not_exist=150 connections_allowed=30 connections_blocked=4 \
             to_203.0.113.9=24 in_different_hours=24",
            "3 days earlier: src=192.168.1.20 lookups=900 different_names=400 \
             names_that_do_not_exist=2",
            // Many names under one domain are one line, the odd ones first.
            "dns client=192.168.1.20 different_names=3 names_that_do_not_exist=3 lookups=6 \
             under=evil.example",
            "dns client=192.168.1.20 different_names=1 names_that_do_not_exist=1 lookups=2 \
             under=odd\\ndns client=forged.example",
            "dns client=192.168.1.20 different_names=1 names_that_do_not_exist=0 lookups=2 \
             under=site00.example",
        ]
    );
    let others = "dns client=192.168.1.20 and 22 other domains";
    assert!(case.lines.iter().any(|line| line == others));
    let last = case.lines.last().unwrap();
    assert!(last.starts_with("firewall src=192.168.1.20 "), "{last}");

    // Without a home device, nothing is said about what one looked up.
    let (case, _) = review_after(180, None, ATTACKER).await;
    assert_eq!(case.lines[2], "slow activity: it took 3 h");
    assert!(!case.lines.iter().any(|line| line.starts_with("dns ")));
    assert!(!case.lines.iter().any(|line| line.contains("to_")));
}

#[tokio::test]
async fn the_checks_only_need_the_module() {
    let memory = || Memory {
        device: None,
        target: ATTACKER,
        minutes: 0,
        sources: Arc::default(),
    };
    let cases = IpsAlert::new(memory()).detect(RANGE).await.unwrap();
    let found: Vec<_> = cases
        .iter()
        .map(|case| (case.key.as_str(), case.device.unwrap().to_string()))
        .collect();
    assert_eq!(
        found,
        [
            ("7 192.168.1.20", HOME.to_owned()),
            ("7 02:00:5e:00:53:01", OTHER.to_owned()),
            ("7 02:00:5e:00:53:01 is unclear", OTHER.to_owned()),
        ]
    );
    assert_eq!(
        cases[1].lines,
        [
            "has a MAC",
            "T dns client=192.168.1.30 type=A domain=a.example queries=1"
        ]
    );

    let allowed = vec![HOME.parse().unwrap()];
    let bypass = PiholeBypass::new(memory(), allowed);
    let cases = bypass.detect(RANGE).await.unwrap();
    assert_eq!(cases.len(), 2);
    assert_eq!(cases[0].key, OTHER);
    assert_eq!(cases[0].lines, ["192.168.1.30 sent\\nDNS"]);
    assert_eq!(cases[1].key, "192.168.1.30 direct");
    assert_eq!(cases[1].device, OTHER.parse().ok());
    assert_eq!(cases[1].last_seen, TIME);
    assert_eq!(
        cases[1].lines,
        [
            "direct dns client=192.168.1.30 type=A queries=1 pihole=blocks_this_name \
             domain=ads.example\\npihole=",
            "direct dns client=192.168.1.30 type=A queries=9 domain=often.example",
        ]
    );

    let failed = ManyFailedLookups::new(memory());
    let cases = failed.detect(RANGE).await.unwrap();
    assert_eq!((cases.len(), cases[0].key.as_str()), (1, HOME));
    assert_eq!(cases[0].lines.len(), MAX_CASE_LINES);
    assert_eq!(
        cases[0].lines[..2],
        [
            "failed lookups client=192.168.1.20 times=300 different_names=150 minutes=15",
            "no such name type=A queries=2 domain=xkqz.example\\ntimes=1",
        ]
    );
}
