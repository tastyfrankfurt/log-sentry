use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    time::Duration,
};

use log_sentry_openobserve::{OpenObserveClient, SearchError};
use sentry_core::{Case, RuleInfo, TimeRange};
use serde::Deserialize;
use tracing::{info, warn};

use super::{MAX_CASE_LINES, ips_alert, one_line};
use crate::{
    Detector, DetectorFuture, LinesFuture, WidenFuture, cef,
    sql::{Domain, Param, render},
};

const MATCHES_SQL: &str = include_str!("../../sql/sigma_matches.sql");
const REPLAY_SQL: &str = include_str!("../../sql/replay_tests.sql");
const TARGET_DNS_SQL: &str = include_str!("../../sql/target_dns.sql");
const TARGET_FIREWALL_SQL: &str = include_str!("../../sql/target_firewall.sql");
const DEVICE_BLOCKED_SQL: &str = include_str!("../../sql/device_blocked.sql");
const DEVICE_FIREWALL_SQL: &str = include_str!("../../sql/device_firewall.sql");

const MAX_ROWS: usize = 5000;
/// The most cases in one review, so that a flood of matches cannot keep the
/// model busy for hours.
const MAX_CASES: usize = 30;

const MINUTE: i64 = 60 * 1_000_000;
const DAY: i64 = 24 * 60 * MINUTE;
/// A match is stored up to 17 minutes after it happened, with the time of the
/// activity. Reading further behind leaves room for a slow run.
const DELAY: i64 = 30 * MINUTE;
/// Longer than a test of the rules takes, from its first row to its last.
const TEST_TIME: i64 = 60 * MINUTE;
const NEAR: i64 = 10 * MINUTE;
const WIDE: i64 = 120 * MINUTE;
const TARGET_HISTORY: i64 = 7 * DAY;

const MAX_MATCH_LINES: usize = 8;
const MAX_TARGET_LINES: usize = 5;
const MAX_IPS_LINES: usize = 5;
const MAX_FIREWALL_LINES: usize = 10;
const MAX_BLOCKED_ROWS: usize = 1000;
const MAX_BLOCKED_LINES: usize = 10;

/// Reviews what the Sigma rules in OpenObserve matched, once an hour.
#[derive(Debug, Clone, Default)]
pub struct SigmaMatch;

#[derive(Deserialize)]
struct Match {
    rule_id: String,
    device: Option<String>,
    target: Option<String>,
    detail: Option<String>,
    title: String,
    level: String,
    author: String,
    about: Option<String>,
    url: String,
    source_stream: String,
    matches: u64,
    last_seen: i64,
}

/// A test of a rule by `sentry-cli replay`.
#[derive(Deserialize)]
struct RuleTest {
    rule_id: String,
    device: String,
    /// Empty if the rule counts, because its matches have no target.
    target: String,
    started_at: i64,
    ended_at: i64,
}

impl RuleTest {
    /// Whether this test caused the match. It has to be the same rule, device
    /// and target, so that a test does not hide anything else.
    fn caused(&self, found: &Match) -> bool {
        self.rule_id == found.rule_id
            && Some(&self.device) == found.device.as_ref()
            && found
                .target
                .as_deref()
                .unwrap_or_default()
                .eq_ignore_ascii_case(&self.target)
            && (self.started_at..=self.ended_at).contains(&found.last_seen)
    }
}

#[derive(Deserialize)]
struct Blocked {
    message: String,
}

/// Something that was seen a number of times.
#[derive(Deserialize)]
struct Seen {
    device: Option<String>,
    dst_ip: Option<String>,
    dst_port: Option<u16>,
    times: u64,
    first_seen: i64,
}

impl SigmaMatch {
    async fn find(
        &self,
        client: &OpenObserveClient,
        range: TimeRange,
    ) -> Result<Vec<Case>, SearchError> {
        let range = TimeRange {
            start: range.start.saturating_sub(DELAY),
            end: range.end.saturating_sub(DELAY),
        };
        let found = match client
            .search(&render(MATCHES_SQL, &[]), range, MAX_ROWS)
            .await
        {
            // The stream only exists after the first match.
            Err(error) if error.is_missing_stream() => return Ok(Vec::new()),
            found => found?,
        };
        if found.truncated {
            warn!(
                MAX_ROWS,
                "too many rule matches, the least serious are left out"
            );
        }

        let mut found = found.parse::<Match>()?;
        if !found.is_empty() {
            let tests = rule_tests(client, range).await?;
            let before = found.len();
            found.retain(|row| !tests.iter().any(|test| test.caused(row)));
            let left_out = before - found.len();
            if left_out > 0 {
                info!(left_out, "left out matches that a test of the rules caused");
            }
        }

        // The rows are sorted, so the cases are too.
        let mut cases: Vec<Case> = Vec::new();
        let mut positions = HashMap::new();
        for row in found {
            let target = row.target.as_deref().unwrap_or_default();
            let device = row.device.as_deref().unwrap_or("unknown");
            let key = format!("{} {device} {}", row.rule_id, group(target));
            let line = one_line(&format!(
                "match stream={} device={device} target={target} detail={} times={}",
                row.source_stream,
                row.detail.as_deref().unwrap_or_default(),
                row.matches
            ));
            if let Some(case) = positions
                .get(&key)
                .and_then(|index: &usize| cases.get_mut(*index))
            {
                case.last_seen = case.last_seen.max(row.last_seen);
                if case.lines.len() <= MAX_MATCH_LINES {
                    case.lines.push(line);
                }
                continue;
            }
            positions.insert(key.clone(), cases.len());
            cases.push(Case {
                detector: self.name(),
                key,
                device: device.parse().ok(),
                last_seen: row.last_seen,
                lines: vec![
                    one_line(&format!(
                        "rule level={} title={:?} about={:?}",
                        row.level,
                        row.title,
                        row.about.as_deref().unwrap_or_default()
                    )),
                    line,
                ],
                target: row.target,
                rule: Some(RuleInfo {
                    id: row.rule_id,
                    title: row.title,
                    level: row.level,
                    author: row.author,
                    url: row.url,
                }),
            });
        }
        Ok(cases)
    }
}

impl Detector for SigmaMatch {
    fn name(&self) -> &'static str {
        "sigma_match"
    }

    fn detect<'a>(&'a self, client: &'a OpenObserveClient, range: TimeRange) -> DetectorFuture<'a> {
        Box::pin(self.find(client, range))
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(60 * 60)
    }

    fn max_cases(&self) -> usize {
        MAX_CASES
    }

    fn enrich<'a>(&'a self, client: &'a OpenObserveClient, case: &'a mut Case) -> LinesFuture<'a> {
        Box::pin(async move {
            let related = related(client, case, NEAR).await?;
            case.lines.extend(related);
            Ok(())
        })
    }

    fn widen<'a>(&'a self, client: &'a OpenObserveClient, case: &'a mut Case) -> WidenFuture<'a> {
        Box::pin(async move {
            let mut wider = Case {
                lines: own_lines(case),
                ..case.clone()
            };
            let related = related(client, &wider, WIDE).await?;
            wider.lines.extend(related);
            let changed = wider.lines != case.lines;
            *case = wider;
            Ok(changed)
        })
    }
}

/// The tests that can have caused a match in `range`.
async fn rule_tests(
    client: &OpenObserveClient,
    range: TimeRange,
) -> Result<Vec<RuleTest>, SearchError> {
    let range = TimeRange {
        start: range.start.saturating_sub(TEST_TIME),
        end: range.end.saturating_add(TEST_TIME),
    };
    match client
        .search(&render(REPLAY_SQL, &[]), range, MAX_ROWS)
        .await
    {
        // The stream only exists after the first test.
        Err(error) if error.is_missing_stream() => Ok(Vec::new()),
        found => found?.parse(),
    }
}

/// The lines about the rule and its matches, which always come first.
fn own_lines(case: &Case) -> Vec<String> {
    case.lines
        .iter()
        .enumerate()
        .take_while(|(index, line)| *index == 0 || line.starts_with("match "))
        .map(|(_, line)| line.clone())
        .collect()
}

/// Other logs about the device and the target. The searches are fixed, and
/// log text only gets into them as a checked address or domain name.
async fn related(
    client: &OpenObserveClient,
    case: &Case,
    window: i64,
) -> Result<Vec<String>, SearchError> {
    let mut lines = Vec::new();
    if let Some(target) = &case.target {
        lines.extend(target_lines(client, target, case.last_seen).await?);
    }
    if let Some(device) = case.device {
        lines.extend(
            ips_alert::lines_about(client, device, case.last_seen, window, MAX_IPS_LINES).await?,
        );
        lines.extend(blocked_lines(client, device, case.last_seen, window).await?);
        lines.extend(firewall_lines(client, device, case.last_seen, window).await?);
        let left = MAX_CASE_LINES.saturating_sub(case.lines.len() + lines.len());
        lines.extend(ips_alert::dns_lines(client, device, case.last_seen, window, left).await?);
    }
    Ok(lines)
}

async fn target_lines(
    client: &OpenObserveClient,
    target: &str,
    time: i64,
) -> Result<Vec<String>, SearchError> {
    let sql = if let Ok(address) = target.parse() {
        render(TARGET_FIREWALL_SQL, &[("address", Param::Address(address))])
    } else if let Some(domain) = Domain::parse(target) {
        render(TARGET_DNS_SQL, &[("domain", Param::Domain(&domain))])
    } else {
        return Ok(Vec::new());
    };
    let range = TimeRange {
        start: time.saturating_sub(TARGET_HISTORY),
        end: time.saturating_add(NEAR),
    };
    let rows = client.search(&sql, range, MAX_TARGET_LINES).await?;
    Ok(rows
        .parse::<Seen>()?
        .into_iter()
        .map(|row| {
            one_line(&format!(
                "last 7 days: device={} contacted {target} times={} first={}",
                row.device.as_deref().unwrap_or("unknown"),
                row.times,
                ago(row.first_seen, time)
            ))
        })
        .collect())
}

async fn firewall_lines(
    client: &OpenObserveClient,
    device: IpAddr,
    time: i64,
    window: i64,
) -> Result<Vec<String>, SearchError> {
    let range = TimeRange {
        start: time.saturating_sub(window),
        end: time.saturating_add(window),
    };
    let sql = render(DEVICE_FIREWALL_SQL, &[("device", Param::Address(device))]);
    let rows = client.search(&sql, range, MAX_FIREWALL_LINES).await?;
    Ok(rows
        .parse::<Seen>()?
        .into_iter()
        .map(|row| {
            one_line(&format!(
                "firewall src={device} dst={} port={} times={} first={}",
                row.dst_ip.as_deref().unwrap_or("unknown"),
                row.dst_port
                    .map_or_else(|| "none".to_owned(), |port| port.to_string()),
                row.times,
                ago(row.first_seen, time)
            ))
        })
        .collect())
}

/// What the firewall stopped the device from reaching, most often first.
async fn blocked_lines(
    client: &OpenObserveClient,
    device: IpAddr,
    time: i64,
    window: i64,
) -> Result<Vec<String>, SearchError> {
    let range = TimeRange {
        start: time.saturating_sub(window),
        end: time.saturating_add(window),
    };
    let sql = render(DEVICE_BLOCKED_SQL, &[("device", Param::Address(device))]);
    let rows = client.search(&sql, range, MAX_BLOCKED_ROWS).await?;
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in rows.parse::<Blocked>()? {
        let field = |key| cef::field(&row.message, key);
        // A name that looks like a field makes the source unclear.
        if field("UNIFIsrcClientIp").and_then(|text| text.parse().ok()) != Some(device) {
            continue;
        }
        let text = one_line(&format!(
            "dst={} port={} proto={}",
            field("UNIFIdstDeviceIp").unwrap_or("unknown"),
            field("dpt").unwrap_or("none"),
            field("proto").unwrap_or("unknown"),
        ));
        *counts.entry(text).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, times)| std::cmp::Reverse(*times));
    let kinds = counts.len();
    let mut lines: Vec<String> = counts
        .into_iter()
        .take(MAX_BLOCKED_LINES)
        .map(|(text, times)| format!("blocked src={device} {text} times={times}"))
        .collect();
    if kinds > lines.len() {
        let more = kinds - lines.len();
        lines.push(format!("blocked src={device} and {more} other targets"));
    }
    Ok(lines)
}

/// A time compared with the match, because the model is bad at timestamps.
fn ago(time: i64, matched: i64) -> String {
    let minutes = matched.saturating_sub(time) / MINUTE;
    match minutes {
        ..0 => format!("{} min after the match", minutes.unsigned_abs()),
        0..120 => format!("{minutes} min before the match"),
        120..2880 => format!("{} h before the match", minutes / 60),
        _ => format!("{} days before the match", minutes / 1440),
    }
}

/// The part of a target that repeats are judged by. For a name it is the
/// registered domain, more or less, so that many random names under one domain
/// are one case, and another domain is a new one.
fn group(target: &str) -> String {
    if target.parse::<IpAddr>().is_ok() {
        return target.to_owned();
    }
    let name = target.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.rsplit('.').collect();
    // Names such as example.co.uk have a short label before the country.
    let keep = match labels.as_slice() {
        [country, second, ..] if country.len() == 2 && second.len() <= 3 => 3,
        _ => 2,
    };
    let mut kept: Vec<&str> = labels.into_iter().take(keep).collect();
    kept.reverse();
    kept.join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_are_judged_by_domain() {
        for (target, expected) in [
            ("a.b.Evil.example", "evil.example"),
            ("evil.example.", "evil.example"),
            ("x.shop.co.uk", "shop.co.uk"),
            ("localhost", "localhost"),
            ("203.0.113.9", "203.0.113.9"),
            ("", ""),
        ] {
            assert_eq!(group(target), expected);
        }
    }

    #[test]
    fn a_test_only_hides_its_own_match() {
        let test = RuleTest {
            rule_id: "r1".into(),
            device: "192.168.1.9".into(),
            target: "a.test".into(),
            started_at: 10,
            ended_at: 20,
        };
        let found = |rule: &str, device: &str, target: Option<&str>, last_seen| Match {
            rule_id: rule.into(),
            device: Some(device.into()),
            target: target.map(Into::into),
            detail: None,
            title: String::new(),
            level: String::new(),
            author: String::new(),
            about: None,
            url: String::new(),
            source_stream: String::new(),
            matches: 1,
            last_seen,
        };
        assert!(test.caused(&found("r1", "192.168.1.9", Some("A.test"), 20)));
        for other in [
            found("r2", "192.168.1.9", Some("a.test"), 20),
            found("r1", "192.168.1.8", Some("a.test"), 20),
            found("r1", "192.168.1.9", Some("b.test"), 20),
            found("r1", "192.168.1.9", None, 20),
            found("r1", "192.168.1.9", Some("a.test"), 21),
            found("r1", "192.168.1.9", Some("a.test"), 9),
        ] {
            assert!(!test.caused(&other), "{} {:?}", other.rule_id, other.target);
        }
        let counts = RuleTest {
            target: String::new(),
            ..test
        };
        assert!(counts.caused(&found("r1", "192.168.1.9", None, 15)));
    }

    #[test]
    fn times_are_relative_to_the_match() {
        assert_eq!(ago(0, 5 * MINUTE), "5 min before the match");
        assert_eq!(ago(5 * MINUTE, 0), "5 min after the match");
        assert_eq!(ago(0, 3 * 60 * MINUTE), "3 h before the match");
        assert_eq!(ago(0, 7 * DAY), "7 days before the match");
    }
}
