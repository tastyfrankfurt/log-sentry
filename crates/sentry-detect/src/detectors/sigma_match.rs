use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    time::Duration,
};

use log_sentry_detection::{
    ConnectionCount, LookupCount, ModuleError, ReviewLogs, RuleMatch, RuleTest, Target,
};
use sentry_core::{Case, RuleInfo, TimeRange};
use tracing::{info, warn};

use super::{MAX_CASE_LINES, ips_alert, is_private, one_line};
use crate::{Detector, DetectorFuture, LinesFuture, WidenFuture};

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
/// Activity that took this long is reviewed over its whole time.
const SLOW: i64 = 120 * MINUTE;
/// The days to compare slow activity with, and the day of the match itself. The
/// rules that look for something new compare with nine.
const HISTORY_DAYS: i64 = 10;

const MAX_MATCH_LINES: usize = 8;
const MAX_TARGET_LINES: usize = 5;
const MAX_IPS_LINES: usize = 5;
const MAX_FIREWALL_LINES: usize = 10;
const MAX_BLOCKED_ROWS: usize = 1000;
const MAX_BLOCKED_LINES: usize = 10;
/// The most names to group by domain.
const MAX_NAMES: usize = 5000;
const MAX_DOMAIN_LINES: usize = 10;

/// Reviews what the rules matched, once an hour.
#[derive(Debug)]
pub struct SigmaMatch {
    logs: Box<dyn ReviewLogs>,
}

/// Whether this test caused the match. It has to be the same rule, device
/// and target, so that a test does not hide anything else.
fn caused(test: &RuleTest, found: &RuleMatch) -> bool {
    test.rule_id == found.rule_id
        && Some(&test.device) == found.device.as_ref()
        && found
            .target
            .as_deref()
            .unwrap_or_default()
            .eq_ignore_ascii_case(&test.target)
        && (test.started_at..=test.ended_at).contains(&found.last_seen)
}

impl SigmaMatch {
    pub fn new(logs: impl ReviewLogs + 'static) -> Self {
        Self {
            logs: Box::new(logs),
        }
    }

    async fn find(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
        let range = TimeRange {
            start: range.start.saturating_sub(DELAY),
            end: range.end.saturating_sub(DELAY),
        };
        let found = self.logs.matches(range, MAX_ROWS).await?;
        if found.truncated {
            warn!(
                MAX_ROWS,
                "too many rule matches, the least serious are left out"
            );
        }

        let mut found = found.rows;
        if !found.is_empty() {
            // The tests that can have caused a match in this range.
            let around = TimeRange {
                start: range.start.saturating_sub(TEST_TIME),
                end: range.end.saturating_add(TEST_TIME),
            };
            let tests = self.logs.rule_tests(around, MAX_ROWS).await?;
            let before = found.len();
            found.retain(|row| !tests.iter().any(|test| caused(test, row)));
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
                case.first_seen = case.first_seen.into_iter().chain(row.first_seen).min();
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
                first_seen: row.first_seen,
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

    fn detect(&self, range: TimeRange) -> DetectorFuture<'_> {
        Box::pin(self.find(range))
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(60 * 60)
    }

    fn max_cases(&self) -> usize {
        MAX_CASES
    }

    fn enrich<'a>(&'a self, case: &'a mut Case) -> LinesFuture<'a> {
        Box::pin(async move {
            let related = related(self.logs.as_ref(), case, NEAR).await?;
            case.lines.extend(related);
            Ok(())
        })
    }

    fn widen<'a>(&'a self, case: &'a mut Case) -> WidenFuture<'a> {
        Box::pin(async move {
            let mut wider = Case {
                lines: own_lines(case),
                ..case.clone()
            };
            let related = related(self.logs.as_ref(), &wider, WIDE).await?;
            wider.lines.extend(related);
            let changed = wider.lines != case.lines;
            *case = wider;
            Ok(changed)
        })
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

/// Other logs about the device and the target. Log text only gets into the
/// searches as a checked address or domain name.
async fn related(
    logs: &dyn ReviewLogs,
    case: &Case,
    window: i64,
) -> Result<Vec<String>, ModuleError> {
    let time = case.last_seen;
    let mut lines = Vec::new();
    let target = case.target.as_deref().and_then(Target::parse);
    if let (Some(target), Some(text)) = (&target, &case.target) {
        lines.extend(target_lines(logs, target, text, time).await?);
    }
    let source = case.device.or(match target {
        // An attack from the internet has no device. Its target is the attacker.
        Some(Target::Address(address)) if !is_private(address) => Some(address),
        _ => None,
    });
    let Some(source) = source else {
        return Ok(lines);
    };
    let began = case
        .first_seen
        .filter(|began| time.saturating_sub(*began) >= SLOW)
        // Nothing takes longer than the time that it is compared with.
        .map(|began| began.max(time.saturating_sub(HISTORY_DAYS * DAY)));
    let range = TimeRange {
        start: began.unwrap_or(time).saturating_sub(window),
        end: time.saturating_add(window),
    };
    if let Some(began) = began {
        let hours = time.saturating_sub(began) / (60 * MINUTE);
        lines.push(format!("slow activity: it took {hours} h"));
        let to = match target {
            Some(Target::Address(address)) if address != source => Some(address),
            _ => None,
        };
        lines.extend(day_lines(logs, source, to, time).await?);
        if case.device.is_some() {
            lines.extend(domain_lines(logs, source, range).await?);
        }
    }
    let alerts = logs.intrusion_alerts(source, range, MAX_IPS_LINES).await?;
    lines.extend(alerts.iter().map(|message| one_line(message)));
    lines.extend(blocked_lines(logs, source, range).await?);
    lines.extend(allowed_lines(logs, source, range, time).await?);
    if case.device.is_some() && began.is_none() {
        let left = MAX_CASE_LINES.saturating_sub(case.lines.len() + lines.len());
        lines.extend(ips_alert::dns_lines(logs, source, time, window, left).await?);
    }
    lines.truncate(MAX_CASE_LINES.saturating_sub(case.lines.len()));
    Ok(lines)
}

/// What the source did on the day of the match and on the days before it, so that
/// the model can tell a change from a habit.
async fn day_lines(
    logs: &dyn ReviewLogs,
    source: IpAddr,
    target: Option<IpAddr>,
    time: i64,
) -> Result<Vec<String>, ModuleError> {
    let end = time.saturating_add(1);
    let range = TimeRange {
        start: end.saturating_sub(HISTORY_DAYS * DAY),
        end,
    };
    let day = Duration::from_secs(24 * 60 * 60);
    let lookups = logs.lookup_history(source, range, day).await?;
    let connections = logs.connection_history(source, target, range, day).await?;
    let mut days: BTreeMap<u32, (Option<LookupCount>, Option<ConnectionCount>)> = BTreeMap::new();
    for row in lookups {
        let part = row.part;
        days.entry(part).or_default().0 = Some(row);
    }
    for row in connections {
        let part = row.part;
        days.entry(part).or_default().1 = Some(row);
    }
    Ok(days
        .into_iter()
        .take(usize::try_from(HISTORY_DAYS).unwrap_or_default())
        .map(|(day, (lookups, connections))| {
            let mut line = match day {
                0 => format!("last 24 h: src={source}"),
                1 => format!("1 day earlier: src={source}"),
                _ => format!("{day} days earlier: src={source}"),
            };
            if let Some(row) = lookups {
                line.push_str(&format!(
                    " lookups={} different_names={} names_that_do_not_exist={}",
                    row.lookups, row.names, row.missing
                ));
            }
            if let Some(row) = connections {
                line.push_str(&format!(
                    " connections_allowed={} connections_blocked={}",
                    row.allowed, row.blocked
                ));
                if let Some(target) = target {
                    line.push_str(&format!(
                        " to_{target}={} in_different_hours={}",
                        row.to_target, row.target_hours
                    ));
                }
            }
            line
        })
        .collect())
}

/// The domains that the device looked up names under. Those with the most names
/// that do not exist come first, then those with the most names.
async fn domain_lines(
    logs: &dyn ReviewLogs,
    device: IpAddr,
    range: TimeRange,
) -> Result<Vec<String>, ModuleError> {
    #[derive(Default)]
    struct Domain {
        missing: u64,
        names: u64,
        times: u64,
    }
    let mut domains: BTreeMap<String, Domain> = BTreeMap::new();
    for row in logs.lookup_names(device, range, MAX_NAMES).await? {
        let domain = domains.entry(group(&row.domain)).or_default();
        domain.names += 1;
        domain.missing += u64::from(row.missing);
        domain.times = domain.times.saturating_add(row.times);
    }
    let count = domains.len();
    let mut domains: Vec<_> = domains.into_iter().collect();
    domains
        .sort_by_key(|(_, domain)| std::cmp::Reverse((domain.missing, domain.names, domain.times)));
    let mut lines: Vec<String> = domains
        .into_iter()
        .take(MAX_DOMAIN_LINES)
        .map(|(name, domain)| {
            one_line(&format!(
                "dns client={device} different_names={} names_that_do_not_exist={} lookups={} \
                 under={name}",
                domain.names, domain.missing, domain.times
            ))
        })
        .collect();
    if count > lines.len() {
        let more = count - lines.len();
        lines.push(format!("dns client={device} and {more} other domains"));
    }
    Ok(lines)
}

async fn target_lines(
    logs: &dyn ReviewLogs,
    target: &Target,
    text: &str,
    time: i64,
) -> Result<Vec<String>, ModuleError> {
    let range = TimeRange {
        start: time.saturating_sub(TARGET_HISTORY),
        end: time.saturating_add(NEAR),
    };
    let rows = logs.contacts(target, range, MAX_TARGET_LINES).await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            one_line(&format!(
                "last 7 days: device={} contacted {text} times={} first={}",
                row.device.as_deref().unwrap_or("unknown"),
                row.times,
                ago(row.first_seen, time)
            ))
        })
        .collect())
}

async fn allowed_lines(
    logs: &dyn ReviewLogs,
    source: IpAddr,
    range: TimeRange,
    time: i64,
) -> Result<Vec<String>, ModuleError> {
    let rows = logs.allowed(source, range, MAX_FIREWALL_LINES).await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            one_line(&format!(
                "firewall src={source} dst={} port={} times={} first={}",
                row.dst_ip.as_deref().unwrap_or("unknown"),
                row.dst_port
                    .map_or_else(|| "none".to_owned(), |port| port.to_string()),
                row.times,
                ago(row.first_seen, time)
            ))
        })
        .collect())
}

/// What the firewall stopped the source from reaching, most often first.
async fn blocked_lines(
    logs: &dyn ReviewLogs,
    source: IpAddr,
    range: TimeRange,
) -> Result<Vec<String>, ModuleError> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for row in logs.blocked(source, range, MAX_BLOCKED_ROWS).await? {
        let text = one_line(&format!(
            "dst={} port={} proto={}",
            row.dst_ip.as_deref().unwrap_or("unknown"),
            row.dst_port.as_deref().unwrap_or("none"),
            row.protocol.as_deref().unwrap_or("unknown"),
        ));
        *counts.entry(text).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, times)| std::cmp::Reverse(*times));
    let kinds = counts.len();
    let mut lines: Vec<String> = counts
        .into_iter()
        .take(MAX_BLOCKED_LINES)
        .map(|(text, times)| format!("blocked src={source} {text} times={times}"))
        .collect();
    if kinds > lines.len() {
        let more = kinds - lines.len();
        lines.push(format!("blocked src={source} and {more} other targets"));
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
        let found = |rule: &str, device: &str, target: Option<&str>, last_seen| RuleMatch {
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
            first_seen: None,
            last_seen,
        };
        assert!(caused(
            &test,
            &found("r1", "192.168.1.9", Some("A.test"), 20)
        ));
        for other in [
            found("r2", "192.168.1.9", Some("a.test"), 20),
            found("r1", "192.168.1.8", Some("a.test"), 20),
            found("r1", "192.168.1.9", Some("b.test"), 20),
            found("r1", "192.168.1.9", None, 20),
            found("r1", "192.168.1.9", Some("a.test"), 21),
            found("r1", "192.168.1.9", Some("a.test"), 9),
        ] {
            assert!(
                !caused(&test, &other),
                "{} {:?}",
                other.rule_id,
                other.target
            );
        }
        let counts = RuleTest {
            target: String::new(),
            ..test
        };
        assert!(caused(&counts, &found("r1", "192.168.1.9", None, 15)));
    }

    #[test]
    fn times_are_relative_to_the_match() {
        assert_eq!(ago(0, 5 * MINUTE), "5 min before the match");
        assert_eq!(ago(5 * MINUTE, 0), "5 min after the match");
        assert_eq!(ago(0, 3 * 60 * MINUTE), "3 h before the match");
        assert_eq!(ago(0, 7 * DAY), "7 days before the match");
    }
}
