use std::{collections::BTreeMap, fmt};

use log_sentry_detection::Rule;
use log_sentry_openobserve::PipelineStatus;
use serde::Deserialize;

const HOUR: i64 = 60 * 60 * 1_000_000;

/// How many connections of one kind the firewall logged.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Traffic {
    pub direction: String,
    pub result: String,
    pub times: u64,
}

/// The matches of one rule on one device.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Stored {
    pub rule_id: String,
    pub rule_title: Option<String>,
    pub device: Option<String>,
    pub matches: u64,
    pub stored_at: i64,
}

/// What one rule or list stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PastRule {
    pub id: String,
    pub title: String,
    pub matches: u64,
    /// How many of the matches are about an address that a test used.
    pub from_tests: u64,
    pub last: Option<i64>,
    /// Why the rule cannot store anything now.
    pub problem: Option<&'static str>,
}

/// What the rules and lists stored in the last days, without a test. This is
/// the only proof for rules that need traffic from the internet.
#[derive(Debug, Clone)]
pub struct Past {
    pub days: i64,
    pub now: i64,
    pub traffic: Vec<Traffic>,
    /// The installed rules, then the lists and old rules that have matches.
    pub rules: Vec<PastRule>,
}

impl Past {
    pub(crate) fn new(
        days: i64,
        now: i64,
        traffic: Vec<Traffic>,
        installed: &[(Rule, Option<PipelineStatus>)],
        stored: Vec<Stored>,
        test_devices: &[String],
    ) -> Self {
        let mut rules: Vec<PastRule> = installed
            .iter()
            .map(|(rule, status)| PastRule {
                id: rule.id.clone(),
                title: rule.title.clone(),
                matches: 0,
                from_tests: 0,
                last: None,
                problem: match status {
                    None | Some(PipelineStatus::Running) => None,
                    Some(PipelineStatus::TurnedOff) => Some("its pipeline is turned off"),
                    Some(PipelineStatus::Missing) => Some("its pipeline is not in OpenObserve"),
                    Some(PipelineStatus::Different) => {
                        Some("its pipeline is not the one that log-sentry installed")
                    }
                },
            })
            .collect();
        let mut places: BTreeMap<String, usize> = rules
            .iter()
            .enumerate()
            .map(|(place, rule)| (rule.id.clone(), place))
            .collect();
        for row in stored {
            let place = *places.entry(row.rule_id.clone()).or_insert_with(|| {
                rules.push(PastRule {
                    id: row.rule_id,
                    title: row.rule_title.unwrap_or_default(),
                    matches: 0,
                    from_tests: 0,
                    last: None,
                    problem: None,
                });
                rules.len() - 1
            });
            let Some(rule) = rules.get_mut(place) else {
                continue;
            };
            rule.matches += row.matches;
            if row
                .device
                .is_some_and(|device| test_devices.contains(&device))
            {
                rule.from_tests += row.matches;
            }
            rule.last = rule.last.max(Some(row.stored_at));
        }
        Self {
            days,
            now,
            traffic,
            rules,
        }
    }
}

impl fmt::Display for Past {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "The last {} days. Nothing was sent.", self.days)?;
        writeln!(f, "\nConnections in the firewall log")?;
        if self.traffic.is_empty() {
            writeln!(f, "  none, so no rule about the firewall can match")?;
        }
        for row in &self.traffic {
            let direction = match row.direction.as_str() {
                "Outbound" => "to the internet",
                "Inbound" => "from the internet to a home device",
                "Local" => "inside the home network",
                _ => "between other addresses, such as your public one",
            };
            let result = match row.result.as_str() {
                "Failure" => "blocked",
                _ => "allowed",
            };
            writeln!(f, "  {:>9}  {result}, {direction}", row.times)?;
        }
        let (some, none): (Vec<_>, Vec<_>) = self.rules.iter().partition(|rule| rule.matches > 0);
        for (heading, rules) in [("Stored matches", some), ("No match yet", none)] {
            if rules.is_empty() {
                continue;
            }
            writeln!(f, "\n{heading}")?;
            for rule in rules {
                writeln!(f, "  {}  {}", rule.id, rule.title)?;
                if let Some(last) = rule.last {
                    write!(
                        f,
                        "      {} stored, the last {} hours ago",
                        rule.matches,
                        self.now.saturating_sub(last).max(0) / HOUR
                    )?;
                    if rule.from_tests > 0 {
                        write!(f, ", {} from the address of a test", rule.from_tests)?;
                    }
                    writeln!(f)?;
                }
                if let Some(problem) = rule.problem {
                    writeln!(f, "      PROBLEM: {problem}")?;
                }
            }
        }
        Ok(())
    }
}
