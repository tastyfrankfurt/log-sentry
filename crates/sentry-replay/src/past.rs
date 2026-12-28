use std::{collections::BTreeMap, fmt};

use log_sentry_detection::{Direction, Rule, RuleStatus, StoredMatches, Traffic};

const HOUR: i64 = 60 * 60 * 1_000_000;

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
    pub problem: Option<String>,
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
        store: &str,
        days: i64,
        now: i64,
        traffic: Vec<Traffic>,
        installed: &[(Rule, Option<RuleStatus>)],
        stored: Vec<StoredMatches>,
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
                    None | Some(RuleStatus::Running) => None,
                    Some(RuleStatus::TurnedOff) => Some("its pipeline is turned off".into()),
                    Some(RuleStatus::Missing) => Some(format!("its pipeline is not in {store}")),
                    Some(RuleStatus::Different) => {
                        Some("its pipeline is not the one that log-sentry installed".into())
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
            let direction = match row.direction {
                Direction::Outbound => "to the internet",
                Direction::Inbound => "from the internet to a home device",
                Direction::Local => "inside the home network",
                Direction::External => "between other addresses, such as your public one",
            };
            let result = if row.blocked { "blocked" } else { "allowed" };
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
                if let Some(problem) = &rule.problem {
                    writeln!(f, "      PROBLEM: {problem}")?;
                }
            }
        }
        Ok(())
    }
}
