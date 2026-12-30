use serde::{Deserialize, Serialize};

use sentry_core::TimeRange;

use crate::{INTERVAL_MINUTES, MINUTE};

const MAX_TEXT: usize = 300;

/// Sigma's low and informational rules are not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Who publishes a rule.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    #[default]
    Sigma,
    Sentinel,
}

/// A rule as a search. Each row it returns is one device and target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub level: Level,
    /// In the language of the detection module that made it. The saved rules
    /// call it `sql`, from when OpenObserve was the only one.
    #[serde(rename = "sql")]
    pub search: String,
    /// How much time one run covers. If the log store runs it, also how often.
    #[serde(default = "default_minutes")]
    pub period_minutes: u32,
    /// For a rule that compares one period with the time before it: how much
    /// time its search needs in all. log-sentry then runs it once each period.
    /// The times in its query count back from the end of the range that
    /// [`crate::DetectionModule::search`] gets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub look_back_minutes: Option<u32>,
    #[serde(default)]
    pub origin: Origin,
}

impl Rule {
    /// The time that a run at `end` has to search.
    pub fn range(&self, end: i64) -> TimeRange {
        let minutes = self.look_back_minutes.unwrap_or(self.period_minutes);
        TimeRange {
            start: end.saturating_sub(i64::from(minutes) * MINUTE),
            end,
        }
    }
}

fn default_minutes() -> u32 {
    INTERVAL_MINUTES
}

/// What every match says about its rule.
///
/// The names of the rule and its authors have to be there, because Sigma's
/// licence requires that for messages based on a match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    pub id: String,
    pub title: String,
    pub level: Level,
    pub author: String,
    /// What the rule looks for and its known false alarms, for the model.
    pub about: String,
    pub url: String,
}

impl Details {
    /// The name and value of each column.
    pub fn columns(&self) -> [(&'static str, &str); 6] {
        [
            ("rule_id", &self.id),
            ("rule_title", &self.title),
            ("rule_level", self.level.as_str()),
            ("rule_author", &self.author),
            ("rule_about", &self.about),
            ("rule_url", &self.url),
        ]
    }
}

/// A rule for these logs that cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct Conversion {
    pub rules: Vec<Rule>,
    pub skipped: Vec<Skipped>,
}

/// Removes control characters and limits the length.
pub(crate) fn clean(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_TEXT)
        .collect()
}

pub(crate) fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(index, character)| match index {
            8 | 13 | 18 | 23 => character == '-',
            _ => character.is_ascii_hexdigit(),
        })
}
