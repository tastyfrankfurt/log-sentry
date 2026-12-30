//! How far back the logs go, for rules that compare a period with earlier ones.
//!
//! Without the earlier logs, such a rule would take everything for new. With only
//! some of them it still works, but it knows less about what is normal.

use sentry_core::TimeRange;

use crate::{DetectionModule, MINUTE, ModuleError, Rule};

const DAY: i64 = 24 * 60 * MINUTE;
/// With fewer earlier days than this, a rule waits.
const ENOUGH_DAYS: usize = 3;

/// The days before the last period of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct History {
    /// How many the rule looks at.
    wanted: usize,
    /// How many of them have lookups.
    found: usize,
}

impl History {
    /// Looks for lookups, because all rules that look back are about DNS. `None`
    /// if the rule does not look back for a day or more.
    pub(crate) async fn of(
        module: &dyn DetectionModule,
        rule: &Rule,
        end: i64,
    ) -> Result<Option<Self>, ModuleError> {
        if rule.look_back_minutes.is_none() {
            return Ok(None);
        }
        let mut day_end = end.saturating_sub(i64::from(rule.period_minutes) * MINUTE);
        let start = rule.range(end).start;
        let mut history = Self {
            wanted: 0,
            found: 0,
        };
        while day_end.saturating_sub(DAY) >= start {
            let range = TimeRange {
                start: day_end.saturating_sub(DAY),
                end: day_end,
            };
            history.wanted += 1;
            if !module.lookups(range, 1).await?.rows.is_empty() {
                history.found += 1;
            }
            day_end = range.start;
        }
        Ok((history.wanted > 0).then_some(history))
    }

    pub(crate) fn is_enough(self) -> bool {
        self.found >= self.wanted.min(ENOUGH_DAYS)
    }

    /// What is missing, if anything is.
    pub(crate) fn problem(self) -> Option<String> {
        let Self { wanted, found } = self;
        if !self.is_enough() {
            let needed = wanted.min(ENOUGH_DAYS);
            Some(format!(
                "waits for lookups from {needed} earlier days, there are {found}"
            ))
        } else if found < wanted {
            Some(format!(
                "compares with {found} earlier days, because the logs do not have all {wanted}"
            ))
        } else {
            None
        }
    }
}
