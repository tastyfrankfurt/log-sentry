use std::path::Path;

use sentry_core::{StateError, StateFile, TimeRange};
use sentry_detect::{OpenObserveClient, SearchError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::{ALERT_STREAM, INTERVAL_MINUTES, MINUTE, Rule, pipelines::DELAY_MINUTES};

const FILE_NAME: &str = "counting.json";
const MAX_ROWS: usize = 100;
/// OpenObserve refuses rows that are more than a few hours old.
const MAX_AGE: i64 = 120 * MINUTE;

#[derive(Debug, Error)]
pub enum CountError {
    #[error(transparent)]
    Search(#[from] SearchError),
    #[error(transparent)]
    State(#[from] StateError),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Progress {
    /// End of the last run, in Unix microseconds.
    counted_to: Option<i64>,
}

/// Runs the rules that count over a longer time than their interval.
///
/// A pipeline in OpenObserve covers each period once. A rule that counts over
/// a day would then only run at midnight.
#[derive(Debug, Clone)]
pub(crate) struct Counter {
    /// Not in the file with the rules, because other commands write that one
    /// while this runs.
    file: StateFile<Progress>,
}

impl Counter {
    pub(crate) fn new(state_dir: &Path) -> Self {
        Self {
            file: StateFile::new(state_dir, FILE_NAME),
        }
    }

    /// Searches the time that ends now, and stores the matches. Returns how
    /// many there were.
    pub(crate) async fn run(
        &self,
        logs: &OpenObserveClient,
        rules: impl Iterator<Item = &Rule>,
        now: i64,
    ) -> Result<usize, CountError> {
        let end = now.saturating_sub(minutes(DELAY_MINUTES));
        let earliest = end.saturating_sub(minutes(INTERVAL_MINUTES));
        let since = self.file.read()?.counted_to.map_or(earliest, |last| {
            last.clamp(end.saturating_sub(MAX_AGE), earliest)
        });
        let mut matches = Vec::new();
        for rule in rules {
            let range = TimeRange {
                start: end.saturating_sub(minutes(rule.period_minutes)),
                end,
            };
            let found = logs.search(&rule.sql, range, MAX_ROWS).await?;
            matches.extend(
                found
                    .rows
                    .into_iter()
                    // The rest was already stored by an earlier run.
                    .filter(|row| last_seen(row).is_some_and(|time| time >= since))
                    .map(Value::Object),
            );
        }
        if !matches.is_empty() {
            logs.write(ALERT_STREAM, &matches).await?;
        }
        self.file.write(&Progress {
            counted_to: Some(end),
        })?;
        Ok(matches.len())
    }
}

fn last_seen(row: &sentry_detect::Row) -> Option<i64> {
    row.get("_timestamp")?.as_i64()
}

fn minutes(count: u32) -> i64 {
    i64::from(count) * MINUTE
}
