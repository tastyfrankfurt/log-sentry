use std::{collections::BTreeMap, path::Path};

use sentry_core::{StateError, StateFile, TimeRange};
use sentry_detect::{OpenObserveClient, SearchError};
use serde_json::Value;
use tracing::error;

use crate::{ALERT_STREAM, INTERVAL_MINUTES, MINUTE, Rule, pipelines::DELAY_MINUTES};

const FILE_NAME: &str = "counting.json";
/// The most matches to store from one run of a rule.
const MAX_ROWS: usize = 100;
/// The timer is not exact, so a rule can run this much early.
const TOLERANCE: i64 = MINUTE;

/// When each rule last ran, by its id.
type Progress = BTreeMap<String, i64>;

/// Runs the rules that need more time than a pipeline in OpenObserve covers.
///
/// A pipeline covers each period once. A rule that counts over a day would then
/// only run at midnight.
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

    /// Runs the rules that are due and stores their matches. Returns how many
    /// there were. A rule that fails is tried again next time.
    pub(crate) async fn run(
        &self,
        logs: &OpenObserveClient,
        rules: impl Iterator<Item = &Rule>,
        now: i64,
    ) -> Result<usize, StateError> {
        let end = now.saturating_sub(i64::from(DELAY_MINUTES) * MINUTE);
        let before = self.file.read()?;
        let mut progress = Progress::new();
        let mut count = 0;
        for rule in rules {
            let interval = i64::from(INTERVAL_MINUTES) * MINUTE;
            let last = before.get(&rule.id).copied().filter(|last| *last <= end);
            if let Some(last) = last
                && end - last + TOLERANCE < interval
            {
                progress.insert(rule.id.clone(), last);
                continue;
            }
            let since = last.unwrap_or(end.saturating_sub(interval));
            match store(logs, rule, end, since).await {
                Ok(matches) => {
                    count += matches;
                    progress.insert(rule.id.clone(), end);
                }
                Err(problem) => {
                    error!(
                        rule = rule.id,
                        error = &problem as &dyn std::error::Error,
                        "could not run a rule, will try again"
                    );
                    if let Some(last) = last {
                        progress.insert(rule.id.clone(), last);
                    }
                }
            }
        }
        self.file.write(&progress)?;
        Ok(count)
    }
}

async fn store(
    logs: &OpenObserveClient,
    rule: &Rule,
    end: i64,
    since: i64,
) -> Result<usize, SearchError> {
    let range = TimeRange {
        start: end.saturating_sub(i64::from(rule.period_minutes) * MINUTE),
        end,
    };
    let found = logs.search(&rule.sql, range, MAX_ROWS).await?;
    let matches: Vec<Value> = found
        .rows
        .into_iter()
        // The runs overlap, and an earlier one has already stored the rest.
        .filter(|row| {
            let seen = row.get("last_seen").and_then(Value::as_i64);
            seen.is_some_and(|time| time >= since)
        })
        .map(|mut row| {
            // OpenObserve refuses rows that are more than a few hours old.
            row.insert("_timestamp".into(), end.into());
            Value::Object(row)
        })
        .collect();
    if !matches.is_empty() {
        logs.write(ALERT_STREAM, &matches).await?;
    }
    Ok(matches.len())
}
