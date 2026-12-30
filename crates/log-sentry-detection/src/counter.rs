use std::{collections::BTreeMap, path::Path};

use sentry_core::{StateError, StateFile};
use serde_json::Value;
use tracing::{error, info};

use crate::{
    DELAY_MINUTES, DetectionModule, INTERVAL_MINUTES, MINUTE, Match, ModuleError, Rule,
    history::History,
};

const FILE_NAME: &str = "counting.json";
/// The most matches to store from one run of a rule.
const MAX_ROWS: usize = 100;
/// The timer is not exact, so a rule can run this much early.
const TOLERANCE: i64 = MINUTE;
const HOUR: i64 = 60 * MINUTE;

/// When each rule last ran, by its id.
type Progress = BTreeMap<String, i64>;

/// Runs the rules that the log store cannot run on a schedule.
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

    /// Runs those of `rules` that are due and stores their matches. Returns how
    /// many there were. A rule that fails is tried again next time, and one that
    /// needs older logs in an hour.
    pub(crate) async fn run(
        &self,
        module: &dyn DetectionModule,
        rules: &[Rule],
        now: i64,
    ) -> Result<usize, StateError> {
        let end = now.saturating_sub(i64::from(DELAY_MINUTES) * MINUTE);
        let before = self.file.read()?;
        let mut progress = Progress::new();
        let mut count = 0;
        for rule in rules.iter().filter(|rule| !module.schedules(rule)) {
            let minutes = match rule.look_back_minutes {
                Some(_) => rule.period_minutes,
                None => INTERVAL_MINUTES,
            };
            let interval = i64::from(minutes) * MINUTE;
            let last = before.get(&rule.id).copied().filter(|last| *last <= end);
            if let Some(last) = last
                && end - last + TOLERANCE < interval
            {
                progress.insert(rule.id.clone(), last);
                continue;
            }
            let since = last.unwrap_or(end.saturating_sub(interval));
            match run_one(module, rule, end, since).await {
                Ok(None) => {
                    let next = end.saturating_add(HOUR).saturating_sub(interval);
                    progress.insert(rule.id.clone(), next.min(end));
                }
                Ok(Some(matches)) => {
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

/// Returns `None` if the logs do not go back far enough yet.
async fn run_one(
    module: &dyn DetectionModule,
    rule: &Rule,
    end: i64,
    since: i64,
) -> Result<Option<usize>, ModuleError> {
    if let Some(history) = History::of(module, rule, end).await?
        && !history.is_enough()
    {
        let problem = history.problem();
        info!(rule = rule.id, problem, "did not run a rule");
        return Ok(None);
    }
    Ok(Some(store(module, rule, end, since).await?))
}

async fn store(
    module: &dyn DetectionModule,
    rule: &Rule,
    end: i64,
    since: i64,
) -> Result<usize, ModuleError> {
    let matches: Vec<Match> = module
        .search(rule, rule.range(end), MAX_ROWS)
        .await?
        .into_iter()
        // The runs overlap, and an earlier one has already stored the rest. Those
        // of a rule that looks back only overlap in what it compares with.
        .filter(|row| {
            if rule.look_back_minutes.is_some() {
                return true;
            }
            let seen = row.get("last_seen").and_then(Value::as_i64);
            seen.is_some_and(|time| time >= since)
        })
        .map(|mut row| {
            // OpenObserve, for one, refuses rows that are a few hours old.
            row.insert("_timestamp".into(), end.into());
            row
        })
        .collect();
    if !matches.is_empty() {
        module.store(&matches).await?;
    }
    Ok(matches.len())
}
