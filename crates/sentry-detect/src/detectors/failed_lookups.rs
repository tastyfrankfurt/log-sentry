use std::time::Duration;

use log_sentry_detection::{CheckLogs, FailedLookups, ModuleError};
use sentry_core::{Case, TimeRange};
use tracing::warn;

use super::{MAX_CASE_LINES, one_line};
use crate::{Detector, DetectorFuture};

const MAX_DEVICES: usize = 50;
/// The limit and the time that Microsoft Sentinel uses for the same check.
const MORE_THAN: u32 = 200;
const PERIOD: Duration = Duration::from_secs(15 * 60);

/// Finds devices that look up many names that do not exist. Malware does that
/// if it makes up names until it finds the one that its owner registered.
#[derive(Debug)]
pub struct ManyFailedLookups {
    logs: Box<dyn CheckLogs>,
}

impl ManyFailedLookups {
    pub fn new(logs: impl CheckLogs + 'static) -> Self {
        Self {
            logs: Box::new(logs),
        }
    }

    async fn find(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
        // The time between two scans is shorter than the period, so the start
        // of the period can be before this scan. The scanner drops repeats.
        let period = i64::try_from(PERIOD.as_micros()).unwrap_or(i64::MAX);
        let range = TimeRange {
            start: range.start.saturating_sub(period),
            end: range.end,
        };
        let found = self
            .logs
            .failed_lookups(range, PERIOD, MORE_THAN, MAX_DEVICES)
            .await?;
        if found.truncated {
            warn!(
                MAX_DEVICES,
                "too many devices have failed lookups, some are left out"
            );
        }
        Ok(found
            .rows
            .iter()
            .map(|row| Case {
                detector: self.name(),
                key: row.device.to_string(),
                device: Some(row.device),
                last_seen: row.last_seen,
                lines: lines(row),
                ..Case::default()
            })
            .collect())
    }
}

fn lines(row: &FailedLookups) -> Vec<String> {
    let mut lines = vec![format!(
        "failed lookups client={} times={} different_names={} minutes={}",
        row.device,
        row.times,
        row.names,
        PERIOD.as_secs() / 60
    )];
    // The name is free text, so it comes last.
    lines.extend(row.examples.iter().map(|name| {
        one_line(&format!(
            "no such name type={} queries={} domain={}",
            name.qtype, name.queries, name.domain
        ))
    }));
    lines.truncate(MAX_CASE_LINES);
    lines
}

impl Detector for ManyFailedLookups {
    fn name(&self) -> &'static str {
        "failed_lookups"
    }

    fn detect(&self, range: TimeRange) -> DetectorFuture<'_> {
        Box::pin(self.find(range))
    }
}
