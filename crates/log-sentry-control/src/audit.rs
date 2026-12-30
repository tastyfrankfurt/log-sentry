use std::{collections::BTreeMap, path::Path};

use log_sentry_openobserve::{OpenObserveClient, SearchError};
use sentry_core::{StateError, StateFile, TimeRange};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tracing::warn;

use crate::{Config, Connection, Decision, Firewall, FirewallError, Mode, decide, safe::SafeNames};

/// Where the decisions are stored.
pub const CONTROL_STREAM: &str = "log_sentry_control";

const FILE_NAME: &str = "control.json";
const CONNECTIONS_SQL: &str = include_str!("../sql/connections.sql");
/// In microseconds, like all times here.
const MINUTE: i64 = 60 * 1_000_000;
const HOUR: i64 = 60 * MINUTE;
/// OpenObserve stores a match some time after the time that it is filed under.
const DELAY: i64 = 30 * MINUTE;
/// The furthest back that a run looks, for example after a long stop.
const MAX_LOOKBACK: i64 = 24 * HOUR;
/// The rules service stores at most 100 matches an hour.
const MAX_ROWS: usize = 5_000;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("cannot read the firewall's settings")]
    Firewall(#[source] FirewallError),
    #[error("cannot read the matches or store the results")]
    Logs(#[from] SearchError),
    #[error(transparent)]
    State(#[from] StateError),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    searched_to: Option<i64>,
}

/// What one run found.
#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    /// As they are stored.
    pub rows: Vec<Value>,
    /// How many connections there are for each decision.
    pub decisions: BTreeMap<&'static str, usize>,
}

/// Compares what the lists found with the firewall and the user's settings, and
/// records what would be blocked. It changes nothing on the firewall.
pub struct Audit {
    logs: OpenObserveClient,
    firewall: Box<dyn Firewall>,
    names: SafeNames,
    file: StateFile<State>,
}

impl Audit {
    pub fn new(logs: OpenObserveClient, firewall: Box<dyn Firewall>, state_dir: &Path) -> Self {
        Self {
            logs,
            firewall,
            names: SafeNames::new(state_dir),
            file: StateFile::new(state_dir, FILE_NAME),
        }
    }

    /// Looks at what was found since the last run. With `dry_run`, nothing is
    /// stored, and the next run looks at the same time again.
    ///
    /// Progress is saved at the end, so a result can be stored twice but not
    /// lost.
    pub async fn run(
        &self,
        config: &Config,
        // Whether log-sentry is also blocking, for the results.
        mode: Mode,
        now: i64,
        dry_run: bool,
    ) -> Result<AuditReport, AuditError> {
        let mut state = self.file.read()?;
        let end = now.saturating_sub(DELAY);
        let oldest = end.saturating_sub(MAX_LOOKBACK);
        // The first run covers a day, so that it shows something. The last time
        // is in the future if the clock was set back.
        let start = state
            .searched_to
            .map_or(oldest, |last| last.clamp(oldest, end));
        let connections = self.connections(TimeRange { start, end }).await?;

        let layout = self.firewall.layout().await.map_err(AuditError::Firewall)?;
        let safe = self.names.resolve(config, now, dry_run).await?;
        let mut report = AuditReport::default();
        for connection in connections {
            let (zone, decision) = decide(config, &layout, &safe, &connection);
            *report.decisions.entry(decision.as_str()).or_default() += 1;
            report.rows.push(json!({
                "_timestamp": now,
                "firewall": self.firewall.name(),
                "mode": mode.as_str(),
                "decision": decision.as_str(),
                "safe_entry": match &decision {
                    Decision::Safe(entry) => Some(entry),
                    _ => None,
                },
                "zone": zone,
                "direction": connection.direction.as_str(),
                "device": connection.device,
                "target": connection.target,
                "dst_port": connection.dst_port,
                "action": connection.action,
                "lists": connection.lists,
                "matches": connection.matches,
                "first_seen": connection.first_seen,
                "last_seen": connection.last_seen,
            }));
        }
        if !dry_run {
            if !report.rows.is_empty() {
                self.logs.write(CONTROL_STREAM, &report.rows).await?;
            }
            state.searched_to = Some(end);
            self.file.write(&state)?;
        }
        Ok(report)
    }

    async fn connections(&self, range: TimeRange) -> Result<Vec<Connection>, SearchError> {
        match self.logs.search(CONNECTIONS_SQL, range, MAX_ROWS).await {
            Ok(found) => {
                if found.truncated {
                    warn!(MAX_ROWS, "too many matches, the newest are left out");
                }
                found.parse()
            }
            // Nothing has matched a list yet. OpenObserve only knows a field
            // once a row has it.
            Err(error)
                if error.is_missing_stream()
                    || ["lists", "dst_port"]
                        .iter()
                        .any(|field| error.is_missing_field(field)) =>
            {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        }
    }
}
