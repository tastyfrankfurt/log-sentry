use std::{collections::BTreeMap, future::Future, path::Path, pin::Pin, time::Duration};

use sentry_core::{Case, StateError, StateFile, TimeRange};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::{OpenObserveClient, SearchError};

const FILE_NAME: &str = "detection.json";

pub type DetectorFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<Case>, SearchError>> + Send + 'a>>;

/// One check that looks for suspicious activity.
pub trait Detector: Send + Sync {
    /// A fixed name, also used to store this detector's progress.
    fn name(&self) -> &'static str;

    /// Finds cases whose activity falls inside `range`.
    fn detect<'a>(&'a self, client: &'a OpenObserveClient, range: TimeRange) -> DetectorFuture<'a>;
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// How far back the first scan looks.
    pub first_lookback: Duration,
    /// The furthest back any scan looks, for example after a long stop.
    pub max_lookback: Duration,
    /// How long to leave for logs to arrive before searching them.
    pub ingest_delay: Duration,
    /// How long to stay quiet about activity that was already reported.
    pub repeat_after: Duration,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            first_lookback: Duration::from_secs(60 * 60),
            max_lookback: Duration::from_secs(24 * 60 * 60),
            ingest_delay: Duration::from_secs(2 * 60),
            repeat_after: Duration::from_secs(24 * 60 * 60),
        }
    }
}

/// What is remembered for each detector between scans.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Progress {
    /// End of the last finished scan.
    scanned_to: Option<i64>,
    /// When the activity behind each reported key was last seen.
    reported: BTreeMap<String, i64>,
}

type State = BTreeMap<String, Progress>;

#[derive(Debug)]
pub struct Failure {
    pub detector: &'static str,
    pub error: SearchError,
}

/// The result of one scan. Pass it to [`Scanner::commit`] once its cases are
/// handled.
#[derive(Debug)]
pub struct Scan {
    pub cases: Vec<Case>,
    /// Detectors that failed. Their time range is searched again next time.
    pub failures: Vec<Failure>,
    next: State,
}

/// Runs every detector over the time since its last scan.
pub struct Scanner {
    client: OpenObserveClient,
    detectors: Vec<Box<dyn Detector>>,
    options: ScanOptions,
    file: StateFile<State>,
}

impl Scanner {
    pub fn new(
        client: OpenObserveClient,
        detectors: Vec<Box<dyn Detector>>,
        options: ScanOptions,
        state_dir: &Path,
    ) -> Self {
        Self {
            client,
            detectors,
            options,
            file: StateFile::new(state_dir, FILE_NAME),
        }
    }

    /// Scans up to `now`, in Unix microseconds, and drops repeated cases.
    ///
    /// Nothing is saved until [`Scanner::commit`], so a crash while handling
    /// the cases means they are found again and not lost.
    pub async fn scan(&self, now: i64) -> Result<Scan, StateError> {
        let mut next = self.file.read()?;
        let mut cases = Vec::new();
        let mut failures = Vec::new();
        let end = now.saturating_sub(micros(self.options.ingest_delay));

        for detector in &self.detectors {
            let name = detector.name();
            let progress = next.entry(name.to_owned()).or_default();
            let oldest = end.saturating_sub(micros(self.options.max_lookback));
            let start = match progress.scanned_to {
                None => end.saturating_sub(micros(self.options.first_lookback)),
                Some(scanned_to) if scanned_to < oldest => {
                    warn!(
                        detector = name,
                        "skipping logs older than the lookback limit"
                    );
                    oldest
                }
                Some(scanned_to) => scanned_to,
            };
            if start >= end {
                continue;
            }

            match detector
                .detect(&self.client, TimeRange { start, end })
                .await
            {
                Ok(found) => {
                    let quiet = micros(self.options.repeat_after);
                    for case in found {
                        let repeated = progress
                            .reported
                            .get(&case.key)
                            .is_some_and(|seen| case.last_seen.saturating_sub(*seen) < quiet);
                        if repeated {
                            debug!(detector = name, "dropping a repeated case");
                            continue;
                        }
                        progress.reported.insert(case.key.clone(), case.last_seen);
                        cases.push(case);
                    }
                    let expired = end.saturating_sub(quiet);
                    progress.reported.retain(|_, seen| *seen > expired);
                    progress.scanned_to = Some(end);
                }
                Err(error) => failures.push(Failure {
                    detector: name,
                    error,
                }),
            }
        }
        Ok(Scan {
            cases,
            failures,
            next,
        })
    }

    /// Saves progress, so the scan's cases are not reported again.
    pub fn commit(&self, scan: &Scan) -> Result<(), StateError> {
        self.file.write(&scan.next)
    }
}

fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}
