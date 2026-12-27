use std::{collections::BTreeMap, future::Future, path::Path, pin::Pin};

use sentry_core::{StateError, StateFile};
use tracing::{error, info, warn};

use crate::{Alert, AlertError};

const FILE_NAME: &str = "alerts.json";
/// How many alerts to keep for an output that does not work.
const MAX_PENDING: usize = 500;

pub type OutputFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AlertError>> + Send + 'a>>;

/// Somewhere to send alerts.
pub trait Output: Send + Sync {
    /// A fixed name, also used to store alerts that are not sent yet.
    fn name(&self) -> &'static str;

    /// Does what has to happen before the first alert.
    fn prepare(&self) -> OutputFuture<'_> {
        Box::pin(async { Ok(()) })
    }

    /// Sends every alert, or fails. After a failure they are all sent again.
    fn send<'a>(&'a self, alerts: &'a [Alert]) -> OutputFuture<'a>;
}

type Pending = BTreeMap<String, Vec<Alert>>;

/// Sends alerts to every output. An output that fails does not affect the
/// others, and its alerts are kept until it works again.
pub struct Dispatcher {
    outputs: Vec<Box<dyn Output>>,
    file: StateFile<Pending>,
}

impl Dispatcher {
    pub fn new(outputs: Vec<Box<dyn Output>>, state_dir: &Path) -> Self {
        Self {
            outputs,
            file: StateFile::new(state_dir, FILE_NAME),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.outputs.is_empty()
    }

    /// Prepares every output. A failure is only logged, because the output
    /// can start working later.
    pub async fn prepare(&self) {
        for output in &self.outputs {
            match output.prepare().await {
                Ok(()) => info!(output = output.name(), "alert output is on"),
                Err(error) => warn!(
                    output = output.name(),
                    error = &error as &dyn std::error::Error,
                    "alert output is not working yet"
                ),
            }
        }
    }

    /// Saves alerts for [`Dispatcher::deliver`]. An alert that is already
    /// waiting is replaced, so handling a case twice does not send it twice.
    pub fn queue(&self, alerts: &[Alert]) -> Result<(), StateError> {
        if alerts.is_empty() || self.is_empty() {
            return Ok(());
        }
        let mut pending = self.file.read()?;
        for output in &self.outputs {
            let waiting = pending.entry(output.name().to_owned()).or_default();
            for alert in alerts {
                waiting.retain(|other| other.id != alert.id);
                waiting.push(alert.clone());
            }
            let excess = waiting.len().saturating_sub(MAX_PENDING);
            if excess > 0 {
                warn!(
                    output = output.name(),
                    excess, "too many alerts are waiting, dropping the oldest"
                );
                waiting.drain(..excess);
            }
        }
        self.file.write(&pending)
    }

    /// Sends what is waiting. Returns whether every output worked.
    pub async fn deliver(&self) -> Result<bool, StateError> {
        let mut pending = self.file.read()?;
        let mut clean = true;
        for output in &self.outputs {
            let name = output.name();
            let Some(alerts) = pending.get(name).filter(|alerts| !alerts.is_empty()) else {
                continue;
            };
            match output.send(alerts).await {
                Ok(()) => {
                    info!(output = name, alerts = alerts.len(), "sent alerts");
                    pending.remove(name);
                    // Saved for each output, so a stop here repeats little.
                    self.file.write(&pending)?;
                }
                Err(error) => {
                    clean = false;
                    error!(
                        output = name,
                        waiting = alerts.len(),
                        error = &error as &dyn std::error::Error,
                        "could not send alerts, will try again after the next scan"
                    );
                }
            }
        }
        Ok(clean)
    }

    /// Sends one alert to each output now, and returns each result.
    pub async fn send_now(&self, alert: &Alert) -> Vec<(&'static str, Result<(), AlertError>)> {
        let mut results = Vec::new();
        for output in &self.outputs {
            let result = match output.prepare().await {
                Ok(()) => output.send(std::slice::from_ref(alert)).await,
                Err(error) => Err(error),
            };
            results.push((output.name(), result));
        }
        results
    }
}
