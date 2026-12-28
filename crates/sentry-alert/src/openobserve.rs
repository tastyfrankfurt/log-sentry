use std::time::{SystemTime, UNIX_EPOCH};

use log_sentry_openobserve::OpenObserveClient;
use serde_json::Value;

use crate::{Alert, AlertError, Output, OutputFuture};

/// Streams that log-sentry reads, or already writes something else to.
const RESERVED: [&str; 4] = ["unifi", "pihole", "unbound", "llm_triage"];

/// Adds each alert to an OpenObserve stream.
#[derive(Debug, Clone)]
pub struct StreamOutput {
    client: OpenObserveClient,
    stream: String,
}

impl StreamOutput {
    pub fn new(client: OpenObserveClient, stream: &str) -> Result<Self, AlertError> {
        let valid = !stream.is_empty()
            && stream
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !valid {
            return Err(AlertError::Config(
                "the alert stream can only have letters, digits and underscores".into(),
            ));
        }
        if RESERVED.contains(&stream.to_ascii_lowercase().as_str()) {
            return Err(AlertError::Config(format!(
                "alerts need a stream of their own, not {stream}"
            )));
        }
        Ok(Self {
            client,
            stream: stream.to_owned(),
        })
    }
}

impl Output for StreamOutput {
    fn name(&self) -> &'static str {
        "openobserve"
    }

    fn send<'a>(&'a self, alerts: &'a [Alert]) -> OutputFuture<'a> {
        Box::pin(async move {
            // OpenObserve rejects old rows, and an alert can wait for hours,
            // so the row gets the time it is sent. `created_at` is kept.
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .and_then(|time| i64::try_from(time.as_micros()).ok());
            let mut rows = Vec::new();
            for alert in alerts {
                let mut row = serde_json::to_value(alert)?;
                if let Some(now) = now {
                    row["_timestamp"] = Value::from(now);
                }
                rows.push(row);
            }
            Ok(self.client.write(&self.stream, &rows).await?)
        })
    }
}
