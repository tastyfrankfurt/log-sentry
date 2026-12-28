use std::path::Path;

use anyhow::bail;
use clap::Args;
use log_sentry_openobserve::OpenObserveClient;
use sentry_alert::{
    Alert, AlertKind, Dispatcher, FileOutput, MqttConfig, MqttOptions, MqttOutput, Output,
    StreamOutput,
};
use sentry_core::Case;
use sentry_triage::Triage;

use crate::secret;

const PASSWORD: &str = "MQTT_PASSWORD";
const PASSWORD_FILE: &str = "MQTT_PASSWORD_FILE";

/// Every output is off until it is set. An empty value also means off, so
/// that Docker Compose can pass on settings that are not used.
#[derive(Args)]
pub struct AlertArgs {
    /// Results that raise an alert, separated by commas
    #[arg(
        long,
        env = "LOG_SENTRY_ALERT_ON",
        value_delimiter = ',',
        default_value = "malicious,suspicious,manual_review"
    )]
    alert_on: Vec<AlertKind>,
    /// OpenObserve stream to send alerts to
    #[arg(long, env = "LOG_SENTRY_ALERT_STREAM")]
    alert_stream: Option<String>,
    /// File to add alerts to, one line of JSON each
    #[arg(long, env = "LOG_SENTRY_ALERT_FILE")]
    alert_file: Option<String>,
    /// MQTT broker to send alerts to, such as mqtt://192.168.1.10:1883
    #[arg(long, env = "MQTT_URL")]
    mqtt_url: Option<String>,
    /// User to sign in to the MQTT broker with
    #[arg(long, env = "MQTT_USER")]
    mqtt_user: Option<String>,
}

/// The outputs that are turned on, and what to send to them.
pub struct Alerts {
    kinds: Vec<AlertKind>,
    pub dispatcher: Dispatcher,
}

impl Alerts {
    pub fn new(
        args: AlertArgs,
        logs: &OpenObserveClient,
        state_dir: &Path,
    ) -> anyhow::Result<Self> {
        let mut outputs: Vec<Box<dyn Output>> = Vec::new();
        if let Some(stream) = filled(args.alert_stream) {
            outputs.push(Box::new(StreamOutput::new(logs.clone(), &stream)?));
        }
        if let Some(path) = filled(args.alert_file) {
            outputs.push(Box::new(FileOutput::new(Path::new(&path))));
        }
        if let Some(url) = filled(args.mqtt_url) {
            let login = match (
                filled(args.mqtt_user),
                secret::read(PASSWORD, PASSWORD_FILE)?,
            ) {
                (Some(user), Some(password)) => Some((user, password)),
                (None, None) => None,
                (Some(_), None) => bail!("MQTT_USER is set, so set {PASSWORD} or {PASSWORD_FILE}"),
                (None, Some(_)) => bail!("an MQTT password is set, so set MQTT_USER"),
            };
            let config = MqttConfig { url, login };
            outputs.push(Box::new(MqttOutput::new(config, MqttOptions::default())?));
        }
        Ok(Self {
            kinds: args.alert_on,
            dispatcher: Dispatcher::new(outputs, state_dir),
        })
    }

    /// The alert for a triaged case, if its result should raise one.
    pub fn for_case(&self, case: &Case, result: &Triage, now: i64) -> Option<Alert> {
        let alert = match result {
            Triage::Assessed { assessment, .. } => Alert::assessed(case, assessment, now),
            Triage::ManualReview { reason, .. } => {
                Alert::manual_review(case, &reason.to_string(), now)
            }
        };
        self.kinds.contains(&alert.kind).then_some(alert)
    }
}

fn filled(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.trim().is_empty())
}
