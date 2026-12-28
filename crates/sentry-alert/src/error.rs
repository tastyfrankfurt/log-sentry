use std::{io, path::PathBuf};

use log_sentry_openobserve::SearchError;
use rumqttc::{ClientError, ConnectReturnCode, ConnectionError};
use sentry_core::StateError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AlertError {
    #[error("invalid alert setting: {0}")]
    Config(String),
    #[error(transparent)]
    OpenObserve(#[from] SearchError),
    #[error("cannot write to the alert file {path}")]
    File { path: PathBuf, source: io::Error },
    #[error("the MQTT broker refused the connection: {0:?}")]
    MqttRefused(ConnectReturnCode),
    #[error("the MQTT connection failed")]
    MqttConnection(#[source] Box<ConnectionError>),
    #[error("cannot queue an MQTT message")]
    MqttQueue(#[from] ClientError),
    #[error("the MQTT broker did not confirm the messages in time")]
    MqttTimeout,
    #[error("cannot turn an alert into JSON")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    State(#[from] StateError),
}

impl AlertError {
    /// Whether an MQTT session might succeed if it is tried again right away.
    pub(crate) fn is_retryable(&self) -> bool {
        matches!(self, Self::MqttConnection(_) | Self::MqttTimeout)
    }
}

impl From<ConnectionError> for AlertError {
    fn from(error: ConnectionError) -> Self {
        match error {
            ConnectionError::ConnectionRefused(code) => Self::MqttRefused(code),
            error => Self::MqttConnection(Box::new(error)),
        }
    }
}
