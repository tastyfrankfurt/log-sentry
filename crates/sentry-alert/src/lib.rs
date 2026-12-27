//! Sends alerts to optional outputs: an OpenObserve stream, an MQTT broker
//! and a log file.
#![forbid(unsafe_code)]

mod alert;
mod dispatcher;
mod error;
mod file;
mod mqtt;
mod openobserve;

pub use alert::{Alert, AlertKind};
pub use dispatcher::{Dispatcher, Output, OutputFuture};
pub use error::AlertError;
pub use file::FileOutput;
pub use mqtt::{MqttConfig, MqttOptions, MqttOutput};
pub use openobserve::StreamOutput;
