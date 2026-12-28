//! Shared types, configuration and HTTP handling for log-sentry.
#![forbid(unsafe_code)]

mod assessment;
mod case;
mod config;
mod digest;
pub mod http;
mod state;

pub use assessment::{Assessment, Rejection, Severity, Verdict};
pub use case::{Case, RuleInfo, TimeRange};
pub use config::{DEFAULT_MODEL, DEFAULT_SERVER_URL, ModelConfig, NUM_CTX};
pub use digest::{DigestCheck, DigestStore};
pub use state::{StateError, StateFile, StateLock};
