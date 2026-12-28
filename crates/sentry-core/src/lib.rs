//! Shared types, configuration and HTTP handling for log-sentry.
#![forbid(unsafe_code)]

/// Where the rule tests are recorded. The review of the matches reads it, so
/// that it does not judge matches that a test caused.
pub const REPLAY_STREAM: &str = "log_sentry_replay";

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
