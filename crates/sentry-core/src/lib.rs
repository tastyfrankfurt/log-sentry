//! Shared types and configuration for log-sentry.
#![forbid(unsafe_code)]

mod config;
mod digest;

pub use config::{DEFAULT_MODEL, DEFAULT_SERVER_URL, ModelConfig, NUM_CTX};
pub use digest::{DigestCheck, DigestError, DigestStore};
