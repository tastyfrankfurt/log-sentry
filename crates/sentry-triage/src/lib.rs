//! Client for a model server that speaks Ollama's HTTP API.
#![forbid(unsafe_code)]

mod client;
mod error;
mod preload;
mod prompt;
mod triage;

pub use client::{ClientOptions, LoadedModel, ModelClient};
pub use error::ClientError;
pub use preload::{Outcome, PreloadError, check_health, preload, watch};
pub use prompt::{Prompt, build_prompt};
pub use triage::{AnswerMode, Failure, Triage, triage};
