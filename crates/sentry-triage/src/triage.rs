use sentry_core::{Assessment, NUM_CTX, Rejection};
use thiserror::Error;
use tracing::warn;

use crate::{ClientError, ModelClient, prompt};

const ATTEMPTS: u32 = 2;

/// How the model gives its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerMode {
    /// The server forces the answer into the JSON schema. This is faster, but
    /// it stops the model from reasoning first.
    Schema,
    /// The model reasons freely, and the JSON at the end is used.
    Reasoning,
}

impl AnswerMode {
    /// The most tokens an answer can have.
    fn max_tokens(self) -> u32 {
        match self {
            Self::Schema => 800,
            Self::Reasoning => 2000,
        }
    }
}

/// Why an attempt did not give a usable answer.
#[derive(Debug, Error)]
pub enum Failure {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error("{0}")]
    Rejected(Rejection),
    #[error("the prompt does not fit in the model's context")]
    PromptTooLong,
}

/// The result of triaging a case. There is no default verdict: a case without
/// a valid answer always goes to manual review.
#[derive(Debug)]
pub enum Triage {
    Assessed {
        assessment: Assessment,
        attempts: u32,
    },
    ManualReview {
        reason: Failure,
        attempts: u32,
    },
}

/// Asks the model about one case, and once more if the answer is unusable.
///
/// The `context` is trusted text from the owner of the network, such as rules for
/// common false alarms. It must not contain log text.
pub async fn triage(
    client: &ModelClient,
    mode: AnswerMode,
    context: &str,
    detector: &str,
    log_lines: &[String],
) -> Triage {
    let system = prompt::system(context);
    let case = prompt::build_prompt(detector, log_lines);
    let mut text = case.text.clone();
    let mut attempts = 1;
    loop {
        match attempt(client, mode, &system, &text, &case.lines).await {
            Ok(assessment) => {
                return Triage::Assessed {
                    assessment,
                    attempts,
                };
            }
            Err(reason) if attempts >= ATTEMPTS || matches!(reason, Failure::PromptTooLong) => {
                return Triage::ManualReview { reason, attempts };
            }
            Err(reason) => {
                warn!(detector, error = %reason, "no usable answer, asking again");
                if let Failure::Rejected(rejection) = reason {
                    text = prompt::retry(&case, &rejection.to_string());
                }
                attempts += 1;
            }
        }
    }
}

async fn attempt(
    client: &ModelClient,
    mode: AnswerMode,
    system: &str,
    text: &str,
    lines: &[String],
) -> Result<Assessment, Failure> {
    let schema = (mode == AnswerMode::Schema).then(prompt::schema);
    let max_tokens = mode.max_tokens();
    let answer = client
        .generate(system, text, schema.as_ref(), max_tokens)
        .await?;
    // The server cuts a prompt that is too long without an error, which could
    // remove the instructions.
    if answer
        .prompt_eval_count
        .is_some_and(|tokens| tokens.saturating_add(max_tokens) > NUM_CTX)
    {
        return Err(Failure::PromptTooLong);
    }
    if !answer.done || answer.done_reason.as_deref() == Some("length") {
        return Err(Failure::Rejected(Rejection::CutOff));
    }
    Assessment::from_response(&answer.response, lines).map_err(Failure::Rejected)
}
