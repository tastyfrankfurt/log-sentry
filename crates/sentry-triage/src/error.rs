use sentry_core::http::HttpError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("model server: {0}")]
    Http(#[from] HttpError),
    #[error("model download failed: {0}")]
    Pull(String),
    #[error("the model server cannot download models; install {0} on it first")]
    PullUnsupported(String),
}

impl ClientError {
    /// Whether the same request might succeed if it is sent again.
    pub(crate) fn is_retryable(&self) -> bool {
        match self {
            Self::Http(error) => error.is_retryable(),
            Self::Pull(_) => true,
            Self::PullUnsupported(_) => false,
        }
    }
}
