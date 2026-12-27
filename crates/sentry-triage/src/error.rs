use reqwest::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid model server URL: {0}")]
    InvalidUrl(String),
    #[error("request to the model server failed")]
    Transport(#[from] reqwest::Error),
    #[error("model server returned {status}: {message}")]
    Status { status: StatusCode, message: String },
    #[error("model server sent an unexpected response: {0}")]
    InvalidResponse(String),
    #[error("model download failed: {0}")]
    Pull(String),
    #[error("the model server cannot download models; install {0} on it first")]
    PullUnsupported(String),
}

impl ClientError {
    /// Whether the same request might succeed if it is sent again.
    pub(crate) fn is_retryable(&self) -> bool {
        match self {
            Self::Transport(error) => !error.is_decode() && !error.is_builder(),
            Self::Status { status, .. } => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            Self::Pull(_) => true,
            Self::InvalidUrl(_) | Self::InvalidResponse(_) | Self::PullUnsupported(_) => false,
        }
    }
}
