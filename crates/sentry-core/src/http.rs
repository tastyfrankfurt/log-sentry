//! HTTP behaviour shared by the model server and OpenObserve clients.

use std::{future::Future, time::Duration};

use reqwest::{RequestBuilder, Response, StatusCode, Url, redirect};
use serde::{Deserialize, de::DeserializeOwned};
use thiserror::Error;
use tracing::warn;

const MAX_ERROR_CHARS: usize = 300;

#[derive(Debug, Error)]
pub enum HttpError {
    #[error("invalid server URL: {0}")]
    InvalidUrl(String),
    #[error("the request failed")]
    Transport(#[from] reqwest::Error),
    #[error("the server returned {status}: {message}")]
    Status { status: StatusCode, message: String },
    #[error("the server sent an unexpected response: {0}")]
    InvalidResponse(String),
}

impl HttpError {
    /// Whether the same request might succeed if it is sent again.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Transport(error) => !error.is_decode() && !error.is_builder(),
            Self::Status { status, .. } => {
                status.is_server_error() || *status == StatusCode::TOO_MANY_REQUESTS
            }
            Self::InvalidUrl(_) | Self::InvalidResponse(_) => false,
        }
    }
}

/// How often to try a request, and how long to wait in between.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    /// Total tries, including the first.
    pub attempts: u32,
    pub backoff_start: Duration,
    pub backoff_max: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 4,
            backoff_start: Duration::from_millis(500),
            backoff_max: Duration::from_secs(10),
        }
    }
}

impl RetryPolicy {
    /// The wait after failed try number `attempt`, counted from 1.
    pub fn backoff(&self, attempt: u32) -> Duration {
        let factor = 2_u32.saturating_pow(attempt.saturating_sub(1));
        self.backoff_start
            .saturating_mul(factor)
            .min(self.backoff_max)
    }

    pub async fn run<T, E, F>(
        &self,
        action: &str,
        is_retryable: impl Fn(&E) -> bool,
        mut operation: impl FnMut() -> F,
    ) -> Result<T, E>
    where
        E: std::error::Error,
        F: Future<Output = Result<T, E>>,
    {
        let mut attempt = 1;
        loop {
            match operation().await {
                Err(error) if is_retryable(&error) && attempt < self.attempts => {
                    let wait = self.backoff(attempt);
                    warn!(action, attempt, ?wait, %error, "request failed, trying again");
                    tokio::time::sleep(wait).await;
                    attempt += 1;
                }
                result => return result,
            }
        }
    }
}

/// A client that only ever talks to the server it is given, because requests
/// can hold log data and credentials.
pub fn client(connect_timeout: Duration) -> Result<reqwest::Client, HttpError> {
    Ok(builder(connect_timeout).build()?)
}

/// The same, for a client that needs more settings.
pub fn builder(connect_timeout: Duration) -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .redirect(redirect::Policy::none())
        .no_proxy()
}

/// Checks a server's base URL and makes it safe to use with [`Url::join`].
pub fn parse_base_url(text: &str) -> Result<Url, HttpError> {
    let mut url = Url::parse(text).map_err(|error| HttpError::InvalidUrl(error.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(HttpError::InvalidUrl("use http or https".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(HttpError::InvalidUrl(
            "do not put credentials in the URL".into(),
        ));
    }
    // Without a trailing slash, `join` would drop the last path segment.
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// Sends a request and turns an error status into an error.
pub async fn send(request: RequestBuilder) -> Result<Response, HttpError> {
    #[derive(Deserialize)]
    struct ErrorBody {
        #[serde(alias = "message")]
        error: String,
    }
    let response = request.send().await?;
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let text = response.text().await.unwrap_or_default();
    let message = serde_json::from_str::<ErrorBody>(&text).map_or(text, |body| body.error);
    Err(HttpError::Status {
        status,
        message: shorten(&message),
    })
}

pub async fn read_json<T: DeserializeOwned>(response: Response) -> Result<T, HttpError> {
    let body = response.bytes().await?;
    serde_json::from_slice(&body).map_err(|error| HttpError::InvalidResponse(error.to_string()))
}

/// Limits server text before it goes into an error or a log.
pub fn shorten(text: &str) -> String {
    text.trim().chars().take(MAX_ERROR_CHARS).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_the_limit() {
        let retry = RetryPolicy::default();
        assert_eq!(retry.backoff(1), Duration::from_millis(500));
        assert_eq!(retry.backoff(3), Duration::from_secs(2));
        assert_eq!(retry.backoff(40), Duration::from_secs(10));
    }

    #[test]
    fn checks_the_server_url() {
        let base = parse_base_url("http://host:1/base").unwrap();
        assert_eq!(
            base.join("api/ps").unwrap().as_str(),
            "http://host:1/base/api/ps"
        );
        assert!(parse_base_url("ftp://host").is_err());
        assert!(parse_base_url("http://user:secret@host").is_err());
    }
}
