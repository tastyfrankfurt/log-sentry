use std::time::Duration;

use reqwest::{Url, header::USER_AGENT};
use sentry_core::http::{self, HttpError, RetryPolicy, send};
use thiserror::Error;

/// The current rules. The archive says which commit it was made from.
pub const DEFAULT_SOURCE: &str =
    "https://codeload.github.com/SigmaHQ/sigma/tar.gz/refs/heads/master";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("cannot download the rules")]
    Http(#[from] HttpError),
    #[error("a download is larger than {0} bytes")]
    TooLarge(usize),
}

impl DownloadError {
    fn is_retryable(&self) -> bool {
        matches!(self, Self::Http(error) if error.is_retryable())
    }
}

/// Downloads a public file. No credentials and no log data are sent.
pub(crate) async fn download(
    url: Url,
    max_bytes: usize,
    retry: &RetryPolicy,
) -> Result<Vec<u8>, DownloadError> {
    download_with(url, max_bytes, retry, |_| {}).await
}

/// The same, and tells `received` how many bytes there are so far.
pub(crate) async fn download_with(
    url: Url,
    max_bytes: usize,
    retry: &RetryPolicy,
    received: impl Fn(usize),
) -> Result<Vec<u8>, DownloadError> {
    let client = http::client(CONNECT_TIMEOUT)?;
    retry
        .run("download", DownloadError::is_retryable, || async {
            let request = client
                .get(url.clone())
                // GitHub's API refuses requests without a name.
                .header(USER_AGENT, "reqwest")
                .timeout(TOTAL_TIMEOUT);
            let mut response = send(request).await?;
            let mut bytes = Vec::new();
            received(0);
            while let Some(chunk) = response.chunk().await.map_err(HttpError::from)? {
                if bytes.len() + chunk.len() > max_bytes {
                    return Err(DownloadError::TooLarge(max_bytes));
                }
                bytes.extend_from_slice(&chunk);
                received(bytes.len());
            }
            Ok(bytes)
        })
        .await
}
