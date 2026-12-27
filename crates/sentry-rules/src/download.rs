use std::time::Duration;

use reqwest::Url;
use sentry_core::http::{self, HttpError, RetryPolicy, send};
use thiserror::Error;

/// The current rules. The archive says which commit it was made from.
pub const DEFAULT_SOURCE: &str =
    "https://codeload.github.com/SigmaHQ/sigma/tar.gz/refs/heads/master";

/// The archive was 10 MB in December 2026.
const MAX_BYTES: usize = 100 << 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Error)]
pub enum DownloadError {
    #[error("cannot download the rules")]
    Http(#[from] HttpError),
    #[error("the rules are larger than {MAX_BYTES} bytes")]
    TooLarge,
}

impl DownloadError {
    fn is_retryable(&self) -> bool {
        matches!(self, Self::Http(error) if error.is_retryable())
    }
}

/// Downloads the archive. No credentials and no log data are sent.
pub(crate) async fn download(source: &str, retry: &RetryPolicy) -> Result<Vec<u8>, DownloadError> {
    let url = Url::parse(source).map_err(|error| HttpError::InvalidUrl(error.to_string()))?;
    let client = http::client(CONNECT_TIMEOUT)?;
    retry
        .run("download", DownloadError::is_retryable, || async {
            let request = client.get(url.clone()).timeout(TOTAL_TIMEOUT);
            let mut response = send(request).await?;
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(HttpError::from)? {
                if bytes.len() + chunk.len() > MAX_BYTES {
                    return Err(DownloadError::TooLarge);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        })
        .await
}
