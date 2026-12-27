use std::{future::Future, time::Duration};

use reqwest::{Method, RequestBuilder, Response, StatusCode, Url, redirect};
use sentry_core::{ModelConfig, NUM_CTX};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;
use tracing::{debug, info, warn};

use crate::ClientError;

const MAX_ERROR_CHARS: usize = 300;
const MAX_PULL_LINE: usize = 64 * 1024;

/// Time limits and retry behaviour.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub connect_timeout: Duration,
    /// Limit for quick status requests.
    pub request_timeout: Duration,
    /// Limit for loading the model into memory.
    pub load_timeout: Duration,
    /// Limit for a whole download attempt.
    pub pull_timeout: Duration,
    /// Limit for silence during a download.
    pub pull_idle_timeout: Duration,
    /// Total tries for each request, including the first.
    pub attempts: u32,
    pub backoff_start: Duration,
    pub backoff_max: Duration,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            load_timeout: Duration::from_secs(15 * 60),
            pull_timeout: Duration::from_secs(4 * 60 * 60),
            pull_idle_timeout: Duration::from_secs(2 * 60),
            attempts: 4,
            backoff_start: Duration::from_millis(500),
            backoff_max: Duration::from_secs(10),
        }
    }
}

impl ClientOptions {
    /// The wait after failed try number `attempt`, counted from 1.
    pub(crate) fn backoff(&self, attempt: u32) -> Duration {
        let factor = 2_u32.saturating_pow(attempt.saturating_sub(1));
        self.backoff_start
            .saturating_mul(factor)
            .min(self.backoff_max)
    }
}

/// A model that is in the server's memory.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct LoadedModel {
    pub name: String,
    pub digest: String,
    /// Bytes used in total.
    pub size: u64,
    /// Bytes held in GPU memory.
    #[serde(default)]
    pub size_vram: u64,
    #[serde(default)]
    pub context_length: Option<u32>,
}

#[derive(Deserialize)]
struct ModelList<T> {
    models: Vec<T>,
}

#[derive(Deserialize)]
struct InstalledModel {
    name: String,
    digest: String,
}

#[derive(Deserialize)]
struct Version {
    version: String,
}

#[derive(Deserialize)]
struct GenerateResponse {
    done: bool,
}

#[derive(Deserialize)]
struct PullProgress {
    #[serde(default)]
    status: String,
    error: Option<String>,
    total: Option<u64>,
    completed: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ModelClient {
    http: reqwest::Client,
    server: Url,
    model: String,
    options: ClientOptions,
}

impl ModelClient {
    pub fn new(config: &ModelConfig, options: ClientOptions) -> Result<Self, ClientError> {
        let http = reqwest::Client::builder()
            .connect_timeout(options.connect_timeout)
            // Prompts will hold log data, so only ever talk to the configured server.
            .redirect(redirect::Policy::none())
            .no_proxy()
            .build()?;
        Ok(Self {
            http,
            server: parse_server_url(&config.server_url)?,
            model: config.model.clone(),
            options,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub(crate) fn options(&self) -> &ClientOptions {
        &self.options
    }

    /// Asks for the server version once, without retrying.
    pub async fn version(&self) -> Result<String, ClientError> {
        let version: Version = self.get("api/version").await?;
        Ok(version.version)
    }

    /// The digest of the configured model, or `None` if it is not installed.
    pub async fn installed_digest(&self) -> Result<Option<String>, ClientError> {
        let list: ModelList<InstalledModel> = self.retry("list", || self.get("api/tags")).await?;
        Ok(list
            .models
            .into_iter()
            .find(|model| same_model(&model.name, &self.model))
            .map(|model| model.digest))
    }

    /// The configured model's state in memory, or `None` if it is not loaded.
    pub async fn loaded(&self) -> Result<Option<LoadedModel>, ClientError> {
        let list: ModelList<LoadedModel> = self.retry("status", || self.get("api/ps")).await?;
        Ok(list
            .models
            .into_iter()
            .find(|model| same_model(&model.name, &self.model)))
    }

    /// Loads the model and keeps it loaded, using an empty prompt.
    pub async fn load(&self) -> Result<(), ClientError> {
        let body = json!({
            "model": self.model,
            "stream": false,
            "keep_alive": -1,
            "options": { "num_ctx": NUM_CTX },
        });
        let response: GenerateResponse = self
            .retry("load", || async {
                let request = self
                    .request(Method::POST, "api/generate")?
                    .timeout(self.options.load_timeout)
                    .json(&body);
                read_json(send(request).await?).await
            })
            .await?;
        if response.done {
            Ok(())
        } else {
            Err(ClientError::InvalidResponse(
                "the load request did not finish".into(),
            ))
        }
    }

    /// Downloads the model to the server.
    pub async fn pull(&self) -> Result<(), ClientError> {
        self.retry("download", || self.pull_once()).await
    }

    async fn pull_once(&self) -> Result<(), ClientError> {
        let request = self
            .request(Method::POST, "api/pull")?
            .timeout(self.options.pull_timeout)
            .json(&json!({ "model": self.model, "stream": true }));
        let mut response = match send(request).await {
            Err(ClientError::Status {
                status:
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED,
                ..
            }) => {
                return Err(ClientError::PullUnsupported(self.model.clone()));
            }
            result => result?,
        };

        // The server streams one JSON object per line.
        let mut buffer = Vec::new();
        let mut progress = ProgressLog::default();
        loop {
            let chunk = tokio::time::timeout(self.options.pull_idle_timeout, response.chunk())
                .await
                .map_err(|_| ClientError::Pull("no progress from the server".into()))??;
            let ended = chunk.is_none();
            match chunk {
                Some(chunk) => buffer.extend_from_slice(&chunk),
                None => buffer.push(b'\n'),
            }
            while let Some(end) = buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = buffer.drain(..=end).collect();
                if line.trim_ascii().is_empty() {
                    continue;
                }
                let update: PullProgress = serde_json::from_slice(&line)
                    .map_err(|error| ClientError::InvalidResponse(error.to_string()))?;
                if let Some(message) = update.error {
                    return Err(ClientError::Pull(shorten(&message)));
                }
                if update.status == "success" {
                    return Ok(());
                }
                progress.report(&update);
            }
            if ended {
                return Err(ClientError::Pull("the download ended early".into()));
            }
            if buffer.len() > MAX_PULL_LINE {
                return Err(ClientError::InvalidResponse(
                    "a progress line is too long".into(),
                ));
            }
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        let request = self
            .request(Method::GET, path)?
            .timeout(self.options.request_timeout);
        read_json(send(request).await?).await
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, ClientError> {
        let url = self
            .server
            .join(path)
            .map_err(|error| ClientError::InvalidUrl(error.to_string()))?;
        Ok(self.http.request(method, url))
    }

    async fn retry<T, F>(
        &self,
        action: &str,
        mut operation: impl FnMut() -> F,
    ) -> Result<T, ClientError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        let mut attempt = 1;
        loop {
            match operation().await {
                Err(error) if error.is_retryable() && attempt < self.options.attempts => {
                    let wait = self.options.backoff(attempt);
                    warn!(action, attempt, ?wait, %error, "request failed, trying again");
                    tokio::time::sleep(wait).await;
                    attempt += 1;
                }
                result => return result,
            }
        }
    }
}

/// Logs a download every ten percent, not on every update.
#[derive(Default)]
struct ProgressLog {
    status: String,
    tenth: u64,
}

impl ProgressLog {
    fn report(&mut self, update: &PullProgress) {
        if update.status != self.status {
            self.status.clone_from(&update.status);
            self.tenth = 0;
            debug!(status = %update.status, "download step");
        }
        if let (Some(total), Some(completed)) = (update.total, update.completed) {
            let tenth = completed.saturating_mul(10).checked_div(total).unwrap_or(0);
            if tenth > self.tenth {
                self.tenth = tenth;
                info!(percent = tenth * 10, "downloading model");
            }
        }
    }
}

async fn send(request: RequestBuilder) -> Result<Response, ClientError> {
    let response = request.send().await?;
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    #[derive(Deserialize)]
    struct ErrorBody {
        error: String,
    }
    let text = response.text().await.unwrap_or_default();
    let message = serde_json::from_str::<ErrorBody>(&text).map_or(text, |body| body.error);
    Err(ClientError::Status {
        status,
        message: shorten(&message),
    })
}

async fn read_json<T: DeserializeOwned>(response: Response) -> Result<T, ClientError> {
    let body = response.bytes().await?;
    serde_json::from_slice(&body).map_err(|error| ClientError::InvalidResponse(error.to_string()))
}

fn shorten(text: &str) -> String {
    text.trim().chars().take(MAX_ERROR_CHARS).collect()
}

fn parse_server_url(text: &str) -> Result<Url, ClientError> {
    let mut url = Url::parse(text).map_err(|error| ClientError::InvalidUrl(error.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(ClientError::InvalidUrl("use http or https".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ClientError::InvalidUrl(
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

/// Compares names as Ollama does: ignoring case, with `latest` as the default tag.
fn same_model(left: &str, right: &str) -> bool {
    fn full(name: &str) -> String {
        let has_tag = name
            .rsplit('/')
            .next()
            .is_some_and(|last| last.contains(':'));
        let tag = if has_tag { "" } else { ":latest" };
        format!("{name}{tag}").to_ascii_lowercase()
    }
    full(left) == full(right)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_up_to_the_limit() {
        let options = ClientOptions::default();
        assert_eq!(options.backoff(1), Duration::from_millis(500));
        assert_eq!(options.backoff(3), Duration::from_secs(2));
        assert_eq!(options.backoff(40), Duration::from_secs(10));
    }

    #[test]
    fn compares_model_names() {
        assert!(same_model("hf.co/a/B:Q8_0", "hf.co/a/b:q8_0"));
        assert!(same_model("llama", "llama:latest"));
        assert!(!same_model("hf.co/a/b:Q8_0", "hf.co/a/b:Q4_K_M"));
    }

    #[test]
    fn checks_the_server_url() {
        let base = parse_server_url("http://host:1/base").unwrap();
        assert_eq!(
            base.join("api/ps").unwrap().as_str(),
            "http://host:1/base/api/ps"
        );
        assert!(parse_server_url("ftp://host").is_err());
        assert!(parse_server_url("http://user:secret@host").is_err());
    }
}
