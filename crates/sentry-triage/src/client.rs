use std::{future::Future, time::Duration};

use reqwest::{Method, RequestBuilder, StatusCode, Url};
use sentry_core::{
    ModelConfig, NUM_CTX,
    http::{self, HttpError, RetryPolicy, read_json, send, shorten},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tracing::{debug, info};

use crate::ClientError;

const MAX_PULL_LINE: usize = 64 * 1024;

/// Time limits and retry behaviour.
#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub connect_timeout: Duration,
    /// Limit for quick status requests.
    pub request_timeout: Duration,
    /// Limit for loading the model into memory.
    pub load_timeout: Duration,
    /// Limit for one answer. A model on a CPU can need many minutes.
    pub generate_timeout: Duration,
    /// Limit for a whole download attempt.
    pub pull_timeout: Duration,
    /// Limit for silence during a download.
    pub pull_idle_timeout: Duration,
    pub retry: RetryPolicy,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(15),
            load_timeout: Duration::from_secs(15 * 60),
            generate_timeout: Duration::from_secs(30 * 60),
            pull_timeout: Duration::from_secs(4 * 60 * 60),
            pull_idle_timeout: Duration::from_secs(2 * 60),
            retry: RetryPolicy::default(),
        }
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
pub(crate) struct GenerateResponse {
    pub done: bool,
    #[serde(default)]
    pub response: String,
    #[serde(default)]
    pub done_reason: Option<String>,
    #[serde(default)]
    pub prompt_eval_count: Option<u32>,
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
        let http = http::client(options.connect_timeout)?;
        Ok(Self {
            http,
            server: http::parse_base_url(&config.server_url)?,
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
                Ok(read_json(send(request).await?).await?)
            })
            .await?;
        if response.done {
            Ok(())
        } else {
            Err(HttpError::InvalidResponse("the load request did not finish".into()).into())
        }
    }

    /// Asks for one answer, without retrying. A `schema` forces the answer into
    /// that shape, which also stops the model from reasoning.
    pub(crate) async fn generate(
        &self,
        system: &str,
        prompt: &str,
        schema: Option<&Value>,
        max_tokens: u32,
    ) -> Result<GenerateResponse, ClientError> {
        let mut body = json!({
            "model": self.model,
            "system": system,
            "prompt": prompt,
            "stream": false,
            "think": schema.is_none(),
            // An error is better than a prompt without its first part.
            "truncate": false,
            "keep_alive": -1,
            "options": { "num_ctx": NUM_CTX, "temperature": 0, "num_predict": max_tokens },
        });
        if let Some(schema) = schema {
            body["format"] = schema.clone();
        }
        let request = self
            .request(Method::POST, "api/generate")?
            .timeout(self.options.generate_timeout)
            .json(&body);
        Ok(read_json(send(request).await?).await?)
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
            Err(HttpError::Status {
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
                .map_err(|_| ClientError::Pull("no progress from the server".into()))?
                .map_err(HttpError::from)?;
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
                    .map_err(|error| HttpError::InvalidResponse(error.to_string()))?;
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
                return Err(
                    HttpError::InvalidResponse("a progress line is too long".into()).into(),
                );
            }
        }
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        let request = self
            .request(Method::GET, path)?
            .timeout(self.options.request_timeout);
        Ok(read_json(send(request).await?).await?)
    }

    fn request(&self, method: Method, path: &str) -> Result<RequestBuilder, ClientError> {
        let url = self
            .server
            .join(path)
            .map_err(|error| HttpError::InvalidUrl(error.to_string()))?;
        Ok(self.http.request(method, url))
    }

    async fn retry<T, F>(
        &self,
        action: &str,
        operation: impl FnMut() -> F,
    ) -> Result<T, ClientError>
    where
        F: Future<Output = Result<T, ClientError>>,
    {
        self.options
            .retry
            .run(action, ClientError::is_retryable, operation)
            .await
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
            // The server may claim to have more than the total.
            let tenth = completed
                .saturating_mul(10)
                .checked_div(total)
                .unwrap_or(0)
                .min(10);
            if tenth > self.tenth {
                self.tenth = tenth;
                info!(percent = tenth * 10, "downloading model");
            }
        }
    }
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
    fn progress_stops_at_the_total() {
        let mut progress = ProgressLog::default();
        progress.report(&PullProgress {
            status: String::new(),
            error: None,
            total: Some(1),
            completed: Some(u64::MAX),
        });
        assert_eq!(progress.tenth, 10);
    }

    #[test]
    fn compares_model_names() {
        assert!(same_model("hf.co/a/B:Q8_0", "hf.co/a/b:q8_0"));
        assert!(same_model("llama", "llama:latest"));
        assert!(!same_model("hf.co/a/b:Q8_0", "hf.co/a/b:Q4_K_M"));
    }
}
