use std::time::Duration;

use log_sentry_detection::ModuleError;
use reqwest::{RequestBuilder, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use sentry_core::{
    TimeRange,
    http::{self, HttpError, RetryPolicy, read_json, send},
};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};
use thiserror::Error;

/// One log row, by field name.
pub type Row = Map<String, Value>;

#[derive(Debug, Error)]
pub enum SearchError {
    #[error("OpenObserve: {0}")]
    Http(#[from] HttpError),
    #[error("OpenObserve returned only part of the results")]
    Partial,
    #[error("OpenObserve did not accept every row")]
    WriteRejected,
    #[error("a log row does not have the expected fields: {0}")]
    UnexpectedRow(#[source] serde_json::Error),
}

impl SearchError {
    /// Whether the search failed because nothing was ever stored there.
    pub fn is_missing_stream(&self) -> bool {
        matches!(self, Self::Http(HttpError::Status { message, .. })
            if message.starts_with("Search stream not found"))
    }

    /// Whether the search failed because no stored row ever had this field.
    pub fn is_missing_field(&self, name: &str) -> bool {
        matches!(self, Self::Http(HttpError::Status { status, message })
            if *status == StatusCode::BAD_REQUEST
                && message.contains("field")
                && message.contains(name))
    }

    fn is_retryable(&self) -> bool {
        match self {
            Self::Http(error) => error.is_retryable(),
            Self::Partial => true,
            Self::WriteRejected | Self::UnexpectedRow(_) => false,
        }
    }
}

/// A search in the module that is not for a rule cannot be a problem with one.
impl From<SearchError> for ModuleError {
    fn from(error: SearchError) -> Self {
        Self::other(error)
    }
}

/// Sign-in details. The password never appears in debug output or logs.
#[derive(Debug, Clone)]
pub struct Credentials {
    pub user: String,
    pub password: SecretString,
}

#[derive(Debug, Clone)]
pub struct OpenObserveConfig {
    pub url: String,
    pub org: String,
    pub credentials: Credentials,
}

/// Time limits and retry behaviour.
#[derive(Debug, Clone)]
pub struct OpenObserveOptions {
    pub connect_timeout: Duration,
    pub search_timeout: Duration,
    pub retry: RetryPolicy,
}

impl Default for OpenObserveOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            search_timeout: Duration::from_secs(60),
            retry: RetryPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct SearchResult {
    pub rows: Vec<Row>,
    /// Whether more rows matched than the limit allowed.
    pub truncated: bool,
}

impl SearchResult {
    /// Turns the rows into a type with the expected fields.
    pub fn parse<T: DeserializeOwned>(self) -> Result<Vec<T>, SearchError> {
        self.rows
            .into_iter()
            .map(|row| serde_json::from_value(Value::Object(row)))
            .collect::<Result<_, _>>()
            .map_err(SearchError::UnexpectedRow)
    }
}

#[derive(Deserialize)]
struct SearchResponse {
    hits: Vec<Row>,
    #[serde(default)]
    is_partial: bool,
}

#[derive(Deserialize)]
struct WriteResponse {
    status: Vec<WriteStatus>,
}

#[derive(Deserialize)]
struct WriteStatus {
    failed: u64,
}

#[derive(Debug, Clone)]
pub struct OpenObserveClient {
    http: reqwest::Client,
    search_url: Url,
    org_url: Url,
    credentials: Credentials,
    options: OpenObserveOptions,
}

impl OpenObserveClient {
    pub fn new(config: &OpenObserveConfig, options: OpenObserveOptions) -> Result<Self, HttpError> {
        let mut org_url = http::parse_base_url(&config.url)?;
        // Adding the org as a segment escapes it, so it cannot change the path.
        org_url
            .path_segments_mut()
            .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
            .pop_if_empty()
            .extend(["api", &config.org, ""]);
        let search_url = join(&org_url, "_search")?;
        Ok(Self {
            http: http::client(options.connect_timeout)?,
            search_url,
            org_url,
            credentials: config.credentials.clone(),
            options,
        })
    }

    /// Adds rows to a stream, which is created if it does not exist.
    pub async fn write(&self, stream: &str, rows: &[Value]) -> Result<(), SearchError> {
        let url = join(&self.org_url, &format!("{stream}/_json"))?;
        let result: WriteResponse = self
            .options
            .retry
            .run("write", HttpError::is_retryable, || async {
                let request = self.request(url.clone()).json(rows);
                read_json(send(request).await?).await
            })
            .await?;
        if result.status.iter().any(|status| status.failed > 0) {
            return Err(SearchError::WriteRejected);
        }
        Ok(())
    }

    fn request(&self, url: Url) -> RequestBuilder {
        self.http
            .post(url)
            .basic_auth(
                &self.credentials.user,
                Some(self.credentials.password.expose_secret()),
            )
            .timeout(self.options.search_timeout)
    }

    /// Runs a query over `range` and returns at most `limit` rows. The query
    /// must not have a LIMIT of its own, or `truncated` would be wrong.
    pub async fn search(
        &self,
        sql: &str,
        range: TimeRange,
        limit: usize,
    ) -> Result<SearchResult, SearchError> {
        let body = json!({
            "query": {
                "sql": sql,
                "start_time": range.start,
                "end_time": range.end,
                "from": 0,
                // One extra row shows whether there are more.
                "size": limit.saturating_add(1),
            },
        });
        let mut rows = self
            .options
            .retry
            .run("search", SearchError::is_retryable, || async {
                let request = self.request(self.search_url.clone()).json(&body);
                let response: SearchResponse = read_json(send(request).await?).await?;
                if response.is_partial {
                    return Err(SearchError::Partial);
                }
                Ok(response.hits)
            })
            .await?;
        let truncated = rows.len() > limit;
        rows.truncate(limit);
        Ok(SearchResult { rows, truncated })
    }

    /// Like [`Self::search`], for when it does not matter if there are more.
    pub(crate) async fn rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        range: TimeRange,
        limit: usize,
    ) -> Result<Vec<T>, SearchError> {
        self.search(sql, range, limit).await?.parse()
    }
}

/// A row of which only the text matters.
#[derive(Deserialize)]
pub(crate) struct Message {
    pub message: String,
}

fn join(base: &Url, path: &str) -> Result<Url, HttpError> {
    base.join(path)
        .map_err(|error| HttpError::InvalidUrl(error.to_string()))
}
