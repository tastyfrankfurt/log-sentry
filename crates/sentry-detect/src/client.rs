use std::time::Duration;

use reqwest::Url;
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
    #[error("a log row does not have the expected fields: {0}")]
    UnexpectedRow(#[source] serde_json::Error),
}

impl SearchError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Http(error) => error.is_retryable(),
            Self::Partial => true,
            Self::UnexpectedRow(_) => false,
        }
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

#[derive(Debug, Clone)]
pub struct OpenObserveClient {
    http: reqwest::Client,
    search_url: Url,
    credentials: Credentials,
    options: OpenObserveOptions,
}

impl OpenObserveClient {
    pub fn new(config: &OpenObserveConfig, options: OpenObserveOptions) -> Result<Self, HttpError> {
        let mut search_url = http::parse_base_url(&config.url)?;
        // Adding the org as a segment escapes it, so it cannot change the path.
        search_url
            .path_segments_mut()
            .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
            .pop_if_empty()
            .extend(["api", &config.org, "_search"]);
        Ok(Self {
            http: http::client(options.connect_timeout)?,
            search_url,
            credentials: config.credentials.clone(),
            options,
        })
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
                let request = self
                    .http
                    .post(self.search_url.clone())
                    .basic_auth(
                        &self.credentials.user,
                        Some(self.credentials.password.expose_secret()),
                    )
                    .timeout(self.options.search_timeout)
                    .json(&body);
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
}
