use std::{collections::BTreeMap, time::Duration};

use log_sentry_detection::{DELAY_MINUTES, Origin, Rule};
use reqwest::{Method, RequestBuilder, Url};
use secrecy::ExposeSecret;
use sentry_core::http::{self, HttpError, RetryPolicy, read_json, send};
use sentry_detect::{Credentials, OpenObserveConfig};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::ALERT_STREAM;

/// Marks the pipelines that belong to log-sentry. No others are touched.
const PREFIX: &str = "log_sentry_sigma_";
/// The most rows that one run of a rule can store, so that a flood of
/// matches cannot fill the stream.
const MAX_ROWS: u32 = 100;
const TIMEOUT: Duration = Duration::from_secs(60);

/// A pipeline that belongs to log-sentry. Only [`Pipelines::list`] makes these.
#[derive(Debug, Clone)]
struct Installed {
    pipeline_id: String,
    version: i64,
    enabled: bool,
    sql: String,
    period: Option<u32>,
}

impl Installed {
    fn runs(&self, rule: &Rule) -> bool {
        self.sql == limited(rule) && self.period == Some(rule.period_minutes)
    }
}

/// How a rule is installed in OpenObserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineStatus {
    Running,
    TurnedOff,
    Missing,
    /// It runs another search than the rule has.
    Different,
}

/// Looks up the pipelines of `rules`, in the same order. This changes nothing.
pub async fn pipeline_status(
    config: &OpenObserveConfig,
    rules: &[Rule],
) -> Result<Vec<PipelineStatus>, HttpError> {
    let installed = Pipelines::new(config, RetryPolicy::default())?
        .list()
        .await?;
    Ok(rules
        .iter()
        .map(|rule| match installed.get(&rule.id) {
            None => PipelineStatus::Missing,
            Some(found) if !found.enabled => PipelineStatus::TurnedOff,
            Some(found) if !found.runs(rule) => PipelineStatus::Different,
            Some(_) => PipelineStatus::Running,
        })
        .collect())
}

/// Reads and changes the scheduled pipelines in OpenObserve.
#[derive(Debug, Clone)]
pub(crate) struct Pipelines {
    http: reqwest::Client,
    url: Url,
    org: String,
    credentials: Credentials,
    retry: RetryPolicy,
}

#[derive(Deserialize)]
struct List {
    list: Vec<Listed>,
}

#[derive(Deserialize)]
struct Listed {
    pipeline_id: String,
    name: String,
    version: i64,
    enabled: bool,
    source: Source,
}

#[derive(Deserialize)]
struct Source {
    query_condition: Option<Query>,
    trigger_condition: Option<Trigger>,
}

#[derive(Deserialize)]
struct Trigger {
    period: Option<u32>,
}

#[derive(Deserialize)]
struct Query {
    sql: Option<String>,
}

impl Pipelines {
    pub(crate) fn new(config: &OpenObserveConfig, retry: RetryPolicy) -> Result<Self, HttpError> {
        let mut url = http::parse_base_url(&config.url)?;
        url.path_segments_mut()
            .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
            .pop_if_empty()
            .extend(["api", &config.org, "pipelines"]);
        Ok(Self {
            http: http::client(Duration::from_secs(5))?,
            url,
            org: config.org.clone(),
            credentials: config.credentials.clone(),
            retry,
        })
    }

    /// The pipelines that belong to log-sentry, by rule id.
    async fn list(&self) -> Result<BTreeMap<String, Installed>, HttpError> {
        let list: List = self
            .retry
            .run("list pipelines", HttpError::is_retryable, || async {
                read_json(send(self.request(Method::GET, self.url.clone())).await?).await
            })
            .await?;
        Ok(list
            .list
            .into_iter()
            .filter_map(|item| {
                let id = item.name.strip_prefix(PREFIX)?.to_owned();
                let installed = Installed {
                    pipeline_id: item.pipeline_id,
                    version: item.version,
                    enabled: item.enabled,
                    sql: item.source.query_condition?.sql?,
                    period: item.source.trigger_condition.and_then(|t| t.period),
                };
                Some((id, installed))
            })
            .collect())
    }

    /// OpenObserve runs the search once before it accepts a pipeline.
    async fn create(&self, rule: &Rule) -> Result<(), HttpError> {
        let body = self.body(rule, "", 0, true);
        // Not tried again, because a second try could add it twice.
        send(self.request(Method::POST, self.url.clone()).json(&body)).await?;
        Ok(())
    }

    /// Keeps a pipeline off if the user turned it off in OpenObserve.
    async fn update(&self, old: &Installed, rule: &Rule) -> Result<(), HttpError> {
        let body = self.body(rule, &old.pipeline_id, old.version, old.enabled);
        send(self.request(Method::PUT, self.url.clone()).json(&body)).await?;
        Ok(())
    }

    async fn delete(&self, old: &Installed) -> Result<(), HttpError> {
        let mut url = self.url.clone();
        url.path_segments_mut()
            .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
            .push(&old.pipeline_id);
        send(self.request(Method::DELETE, url)).await?;
        Ok(())
    }

    /// Makes the pipelines match `rules`.
    pub(crate) async fn install(
        &self,
        rules: impl Iterator<Item = &Rule>,
    ) -> Result<(), HttpError> {
        let mut existing = self.list().await?;
        for rule in rules {
            match existing.remove(&rule.id) {
                Some(old) if old.runs(rule) => {}
                Some(old) => self.update(&old, rule).await?,
                None => self.create(rule).await?,
            }
        }
        for old in existing.values() {
            self.delete(old).await?;
        }
        Ok(())
    }

    fn request(&self, method: Method, url: Url) -> RequestBuilder {
        self.http
            .request(method, url)
            .basic_auth(
                &self.credentials.user,
                Some(self.credentials.password.expose_secret()),
            )
            .timeout(TIMEOUT)
    }

    fn body(&self, rule: &Rule, pipeline_id: &str, version: i64, enabled: bool) -> Value {
        let publisher = match rule.origin {
            Origin::Sigma => "Sigma",
            Origin::Sentinel => "Microsoft Sentinel",
        };
        json!({
            "pipeline_id": pipeline_id,
            "version": version,
            "enabled": enabled,
            "org": self.org,
            "name": format!("{PREFIX}{}", rule.id),
            "description": format!("{publisher}, {}: {}", rule.level.as_str(), rule.title),
            "source": { "source_type": "realtime" },
            "nodes": [
                {
                    "id": "search",
                    "type": "input",
                    "io_type": "input",
                    "position": { "x": 0, "y": 0 },
                    "data": {
                        "node_type": "query",
                        "org_id": self.org,
                        "stream_type": "logs",
                        "delay": DELAY_MINUTES,
                        "query_condition": { "type": "sql", "sql": limited(rule) },
                        "trigger_condition": {
                            "period": rule.period_minutes,
                            "frequency": rule.period_minutes,
                            "frequency_type": "minutes",
                            "operator": ">=",
                            "threshold": 1,
                            "silence": 0,
                            "timezone": "UTC",
                        },
                    },
                },
                {
                    "id": "matches",
                    "type": "output",
                    "io_type": "output",
                    "position": { "x": 0, "y": 200 },
                    "data": {
                        "node_type": "stream",
                        "org_id": self.org,
                        "stream_type": "logs",
                        "stream_name": ALERT_STREAM,
                    },
                },
            ],
            "edges": [{ "id": "search-matches", "source": "search", "target": "matches" }],
        })
    }
}

fn limited(rule: &Rule) -> String {
    format!("{} ORDER BY matches DESC LIMIT {MAX_ROWS}", rule.search)
}
