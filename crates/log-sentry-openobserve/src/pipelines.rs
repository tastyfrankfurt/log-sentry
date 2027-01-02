use std::{borrow::Cow, collections::BTreeMap, time::Duration};

use crate::{Credentials, OpenObserveConfig};
use log_sentry_detection::{DELAY_MINUTES, Origin, Rule, RuleStatus};
use reqwest::{Method, RequestBuilder, StatusCode, Url};
use secrecy::ExposeSecret;
use sentry_core::http::{self, HttpError, RetryPolicy, read_json, send};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use crate::{
    ALERT_STREAM,
    realtime::{self, FUNCTION, PIPELINE, SOURCE},
    sigma::without_pihole,
};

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

/// The pipeline that checks lookups as they arrive.
#[derive(Debug, Clone)]
struct RealTime {
    pipeline_id: String,
    version: i64,
    enabled: bool,
    nodes: Value,
    edges: Value,
}

/// What is in OpenObserve now.
#[derive(Debug, Default)]
struct Found {
    /// The scheduled pipelines that belong to log-sentry, by rule id.
    scheduled: BTreeMap<String, Installed>,
    real_time: Option<RealTime>,
    /// The name of a real-time pipeline of someone else for the same logs.
    other_real_time: Option<String>,
}

/// Reads and changes log-sentry's pipelines in OpenObserve.
#[derive(Debug, Clone)]
pub(crate) struct Pipelines {
    http: reqwest::Client,
    url: Url,
    functions: Url,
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
    #[serde(default)]
    nodes: Value,
    #[serde(default)]
    edges: Value,
}

#[derive(Deserialize)]
struct Functions {
    list: Vec<Function>,
}

#[derive(Deserialize)]
struct Function {
    name: String,
    function: String,
}

#[derive(Deserialize)]
struct Source {
    source_type: Option<String>,
    stream_name: Option<String>,
    stream_type: Option<String>,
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
        let url = |last: &str| {
            let mut url = http::parse_base_url(&config.url)?;
            url.path_segments_mut()
                .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
                .pop_if_empty()
                .extend(["api", &config.org, last]);
            Ok::<_, HttpError>(url)
        };
        Ok(Self {
            http: http::client(Duration::from_secs(5))?,
            url: url("pipelines")?,
            functions: url("functions")?,
            org: config.org.clone(),
            credentials: config.credentials.clone(),
            retry,
        })
    }

    /// Looks up the pipelines of `rules`, in the same order.
    pub(crate) async fn status(&self, rules: &[Rule]) -> Result<Vec<RuleStatus>, HttpError> {
        let found = self.list().await?;
        let scheduled = |rule: &Rule| match found.scheduled.get(&rule.id) {
            None => RuleStatus::Missing,
            Some(found) if !found.enabled => RuleStatus::TurnedOff,
            Some(found) if !found.runs(rule) => RuleStatus::Different,
            Some(_) => RuleStatus::Running,
        };
        let real_time = match &found.real_time {
            Some(pipeline) => self.function().await?.map(|text| (pipeline, text)),
            None => None,
        };
        Ok(rules
            .iter()
            .map(|rule| {
                let Some((pipeline, text)) = &real_time else {
                    return scheduled(rule);
                };
                if !realtime::block(rule).is_some_and(|block| text.contains(&block)) {
                    return scheduled(rule);
                }
                if !pipeline.enabled {
                    return RuleStatus::TurnedOff;
                }
                if !pipeline.is_whole() {
                    return RuleStatus::Different;
                }
                direct_part(rule).map_or(RuleStatus::Running, |rule| scheduled(&rule))
            })
            .collect())
    }

    pub(crate) async fn other_real_time(&self) -> Result<Option<String>, HttpError> {
        Ok(self.list().await?.other_real_time)
    }

    async fn list(&self) -> Result<Found, HttpError> {
        let list: List = self
            .retry
            .run("list pipelines", HttpError::is_retryable, || async {
                read_json(send(self.request(Method::GET, self.url.clone())).await?).await
            })
            .await?;
        let mut found = Found::default();
        for item in list.list {
            if item.name == PIPELINE {
                found.real_time = Some(RealTime {
                    pipeline_id: item.pipeline_id,
                    version: item.version,
                    enabled: item.enabled,
                    nodes: item.nodes,
                    edges: item.edges,
                });
            } else if item.source.is_real_time_for_lookups() {
                found.other_real_time = Some(item.name);
            } else if let Some((id, installed)) = item.scheduled() {
                found.scheduled.insert(id, installed);
            }
        }
        Ok(found)
    }

    /// The text of the function that checks lookups as they arrive.
    async fn function(&self) -> Result<Option<String>, HttpError> {
        let functions: Functions = self
            .retry
            .run("list functions", HttpError::is_retryable, || async {
                read_json(send(self.request(Method::GET, self.functions.clone())).await?).await
            })
            .await?;
        let mut functions = functions.list.into_iter();
        Ok(functions
            .find(|function| function.name == FUNCTION)
            .map(|function| function.function))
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

    async fn delete(&self, pipeline_id: &str) -> Result<(), HttpError> {
        let url = below(&self.url, pipeline_id)?;
        send(self.request(Method::DELETE, url)).await?;
        Ok(())
    }

    /// Makes the pipelines match `rules`. With `real_time`, those that can be
    /// checked as the logs arrive run in one pipeline, and the others on a schedule.
    ///
    /// A rule that moves from one to the other runs in both for a moment, and never
    /// in neither.
    pub(crate) async fn install(&self, rules: &[&Rule], real_time: bool) -> Result<(), HttpError> {
        let mut found = self.list().await?;
        let mut blocks = Vec::new();
        let mut scheduled: Vec<Cow<'_, Rule>> = Vec::new();
        for rule in rules {
            let old = found.scheduled.get(&rule.id);
            // One that the user turned off has to stay off.
            let wanted = real_time && old.is_none_or(|old| old.enabled);
            match realtime::block(rule).filter(|_| wanted) {
                Some(block) => {
                    blocks.push(block);
                    scheduled.extend(direct_part(rule).map(Cow::Owned));
                }
                None => scheduled.push(Cow::Borrowed(rule)),
            }
        }
        let is_live = !blocks.is_empty() && self.install_real_time(&found, &blocks).await?;
        if !is_live {
            scheduled = rules.iter().map(|rule| Cow::Borrowed(*rule)).collect();
        }

        for rule in &scheduled {
            match found.scheduled.remove(&rule.id) {
                Some(old) if old.runs(rule) => {}
                Some(old) => self.update(&old, rule).await?,
                None => self.create(rule).await?,
            }
        }
        for old in found.scheduled.values() {
            self.delete(&old.pipeline_id).await?;
        }
        if let Some(old) = found.real_time.filter(|_| !is_live) {
            self.delete(&old.pipeline_id).await?;
            // Nothing uses it any more, so it does no harm if it stays.
            let url = below(&self.functions, FUNCTION)?;
            if let Err(error) = send(self.request(Method::DELETE, url)).await {
                warn!(
                    error = &error as &dyn std::error::Error,
                    "could not remove the function {FUNCTION}"
                );
            }
        }
        Ok(())
    }

    /// Returns whether the rules run in real time. If OpenObserve does not allow
    /// that, they have to stay on their schedule.
    async fn install_real_time(&self, found: &Found, blocks: &[String]) -> Result<bool, HttpError> {
        if let Some(name) = &found.other_real_time {
            warn!(
                pipeline = name,
                "{SOURCE} already has a real-time pipeline, so the rules stay on their schedule"
            );
            return Ok(false);
        }
        match self.save_real_time(found.real_time.as_ref(), blocks).await {
            Ok(()) => {}
            Err(HttpError::Status { status, message }) if status == StatusCode::BAD_REQUEST => {
                warn!(
                    message,
                    "OpenObserve refused the real-time pipeline, so the rules stay on their schedule"
                );
                return Ok(false);
            }
            Err(error) => return Err(error),
        }
        if found.real_time.as_ref().is_some_and(|old| !old.enabled) {
            warn!("the pipeline {PIPELINE} is turned off in OpenObserve, and so are its rules");
        } else {
            info!(rules = blocks.len(), "these rules run in real time");
        }
        Ok(true)
    }

    async fn save_real_time(
        &self,
        old: Option<&RealTime>,
        blocks: &[String],
    ) -> Result<(), HttpError> {
        let text = realtime::function(blocks);
        let body = json!({ "name": FUNCTION, "function": text, "params": "row", "transType": 0 });
        // OpenObserve also updates the pipeline that uses the function.
        match self.function().await? {
            Some(old) if old == text => {}
            Some(_) => {
                let url = below(&self.functions, FUNCTION)?;
                send(self.request(Method::PUT, url).json(&body)).await?;
            }
            None => {
                let url = self.functions.clone();
                send(self.request(Method::POST, url).json(&body)).await?;
            }
        }
        let (method, body) = match old {
            Some(old) if old.is_whole() => return Ok(()),
            Some(old) => (
                Method::PUT,
                realtime::pipeline(&self.org, &old.pipeline_id, old.version, old.enabled),
            ),
            None => (Method::POST, realtime::pipeline(&self.org, "", 0, true)),
        };
        send(self.request(method, self.url.clone()).json(&body)).await?;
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

impl Listed {
    fn scheduled(self) -> Option<(String, Installed)> {
        let id = self.name.strip_prefix(PREFIX)?.to_owned();
        let installed = Installed {
            pipeline_id: self.pipeline_id,
            version: self.version,
            enabled: self.enabled,
            sql: self.source.query_condition?.sql?,
            period: self.source.trigger_condition.and_then(|t| t.period),
        };
        Some((id, installed))
    }
}

impl Source {
    fn is_real_time_for_lookups(&self) -> bool {
        self.source_type.as_deref() == Some("realtime")
            && self.stream_name.as_deref() == Some(SOURCE)
            && self.stream_type.as_deref().is_none_or(|it| it == "logs")
    }
}

impl RealTime {
    /// Whether it still has all its parts. Without the way back to the source,
    /// OpenObserve would throw the logs away.
    fn is_whole(&self) -> bool {
        realtime::is_whole(&self.nodes, &self.edges)
    }
}

/// What is left of a rule for the schedule if Pi-hole's lookups are checked in
/// real time: those that were sent straight to Unbound.
fn direct_part(rule: &Rule) -> Option<Rule> {
    Some(Rule {
        search: without_pihole(&rule.search)?,
        ..rule.clone()
    })
}

fn below(url: &Url, name: &str) -> Result<Url, HttpError> {
    let mut url = url.clone();
    url.path_segments_mut()
        .map_err(|()| HttpError::InvalidUrl("the URL cannot have a path".into()))?
        .push(name);
    Ok(url)
}

fn limited(rule: &Rule) -> String {
    format!("{} ORDER BY matches DESC LIMIT {MAX_ROWS}", rule.search)
}
