use log_sentry_detection::{
    Connections, DetectionModule, INTERVAL_MINUTES, Match, ModuleError, ModuleFuture, Origin, Rule,
    RuleConverter,
};
use reqwest::StatusCode;
use rsigma_convert::backends::postgres::string_literal;
use sentry_core::{
    TimeRange,
    http::{HttpError, RetryPolicy},
};
use sentry_detect::{OpenObserveClient, OpenObserveConfig, OpenObserveOptions, SearchError};
use serde_json::Value;
use thiserror::Error;

use crate::{
    ConvertError, SqlConverter,
    pipelines::Pipelines,
    sentinel::PRIVATE,
    sigma::{Stream, firewall_events, one_line},
};

/// Where OpenObserve stores the matches.
pub const ALERT_STREAM: &str = "sigma_alerts";
const CONNECTIONS_SQL: &str = include_str!("../sql/connections.sql");

#[derive(Debug, Error)]
pub enum OpenObserveError {
    #[error(transparent)]
    Http(#[from] HttpError),
    #[error(transparent)]
    Convert(#[from] ConvertError),
}

/// Runs rules in OpenObserve.
#[derive(Debug, Clone)]
pub struct OpenObserve {
    logs: OpenObserveClient,
    pipelines: Pipelines,
    converter: SqlConverter,
}

impl OpenObserve {
    pub fn new(config: &OpenObserveConfig, retry: RetryPolicy) -> Result<Self, OpenObserveError> {
        let options = OpenObserveOptions {
            retry: retry.clone(),
            ..OpenObserveOptions::default()
        };
        Ok(Self {
            logs: OpenObserveClient::new(config, options)?,
            pipelines: Pipelines::new(config, retry)?,
            converter: SqlConverter::new()?,
        })
    }
}

/// Whether a pipeline can run the rule. A pipeline covers each period once, so
/// one for a Sigma rule that counts over a day would only run at midnight.
pub fn schedules(rule: &Rule) -> bool {
    rule.origin != Origin::Sigma || rule.period_minutes <= INTERVAL_MINUTES
}

impl DetectionModule for OpenObserve {
    fn name(&self) -> &'static str {
        "OpenObserve"
    }

    fn converter(&self) -> &dyn RuleConverter {
        &self.converter
    }

    fn schedules(&self, rule: &Rule) -> bool {
        schedules(rule)
    }

    fn install<'a>(&'a self, rules: &'a [Rule]) -> ModuleFuture<'a, ()> {
        Box::pin(async move {
            let scheduled = rules.iter().filter(|rule| schedules(rule));
            self.pipelines
                .install(scheduled)
                .await
                .map_err(ModuleError::other)
        })
    }

    fn search<'a>(
        &'a self,
        rule: &'a Rule,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Vec<Match>> {
        Box::pin(async move {
            match self.logs.search(&rule.search, range, limit).await {
                Ok(found) => Ok(found.rows),
                Err(SearchError::Http(HttpError::Status { status, message }))
                    if status == StatusCode::BAD_REQUEST =>
                {
                    Err(ModuleError::Rejected(message))
                }
                Err(error) => Err(ModuleError::other(error)),
            }
        })
    }

    fn store<'a>(&'a self, matches: &'a [Match]) -> ModuleFuture<'a, ()> {
        Box::pin(async move {
            let rows: Vec<Value> = matches.iter().cloned().map(Value::Object).collect();
            self.logs
                .write(ALERT_STREAM, &rows)
                .await
                .map_err(ModuleError::other)
        })
    }

    fn connections(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Connections> {
        Box::pin(async move {
            let sql = one_line(CONNECTIONS_SQL)
                .replace("{{private}}", &string_literal(PRIVATE))
                .replace("{{events}}", &firewall_events());
            let found = self
                .logs
                .search(&sql, range, limit)
                .await
                .map_err(ModuleError::other)?;
            Ok(Connections {
                truncated: found.truncated,
                rows: found.parse().map_err(ModuleError::other)?,
                source_stream: Stream::Unifi.name(),
            })
        })
    }
}
