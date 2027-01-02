use std::net::IpAddr;

use crate::{OpenObserveClient, OpenObserveConfig, OpenObserveOptions, SearchError};
use log_sentry_detection::{
    Connections, DetectionModule, INTERVAL_MINUTES, Lookup, Lookups, Match, ModuleError,
    ModuleFuture, Origin, Rule, RuleConverter,
};
use reqwest::StatusCode;
use rsigma_convert::backends::postgres::string_literal;
use sentry_core::{
    TimeRange,
    http::{HttpError, RetryPolicy},
};
use serde::de::DeserializeOwned;
use serde_json::Value;
use thiserror::Error;

use crate::{
    ConvertError, SqlConverter,
    dns::unbound_failures,
    pipelines::Pipelines,
    sentinel::{PRIVATE, ending_at},
    sigma::{LOOKUP_STREAMS, Stream, direct_lookups, firewall_events, one_line},
};

/// Where OpenObserve stores the matches.
pub const ALERT_STREAM: &str = "sigma_alerts";
const CONNECTIONS_SQL: &str = include_str!("../sql/connections.sql");
const LOOKUPS_SQL: &str = include_str!("../sql/lookups.sql");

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
    pub(crate) logs: OpenObserveClient,
    pub(crate) pipelines: Pipelines,
    converter: SqlConverter,
    /// Set if there are logs of Unbound: the resolvers that may ask it.
    unbound: Option<Vec<IpAddr>>,
    real_time: bool,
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
            unbound: None,
            real_time: false,
        })
    }

    /// Checks each lookup in Pi-hole as it arrives, for the rules where that is
    /// possible and worth it. Those run in one pipeline that all of Pi-hole's logs
    /// go through, so this is off unless it is asked for.
    #[must_use]
    pub fn with_real_time(mut self, real_time: bool) -> Self {
        self.real_time = real_time;
        self
    }

    /// The name of a pipeline that is not from log-sentry and already checks
    /// Pi-hole's logs in real time. OpenObserve allows only one, so the rules then
    /// stay on their schedule.
    pub async fn other_real_time_pipeline(&self) -> Result<Option<String>, HttpError> {
        self.pipelines.other_real_time().await
    }

    /// Also looks at what devices asked Unbound without going through Pi-hole,
    /// if there are such logs. `allowed` has Pi-hole's address, and `range` is
    /// where to look for the logs. Returns whether there are any.
    pub async fn add_unbound(
        &mut self,
        allowed: Vec<IpAddr>,
        range: TimeRange,
    ) -> Result<bool, SearchError> {
        match self.logs.search(&direct_lookups(&allowed), range, 1).await {
            Err(error) if error.is_missing_stream() => return Ok(false),
            found => found?,
        };
        // A search in two streams fails if one of them is missing.
        match self.logs.search(&Self::lookups_in_pihole(), range, 1).await {
            Err(error) if error.is_missing_stream() => {}
            found => {
                found?;
                self.converter = self.converter.clone().with_unbound(&allowed);
                if self.unbound_answers(range).await? {
                    self.converter = self.converter.clone().with_unbound_answers();
                }
            }
        }
        self.unbound = Some(allowed);
        Ok(true)
    }

    /// Whether Unbound logs how it answered, which is a setting of its own. The
    /// field does not exist if it never did.
    async fn unbound_answers(&self, range: TimeRange) -> Result<bool, SearchError> {
        match self.logs.search(&unbound_failures(), range, 1).await {
            Err(error) if error.is_missing_field("rcode") => Ok(false),
            found => Ok(!found?.rows.is_empty()),
        }
    }

    fn lookups_in_pihole() -> String {
        one_line(LOOKUPS_SQL).replace("{{lookups}}", &Stream::Pihole.source())
    }

    /// The rows, and whether there were more than the limit allowed.
    pub(crate) async fn rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        range: TimeRange,
        limit: usize,
    ) -> Result<(Vec<T>, bool), ModuleError> {
        let found = match self.logs.search(sql, range, limit).await {
            // Not everyone has both a UniFi firewall and a Pi-hole.
            Err(error) if error.is_missing_stream() => return Ok((Vec::new(), false)),
            found => found.map_err(ModuleError::other)?,
        };
        let truncated = found.truncated;
        Ok((found.parse().map_err(ModuleError::other)?, truncated))
    }
}

/// Whether a pipeline can run the rule. A pipeline covers each period once, so
/// one for a Sigma rule that counts over a day would only run at midnight. For the
/// same reason it cannot look back further than it did the last time.
fn schedules(rule: &Rule) -> bool {
    rule.look_back_minutes.is_none()
        && (rule.origin != Origin::Sigma || rule.period_minutes <= INTERVAL_MINUTES)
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
            let rules: Vec<&Rule> = rules.iter().filter(|rule| schedules(rule)).collect();
            self.pipelines
                .install(&rules, self.real_time)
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
            let sql = ending_at(&rule.search, range.end);
            match self.logs.search(&sql, range, limit).await {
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
            let (rows, truncated) = self.rows(&sql, range, limit).await?;
            Ok(Connections {
                rows,
                truncated,
                source_stream: Stream::Unifi.name(),
            })
        })
    }

    fn lookups(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Lookups> {
        Box::pin(async move {
            let (mut rows, mut truncated) =
                self.rows(&Self::lookups_in_pihole(), range, limit).await?;
            let mut source_stream = Stream::Pihole.name();
            if let Some(allowed) = &self.unbound {
                let direct = format!("({})", direct_lookups(allowed));
                let sql = one_line(LOOKUPS_SQL).replace("{{lookups}}", &direct);
                let (more, cut) = self.rows::<Lookup>(&sql, range, limit).await?;
                // Those without a filter come first, in case there are too many.
                rows.splice(0..0, more);
                truncated |= cut || rows.len() > limit;
                rows.truncate(limit);
                source_stream = LOOKUP_STREAMS;
            }
            Ok(Lookups {
                rows,
                truncated,
                source_stream,
            })
        })
    }
}
