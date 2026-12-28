use std::{error::Error, fmt::Debug, future::Future, pin::Pin};

use rsigma_parser::{LogSource, SigmaCollection, SigmaRule};
use sentry_core::TimeRange;
use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::{Counting, Details, Rule, kql};

/// One match of a rule, by column name.
///
/// Every module stores the same columns, because the review of the matches
/// reads them: those of [`Details::columns`], `source_stream`, `device`,
/// `target`, `detail`, `matches`, `first_seen` and `last_seen`. Times are in
/// Unix microseconds.
pub type Match = Map<String, Value>;

pub type ModuleFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, ModuleError>> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum ModuleError {
    /// The log store does not accept the search of a rule. Any other problem
    /// is not about the rule, and must not remove it.
    #[error("the search was rejected: {0}")]
    Rejected(String),
    #[error(transparent)]
    Other(Box<dyn Error + Send + Sync>),
}

impl ModuleError {
    pub fn other(error: impl Error + Send + Sync + 'static) -> Self {
        Self::Other(Box::new(error))
    }
}

/// Connects log-sentry to one kind of log store.
///
/// To support another one, implement this and [`RuleConverter`] in a crate of
/// its own. Downloads, updates, rollbacks and the checks before a rule is
/// installed are the same for all of them.
pub trait DetectionModule: Debug + Send + Sync {
    /// The name of the log store, for people.
    fn name(&self) -> &'static str;

    fn converter(&self) -> &dyn RuleConverter;

    /// Whether the log store can run this rule on a schedule. log-sentry runs
    /// the others itself, every [`crate::INTERVAL_MINUTES`].
    fn schedules(&self, rule: &Rule) -> bool;

    /// Makes the log store run exactly those of `rules` that it can schedule,
    /// and nothing else that log-sentry installed before. What a user added or
    /// turned off there has to stay that way.
    fn install<'a>(&'a self, rules: &'a [Rule]) -> ModuleFuture<'a, ()>;

    /// Runs a rule once and returns at most `limit` matches.
    fn search<'a>(
        &'a self,
        rule: &'a Rule,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Vec<Match>>;

    /// Stores matches in the same place as the rules that the log store runs.
    fn store<'a>(&'a self, matches: &'a [Match]) -> ModuleFuture<'a, ()>;

    /// The connections with the internet, with the most frequent first. Leaves
    /// out those from the internet that the firewall blocked.
    fn connections(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Connections>;

    /// The names that devices looked up, with the most frequent first.
    fn lookups(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Lookups>;
}

/// Turns rules into searches in the language of a log store.
///
/// Rules come from the internet. Their text may only end up in string literals,
/// and a rule that uses anything unknown has to be an error that says so. The
/// errors complete the sentence "this rule ...".
pub trait RuleConverter: Debug + Send + Sync {
    /// Whether there are logs that this kind of Sigma rule is for.
    fn reads(&self, source: &LogSource) -> bool;

    fn sigma(&self, request: &SigmaRequest<'_>) -> Result<SigmaSearch, String>;

    fn sentinel(
        &self,
        query: &kql::Program,
        counting: kql::Counting,
        details: &Details,
    ) -> Result<SentinelSearch, String>;
}

/// A Sigma rule that passed the checks that do not depend on the log store.
#[derive(Debug)]
pub struct SigmaRequest<'a> {
    /// Holds only `rule`.
    pub collection: &'a SigmaCollection,
    pub rule: &'a SigmaRule,
    pub details: &'a Details,
    /// For a rule that counts matches.
    pub counting: Option<&'a Counting>,
    /// How long it counts over, or how much time a run covers if it does not.
    pub minutes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigmaSearch {
    pub search: String,
    /// Only what the rule looks for. Two rules with the same are duplicates.
    pub condition: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentinelSearch {
    pub search: String,
    /// The longest time over which it counts, in microseconds. `None` if it
    /// counts over all the logs that it gets.
    pub span: Option<i64>,
    /// Whether it looks at the time between connections.
    pub regular: bool,
}

#[derive(Debug, Clone)]
pub struct Connections {
    pub rows: Vec<Connection>,
    /// Whether there were more than the limit allowed.
    pub truncated: bool,
    /// The stream that they come from.
    pub source_stream: &'static str,
}

/// How often two addresses were connected through one port.
#[derive(Debug, Clone, Deserialize)]
pub struct Connection {
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    /// `allowed` or `denied`.
    pub action: String,
    pub times: u64,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone)]
pub struct Lookups {
    pub rows: Vec<Lookup>,
    /// Whether there were more than the limit allowed.
    pub truncated: bool,
    /// The stream that they come from.
    pub source_stream: &'static str,
}

/// How often a device looked up a name.
#[derive(Debug, Clone, Deserialize)]
pub struct Lookup {
    pub client: Option<String>,
    pub domain: Option<String>,
    pub times: u64,
    pub first_seen: i64,
    pub last_seen: i64,
}
