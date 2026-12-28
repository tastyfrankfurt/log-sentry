//! What a test of the installed rules needs from a log store.

use std::net::IpAddr;

use sentry_core::TimeRange;
use serde::{Deserialize, Serialize};

use crate::{DetectionModule, Domain, ModuleFuture, Rule};

/// The domains that a resolver has to answer itself, see RFC 6761 and 7686.
const LOCAL: [&str; 4] = [".test", ".invalid", ".localhost", ".onion"];

/// Lets `sentry-cli replay` test the rules from end to end.
///
/// The searches here find nothing, and do not fail, if there are no logs or
/// matches yet.
pub trait ReplayLogs: DetectionModule {
    /// How each rule is installed, in the same order. This changes nothing.
    fn status<'a>(&'a self, rules: &'a [Rule]) -> ModuleFuture<'a, Vec<RuleStatus>>;

    /// Works out from the installed search of a Sigma rule which activity it
    /// should react to, or says why that is not possible.
    fn trigger(&self, rule: &Rule) -> Result<Trigger, String>;

    /// Who looked up a name, as it is in the log.
    fn looked_up_by<'a>(
        &'a self,
        name: &'a Domain,
        range: TimeRange,
    ) -> ModuleFuture<'a, Option<String>>;

    /// The stored matches about a device.
    fn matches_about(
        &self,
        device: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<RuleHit>>;

    /// Runs the search of a rule now, without storing what it finds.
    fn try_rule<'a>(
        &'a self,
        rule: &'a Rule,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Vec<RuleHit>>;

    /// How much each rule stored about each device.
    fn stored(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Vec<StoredMatches>>;

    /// How many connections of each kind the firewall logged.
    fn traffic(&self, range: TimeRange) -> ModuleFuture<'_, Vec<Traffic>>;

    /// The addresses that tests used.
    fn test_devices(&self, range: TimeRange) -> ModuleFuture<'_, Vec<String>>;

    /// Keeps the records where [`crate::ReviewLogs::rule_tests`] finds them.
    fn store_tests<'a>(&'a self, records: &'a [TestRecord]) -> ModuleFuture<'a, ()>;
}

/// How a rule is installed in the log store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleStatus {
    Running,
    TurnedOff,
    Missing,
    /// It runs another search than the rule has.
    Different,
}

/// What makes a rule match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger {
    pub activity: Activity,
    /// For a rule that counts. Without one, a single time is enough.
    pub count: Option<Count>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Activity {
    Lookup {
        name: String,
        /// The type of record, such as `A`.
        record: String,
    },
    Connection {
        source: Option<String>,
        target: Option<String>,
        port: Option<u16>,
        /// Whether the firewall has to block it.
        blocked: bool,
    },
}

impl Activity {
    /// Whether a resolver answers this lookup without asking the internet.
    pub fn stays_local(&self) -> bool {
        matches!(self, Self::Lookup { name, .. } if LOCAL.iter().any(|end| name.ends_with(end)))
    }
}

/// A rule matches when there is more than this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    pub what: Counted,
    pub more_than: u64,
    pub minutes: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    Times,
    Targets,
    Ports,
}

/// A match of one rule.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleHit {
    pub rule_id: String,
    pub device: Option<String>,
    pub target: Option<String>,
    pub last_seen: i64,
}

/// The matches of one rule on one device.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct StoredMatches {
    pub rule_id: String,
    pub rule_title: Option<String>,
    pub device: Option<String>,
    pub matches: u64,
    pub stored_at: i64,
}

/// How many connections of one kind the firewall logged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traffic {
    pub direction: Direction,
    pub blocked: bool,
    pub times: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From a home device to the internet.
    Outbound,
    /// From the internet to a home device.
    Inbound,
    /// Inside the home network.
    Local,
    /// Between other addresses, such as the public one of the home.
    External,
}

/// The test of one rule, for the log store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TestRecord {
    pub run_id: String,
    pub started_at: i64,
    pub ended_at: i64,
    pub device: IpAddr,
    pub rule_id: String,
    pub rule_title: String,
    pub rule_level: &'static str,
    /// Empty if the matches of the rule have no target.
    pub target: String,
    pub result: TestResult,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestResult {
    Running,
    Passed,
    Failed,
    NotTested,
}
