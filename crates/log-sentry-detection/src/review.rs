//! What the review of the matches needs to know from a log store.

use std::{fmt::Debug, net::IpAddr, time::Duration};

use sentry_core::TimeRange;
use serde::Deserialize;

use crate::ModuleFuture;

/// Reads the matches of the rules, and other logs about them.
///
/// The text in the answers comes from the logs, so it is untrusted. Only
/// addresses and [`Target`]s go the other way, never free text.
pub trait ReviewLogs: Debug + Send + Sync {
    /// What the rules matched, one row for each rule, device and target, with
    /// the most serious first. There are none if no rule has ever matched.
    fn matches(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Found<RuleMatch>>;

    /// The tests of the rules by `sentry-cli replay` that ran in `range`.
    fn rule_tests(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Vec<RuleTest>>;

    /// The devices that contacted a target, with the most frequent first.
    fn contacts<'a>(
        &'a self,
        target: &'a Target,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Vec<Contact>>;

    /// What an address connected to through the firewall, with the most
    /// frequent first.
    fn allowed(
        &self,
        source: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<Allowed>>;

    /// The connections from an address that the firewall blocked, with the
    /// newest first. One whose source is not clear is left out.
    fn blocked(
        &self,
        source: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<Blocked>>;

    /// The alerts of the intrusion detection system that name an address, with
    /// the newest first, as they are in the logs.
    fn intrusion_alerts(
        &self,
        address: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<String>>;

    /// What a device looked up at most `window` before or after `time`, with
    /// the closest first.
    fn lookups_near(
        &self,
        device: IpAddr,
        time: i64,
        window: i64,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<NearLookup>>;

    /// How much a device looked up in each `part` of `range`, counted back from
    /// the end. A part without lookups is left out.
    fn lookup_history(
        &self,
        device: IpAddr,
        range: TimeRange,
        part: Duration,
    ) -> ModuleFuture<'_, Vec<LookupCount>>;

    /// The names that a device looked up in `range`, those that do not exist
    /// first, and then the most frequent ones.
    fn lookup_names(
        &self,
        device: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<LookupName>>;

    /// The connections from an address in each `part` of `range`, counted back
    /// from the end, and how many of them went to `target`. A part without
    /// connections is left out.
    fn connection_history(
        &self,
        source: IpAddr,
        target: Option<IpAddr>,
        range: TimeRange,
        part: Duration,
    ) -> ModuleFuture<'_, Vec<ConnectionCount>>;
}

/// What a device contacted. A name from a log has to be parsed into this before
/// it can be searched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Address(IpAddr),
    Domain(Domain),
}

impl Target {
    pub fn parse(text: &str) -> Option<Self> {
        match text.parse() {
            Ok(address) => Some(Self::Address(address)),
            Err(_) => Domain::parse(text).map(Self::Domain),
        }
    }
}

/// A domain name with only letters, digits, dots, hyphens and underscores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Domain(String);

impl Domain {
    pub fn parse(text: &str) -> Option<Self> {
        let valid = (1..=253).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        valid.then(|| Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The rows that a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found<T> {
    pub rows: Vec<T>,
    /// Whether there were more than the limit allowed.
    pub truncated: bool,
}

/// What a rule matched for one device and target.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleMatch {
    pub rule_id: String,
    /// `None` if the source is an address on the internet.
    pub device: Option<String>,
    pub target: Option<String>,
    pub detail: Option<String>,
    pub title: String,
    pub level: String,
    pub author: String,
    pub about: Option<String>,
    pub url: String,
    pub source_stream: String,
    pub matches: u64,
    /// When the activity began, if the rule says so.
    #[serde(default)]
    pub first_seen: Option<i64>,
    pub last_seen: i64,
}

/// A test of a rule by `sentry-cli replay`.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleTest {
    pub rule_id: String,
    pub device: String,
    /// Empty if the rule counts, because its matches have no target.
    pub target: String,
    pub started_at: i64,
    pub ended_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Contact {
    pub device: Option<String>,
    pub times: u64,
    pub first_seen: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Allowed {
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    pub times: u64,
    pub first_seen: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub dst_ip: Option<String>,
    pub dst_port: Option<String>,
    pub protocol: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NearLookup {
    pub domain: String,
    #[serde(default)]
    pub qtype: String,
    pub queries: u64,
    /// As it is in the log.
    pub first_seen: String,
}

/// The lookups of a device in one part of the time.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LookupCount {
    /// 0 is the last part, and 1 the one before it.
    pub part: u32,
    pub lookups: u64,
    /// How many different names these were.
    pub names: u64,
    /// How many of the names do not exist.
    pub missing: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct LookupName {
    pub domain: String,
    pub times: u64,
    /// Whether the name does not exist.
    pub missing: bool,
}

/// The connections from an address in one part of the time.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ConnectionCount {
    /// 0 is the last part, and 1 the one before it.
    pub part: u32,
    pub allowed: u64,
    pub blocked: u64,
    /// How many went to the target, whether they were allowed or not.
    pub to_target: u64,
    /// In how many different hours that was.
    pub target_hours: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_plain_targets() {
        assert_eq!(
            Target::parse("fd00::1"),
            Some(Target::Address("fd00::1".parse().unwrap()))
        );
        assert!(matches!(
            Target::parse("_dmarc.a-b.example"),
            Some(Target::Domain(_))
        ));
        for text in ["", "a'b.example", "a b", "a\\b", "b\u{fc}cher.example"] {
            assert_eq!(Target::parse(text), None, "{text}");
        }
        assert_eq!(Target::parse(&"a".repeat(254)), None);
    }
}
