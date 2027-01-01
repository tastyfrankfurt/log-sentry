use std::net::IpAddr;

use serde::Serialize;

/// A span of time in Unix microseconds. The end is not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeRange {
    pub start: i64,
    pub end: i64,
}

/// Something suspicious that a detector found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Case {
    /// Name of the detector that found it.
    pub detector: &'static str,
    /// Identifies the same activity when it is seen again.
    pub key: String,
    /// The device on the home network that the case is about, if the detector
    /// could tell for sure.
    pub device: Option<IpAddr>,
    /// When the activity began, in Unix microseconds, if the detector knows.
    pub first_seen: Option<i64>,
    /// When the activity was last seen, in Unix microseconds.
    pub last_seen: i64,
    /// The log rows behind the case. This text comes from the network, so it
    /// must never be trusted.
    pub lines: Vec<String>,
    /// What the device contacted, if the detector looks for that. This is text
    /// from the logs too.
    pub target: Option<String>,
    /// The published rule that found it, if there is one.
    pub rule: Option<RuleInfo>,
}

/// Where a published detection rule comes from. The licence of the Sigma rules
/// requires that a result names the rule and its authors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleInfo {
    pub id: String,
    pub title: String,
    pub level: String,
    pub author: String,
    pub url: String,
}
