//! What the basic checks need to know from a log store.

use std::{fmt, net::IpAddr, time::Duration};

use sentry_core::TimeRange;
use serde::Deserialize;

use crate::{Found, ModuleFuture, ReviewLogs};

/// Finds activity for the checks that do not need a rule. They also use
/// [`ReviewLogs::lookups_near`].
///
/// As there, the text in the answers is untrusted, and only checked values go
/// the other way.
pub trait CheckLogs: ReviewLogs {
    /// The alerts of the intrusion detection system, with the newest first.
    fn alerts(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Found<IntrusionAlert>>;

    /// The latest address that a device had in `range`.
    fn address_of<'a>(&'a self, mac: &'a Mac, range: TimeRange)
    -> ModuleFuture<'a, Option<IpAddr>>;

    /// The home devices that sent DNS or DNS over TLS straight to the internet,
    /// with the latest first. Those in `allowed` are left out.
    fn dns_senders<'a>(
        &'a self,
        allowed: &'a [IpAddr],
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Found<DnsSender>>;

    /// The log lines about the DNS that a device sent straight to the internet,
    /// with the newest first.
    fn sent_dns(
        &self,
        device: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<String>>;

    /// What home devices asked the network's own resolver, such as Unbound,
    /// without going through the DNS filter in front of it. The latest come
    /// first. Lookups from an address in `allowed` are left out, which is how
    /// those that went through the filter look. There are none if the store has
    /// no logs of such a resolver.
    fn direct_lookups<'a>(
        &'a self,
        allowed: &'a [IpAddr],
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Found<DirectLookup>>;

    /// The home devices that looked up a name that does not exist more than
    /// `more_than` times within one `period`, with the latest first. The periods
    /// follow each other, so one that starts before `range` is not complete.
    /// Each device is only in here once.
    fn failed_lookups(
        &self,
        range: TimeRange,
        period: Duration,
        more_than: u32,
        limit: usize,
    ) -> ModuleFuture<'_, Found<FailedLookups>>;
}

/// An alert from an intrusion detection system.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IntrusionAlert {
    pub time: i64,
    /// As it is in the log.
    pub message: String,
    /// The id of what it detected.
    pub signature: Option<String>,
    /// The addresses that it names, with the source before the destination.
    pub addresses: Vec<IpAddr>,
    /// The device, for an alert that only has its MAC address.
    pub mac: Option<Mac>,
    /// Whether the message can be read in more than one way, so that the
    /// signature or the device could be wrong or missing.
    pub ambiguous: bool,
}

/// A device that sent DNS straight to the internet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsSender {
    pub device: IpAddr,
    pub last_seen: i64,
}

/// A name that a device looked up without the DNS filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectLookup {
    pub device: IpAddr,
    /// As it is in the log, without a dot at the end.
    pub domain: String,
    /// The type of record, such as `A`.
    pub qtype: String,
    pub queries: u64,
    pub last_seen: i64,
    /// Whether the DNS filter blocked this name for any device, in `range` or
    /// up to a day before it.
    pub blocked: bool,
}

/// A device that looked up many names that do not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedLookups {
    pub device: IpAddr,
    /// How many lookups failed in the latest period that went over the limit.
    pub times: u64,
    /// How many different names those were for.
    pub names: u64,
    pub last_seen: i64,
    /// Some of the names, with the most frequent first.
    pub examples: Vec<FailedName>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct FailedName {
    /// As it is in the log.
    pub domain: String,
    pub qtype: String,
    pub queries: u64,
}

/// A MAC address in lower case, such as `02:00:5e:00:53:01`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mac(String);

impl Mac {
    pub fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split(':').collect();
        let valid = parts.len() == 6
            && parts
                .iter()
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()));
        valid.then(|| Self(text.to_ascii_lowercase()))
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accepts_real_mac_addresses() {
        assert_eq!(
            Mac::parse("02:00:5E:00:53:01"),
            Some(Mac("02:00:5e:00:53:01".into()))
        );
        for text in [
            "",
            "02:00:5e:00:53",
            "02:00:5e:00:53:0'",
            "02:00:5e:00:53:001",
        ] {
            assert_eq!(Mac::parse(text), None, "{text}");
        }
    }
}
