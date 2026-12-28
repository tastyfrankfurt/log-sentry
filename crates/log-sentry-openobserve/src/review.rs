//! The searches for the review of the matches.

use std::net::IpAddr;

use log_sentry_detection::{
    Allowed, Blocked, Contact, ModuleFuture, NearLookup, ReviewLogs, RuleMatches, RuleTest, Target,
};
use sentry_core::TimeRange;
use serde::{Deserialize, de::DeserializeOwned};

use crate::{
    OpenObserveClient, SearchError, cef,
    sql::{Param, render},
};

const MATCHES_SQL: &str = include_str!("../sql/sigma_matches.sql");
const REPLAY_SQL: &str = include_str!("../sql/replay_tests.sql");
const TARGET_DNS_SQL: &str = include_str!("../sql/target_dns.sql");
const TARGET_FIREWALL_SQL: &str = include_str!("../sql/target_firewall.sql");
const DEVICE_BLOCKED_SQL: &str = include_str!("../sql/device_blocked.sql");
const DEVICE_FIREWALL_SQL: &str = include_str!("../sql/device_firewall.sql");
const DEVICE_DNS_SQL: &str = include_str!("../sql/device_dns.sql");
const ALERTS_SQL: &str = include_str!("../sql/ips_alerts.sql");

/// The fields of an IPS alert that can hold an address.
pub const ADDRESS_FIELDS: [&str; 4] = ["src", "UNIFIsrcClientIp", "dst", "UNIFIdstClientIp"];
/// The most IPS alerts to look through for an address.
const MAX_ALERTS: usize = 1000;

/// An alert from UniFi's intrusion detection system.
#[derive(Debug, Clone, Deserialize)]
pub struct IpsMessage {
    #[serde(rename = "_timestamp")]
    pub time: i64,
    /// See [`cef`].
    pub message: String,
}

#[derive(Deserialize)]
struct Message {
    message: String,
}

impl OpenObserveClient {
    /// The IPS alerts with the newest first, and whether there were more than
    /// the limit allowed.
    pub async fn ips_alerts(
        &self,
        range: TimeRange,
        limit: usize,
    ) -> Result<(Vec<IpsMessage>, bool), SearchError> {
        let found = self.search(&render(ALERTS_SQL, &[]), range, limit).await?;
        let truncated = found.truncated;
        Ok((found.parse()?, truncated))
    }

    async fn rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        range: TimeRange,
        limit: usize,
    ) -> Result<Vec<T>, SearchError> {
        self.search(sql, range, limit).await?.parse()
    }
}

impl ReviewLogs for OpenObserveClient {
    fn matches(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, RuleMatches> {
        Box::pin(async move {
            match self.search(&render(MATCHES_SQL, &[]), range, limit).await {
                // The stream only exists after the first match.
                Err(error) if error.is_missing_stream() => Ok(RuleMatches::default()),
                found => {
                    let found = found?;
                    Ok(RuleMatches {
                        truncated: found.truncated,
                        rows: found.parse()?,
                    })
                }
            }
        })
    }

    fn rule_tests(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Vec<RuleTest>> {
        Box::pin(async move {
            match self.rows(&render(REPLAY_SQL, &[]), range, limit).await {
                // The stream only exists after the first test.
                Err(error) if error.is_missing_stream() => Ok(Vec::new()),
                found => Ok(found?),
            }
        })
    }

    fn contacts<'a>(
        &'a self,
        target: &'a Target,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Vec<Contact>> {
        Box::pin(async move {
            let sql = match target {
                Target::Address(address) => render(
                    TARGET_FIREWALL_SQL,
                    &[("address", Param::Address(*address))],
                ),
                Target::Domain(domain) => {
                    render(TARGET_DNS_SQL, &[("domain", Param::Domain(domain))])
                }
            };
            Ok(self.rows(&sql, range, limit).await?)
        })
    }

    fn allowed(
        &self,
        source: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<Allowed>> {
        Box::pin(async move {
            let sql = render(DEVICE_FIREWALL_SQL, &[("device", Param::Address(source))]);
            Ok(self.rows(&sql, range, limit).await?)
        })
    }

    fn blocked(
        &self,
        source: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<Blocked>> {
        Box::pin(async move {
            let sql = render(DEVICE_BLOCKED_SQL, &[("device", Param::Address(source))]);
            let rows: Vec<Message> = self.rows(&sql, range, limit).await?;
            Ok(rows
                .iter()
                // A name that looks like a field makes the source unclear.
                .filter(|row| address(&row.message, "UNIFIsrcClientIp") == Some(source))
                .map(|row| {
                    let field = |key| cef::field(&row.message, key).map(str::to_owned);
                    Blocked {
                        dst_ip: field("UNIFIdstDeviceIp"),
                        dst_port: field("dpt"),
                        protocol: field("proto"),
                    }
                })
                .collect())
        })
    }

    fn intrusion_alerts(
        &self,
        about: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<String>> {
        Box::pin(async move {
            let (alerts, _) = self.ips_alerts(range, MAX_ALERTS).await?;
            Ok(alerts
                .into_iter()
                .map(|alert| alert.message)
                .filter(|message| {
                    ADDRESS_FIELDS
                        .iter()
                        .any(|key| address(message, key) == Some(about))
                })
                .take(limit)
                .collect())
        })
    }

    fn lookups_near(
        &self,
        device: IpAddr,
        time: i64,
        window: i64,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<NearLookup>> {
        Box::pin(async move {
            let range = TimeRange {
                start: time.saturating_sub(window),
                end: time.saturating_add(window),
            };
            let sql = render(
                DEVICE_DNS_SQL,
                &[
                    ("device", Param::Address(device)),
                    ("alert_time", Param::Integer(time)),
                ],
            );
            Ok(self.rows(&sql, range, limit).await?)
        })
    }
}

/// The address in a field of a CEF message.
fn address(message: &str, key: &str) -> Option<IpAddr> {
    cef::field(message, key)?.parse().ok()
}
