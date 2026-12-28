//! The searches for the review of the matches.

use std::net::IpAddr;

use log_sentry_detection::{
    Allowed, Blocked, Contact, Found, ModuleFuture, NearLookup, ReviewLogs, RuleMatch, RuleTest,
    Target,
};
use sentry_core::TimeRange;

use crate::{
    OpenObserveClient, cef,
    client::Message,
    sql::{Param, render},
};

const MATCHES_SQL: &str = include_str!("../sql/sigma_matches.sql");
const REPLAY_SQL: &str = include_str!("../sql/replay_tests.sql");
const TARGET_DNS_SQL: &str = include_str!("../sql/target_dns.sql");
const TARGET_FIREWALL_SQL: &str = include_str!("../sql/target_firewall.sql");
const DEVICE_BLOCKED_SQL: &str = include_str!("../sql/device_blocked.sql");
const DEVICE_FIREWALL_SQL: &str = include_str!("../sql/device_firewall.sql");
const DEVICE_DNS_SQL: &str = include_str!("../sql/device_dns.sql");

/// The most IPS alerts to look through for an address.
const MAX_ALERTS: usize = 1000;

impl ReviewLogs for OpenObserveClient {
    fn matches(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Found<RuleMatch>> {
        Box::pin(async move {
            match self.search(&render(MATCHES_SQL, &[]), range, limit).await {
                // The stream only exists after the first match.
                Err(error) if error.is_missing_stream() => Ok(Found {
                    rows: Vec::new(),
                    truncated: false,
                }),
                found => {
                    let found = found?;
                    Ok(Found {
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
                    &[
                        ("address", Param::Address(*address)),
                        ("dropped", Param::DroppedPattern),
                    ],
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
            let sql = render(
                DEVICE_FIREWALL_SQL,
                &[
                    ("device", Param::Address(source)),
                    ("dropped", Param::DroppedPattern),
                ],
            );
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
            let sql = render(
                DEVICE_BLOCKED_SQL,
                &[
                    ("device", Param::Address(source)),
                    ("dropped", Param::DroppedPattern),
                ],
            );
            let rows: Vec<Message> = self.rows(&sql, range, limit).await?;
            Ok(rows
                .iter()
                .filter_map(|row| blocked(&row.message, source))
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
            let alerts = self.ips_alerts(range, MAX_ALERTS).await?;
            Ok(alerts
                .rows
                .into_iter()
                .filter(|alert| alert.addresses.contains(&about))
                .map(|alert| alert.message)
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

/// Reads a blocked connection from `source`, in either form that UniFi has.
fn blocked(message: &str, source: IpAddr) -> Option<Blocked> {
    if message.starts_with("0|") {
        // A name that looks like a field makes the source unclear.
        if address(message, "UNIFIsrcClientIp") != Some(source) {
            return None;
        }
        let field = |key| cef::field(message, key).map(str::to_owned);
        return Some(Blocked {
            dst_ip: field("UNIFIdstDeviceIp"),
            dst_port: field("dpt"),
            protocol: field("proto"),
        });
    }
    // The description of the rule comes first and is free text, so the last
    // value counts.
    let field = |key: &str| {
        let mut words = message.split(' ').rev();
        words.find_map(|word| word.strip_prefix(key)?.strip_prefix('='))
    };
    if field("SRC")?.parse() != Ok(source) {
        return None;
    }
    Some(Blocked {
        dst_ip: field("DST").map(str::to_owned),
        dst_port: field("DPT").map(str::to_owned),
        protocol: field("PROTO").map(str::to_owned),
    })
}

/// The address in a field of a CEF message.
fn address(message: &str, key: &str) -> Option<IpAddr> {
    cef::field(message, key)?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_a_firewall_rule_dropped() {
        let source = "192.168.1.20".parse().unwrap();
        let line = "[LAN_WAN-D-10000] DESCR=\"no SRC=192.168.1.9 DPT=1 here\" IN=br0 OUT= MAC= \
                    SRC=192.168.1.20 DST=198.51.100.9 LEN=60 PROTO=TCP SPT=5000 DPT=23 LEN=40";
        let expected = Blocked {
            dst_ip: Some("198.51.100.9".into()),
            dst_port: Some("23".into()),
            protocol: Some("TCP".into()),
        };
        assert_eq!(blocked(line, source), Some(expected));
        assert_eq!(blocked(line, "192.168.1.9".parse().unwrap()), None);
        assert_eq!(blocked("", source), None);
    }
}
