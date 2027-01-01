//! Fills values from logs into searches, so that they cannot change them.

use std::{fmt, net::IpAddr};

use log_sentry_detection::{Domain, Mac};

/// Matches private, loopback, link-local and multicast addresses.
const PRIVATE: &str = r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|22[4-9]\.|23[0-9]\.|255\.|::1$|[fF][cCdDfF]|[fF][eE][89aAbB])";

/// Matches the start of a firewall line whose rule drops or rejects. UniFi puts
/// that in the rule's name, such as `[LAN_WAN-D-10000]`. The description after it
/// is free text, so nothing behind the first "=" is looked at.
pub(crate) const DROPPED: &str = r"^[^=]*\[[^\]=]*-[DR]-[0-9]+\]";

/// A value that is safe to put into a query.
///
/// Values from logs are untrusted, so there is no variant for free text: they
/// have to be parsed into one of these types first.
#[derive(Debug, Clone)]
pub enum Param<'a> {
    Integer(i64),
    Address(IpAddr),
    Addresses(&'a [IpAddr]),
    Mac(&'a Mac),
    Domain(&'a Domain),
    PrivatePattern,
    DroppedPattern,
}

impl fmt::Display for Param<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(value) => write!(f, "{value}"),
            Self::Address(value) => write!(f, "'{value}'"),
            // An empty list is not valid SQL, and no address is ''.
            Self::Addresses([]) => f.write_str("''"),
            Self::Addresses(values) => {
                for (index, value) in values.iter().enumerate() {
                    let comma = if index == 0 { "" } else { ", " };
                    write!(f, "{comma}'{value}'")?;
                }
                Ok(())
            }
            Self::Domain(value) => write!(f, "'{}'", value.as_str()),
            Self::Mac(value) => write!(f, "'{value}'"),
            Self::PrivatePattern => write!(f, "'{PRIVATE}'"),
            Self::DroppedPattern => write!(f, "'{DROPPED}'"),
        }
    }
}

/// Drops the comment lines and fills in each `{{name}}`.
pub fn render(template: &str, params: &[(&str, Param<'_>)]) -> String {
    let mut sql = template
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for (name, value) in params {
        sql = sql.replace(&format!("{{{{{name}}}}}"), &value.to_string());
    }
    sql
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UniFi reports `SELECT` with `CONCAT` in a request as a possible SQL
    /// injection, so log-sentry would raise the alerts that it then reads.
    #[test]
    fn queries_do_not_look_like_an_sql_injection() {
        for sql in [
            include_str!("../sql/bypass_devices.sql"),
            include_str!("../sql/bypass_lines.sql"),
            include_str!("../sql/answers.sql"),
            include_str!("../sql/blocked_names.sql"),
            include_str!("../sql/direct_devices.sql"),
            include_str!("../sql/direct_lookups.sql"),
            include_str!("../sql/connection_history.sql"),
            include_str!("../sql/device_addresses.sql"),
            include_str!("../sql/device_blocked.sql"),
            include_str!("../sql/device_dns.sql"),
            include_str!("../sql/device_firewall.sql"),
            include_str!("../sql/failed_devices.sql"),
            include_str!("../sql/failed_names.sql"),
            include_str!("../sql/ips_alerts.sql"),
            include_str!("../sql/lookup_history.sql"),
            include_str!("../sql/lookup_names.sql"),
            include_str!("../sql/sigma_matches.sql"),
            include_str!("../sql/target_dns.sql"),
            include_str!("../sql/target_firewall.sql"),
            include_str!("../sql/replay_devices.sql"),
            include_str!("../sql/replay_matches.sql"),
            include_str!("../sql/replay_sender.sql"),
            include_str!("../sql/replay_tests.sql"),
            include_str!("../sql/stored_matches.sql"),
        ] {
            assert!(!sql.to_lowercase().contains("concat"), "{sql}");
        }
    }

    #[test]
    fn fills_in_parameters() {
        let addresses = ["10.0.0.1".parse().unwrap(), "fd00::1".parse().unwrap()];
        let sql = render(
            "-- about {{a}}\nSELECT {{a}} IN ({{b}}) OR {{c}}",
            &[
                ("a", Param::Integer(5)),
                ("b", Param::Addresses(&addresses)),
                ("c", Param::Addresses(&[])),
            ],
        );
        assert_eq!(sql, "SELECT 5 IN ('10.0.0.1', 'fd00::1') OR ''");
    }
}
