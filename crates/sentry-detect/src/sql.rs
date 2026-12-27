use std::{fmt, net::IpAddr};

/// Matches private, loopback, link-local and multicast addresses.
const PRIVATE: &str = r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|22[4-9]\.|23[0-9]\.|255\.|::1$|[fF][cCdDfF]|[fF][eE][89aAbB])";

/// A MAC address in lower case, such as `02:00:5e:00:53:01`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mac(String);

impl Mac {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split(':').collect();
        let valid = parts.len() == 6
            && parts
                .iter()
                .all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()));
        valid.then(|| Self(text.to_ascii_lowercase()))
    }
}

/// A domain name with only letters, digits, dots, hyphens and underscores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Domain(String);

impl Domain {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let valid = (1..=253).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        valid.then(|| Self(text.to_owned()))
    }
}

/// A value that is safe to put into a query.
///
/// Values from logs are untrusted, so there is no variant for free text: they
/// have to be parsed into one of these types first.
#[derive(Debug, Clone)]
pub(crate) enum Param<'a> {
    Integer(i64),
    Address(IpAddr),
    Addresses(&'a [IpAddr]),
    Mac(&'a Mac),
    Domain(&'a Domain),
    PrivatePattern,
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
            Self::Domain(value) => write!(f, "'{}'", value.0),
            Self::Mac(value) => write!(f, "'{}'", value.0),
            Self::PrivatePattern => write!(f, "'{PRIVATE}'"),
        }
    }
}

/// Drops the comment lines and fills in each `{{name}}`.
pub(crate) fn render(template: &str, params: &[(&str, Param<'_>)]) -> String {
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
            include_str!("../sql/device_addresses.sql"),
            include_str!("../sql/device_blocked.sql"),
            include_str!("../sql/device_dns.sql"),
            include_str!("../sql/device_firewall.sql"),
            include_str!("../sql/ips_alerts.sql"),
            include_str!("../sql/sigma_matches.sql"),
            include_str!("../sql/target_dns.sql"),
            include_str!("../sql/target_firewall.sql"),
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

    #[test]
    fn only_accepts_plain_domain_names() {
        assert!(Domain::parse("_dmarc.a-b.example").is_some());
        for text in ["", "a'b.example", "a b", "a\\b", "b\u{fc}cher.example"] {
            assert_eq!(Domain::parse(text), None, "{text}");
        }
        assert_eq!(Domain::parse(&"a".repeat(254)), None);
    }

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
