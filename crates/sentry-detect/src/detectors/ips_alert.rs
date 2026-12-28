use std::{collections::HashSet, net::IpAddr};

use log_sentry_openobserve::{OpenObserveClient, SearchError};
use sentry_core::{Case, TimeRange};
use serde::Deserialize;
use tracing::warn;

use super::{MAX_CASE_LINES, is_private, one_line};
use crate::{
    Detector, DetectorFuture, cef,
    sql::{Mac, Param, render},
};

const ALERTS_SQL: &str = include_str!("../../sql/ips_alerts.sql");
const ADDRESSES_SQL: &str = include_str!("../../sql/device_addresses.sql");
const DNS_SQL: &str = include_str!("../../sql/device_dns.sql");

const SIGNATURE: &str = "UNIFIipsSignatureId";
const ADDRESS_FIELDS: [&str; 4] = ["src", "UNIFIsrcClientIp", "dst", "UNIFIdstClientIp"];
const MAC_FIELDS: [&str; 2] = ["UNIFIsrcClientMac", "UNIFIdstClientMac"];

const MAX_ALERTS: usize = 1000;
const MINUTE: i64 = 60 * 1_000_000;
/// How long before and after an alert to look at DNS queries.
const DNS_WINDOW: i64 = 10 * MINUTE;
/// How far back to look for a client's IP address.
const ADDRESS_LOOKBACK: i64 = 24 * 60 * MINUTE;

/// Finds IPS alerts, and what the device looked up in DNS around that time.
#[derive(Debug, Clone, Default)]
pub struct IpsAlert;

#[derive(Deserialize)]
struct Alert {
    #[serde(rename = "_timestamp")]
    time: i64,
    message: String,
}

#[derive(Deserialize)]
struct AddressRow {
    client_ip: Option<String>,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct DnsRow {
    domain: String,
    #[serde(default)]
    qtype: String,
    queries: u64,
    first_seen: String,
}

impl IpsAlert {
    async fn find(
        &self,
        client: &OpenObserveClient,
        range: TimeRange,
    ) -> Result<Vec<Case>, SearchError> {
        // The DNS queries after an alert have to exist before it is handled,
        // so this detector runs ten minutes behind.
        let range = TimeRange {
            start: range.start.saturating_sub(DNS_WINDOW),
            end: range.end.saturating_sub(DNS_WINDOW),
        };
        let alerts = client
            .search(&render(ALERTS_SQL, &[]), range, MAX_ALERTS)
            .await?;
        if alerts.truncated {
            warn!(MAX_ALERTS, "too many IPS alerts, the oldest are left out");
        }

        // Alerts are newest first, so this keeps the latest of each kind.
        let mut keys = HashSet::new();
        let mut cases = Vec::new();
        for alert in alerts.parse::<Alert>()? {
            let device = Device::from_alert(&alert.message);
            let mut key = format!(
                "{} {}",
                cef::field(&alert.message, SIGNATURE).unwrap_or("unknown"),
                device.label()
            );
            // A key that could be wrong might match an unrelated alert, which
            // would then be dropped. Only an exact copy counts as a repeat.
            if is_ambiguous(&alert.message) {
                key = format!("{key} {}", alert.message);
            }
            if !keys.insert(key.clone()) {
                continue;
            }
            let mut lines = vec![one_line(&alert.message)];
            let address = device.address(client, alert.time).await?;
            if let Some(address) = address {
                lines.extend(
                    dns_lines(client, address, alert.time, DNS_WINDOW, MAX_CASE_LINES - 1).await?,
                );
            }
            cases.push(Case {
                detector: self.name(),
                key,
                device: address,
                last_seen: alert.time,
                lines,
                ..Case::default()
            });
        }
        Ok(cases)
    }
}

impl Detector for IpsAlert {
    fn name(&self) -> &'static str {
        "ips_alert"
    }

    fn detect<'a>(&'a self, client: &'a OpenObserveClient, range: TimeRange) -> DetectorFuture<'a> {
        Box::pin(self.find(client, range))
    }
}

/// Whether the signature or the device of an alert cannot be told for sure.
fn is_ambiguous(message: &str) -> bool {
    [SIGNATURE]
        .iter()
        .chain(&ADDRESS_FIELDS)
        .chain(&MAC_FIELDS)
        .any(|key| cef::is_ambiguous(message, key))
}

/// The home device in an alert, as far as the alert identifies it.
enum Device {
    Address(IpAddr),
    Mac(Mac, String),
    Unknown,
}

impl Device {
    fn from_alert(message: &str) -> Self {
        let address = ADDRESS_FIELDS
            .iter()
            .filter_map(|key| cef::field(message, key)?.parse().ok())
            .find(|address| is_private(*address));
        if let Some(address) = address {
            return Self::Address(address);
        }
        MAC_FIELDS
            .iter()
            .find_map(|key| {
                let text = cef::field(message, key)?;
                Some(Self::Mac(Mac::parse(text)?, text.to_owned()))
            })
            .unwrap_or(Self::Unknown)
    }

    fn label(&self) -> String {
        match self {
            Self::Address(address) => address.to_string(),
            Self::Mac(_, text) => text.to_ascii_lowercase(),
            Self::Unknown => "unknown".to_owned(),
        }
    }

    /// The device's IP address, looked up from its MAC address if needed.
    async fn address(
        &self,
        client: &OpenObserveClient,
        alert_time: i64,
    ) -> Result<Option<IpAddr>, SearchError> {
        let mac = match self {
            Self::Address(address) => return Ok(Some(*address)),
            Self::Unknown => return Ok(None),
            Self::Mac(mac, _) => mac,
        };
        let range = TimeRange {
            start: alert_time.saturating_sub(ADDRESS_LOOKBACK),
            end: alert_time.saturating_add(DNS_WINDOW),
        };
        let sql = render(ADDRESSES_SQL, &[("mac", Param::Mac(mac))]);
        let rows = client
            .search(&sql, range, 20)
            .await?
            .parse::<AddressRow>()?;
        Ok(rows.iter().find_map(|row| {
            row.client_ip
                .as_deref()
                .or_else(|| cef::field(&row.message, "UNIFIsrcClientIp"))?
                .parse()
                .ok()
        }))
    }
}

/// The latest IPS alerts that name the device, around a time.
pub(super) async fn lines_about(
    client: &OpenObserveClient,
    device: IpAddr,
    time: i64,
    window: i64,
    limit: usize,
) -> Result<Vec<String>, SearchError> {
    let range = TimeRange {
        start: time.saturating_sub(window),
        end: time.saturating_add(window),
    };
    let rows = client
        .search(&render(ALERTS_SQL, &[]), range, MAX_ALERTS)
        .await?;
    Ok(rows
        .parse::<Alert>()?
        .iter()
        .filter(|alert| {
            ADDRESS_FIELDS.iter().any(|key| {
                cef::field(&alert.message, key).and_then(|text| text.parse().ok()) == Some(device)
            })
        })
        .take(limit)
        .map(|alert| one_line(&alert.message))
        .collect())
}

/// What the device looked up around a time, closest first.
pub(super) async fn dns_lines(
    client: &OpenObserveClient,
    device: IpAddr,
    alert_time: i64,
    window: i64,
    limit: usize,
) -> Result<Vec<String>, SearchError> {
    let range = TimeRange {
        start: alert_time.saturating_sub(window),
        end: alert_time.saturating_add(window),
    };
    let sql = render(
        DNS_SQL,
        &[
            ("device", Param::Address(device)),
            ("alert_time", Param::Integer(alert_time)),
        ],
    );
    let rows = client.search(&sql, range, limit).await?;
    Ok(rows
        .parse::<DnsRow>()?
        .into_iter()
        .map(|row| {
            one_line(&format!(
                "{} dns client={device} type={} domain={} queries={}",
                row.first_seen, row.qtype, row.domain, row.queries
            ))
        })
        .collect())
}
