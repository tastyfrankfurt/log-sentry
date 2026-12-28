use std::{collections::HashSet, net::IpAddr};

use log_sentry_detection::{ModuleError, ReviewLogs};
use log_sentry_openobserve::{
    ADDRESS_FIELDS, OpenObserveClient, cef,
    sql::{Mac, Param, render},
};
use sentry_core::{Case, TimeRange};
use serde::Deserialize;
use tracing::warn;

use super::{MAX_CASE_LINES, is_private, one_line};
use crate::{Detector, DetectorFuture};

const ADDRESSES_SQL: &str = include_str!("../../sql/device_addresses.sql");

const SIGNATURE: &str = "UNIFIipsSignatureId";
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
struct AddressRow {
    client_ip: Option<String>,
    #[serde(default)]
    message: String,
}

impl IpsAlert {
    async fn find(
        &self,
        client: &OpenObserveClient,
        range: TimeRange,
    ) -> Result<Vec<Case>, ModuleError> {
        // The DNS queries after an alert have to exist before it is handled,
        // so this detector runs ten minutes behind.
        let range = TimeRange {
            start: range.start.saturating_sub(DNS_WINDOW),
            end: range.end.saturating_sub(DNS_WINDOW),
        };
        let (alerts, truncated) = client.ips_alerts(range, MAX_ALERTS).await?;
        if truncated {
            warn!(MAX_ALERTS, "too many IPS alerts, the oldest are left out");
        }

        // Alerts are newest first, so this keeps the latest of each kind.
        let mut keys = HashSet::new();
        let mut cases = Vec::new();
        for alert in alerts {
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
    ) -> Result<Option<IpAddr>, ModuleError> {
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

/// What the device looked up around a time, closest first.
pub(super) async fn dns_lines(
    logs: &dyn ReviewLogs,
    device: IpAddr,
    time: i64,
    window: i64,
    limit: usize,
) -> Result<Vec<String>, ModuleError> {
    let rows = logs.lookups_near(device, time, window, limit).await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            one_line(&format!(
                "{} dns client={device} type={} domain={} queries={}",
                row.first_seen, row.qtype, row.domain, row.queries
            ))
        })
        .collect())
}
