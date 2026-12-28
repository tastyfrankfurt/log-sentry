use std::{collections::HashSet, net::IpAddr};

use log_sentry_detection::{CheckLogs, IntrusionAlert, Mac, ModuleError, ReviewLogs};
use sentry_core::{Case, TimeRange};
use tracing::warn;

use super::{MAX_CASE_LINES, is_private, one_line};
use crate::{Detector, DetectorFuture};

const MAX_ALERTS: usize = 1000;
const MINUTE: i64 = 60 * 1_000_000;
/// How long before and after an alert to look at DNS queries.
const DNS_WINDOW: i64 = 10 * MINUTE;
/// How far back to look for a client's IP address.
const ADDRESS_LOOKBACK: i64 = 24 * 60 * MINUTE;

/// Finds IPS alerts, and what the device looked up in DNS around that time.
#[derive(Debug)]
pub struct IpsAlert {
    logs: Box<dyn CheckLogs>,
}

impl IpsAlert {
    pub fn new(logs: impl CheckLogs + 'static) -> Self {
        Self {
            logs: Box::new(logs),
        }
    }

    async fn find(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
        // The DNS queries after an alert have to exist before it is handled,
        // so this detector runs ten minutes behind.
        let range = TimeRange {
            start: range.start.saturating_sub(DNS_WINDOW),
            end: range.end.saturating_sub(DNS_WINDOW),
        };
        let found = self.logs.alerts(range, MAX_ALERTS).await?;
        if found.truncated {
            warn!(MAX_ALERTS, "too many IPS alerts, the oldest are left out");
        }

        // Alerts are newest first, so this keeps the latest of each kind.
        let mut keys = HashSet::new();
        let mut cases = Vec::new();
        for alert in found.rows {
            let device = Device::from_alert(&alert);
            let mut key = format!(
                "{} {}",
                alert.signature.as_deref().unwrap_or("unknown"),
                device.label()
            );
            // A key that could be wrong might match an unrelated alert, which
            // would then be dropped. Only an exact copy counts as a repeat.
            if alert.ambiguous {
                key = format!("{key} {}", alert.message);
            }
            if !keys.insert(key.clone()) {
                continue;
            }
            let mut lines = vec![one_line(&alert.message)];
            let address = self.address(&device, alert.time).await?;
            if let Some(address) = address {
                let logs: &dyn ReviewLogs = self.logs.as_ref();
                lines.extend(
                    dns_lines(logs, address, alert.time, DNS_WINDOW, MAX_CASE_LINES - 1).await?,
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

    /// The device's IP address, looked up from its MAC address if needed.
    async fn address(
        &self,
        device: &Device,
        alert_time: i64,
    ) -> Result<Option<IpAddr>, ModuleError> {
        let mac = match device {
            Device::Address(address) => return Ok(Some(*address)),
            Device::Unknown => return Ok(None),
            Device::Mac(mac) => mac,
        };
        let range = TimeRange {
            start: alert_time.saturating_sub(ADDRESS_LOOKBACK),
            end: alert_time.saturating_add(DNS_WINDOW),
        };
        self.logs.address_of(mac, range).await
    }
}

impl Detector for IpsAlert {
    fn name(&self) -> &'static str {
        "ips_alert"
    }

    fn detect(&self, range: TimeRange) -> DetectorFuture<'_> {
        Box::pin(self.find(range))
    }
}

/// The home device in an alert, as far as the alert identifies it.
enum Device {
    Address(IpAddr),
    Mac(Mac),
    Unknown,
}

impl Device {
    fn from_alert(alert: &IntrusionAlert) -> Self {
        let mut addresses = alert.addresses.iter();
        match (addresses.find(|address| is_private(**address)), &alert.mac) {
            (Some(address), _) => Self::Address(*address),
            (None, Some(mac)) => Self::Mac(mac.clone()),
            (None, None) => Self::Unknown,
        }
    }

    fn label(&self) -> String {
        match self {
            Self::Address(address) => address.to_string(),
            Self::Mac(mac) => mac.to_string(),
            Self::Unknown => "unknown".to_owned(),
        }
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
