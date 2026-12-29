//! The searches for the basic checks.

use std::{collections::BTreeSet, net::IpAddr, time::Duration};

use log_sentry_detection::{
    CheckLogs, DirectLookup, DnsSender, FailedLookups, Found, IntrusionAlert, Mac, ModuleFuture,
};
use sentry_core::TimeRange;
use serde::Deserialize;

use crate::{
    OpenObserveClient, SearchError, cef,
    client::Message,
    sigma::direct_lookups,
    sql::{Param, render},
};

const ALERTS_SQL: &str = include_str!("../sql/ips_alerts.sql");
const ADDRESSES_SQL: &str = include_str!("../sql/device_addresses.sql");
const SENDERS_SQL: &str = include_str!("../sql/bypass_devices.sql");
const SENT_SQL: &str = include_str!("../sql/bypass_lines.sql");

const DIRECT_SQL: &str = include_str!("../sql/direct_devices.sql");
const BLOCKED_NAMES_SQL: &str = include_str!("../sql/blocked_names.sql");

const FAILED_SQL: &str = include_str!("../sql/failed_devices.sql");
const FAILED_NAMES_SQL: &str = include_str!("../sql/failed_names.sql");

const MAX_EXAMPLES: usize = 50;
/// How long before the lookups Pi-hole can have blocked the same name.
const BLOCKED_LOOKBACK: i64 = 24 * 60 * 60 * 1_000_000;
const MAX_BLOCKED_NAMES: usize = 10_000;
const SIGNATURE: &str = "UNIFIipsSignatureId";
const ADDRESS_FIELDS: [&str; 4] = ["src", "UNIFIsrcClientIp", "dst", "UNIFIdstClientIp"];
const MAC_FIELDS: [&str; 2] = ["UNIFIsrcClientMac", "UNIFIdstClientMac"];
/// The most rows to look through for the address of a device.
const MAX_ADDRESS_ROWS: usize = 20;

#[derive(Deserialize)]
struct AlertRow {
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
struct SenderRow {
    src_ip: IpAddr,
    last_seen: i64,
}

#[derive(Deserialize)]
struct DirectRow {
    device: IpAddr,
    domain: String,
    qtype: String,
    queries: u64,
    last_seen: i64,
}

#[derive(Deserialize)]
struct FailedRow {
    device: IpAddr,
    /// The number of the period since 1970.
    part: i64,
    times: u64,
    names: u64,
    last_seen: i64,
}

#[derive(Deserialize)]
struct NameRow {
    domain: String,
}

/// Reads a UniFi alert, which is CEF text.
fn read(row: AlertRow) -> IntrusionAlert {
    let field = |key: &&str| cef::field(&row.message, key);
    IntrusionAlert {
        time: row.time,
        signature: field(&SIGNATURE).map(str::to_owned),
        addresses: ADDRESS_FIELDS
            .iter()
            .filter_map(|key| field(key)?.parse().ok())
            .collect(),
        mac: MAC_FIELDS.iter().find_map(|key| Mac::parse(field(key)?)),
        ambiguous: [SIGNATURE]
            .iter()
            .chain(&ADDRESS_FIELDS)
            .chain(&MAC_FIELDS)
            .any(|key| cef::is_ambiguous(&row.message, key)),
        message: row.message,
    }
}

impl OpenObserveClient {
    pub(crate) async fn ips_alerts(
        &self,
        range: TimeRange,
        limit: usize,
    ) -> Result<Found<IntrusionAlert>, SearchError> {
        let found = self.search(&render(ALERTS_SQL, &[]), range, limit).await?;
        Ok(Found {
            truncated: found.truncated,
            rows: found.parse()?.into_iter().map(read).collect(),
        })
    }

    /// The names that Pi-hole blocked up to the end of `range`, in lower case.
    async fn blocked_names(&self, range: TimeRange) -> Result<BTreeSet<String>, SearchError> {
        let range = TimeRange {
            start: range.start.saturating_sub(BLOCKED_LOOKBACK),
            end: range.end,
        };
        let sql = render(BLOCKED_NAMES_SQL, &[]);
        match self.rows::<NameRow>(&sql, range, MAX_BLOCKED_NAMES).await {
            Err(error) if error.is_missing_stream() => Ok(BTreeSet::new()),
            rows => Ok(rows?
                .into_iter()
                .map(|row| row.domain.to_ascii_lowercase())
                .collect()),
        }
    }
}

impl CheckLogs for OpenObserveClient {
    fn alerts(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Found<IntrusionAlert>> {
        Box::pin(async move { Ok(self.ips_alerts(range, limit).await?) })
    }

    fn address_of<'a>(
        &'a self,
        mac: &'a Mac,
        range: TimeRange,
    ) -> ModuleFuture<'a, Option<IpAddr>> {
        Box::pin(async move {
            let sql = render(ADDRESSES_SQL, &[("mac", Param::Mac(mac))]);
            let rows: Vec<AddressRow> = self.rows(&sql, range, MAX_ADDRESS_ROWS).await?;
            Ok(rows.iter().find_map(|row| {
                row.client_ip
                    .as_deref()
                    .or_else(|| cef::field(&row.message, "UNIFIsrcClientIp"))?
                    .parse()
                    .ok()
            }))
        })
    }

    fn dns_senders<'a>(
        &'a self,
        allowed: &'a [IpAddr],
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Found<DnsSender>> {
        Box::pin(async move {
            let sql = render(
                SENDERS_SQL,
                &[
                    ("allowed", Param::Addresses(allowed)),
                    ("private", Param::PrivatePattern),
                ],
            );
            let found = self.search(&sql, range, limit).await?;
            Ok(Found {
                truncated: found.truncated,
                rows: found
                    .parse::<SenderRow>()?
                    .into_iter()
                    .map(|row| DnsSender {
                        device: row.src_ip,
                        last_seen: row.last_seen,
                    })
                    .collect(),
            })
        })
    }

    fn sent_dns(
        &self,
        device: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<String>> {
        Box::pin(async move {
            let sql = render(
                SENT_SQL,
                &[
                    ("device", Param::Address(device)),
                    ("private", Param::PrivatePattern),
                ],
            );
            let rows: Vec<Message> = self.rows(&sql, range, limit).await?;
            Ok(rows.into_iter().map(|row| row.message).collect())
        })
    }

    fn direct_lookups<'a>(
        &'a self,
        allowed: &'a [IpAddr],
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Found<DirectLookup>> {
        Box::pin(async move {
            let sql = render(DIRECT_SQL, &[("private", Param::PrivatePattern)])
                .replace("{{lookups}}", &direct_lookups(allowed));
            let found = match self.search(&sql, range, limit).await {
                // Not everyone has Unbound.
                Err(error) if error.is_missing_stream() => {
                    return Ok(Found {
                        rows: Vec::new(),
                        truncated: false,
                    });
                }
                found => found?,
            };
            let truncated = found.truncated;
            let rows: Vec<DirectRow> = found.parse()?;
            let blocked = if rows.is_empty() {
                BTreeSet::new()
            } else {
                self.blocked_names(range).await?
            };
            let rows = rows
                .into_iter()
                .map(|row| DirectLookup {
                    blocked: blocked.contains(&row.domain.to_ascii_lowercase()),
                    device: row.device,
                    domain: row.domain,
                    qtype: row.qtype,
                    queries: row.queries,
                    last_seen: row.last_seen,
                })
                .collect();
            Ok(Found { rows, truncated })
        })
    }

    fn failed_lookups(
        &self,
        range: TimeRange,
        period: Duration,
        more_than: u32,
        limit: usize,
    ) -> ModuleFuture<'_, Found<FailedLookups>> {
        Box::pin(async move {
            // Never zero, because the search divides by it.
            let length = i64::try_from(period.as_micros()).unwrap_or(i64::MAX).max(1);
            let sql = render(
                FAILED_SQL,
                &[
                    ("length", Param::Integer(length)),
                    ("more_than", Param::Integer(more_than.into())),
                    ("private", Param::PrivatePattern),
                ],
            );
            let found = match self.search(&sql, range, limit).await {
                Err(error) if error.is_missing_stream() => {
                    return Ok(Found {
                        rows: Vec::new(),
                        truncated: false,
                    });
                }
                found => found?,
            };
            let truncated = found.truncated;
            let mut seen = BTreeSet::new();
            let mut rows = Vec::new();
            for row in found.parse::<FailedRow>()? {
                if !seen.insert(row.device) {
                    continue;
                }
                let start = row.part.saturating_mul(length);
                let part = TimeRange {
                    start: start.max(range.start),
                    end: start.saturating_add(length).min(range.end),
                };
                let sql = render(FAILED_NAMES_SQL, &[("device", Param::Address(row.device))]);
                rows.push(FailedLookups {
                    device: row.device,
                    times: row.times,
                    names: row.names,
                    last_seen: row.last_seen,
                    examples: self.rows(&sql, part, MAX_EXAMPLES).await?,
                });
            }
            Ok(Found { rows, truncated })
        })
    }
}
