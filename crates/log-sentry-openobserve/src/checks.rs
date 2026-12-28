//! The searches for the basic checks.

use std::net::IpAddr;

use log_sentry_detection::{CheckLogs, DnsSender, Found, IntrusionAlert, Mac, ModuleFuture};
use sentry_core::TimeRange;
use serde::Deserialize;

use crate::{
    OpenObserveClient, SearchError, cef,
    client::Message,
    sql::{Param, render},
};

const ALERTS_SQL: &str = include_str!("../sql/ips_alerts.sql");
const ADDRESSES_SQL: &str = include_str!("../sql/device_addresses.sql");
const SENDERS_SQL: &str = include_str!("../sql/bypass_devices.sql");
const SENT_SQL: &str = include_str!("../sql/bypass_lines.sql");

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
}
