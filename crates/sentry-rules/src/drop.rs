use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::Path,
};

use reqwest::Url;
use rsigma_convert::backends::postgres::string_literal;
use sentry_core::{
    StateError, StateFile, TimeRange,
    http::{HttpError, RetryPolicy},
};
use sentry_detect::{OpenObserveClient, OpenObserveConfig, OpenObserveOptions, SearchError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tracing::{error, info, warn};

use crate::{
    ALERT_STREAM, MINUTE,
    convert::{firewall_events, one_line},
    download::{DownloadError, download},
    kql::PRIVATE,
    pipelines::DELAY_MINUTES,
};

pub const DEFAULT_LISTS: &str = "https://www.spamhaus.org/drop/";
const FILES: [&str; 2] = ["drop_v4.json", "drop_v6.json"];
const HOME_PAGE: &str = "https://www.spamhaus.org/drop/";
const CONNECTIONS_SQL: &str = include_str!("../sql/connections.sql");
const FILE_NAME: &str = "drop.json";

const HOUR: i64 = 60 * MINUTE;
/// Spamhaus asks for at most one download a day, and at least an hour between
/// two tries.
const DOWNLOAD_EVERY: i64 = 24 * HOUR;
const RETRY_AFTER: i64 = HOUR;
const SEARCH_EVERY: i64 = HOUR;
/// The timer is not exact, so a search can start this much early.
const TOLERANCE: i64 = MINUTE;
/// The furthest back that a search looks, for example after a long stop.
const MAX_LOOKBACK: i64 = 24 * HOUR;

const MAX_BYTES: usize = 10 << 20;
const MAX_NETWORKS: usize = 200_000;
const MAX_CONNECTIONS: usize = 20_000;
const MAX_MATCHES: usize = 100;
const MAX_TEXT: usize = 300;

#[derive(Debug, Error)]
pub enum DropError {
    #[error(transparent)]
    Download(#[from] DownloadError),
    #[error("the list is not valid: {0}")]
    Invalid(String),
    #[error("cannot search the logs or store the matches")]
    Search(#[from] SearchError),
    #[error(transparent)]
    State(#[from] StateError),
}

/// Networks that Spamhaus says are run by criminals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropList {
    /// When Spamhaus made the newest part, in Unix seconds.
    pub timestamp: i64,
    /// Has to stay with the list.
    pub copyright: String,
    networks: Vec<Network>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Network {
    /// The first address.
    address: IpAddr,
    bits: u8,
    /// The record that explains the listing.
    sblid: String,
}

#[derive(Deserialize)]
struct Line {
    cidr: Option<String>,
    sblid: Option<String>,
    timestamp: Option<i64>,
    copyright: Option<String>,
}

impl DropList {
    pub fn len(&self) -> usize {
        self.networks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    /// Reads a file with one JSON object on each line. The last one describes
    /// the file, so a file without it is not complete.
    pub fn parse(text: &str) -> Result<Self, DropError> {
        let invalid = |reason: &str| DropError::Invalid(reason.to_owned());
        let mut list = Self::default();
        let mut complete = false;
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            if complete {
                return Err(invalid("there is more after the end"));
            }
            let line: Line =
                serde_json::from_str(line).map_err(|error| invalid(&error.to_string()))?;
            if let Some(cidr) = line.cidr {
                if list.networks.len() >= MAX_NETWORKS {
                    return Err(invalid("it has too many networks"));
                }
                let network = Network::parse(&cidr, line.sblid.as_deref().unwrap_or_default())
                    .ok_or_else(|| invalid("it has a network that cannot be right"))?;
                list.networks.push(network);
            } else if let Some(timestamp) = line.timestamp {
                list.timestamp = timestamp;
                list.copyright = shorten(line.copyright.as_deref().unwrap_or_default());
                complete = true;
            }
        }
        if !complete || list.is_empty() {
            return Err(invalid("it is not complete"));
        }
        Ok(list)
    }

    fn add(&mut self, other: Self) {
        self.timestamp = self.timestamp.max(other.timestamp);
        if self.copyright.is_empty() {
            self.copyright = other.copyright;
        }
        self.networks.extend(other.networks);
    }

    fn find(&self, address: IpAddr) -> Option<&Network> {
        self.networks
            .iter()
            .find(|network| start(address, network.bits) == Some(network.address))
    }
}

impl Network {
    /// Refuses networks that are too large, or that belong to a home network. A
    /// mistake there would match nearly everything.
    fn parse(cidr: &str, sblid: &str) -> Option<Self> {
        let (address, bits) = cidr.split_once('/')?;
        let address: IpAddr = address.parse().ok()?;
        let bits: u8 = bits.parse().ok()?;
        let smallest = if address.is_ipv4() { 8 } else { 16 };
        let valid = bits >= smallest
            && start(address, bits) == Some(address)
            && !is_local(address)
            && sblid.bytes().all(|b| b.is_ascii_alphanumeric());
        valid.then(|| Self {
            address,
            bits,
            sblid: shorten(sblid),
        })
    }
}

/// The first address of the network with `bits` that `address` is in.
fn start(address: IpAddr, bits: u8) -> Option<IpAddr> {
    let bits = u32::from(bits);
    match address {
        IpAddr::V4(address) => {
            let host = 32_u32.checked_sub(bits)?;
            let mask = u32::MAX.checked_shl(host).unwrap_or(0);
            Some(Ipv4Addr::from(u32::from(address) & mask).into())
        }
        IpAddr::V6(address) => {
            let host = 128_u32.checked_sub(bits)?;
            let mask = u128::MAX.checked_shl(host).unwrap_or(0);
            Some(Ipv6Addr::from(u128::from(address) & mask).into())
        }
    }
}

fn is_local(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DropState {
    pub list: DropList,
    pub downloaded_at: Option<i64>,
    tried_at: Option<i64>,
    searched_to: Option<i64>,
}

/// Looks for connections with the networks on Spamhaus's DROP list.
#[derive(Debug, Clone)]
pub struct DropCheck {
    /// The folder with the files, with a slash at the end.
    lists: String,
    logs: OpenObserveClient,
    file: StateFile<DropState>,
}

#[derive(Deserialize)]
struct Connection {
    src_ip: Option<String>,
    dst_ip: Option<String>,
    dst_port: Option<i64>,
    action: String,
    times: u64,
    first_seen: i64,
    last_seen: i64,
}

impl DropCheck {
    pub fn new(
        lists: String,
        config: &OpenObserveConfig,
        state_dir: &Path,
    ) -> Result<Self, HttpError> {
        Ok(Self {
            lists,
            logs: OpenObserveClient::new(config, OpenObserveOptions::default())?,
            file: StateFile::new(state_dir, FILE_NAME),
        })
    }

    pub fn state(&self) -> Result<DropState, StateError> {
        self.file.read()
    }

    /// Updates the list and searches the logs, if either is due. Returns how
    /// many matches it stored. This can be called as often as you like.
    pub async fn run(&self, now: i64) -> Result<usize, DropError> {
        let mut state = self.file.read()?;
        if is_due(state.downloaded_at, now, DOWNLOAD_EVERY)
            && is_due(state.tried_at, now, RETRY_AFTER)
        {
            // Saved first, so that a restart does not lead to another try.
            state.tried_at = Some(now);
            self.file.write(&state)?;
            match self.download().await {
                Ok(list) => {
                    info!(networks = list.len(), "updated the Spamhaus DROP list");
                    state.list = list;
                    state.downloaded_at = Some(now);
                    self.file.write(&state)?;
                }
                Err(problem) => error!(
                    error = &problem as &dyn std::error::Error,
                    "could not update the Spamhaus DROP list, using the last one"
                ),
            }
        }

        let end = now.saturating_sub(i64::from(DELAY_MINUTES) * MINUTE);
        if state.list.is_empty() || !is_due(state.searched_to, end, SEARCH_EVERY - TOLERANCE) {
            return Ok(0);
        }
        let start = state
            .searched_to
            .map_or(end.saturating_sub(SEARCH_EVERY), |last| {
                last.clamp(end.saturating_sub(MAX_LOOKBACK), end)
            });
        let matches = self.search(&state.list, TimeRange { start, end }).await?;
        if !matches.is_empty() {
            self.logs.write(ALERT_STREAM, &matches).await?;
        }
        state.searched_to = Some(end);
        self.file.write(&state)?;
        Ok(matches.len())
    }

    async fn download(&self) -> Result<DropList, DropError> {
        let once = RetryPolicy {
            attempts: 1,
            ..RetryPolicy::default()
        };
        let mut list = DropList::default();
        for file in FILES {
            let url = Url::parse(&self.lists)
                .and_then(|url| url.join(file))
                .map_err(|error| DownloadError::from(HttpError::InvalidUrl(error.to_string())))?;
            let bytes = download(url, MAX_BYTES, &once).await?;
            list.add(DropList::parse(&String::from_utf8_lossy(&bytes))?);
        }
        Ok(list)
    }

    /// The addresses are compared here, so none of them leaves the network.
    async fn search(&self, list: &DropList, range: TimeRange) -> Result<Vec<Value>, SearchError> {
        let sql = one_line(CONNECTIONS_SQL)
            .replace("{{private}}", &string_literal(PRIVATE))
            .replace("{{events}}", &firewall_events());
        let found = self.logs.search(&sql, range, MAX_CONNECTIONS).await?;
        if found.truncated {
            warn!(
                MAX_CONNECTIONS,
                "too many connections to compare with the DROP list, the rarest are left out"
            );
        }
        // The same address is often in many rows.
        let mut known: BTreeMap<IpAddr, Option<&Network>> = BTreeMap::new();
        let mut matches = Vec::new();
        for connection in found.parse::<Connection>()? {
            let address = |text: &Option<String>| text.as_deref()?.parse::<IpAddr>().ok();
            let (source, target) = (address(&connection.src_ip), address(&connection.dst_ip));
            let mut listed = |address: Option<IpAddr>| {
                let address = address?;
                let network = known.entry(address).or_insert_with(|| list.find(address));
                network.map(|network| (address, network))
            };
            let blocked = connection.action == "denied";
            let (device, (address, network), level) = match (listed(target), listed(source)) {
                (Some(found), _) if blocked => (source, found, "medium"),
                (Some(found), _) => (source, found, "high"),
                // The internet always knocks. It only matters if it got in.
                (None, Some(found)) if !blocked => (target, found, "high"),
                _ => continue,
            };
            matches.push(json!({
                "_timestamp": range.end,
                "first_seen": connection.first_seen,
                "last_seen": connection.last_seen,
                "device": device,
                "target": address,
                "detail": format!(
                    "{} {} port {}, in {}/{} {}",
                    if blocked { "blocked" } else { "allowed" },
                    if target == Some(address) { "to" } else { "from" },
                    connection
                        .dst_port
                        .map_or_else(|| "unknown".to_owned(), |port| port.to_string()),
                    network.address,
                    network.bits,
                    network.sblid,
                ),
                "matches": connection.times,
                "rule_id": "spamhaus_drop",
                "rule_title": "Connection with a network on the Spamhaus DROP list",
                "rule_level": level,
                "rule_author": "The Spamhaus Project",
                "rule_about": "The DROP list has networks that were stolen or that criminals run \
                    for malware, spam and attacks. Normal services are hardly ever on it.",
                "rule_url": HOME_PAGE,
                "source_stream": "unifi",
            }));
        }
        // What got through comes first.
        matches.sort_by_key(|row| row["rule_level"] != "high");
        if matches.len() > MAX_MATCHES {
            warn!(
                MAX_MATCHES,
                "too many matches with the DROP list, some are left out"
            );
            matches.truncate(MAX_MATCHES);
        }
        Ok(matches)
    }
}

/// Also if the last time is in the future, because the clock was set back.
fn is_due(last: Option<i64>, now: i64, every: i64) -> bool {
    last.is_none_or(|last| last > now || now - last >= every)
}

fn shorten(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(MAX_TEXT)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const END: &str =
        r#"{"type":"metadata","timestamp":5,"size":1,"records":1,"copyright":"(c) S"}"#;

    fn network(cidr: &str) -> String {
        format!(r#"{{"cidr":"{cidr}","sblid":"SBL1","rir":"x"}}"#)
    }

    #[test]
    fn finds_addresses_in_a_network() {
        let text = format!(
            "{}\n{}\n{END}\n",
            network("203.0.112.0/22"),
            network("2001:db8::/32")
        );
        let list = DropList::parse(&text).unwrap();
        assert_eq!((list.timestamp, list.copyright.as_str()), (5, "(c) S"));
        for (address, expected) in [
            ("203.0.112.0", true),
            ("203.0.115.255", true),
            ("203.0.116.0", false),
            ("2001:db8:1::1", true),
            ("2001:db9::1", false),
        ] {
            let found = list.find(address.parse().unwrap()).is_some();
            assert_eq!(found, expected, "{address}");
        }
    }

    #[test]
    fn refuses_a_list_that_cannot_be_right() {
        for text in [
            String::new(),
            END.to_owned(),
            network("203.0.113.0/24"),
            format!("{END}\n{}", network("203.0.113.0/24")),
            format!("<html>\n{END}"),
            format!("{}\n{END}", network("0.0.0.0/0")),
            format!("{}\n{END}", network("192.168.0.0/16")),
            format!("{}\n{END}", network("203.0.113.5/24")),
            format!("{}\n{END}", network("203.0.113.0/33")),
        ] {
            assert!(DropList::parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn downloads_at_most_once_a_day() {
        assert!(is_due(None, 0, DOWNLOAD_EVERY));
        assert!(!is_due(Some(0), DOWNLOAD_EVERY - 1, DOWNLOAD_EVERY));
        assert!(is_due(Some(0), DOWNLOAD_EVERY, DOWNLOAD_EVERY));
        assert!(is_due(Some(5), 0, DOWNLOAD_EVERY));
    }
}
