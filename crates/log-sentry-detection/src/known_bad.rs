use std::{
    collections::{BTreeMap, HashMap},
    error::Error,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use reqwest::Url;
use sentry_core::{
    StateError, StateFile, TimeRange,
    http::{HttpError, RetryPolicy},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tracing::{error, info, warn};

use crate::{
    DELAY_MINUTES, Details, DetectionModule, Level, List, ListError, MINUTE, Match, ModuleError,
    download::{DownloadError, download},
    list::{Entries, Index},
    network::Network,
    rule::clean,
};

const FILE_NAME: &str = "lists.json";

const HOUR: i64 = 60 * MINUTE;
/// Spamhaus asks for at most one download a day, and at least an hour between
/// two tries. The others allow more, but do not need it.
const DOWNLOAD_EVERY: i64 = 24 * HOUR;
const RETRY_AFTER: i64 = HOUR;
const SEARCH_EVERY: i64 = HOUR;
/// The timer is not exact, so a search can start this much early.
const TOLERANCE: i64 = MINUTE;
/// The furthest back that a search looks, for example after a long stop.
const MAX_LOOKBACK: i64 = 24 * HOUR;

const MAX_BYTES: usize = 32 << 20;
const MAX_ROWS: usize = 20_000;
/// The most matches that one search stores.
const MAX_MATCHES: usize = 100;

#[derive(Debug, Error)]
pub enum KnownBadError {
    #[error("cannot search the logs or store the matches")]
    Module(#[from] ModuleError),
    #[error(transparent)]
    State(#[from] StateError),
}

#[derive(Debug, Error)]
enum UpdateError {
    #[error(transparent)]
    Download(#[from] DownloadError),
    #[error(transparent)]
    List(#[from] ListError),
    #[error(transparent)]
    State(#[from] StateError),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KnownBadState {
    /// By the id of the list.
    pub lists: BTreeMap<String, ListState>,
    connections_to: Option<i64>,
    lookups_to: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListState {
    pub entries: usize,
    /// Entries that were left out because they can match home devices.
    pub local: usize,
    pub downloaded_at: Option<i64>,
    tried_at: Option<i64>,
    /// Why the last download failed, if it did.
    #[serde(default)]
    pub problem: Option<String>,
    /// Where the entries are from. Older versions did not save it.
    #[serde(default)]
    source: Option<String>,
    /// How many matches it had since it was first used, also those that are
    /// named after another list. This shows what blocking with it would do.
    pub allowed: u64,
    pub blocked: u64,
}

/// Looks for connections with addresses, and lookups of names, that are on
/// public lists. The lists are compared here and never become part of a search,
/// so their length makes no difference to the log store.
#[derive(Debug, Clone)]
pub struct KnownBad {
    lists: Vec<List>,
    module: Arc<dyn DetectionModule>,
    dir: PathBuf,
    file: StateFile<KnownBadState>,
}

/// The addresses of a list that the rules service downloaded.
#[derive(Debug, Clone)]
pub struct StoredList {
    pub networks: Vec<Network>,
    /// In microseconds. Nothing if it was never downloaded.
    pub downloaded_at: Option<i64>,
}

impl StoredList {
    /// Reads it from the state folder of the rules service, and changes nothing
    /// there.
    pub fn read(list: &List, state_dir: &Path) -> Result<Self, StateError> {
        let state = StateFile::<KnownBadState>::new(state_dir, FILE_NAME).read()?;
        let entries = stored(list, state_dir).read()?;
        Ok(Self {
            // Checked again, because the file could have been changed.
            networks: entries
                .items
                .iter()
                .filter_map(|(text, _)| Network::parse(text))
                .filter(|network| !network.is_local() && !network.is_too_large())
                .collect(),
            downloaded_at: state
                .lists
                .get(&list.id)
                .and_then(|list| list.downloaded_at),
        })
    }
}

fn stored(list: &List, state_dir: &Path) -> StateFile<Entries> {
    StateFile::new(state_dir, &format!("list_{}.json", list.id))
}

/// The lists that something is on, with the entry on each.
type Found<'a> = Vec<(&'a List, String)>;

impl KnownBad {
    pub fn new(lists: Vec<List>, module: Arc<dyn DetectionModule>, state_dir: &Path) -> Self {
        Self {
            lists,
            module,
            dir: state_dir.to_owned(),
            file: StateFile::new(state_dir, FILE_NAME),
        }
    }

    pub fn lists(&self) -> &[List] {
        &self.lists
    }

    pub fn state(&self) -> Result<KnownBadState, StateError> {
        self.file.read()
    }

    /// Updates the lists and searches the logs, if either is due. Returns how
    /// many matches it stored. This can be called as often as you like.
    pub async fn run(&self, now: i64) -> Result<usize, KnownBadError> {
        let mut state = self.file.read()?;
        for list in &self.lists {
            let entry = state.lists.entry(list.id.clone()).or_default();
            let source = list.source();
            if entry.source.as_ref().is_some_and(|old| *old != source) {
                // The user gave the name to another list.
                stored(list, &self.dir).write(&Entries::default())?;
                *entry = ListState::default();
            }
            entry.source = Some(source);
            if !is_due(entry.downloaded_at, now, DOWNLOAD_EVERY)
                || !is_due(entry.tried_at, now, RETRY_AFTER)
            {
                continue;
            }
            // Saved first, so that a restart does not lead to another try.
            entry.tried_at = Some(now);
            self.file.write(&state)?;
            match self.update(list).await {
                Ok(entries) => {
                    let entry = state.lists.entry(list.id.clone()).or_default();
                    entry.problem = None;
                    entry.entries = entries.items.len();
                    entry.local = entries.local;
                    entry.downloaded_at = Some(now);
                    info!(list = %list.id, entries = entry.entries, "updated a list");
                    self.file.write(&state)?;
                }
                Err(problem) => {
                    let entry = state.lists.entry(list.id.clone()).or_default();
                    entry.problem = Some(explain(&problem));
                    self.file.write(&state)?;
                    error!(
                        list = %list.id,
                        error = &problem as &dyn Error,
                        "could not update a list, using the last one"
                    );
                }
            }
        }

        let end = now.saturating_sub(i64::from(DELAY_MINUTES) * MINUTE);
        // Each search remembers its own time, so if one fails the other counts.
        let connections = self.search_connections(&mut state, end).await;
        let lookups = self.search_lookups(&mut state, end).await;
        Ok(connections? + lookups?)
    }

    async fn update(&self, list: &List) -> Result<Entries, UpdateError> {
        let once = RetryPolicy {
            attempts: 1,
            ..RetryPolicy::default()
        };
        let mut files = Vec::new();
        for file in &list.files {
            let url = Url::parse(file)
                .map_err(|error| DownloadError::from(HttpError::InvalidUrl(error.to_string())))?;
            let bytes = download(url, MAX_BYTES, &once).await?;
            files.push(String::from_utf8_lossy(&bytes).into_owned());
        }
        let entries = list.parse(&files)?;
        stored(list, &self.dir).write(&entries)?;
        Ok(entries)
    }

    /// Only read for a search, because the lists can be large.
    fn load(&self, names: bool) -> Result<Vec<(&List, Index)>, StateError> {
        let mut loaded = Vec::new();
        for list in self.lists.iter().filter(|list| list.has_names() == names) {
            let entries = stored(list, &self.dir).read()?;
            if !entries.items.is_empty() {
                loaded.push((list, Index::new(list, entries)));
            }
        }
        Ok(loaded)
    }

    /// The addresses are compared here, so none of them leaves the network.
    async fn search_connections(
        &self,
        state: &mut KnownBadState,
        end: i64,
    ) -> Result<usize, KnownBadError> {
        let Some(range) = next_range(state.connections_to, end) else {
            return Ok(0);
        };
        let lists = self.load(false)?;
        if lists.is_empty() {
            return Ok(0);
        }
        let logs = self.module.connections(range, MAX_ROWS).await?;
        warn_if(logs.truncated);

        // The same address is often in many rows.
        let mut known: HashMap<IpAddr, Found<'_>> = HashMap::new();
        let mut matches = Vec::new();
        let mut tally = Vec::new();
        for row in logs.rows {
            let address = |text: &Option<String>| text.as_deref()?.parse::<IpAddr>().ok();
            let (source, target) = (address(&row.src_ip), address(&row.dst_ip));
            for address in [source, target].into_iter().flatten() {
                known.entry(address).or_insert_with(|| {
                    let find =
                        |(list, index): &(_, Index)| Some((*list, index.find_address(address)?));
                    lists.iter().filter_map(find).collect()
                });
            }
            let listed = |address: Option<IpAddr>, outgoing: bool| {
                let address = address?;
                let mut found = known.get(&address)?.clone();
                found.retain(|(list, _)| {
                    list.port
                        .is_none_or(|port| outgoing && row.dst_port == Some(port.into()))
                });
                (!found.is_empty()).then_some((address, found))
            };
            let blocked = row.action == "denied";
            let (device, (address, found), outgoing) =
                match (listed(target, true), listed(source, false)) {
                    (Some(listed), _) => (source, listed, true),
                    // The internet always knocks. It only matters if it got in.
                    (None, Some(listed)) if !blocked => (target, listed, false),
                    _ => continue,
                };
            tally.extend(found.iter().map(|(list, _)| (list.id.as_str(), blocked)));
            let port = row
                .dst_port
                .map_or_else(|| "unknown".to_owned(), |port| port.to_string());
            let detail = format!(
                "{} {} port {port}",
                if blocked { "blocked" } else { "allowed" },
                if outgoing { "to" } else { "from" },
            );
            let fields = json!({
                "first_seen": row.first_seen,
                "last_seen": row.last_seen,
                "device": device,
                "target": address,
                "matches": row.times,
                "source_stream": logs.source_stream,
                "direction": if outgoing { "outgoing" } else { "incoming" },
                "action": row.action,
                "dst_port": row.dst_port,
            });
            matches.extend(describe(&found, &detail, blocked, range.end, fields));
        }
        let stored = self.store(matches).await?;
        state.add(&tally);
        state.connections_to = Some(range.end);
        self.file.write(state)?;
        Ok(stored)
    }

    async fn search_lookups(
        &self,
        state: &mut KnownBadState,
        end: i64,
    ) -> Result<usize, KnownBadError> {
        let Some(range) = next_range(state.lookups_to, end) else {
            return Ok(0);
        };
        let lists = self.load(true)?;
        if lists.is_empty() {
            return Ok(0);
        }
        let logs = self.module.lookups(range, MAX_ROWS).await?;
        warn_if(logs.truncated);

        let mut matches = Vec::new();
        let mut tally = Vec::new();
        for row in logs.rows {
            let name = row.domain.unwrap_or_default().to_ascii_lowercase();
            let name = name.trim_end_matches('.');
            let find =
                |(list, index): &(_, Index)| Some((*list, index.find_name(name)?.to_owned()));
            let found: Found<'_> = lists.iter().filter_map(find).collect();
            if found.is_empty() {
                continue;
            }
            tally.extend(found.iter().map(|(list, _)| (list.id.as_str(), false)));
            let device = row.client.and_then(|text| text.parse::<IpAddr>().ok());
            let fields = json!({
                "first_seen": row.first_seen,
                "last_seen": row.last_seen,
                "device": device,
                "target": name,
                "matches": row.times,
                "source_stream": logs.source_stream,
                "direction": "outgoing",
                "action": "lookup",
            });
            matches.extend(describe(&found, "looked up", false, range.end, fields));
        }
        let stored = self.store(matches).await?;
        state.add(&tally);
        state.lookups_to = Some(range.end);
        self.file.write(state)?;
        Ok(stored)
    }

    async fn store(&self, mut matches: Vec<Match>) -> Result<usize, ModuleError> {
        // The most serious come first.
        let levels =
            [Level::Critical, Level::High, Level::Medium].map(|level| Value::from(level.as_str()));
        matches.sort_by_key(|row| {
            let level = row.get("rule_level");
            levels
                .iter()
                .position(|known| Some(known) == level)
                .unwrap_or(levels.len())
        });
        if matches.len() > MAX_MATCHES {
            warn!(
                MAX_MATCHES,
                found = matches.len(),
                "too many matches with the lists, some are left out"
            );
            matches.truncate(MAX_MATCHES);
        }
        if !matches.is_empty() {
            self.module.store(&matches).await?;
        }
        Ok(matches.len())
    }
}

impl KnownBadState {
    fn add(&mut self, tally: &[(&str, bool)]) {
        for &(id, blocked) in tally {
            let list = self.lists.entry(id.to_owned()).or_default();
            if blocked {
                list.blocked += 1;
            } else {
                list.allowed += 1;
            }
        }
    }
}

/// One row, however many lists agree. It is named after the first.
fn describe(
    found: &Found<'_>,
    what: &str,
    blocked: bool,
    time: i64,
    fields: Value,
) -> Option<Match> {
    let ((list, entry), others) = found.split_first()?;
    let mut detail = format!("{what}, in {entry}");
    if !others.is_empty() {
        let names: Vec<_> = others.iter().map(|(list, _)| list.title.as_str()).collect();
        detail.push_str(&format!(", also on {}", names.join(", ")));
    }
    let ids: Vec<_> = found.iter().map(|(list, _)| list.id.as_str()).collect();
    let kind = if list.has_names() {
        "Lookup of a domain"
    } else {
        "Connection with a network"
    };
    let details = Details {
        id: list.rule_id.clone(),
        title: format!("{kind} on the {}", list.title),
        level: if blocked {
            list.level.min(Level::Medium)
        } else {
            list.level
        },
        author: list.author.clone(),
        about: list.about.clone(),
        url: list.home_page.clone(),
    };
    let Value::Object(mut row) = fields else {
        return None;
    };
    for (name, value) in details.columns() {
        row.insert(name.into(), value.into());
    }
    for (name, value) in [
        ("_timestamp", json!(time)),
        ("detail", detail.into()),
        ("lists", ids.join(",").into()),
    ] {
        row.insert(name.into(), value);
    }
    Some(row)
}

/// An error with its causes. Part of it can be from a server.
fn explain(problem: &dyn Error) -> String {
    let mut text = problem.to_string();
    let mut cause = problem.source();
    while let Some(next) = cause {
        text.push_str(&format!(": {next}"));
        cause = next.source();
    }
    clean(&text)
}

fn warn_if(truncated: bool) {
    if truncated {
        warn!(
            MAX_ROWS,
            "too many rows to compare with the lists, the rarest are left out"
        );
    }
}

/// The time to search next, or nothing if the last search was recent.
fn next_range(last: Option<i64>, end: i64) -> Option<TimeRange> {
    is_due(last, end, SEARCH_EVERY - TOLERANCE).then(|| TimeRange {
        start: last.map_or(end.saturating_sub(SEARCH_EVERY), |last| {
            last.clamp(end.saturating_sub(MAX_LOOKBACK), end)
        }),
        end,
    })
}

/// Also if the last time is in the future, because the clock was set back.
fn is_due(last: Option<i64>, now: i64, every: i64) -> bool {
    last.is_none_or(|last| last > now || now - last >= every)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downloads_at_most_once_a_day() {
        assert!(is_due(None, 0, DOWNLOAD_EVERY));
        assert!(!is_due(Some(0), DOWNLOAD_EVERY - 1, DOWNLOAD_EVERY));
        assert!(is_due(Some(0), DOWNLOAD_EVERY, DOWNLOAD_EVERY));
        assert!(is_due(Some(5), 0, DOWNLOAD_EVERY));
    }
}
