use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use log_sentry_detection::{List, Network, StoredList, known_lists};
use sentry_core::{StateError, StateFile, StateLock};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    Applied, Config, Enforcer, FirewallError, Mode, Wanted,
    safe::{Resolved, SafeNames},
    unknown_zones,
    wanted::{safe_in_use, wanted},
};

const FILE_NAME: &str = "blocking.json";
const LOCK_NAME: &str = "blocking.lock";
/// In microseconds, like all times here.
const HOUR: i64 = 60 * 60 * 1_000_000;
/// The lists change once a day, and each change makes the firewall load its
/// settings again. A little less than a day, because runs are not exact.
const REFRESH_EVERY: i64 = 23 * HOUR;
/// Addresses change hands, so an old list blocks the wrong ones.
const MAX_AGE: i64 = 7 * 24 * HOUR;

#[derive(Debug, Error)]
pub enum BlockingError {
    #[error("cannot read or change the firewall")]
    Firewall(#[source] FirewallError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("the settings have zones that the firewall does not: {0}. Nothing was changed")]
    UnknownZones(String),
    #[error(
        "cannot look up the safe name {0}, so it could be blocked by mistake. Nothing was \
         changed. Remove the name from the settings if it no longer exists"
    )]
    UnknownName(String),
    #[error(
        "the list {id} is not in {dir}. Turn it on for the rules service and wait for its \
         download. Nothing was changed"
    )]
    MissingList { id: String, dir: PathBuf },
    #[error("no list can be used, so nothing was changed: {0}")]
    NoLists(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    /// After `remove`, until the user turns blocking on again.
    paused: bool,
    /// What the lists on the firewall were made from.
    basis: Option<Basis>,
    refreshed_at: Option<i64>,
}

/// If this changes, the lists on the firewall change at once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Basis {
    lists: Vec<String>,
    /// The safe entries that make a difference, by zone or list.
    safe: BTreeMap<String, BTreeSet<String>>,
}

/// What a run did, or would do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockingReport {
    /// Nothing happened, because the user removed everything.
    Paused,
    /// What log-sentry has on the firewall now matches the settings.
    Done(Applied),
}

/// Keeps the rules and address lists of log-sentry on a firewall up to date.
pub struct Blocking {
    firewall: Box<dyn Enforcer>,
    names: SafeNames,
    file: StateFile<State>,
    state_dir: PathBuf,
    lists_dir: PathBuf,
}

impl Blocking {
    /// `lists_dir` is the state folder of the rules service, which downloads the
    /// lists. It is only read.
    pub fn new(firewall: Box<dyn Enforcer>, state_dir: &Path, lists_dir: &Path) -> Self {
        Self {
            firewall,
            names: SafeNames::new(state_dir),
            file: StateFile::new(state_dir, FILE_NAME),
            state_dir: state_dir.to_owned(),
            lists_dir: lists_dir.to_owned(),
        }
    }

    /// Brings the firewall in line with the settings. In audit mode, that means
    /// that log-sentry has nothing on it.
    ///
    /// If something is missing or unclear, it changes nothing. If it stops
    /// halfway, the next run finishes the work.
    pub async fn run(
        &self,
        config: &Config,
        now: i64,
        dry_run: bool,
    ) -> Result<BlockingReport, BlockingError> {
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        if config.mode == Mode::Audit {
            return self.clear(state, dry_run).await.map(BlockingReport::Done);
        }
        if state.paused {
            return Ok(BlockingReport::Paused);
        }

        let layout = self
            .firewall
            .layout()
            .await
            .map_err(BlockingError::Firewall)?;
        let unknown = unknown_zones(config, &layout);
        if !unknown.is_empty() {
            return Err(BlockingError::UnknownZones(unknown.join(", ")));
        }
        let safe = self.names.resolve(config, now, dry_run).await?;
        if let Some((name, _)) = safe.iter().find(|(_, addresses)| addresses.is_empty()) {
            return Err(BlockingError::UnknownName(name.clone()));
        }

        let mut warnings = Vec::new();
        let max = self.firewall.max_entries();
        let (mut wanted, basis) = choose(
            self.load(config, now, &mut warnings)?,
            max,
            &mut warnings,
            |listed| {
                let wanted = wanted(config, &layout, &safe, listed);
                let used = used(config, &safe, listed, &wanted);
                (wanted, used)
            },
        )?;
        let old = state
            .refreshed_at
            .is_none_or(|last| !(last..last.saturating_add(REFRESH_EVERY)).contains(&now));
        wanted.refresh = old || state.basis.as_ref() != Some(&basis);

        let mut applied = self
            .firewall
            .apply(&wanted, dry_run)
            .await
            .map_err(BlockingError::Firewall)?;
        warnings.append(&mut applied.warnings);
        applied.warnings = warnings;
        if !dry_run && wanted.refresh {
            state.basis = Some(basis);
            state.refreshed_at = Some(now);
            self.file.write(&state)?;
        }
        Ok(BlockingReport::Done(applied))
    }

    /// Removes everything that log-sentry added, and stops blocking until
    /// [`Self::resume`].
    pub async fn remove(&self, dry_run: bool) -> Result<Applied, BlockingError> {
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        if !dry_run {
            // Saved first, so that the service cannot add it all again.
            state.paused = true;
            self.file.write(&state)?;
        }
        self.clear(state, dry_run).await
    }

    /// Lets the next run block again after [`Self::remove`].
    pub async fn resume(&self) -> Result<(), BlockingError> {
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        state.paused = false;
        Ok(self.file.write(&state)?)
    }

    async fn clear(&self, mut state: State, dry_run: bool) -> Result<Applied, BlockingError> {
        let applied = self
            .firewall
            .apply(&Wanted::default(), dry_run)
            .await
            .map_err(BlockingError::Firewall)?;
        if !dry_run && state.basis.take().is_some() {
            state.refreshed_at = None;
            self.file.write(&state)?;
        }
        Ok(applied)
    }

    async fn lock(&self) -> Result<StateLock, StateError> {
        StateLock::acquire(&self.state_dir, LOCK_NAME).await
    }

    /// The chosen lists, without those that are too old.
    fn load(
        &self,
        config: &Config,
        now: i64,
        warnings: &mut Vec<String>,
    ) -> Result<Vec<(String, Vec<Network>)>, BlockingError> {
        let mut loaded = Vec::new();
        let chosen = |list: &List| config.lists.contains(&list.id);
        for list in known_lists().into_iter().filter(chosen) {
            let stored = StoredList::read(&list, &self.lists_dir)?;
            let Some(time) = stored.downloaded_at.filter(|_| !stored.networks.is_empty()) else {
                return Err(BlockingError::MissingList {
                    id: list.id,
                    dir: self.lists_dir.clone(),
                });
            };
            if now.saturating_sub(time) > MAX_AGE {
                warnings.push(format!(
                    "the list {} is left out, because its last download was more than 7 days ago",
                    list.id
                ));
            } else {
                loaded.push((list.id, stored.networks));
            }
        }
        Ok(loaded)
    }
}

fn used(
    config: &Config,
    safe: &Resolved,
    listed: &[Network],
    wanted: &Wanted,
) -> BTreeMap<String, BTreeSet<String>> {
    let devices = wanted
        .lists
        .iter()
        .filter(|list| {
            wanted
                .rules
                .iter()
                .any(|rule| rule.except.as_ref() == Some(&list.name))
        })
        .map(|list| (list.name.clone(), list.networks.iter().copied().collect()));
    safe_in_use(config, safe, listed)
        .into_iter()
        .chain(devices)
        .map(|(name, networks): (_, BTreeSet<Network>)| {
            (name, networks.iter().map(ToString::to_string).collect())
        })
        .collect()
}

/// Leaves out whole lists if they do not all fit. The first ones are the most
/// reliable, so those stay.
fn choose(
    lists: Vec<(String, Vec<Network>)>,
    max: usize,
    warnings: &mut Vec<String>,
    build: impl Fn(&[Network]) -> (Wanted, BTreeMap<String, BTreeSet<String>>),
) -> Result<(Wanted, Basis), BlockingError> {
    let mut listed = Vec::new();
    let mut ids = Vec::new();
    let mut best = None;
    for (id, networks) in lists {
        let mut more = listed.clone();
        more.extend(networks);
        let more = Network::merge(more);
        let (wanted, safe) = build(&more);
        let largest = wanted.lists.iter().map(|list| list.networks.len()).max();
        if largest.unwrap_or(0) > max {
            warnings.push(format!(
                "the list {id} is left out, because an address list on the firewall can have at \
                 most {max} entries"
            ));
            continue;
        }
        listed = more;
        ids.push(id.to_owned());
        best = Some((wanted, safe));
    }
    let Some((wanted, safe)) = best else {
        return Err(BlockingError::NoLists(warnings.join("; ")));
    };
    Ok((wanted, Basis { lists: ids, safe }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaves_out_lists_that_do_not_fit() {
        let many = |start: u8, count: u8| -> Vec<Network> {
            // Every other address, so that they cannot be merged.
            (0..count)
                .map(|at| Network::parse(&format!("203.0.113.{}", start + at * 2)).unwrap())
                .collect()
        };
        let build = |listed: &[Network]| {
            let list = crate::AddressList {
                name: "x".into(),
                family: crate::Family::V4,
                networks: listed.to_vec(),
            };
            let wanted = Wanted {
                lists: vec![list],
                ..Wanted::default()
            };
            (wanted, BTreeMap::new())
        };
        let lists = vec![
            ("a".into(), many(0, 5)),
            ("b".into(), many(20, 20)),
            ("c".into(), many(100, 5)),
        ];
        let mut warnings = Vec::new();
        let (wanted, basis) = choose(lists, 10, &mut warnings, build).unwrap();
        assert_eq!(basis.lists, ["a", "c"]);
        assert_eq!(wanted.lists[0].networks.len(), 10);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("the list b"), "{warnings:?}");

        let none = choose(vec![("b".into(), many(20, 20))], 10, &mut Vec::new(), build);
        assert!(matches!(none, Err(BlockingError::NoLists(_))));
    }
}
