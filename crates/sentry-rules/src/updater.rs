use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Duration,
};

use reqwest::Url;
use sentry_core::{
    StateError, StateFile, TimeRange,
    http::{HttpError, RetryPolicy},
};
use sentry_detect::{OpenObserveClient, OpenObserveConfig, OpenObserveOptions, SearchError};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, info};

use crate::{
    Archive, ArchiveError, ConvertError, DownloadError, INTERVAL_MINUTES, Level, MINUTE, Origin,
    Rule, Sentinel, Skipped, convert, convert_sentinel, counter::Counter, download::download,
    pipelines::Pipelines,
};

const FILE_NAME: &str = "rules.json";
/// Earlier sets that can be restored.
const MAX_PREVIOUS: usize = 5;
/// The archive was 10 MB in December 2026.
const MAX_ARCHIVE: usize = 100 << 20;
/// The most rows to look at when a rule is tried on past logs.
const MAX_TEST_ROWS: usize = 1000;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error(transparent)]
    Download(#[from] DownloadError),
    #[error(transparent)]
    Archive(#[from] ArchiveError),
    #[error(transparent)]
    Convert(#[from] ConvertError),
    #[error("cannot try the rules on past logs")]
    Search(#[from] SearchError),
    #[error("cannot change the rules in OpenObserve")]
    Pipelines(#[from] HttpError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("updates are paused after a rollback")]
    Paused,
    #[error("only {new} of {installed} rules would be left, so nothing was changed")]
    TooFewRules { new: usize, installed: usize },
    #[error("there is no earlier set of rules")]
    NoPrevious,
}

/// The rules that were installed together.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSet {
    /// The commit in the Sigma repository.
    pub commit: String,
    /// The commit in Microsoft's repository, if its rules are used.
    #[serde(default)]
    pub sentinel_commit: Option<String>,
    pub rules: Vec<Rule>,
}

/// What is remembered between updates.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    pub installed: RuleSet,
    /// Older sets, with the newest last.
    pub previous: Vec<RuleSet>,
    /// Rules that the user turned off for good.
    pub disabled: BTreeSet<String>,
    pub paused: bool,
    /// When the last update finished, in Unix microseconds.
    pub updated_at: Option<i64>,
    /// When Microsoft's repository was last checked.
    #[serde(default)]
    pub sentinel_checked_at: Option<i64>,
}

impl State {
    /// Reads what the updater saved in `state_dir`.
    pub fn read(state_dir: &Path) -> Result<Self, StateError> {
        StateFile::new(state_dir, FILE_NAME).read()
    }
}

#[derive(Debug, Clone)]
pub struct UpdaterOptions {
    /// How much of the past each rule is tried on.
    pub test_period: Duration,
    /// A low or medium rule that matches more devices than this is held back.
    pub max_devices: usize,
    pub retry: RetryPolicy,
}

impl Default for UpdaterOptions {
    fn default() -> Self {
        Self {
            test_period: Duration::from_secs(7 * 24 * 60 * 60),
            max_devices: 5,
            retry: RetryPolicy::default(),
        }
    }
}

/// What an update did, or would do.
#[derive(Debug)]
pub struct Report {
    pub commit: String,
    pub sentinel_commit: Option<String>,
    pub added: Vec<Rule>,
    pub changed: Vec<Rule>,
    pub removed: Vec<Rule>,
    pub unchanged: usize,
    /// Rules that failed on the logs or matched too much, with the reason.
    pub held_back: Vec<(Rule, String)>,
    /// Rules for these logs that cannot be used.
    pub skipped: Vec<Skipped>,
}

/// Where to download the rules.
#[derive(Debug, Clone)]
pub struct Sources {
    /// A `.tar.gz` of the Sigma repository.
    pub sigma: String,
    /// Microsoft's rules, or `None` to leave them out.
    pub sentinel: Option<Sentinel>,
}

/// Keeps the detection rules up to date and running.
#[derive(Debug, Clone)]
pub struct Updater {
    sources: Sources,
    logs: OpenObserveClient,
    pipelines: Pipelines,
    options: UpdaterOptions,
    file: StateFile<State>,
    counter: Counter,
}

impl Updater {
    pub fn new(
        sources: Sources,
        config: &OpenObserveConfig,
        options: UpdaterOptions,
        state_dir: &Path,
    ) -> Result<Self, HttpError> {
        let search = OpenObserveOptions {
            retry: options.retry.clone(),
            ..OpenObserveOptions::default()
        };
        Ok(Self {
            sources,
            logs: OpenObserveClient::new(config, search)?,
            pipelines: Pipelines::new(config, options.retry.clone())?,
            options,
            file: StateFile::new(state_dir, FILE_NAME),
            counter: Counter::new(state_dir),
        })
    }

    pub fn state(&self) -> Result<State, StateError> {
        self.file.read()
    }

    /// Runs the installed rules that OpenObserve cannot run, and stores what
    /// they match. This has to be called every [`crate::INTERVAL_MINUTES`].
    pub async fn count(&self, now: i64) -> Result<usize, StateError> {
        let state = self.file.read()?;
        let rules = state.installed.rules.iter();
        self.counter
            .run(&self.logs, rules.filter(|rule| rule.runs_here()), now)
            .await
    }

    /// Lets updates continue after a rollback.
    pub fn resume(&self) -> Result<(), StateError> {
        let mut state = self.file.read()?;
        state.paused = false;
        self.file.write(&state)
    }

    /// Downloads the rules, tries them on past logs and installs those that
    /// pass. With `dry_run`, nothing is installed or saved.
    pub async fn update(&self, now: i64, dry_run: bool) -> Result<Report, UpdateError> {
        let mut state = self.file.read()?;
        if state.paused && !dry_run {
            return Err(UpdateError::Paused);
        }
        let url = Url::parse(&self.sources.sigma)
            .map_err(|error| DownloadError::from(HttpError::InvalidUrl(error.to_string())))?;
        let archive = Archive::read(&download(url, MAX_ARCHIVE, &self.options.retry).await?)?;
        let mut conversion = convert(&archive)?;
        let sentinel_commit = match &self.sources.sentinel {
            None => None,
            Some(sentinel) => match sentinel.download(&self.options.retry).await {
                Ok((commit, files)) => {
                    let (rules, skipped) = convert_sentinel(&commit, &files);
                    conversion.rules.extend(rules);
                    conversion.skipped.extend(skipped);
                    state.sentinel_checked_at = Some(now);
                    Some(commit)
                }
                Err(problem) => {
                    error!(
                        error = &problem as &dyn std::error::Error,
                        "could not download Microsoft's rules, keeping the installed ones"
                    );
                    let old = state.installed.rules.iter();
                    conversion
                        .rules
                        .extend(old.filter(|rule| rule.origin == Origin::Sentinel).cloned());
                    state.installed.sentinel_commit.clone()
                }
            },
        };
        let (rules, held_back) = self.choose(&state, conversion.rules, now).await?;
        let next = RuleSet {
            commit: archive.commit,
            sentinel_commit,
            rules,
        };
        let report = compare(&state.installed, &next, held_back, conversion.skipped);
        if dry_run {
            check_count(&state.installed, &next)?;
            return Ok(report);
        }
        state.updated_at = Some(now);
        self.apply(state, next).await?;
        Ok(report)
    }

    /// Updates only Microsoft's rules. Returns `None` if there is nothing new.
    pub async fn update_sentinel(&self, now: i64) -> Result<Option<Report>, UpdateError> {
        let mut state = self.file.read()?;
        let Some(sentinel) = &self.sources.sentinel else {
            return Ok(None);
        };
        if state.paused {
            return Err(UpdateError::Paused);
        }
        let commit = sentinel.commit(&self.options.retry).await?;
        if state.installed.sentinel_commit.as_ref() == Some(&commit) {
            state.sentinel_checked_at = Some(now);
            self.file.write(&state)?;
            return Ok(None);
        }
        let files = sentinel.files_of(&commit, &self.options.retry).await?;
        let (rules, skipped) = convert_sentinel(&commit, &files);
        let (new, held_back) = self.choose(&state, rules, now).await?;
        let mut next = state.installed.clone();
        next.sentinel_commit = Some(commit);
        next.rules.retain(|rule| rule.origin != Origin::Sentinel);
        next.rules.extend(new);
        let report = compare(&state.installed, &next, held_back, skipped);
        state.sentinel_checked_at = Some(now);
        self.apply(state, next).await?;
        Ok(Some(report))
    }

    /// Splits rules into those to install, and those to hold back and why.
    async fn choose(
        &self,
        state: &State,
        candidates: Vec<Rule>,
        now: i64,
    ) -> Result<(Vec<Rule>, Vec<(Rule, String)>), UpdateError> {
        let mut held_back = Vec::new();
        let mut rules = Vec::new();
        for rule in candidates {
            if state.disabled.contains(&rule.id) {
                held_back.push((rule, "you turned it off".into()));
            } else if let Some(reason) = self.problem(&rule, now).await? {
                held_back.push((rule, reason));
            } else {
                rules.push(rule);
            }
        }
        Ok((rules, held_back))
    }

    /// Installs a set and remembers the one before it.
    async fn apply(&self, mut state: State, next: RuleSet) -> Result<(), UpdateError> {
        check_count(&state.installed, &next)?;
        self.replace(&state.installed, &next).await?;
        let old = std::mem::replace(&mut state.installed, next);
        if !old.rules.is_empty() && old.rules != state.installed.rules {
            state.previous.push(old);
            let extra = state.previous.len().saturating_sub(MAX_PREVIOUS);
            state.previous.drain(..extra);
        }
        Ok(self.file.write(&state)?)
    }

    /// Restores the set before the current one and pauses updates, because the
    /// next one would bring the same rules back.
    pub async fn rollback(&self) -> Result<RuleSet, UpdateError> {
        let mut state = self.file.read()?;
        let mut target = state.previous.pop().ok_or(UpdateError::NoPrevious)?;
        target
            .rules
            .retain(|rule| !state.disabled.contains(&rule.id));
        self.replace(&state.installed, &target).await?;
        state.installed = target.clone();
        state.paused = true;
        self.file.write(&state)?;
        Ok(target)
    }

    /// Removes a rule and keeps later updates from adding it again.
    pub async fn disable(&self, id: &str) -> Result<(), UpdateError> {
        let mut state = self.file.read()?;
        let mut target = state.installed.clone();
        target.rules.retain(|rule| rule.id != id);
        self.replace(&state.installed, &target).await?;
        state.installed = target;
        state.disabled.insert(id.to_owned());
        Ok(self.file.write(&state)?)
    }

    /// Lets the next update add the rule again. Returns whether it was off.
    pub fn enable(&self, id: &str) -> Result<bool, StateError> {
        let mut state = self.file.read()?;
        let was_off = state.disabled.remove(id);
        self.file.write(&state)?;
        Ok(was_off)
    }

    /// Tries a rule on past logs. Returns why it cannot be used, if so.
    async fn problem(&self, rule: &Rule, now: i64) -> Result<Option<String>, UpdateError> {
        #[derive(Deserialize)]
        struct Match {
            device: Option<String>,
        }
        let mut devices = BTreeSet::new();
        for range in self.test_ranges(rule, now) {
            let found = match self.logs.search(&rule.sql, range, MAX_TEST_ROWS).await {
                Ok(found) => found,
                // OpenObserve does not accept the search. Any other error is
                // not about the rule, and must not remove it.
                Err(SearchError::Http(HttpError::Status { status, message }))
                    if status == reqwest::StatusCode::BAD_REQUEST =>
                {
                    return Ok(Some(format!("OpenObserve rejects it: {message}")));
                }
                Err(error) => return Err(error.into()),
            };
            devices.extend(found.parse::<Match>()?.into_iter().map(|row| row.device));
        }
        // A serious rule is never held back for this. If it matches many
        // devices, that may be the attack.
        if rule.level <= Level::Medium && devices.len() > self.options.max_devices {
            return Ok(Some(format!(
                "it matched {} devices in the past logs",
                devices.len()
            )));
        }
        Ok(None)
    }

    /// The past logs to try a rule on. A rule that counts over a long time gets
    /// that much at once, as it will when it runs.
    fn test_ranges(&self, rule: &Rule, now: i64) -> Vec<TimeRange> {
        let whole = micros(self.options.test_period);
        let step = if rule.period_minutes > INTERVAL_MINUTES {
            i64::from(rule.period_minutes) * MINUTE
        } else {
            whole
        };
        let mut ranges = Vec::new();
        let mut end = now;
        while end > now.saturating_sub(whole) {
            let start = end.saturating_sub(step);
            ranges.push(TimeRange { start, end });
            end = start;
        }
        ranges
    }

    /// Changes OpenObserve from one set to the other. If that fails halfway,
    /// it tries to go back.
    async fn replace(&self, old: &RuleSet, new: &RuleSet) -> Result<(), HttpError> {
        let Err(cause) = self.install(new).await else {
            return Ok(());
        };
        info!("could not install every rule, restoring the earlier ones");
        if let Err(error) = self.install(old).await {
            error!(
                error = &error as &dyn std::error::Error,
                "could not restore the earlier rules, the next update will try again"
            );
        }
        Err(cause)
    }

    /// Makes the pipelines in OpenObserve match `set`.
    async fn install(&self, set: &RuleSet) -> Result<(), HttpError> {
        let mut existing = self.pipelines.list().await?;
        for rule in set.rules.iter().filter(|rule| !rule.runs_here()) {
            match existing.remove(&rule.id) {
                Some(old) if old.runs(rule) => {}
                Some(old) => self.pipelines.update(&old, rule).await?,
                None => self.pipelines.create(rule).await?,
            }
        }
        for old in existing.values() {
            self.pipelines.delete(old).await?;
        }
        Ok(())
    }
}

/// Refuses a set that lost most of its rules. Those that the user turned off
/// are gone from the installed set too.
fn check_count(installed: &RuleSet, next: &RuleSet) -> Result<(), UpdateError> {
    let (new, installed) = (next.rules.len(), installed.rules.len());
    if new == 0 || new * 2 < installed {
        return Err(UpdateError::TooFewRules { new, installed });
    }
    Ok(())
}

fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn compare(
    old: &RuleSet,
    new: &RuleSet,
    held_back: Vec<(Rule, String)>,
    skipped: Vec<Skipped>,
) -> Report {
    let mut before: BTreeMap<&str, &Rule> = old
        .rules
        .iter()
        .map(|rule| (rule.id.as_str(), rule))
        .collect();
    let mut report = Report {
        commit: new.commit.clone(),
        sentinel_commit: new.sentinel_commit.clone(),
        added: Vec::new(),
        changed: Vec::new(),
        removed: Vec::new(),
        unchanged: 0,
        held_back,
        skipped,
    };
    for rule in &new.rules {
        match before.remove(rule.id.as_str()) {
            None => report.added.push(rule.clone()),
            Some(old) if old == rule => report.unchanged += 1,
            Some(_) => report.changed.push(rule.clone()),
        }
    }
    report.removed = before.into_values().cloned().collect();
    report
}
