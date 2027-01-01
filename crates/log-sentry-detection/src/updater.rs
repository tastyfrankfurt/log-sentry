use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use reqwest::Url;
use sentry_core::{
    StateError, StateFile, StateLock, TimeRange,
    http::{HttpError, RetryPolicy},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{error, info};

use crate::{
    Archive, ArchiveError, DetectionModule, DownloadError, INTERVAL_MINUTES, Level, MINUTE,
    ModuleError, Origin, Progress, Rule, Sentinel, Skipped, Step, convert, convert_sentinel,
    counter::Counter, download::download_with, history::History,
};

const FILE_NAME: &str = "rules.json";
const LOCK_NAME: &str = "rules.lock";
const TURNED_OFF: &str = "you turned it off";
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
    #[error("cannot try the rules on past logs")]
    Search(#[from] ModuleError),
    #[error("cannot change the installed rules")]
    Install(#[source] ModuleError),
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
    /// Rules that are not installed, with the reason.
    pub held_back: Vec<(Rule, String)>,
    /// Installed rules that now match too much, with the reason. They stay.
    pub noisy: Vec<(Rule, String)>,
    /// Installed rules that need older logs than there are, with the effect.
    pub short_of_logs: Vec<(Rule, String)>,
    /// Rules for these logs that cannot be used.
    pub skipped: Vec<Skipped>,
}

/// What an update found out about the rules that it does not simply install.
#[derive(Debug, Default)]
struct Checked {
    held_back: Vec<(Rule, String)>,
    noisy: Vec<(Rule, String)>,
    short_of_logs: Vec<(Rule, String)>,
    skipped: Vec<Skipped>,
}

/// Why a rule did not pass the test on past logs.
#[derive(Debug, Error)]
enum Problem {
    #[error("{0} rejects it: {1}")]
    Rejected(&'static str, String),
    #[error("it matched {0} devices in the past logs")]
    Noisy(usize),
}

/// Where to download the rules.
#[derive(Debug, Clone)]
pub struct Sources {
    /// A `.tar.gz` of the Sigma repository.
    pub sigma: String,
    /// Microsoft's rules, or `None` to leave them out.
    pub sentinel: Option<Sentinel>,
}

/// Keeps the detection rules up to date and running in the log store of a
/// detection module.
#[derive(Debug, Clone)]
pub struct Updater {
    sources: Sources,
    module: Arc<dyn DetectionModule>,
    options: UpdaterOptions,
    file: StateFile<State>,
    state_dir: PathBuf,
    counter: Counter,
    progress: Arc<dyn Progress>,
}

impl Updater {
    pub fn new(
        sources: Sources,
        module: Arc<dyn DetectionModule>,
        options: UpdaterOptions,
        state_dir: &Path,
    ) -> Self {
        Self {
            sources,
            module,
            options,
            file: StateFile::new(state_dir, FILE_NAME),
            state_dir: state_dir.to_owned(),
            counter: Counter::new(state_dir),
            progress: Arc::new(()),
        }
    }

    /// Tells `progress` what each update is doing.
    pub fn with_progress(mut self, progress: Arc<dyn Progress>) -> Self {
        self.progress = progress;
        self
    }

    pub fn state(&self) -> Result<State, StateError> {
        self.file.read()
    }

    /// Runs the installed rules that the log store cannot run, and stores what
    /// they match. This has to be called every [`crate::INTERVAL_MINUTES`].
    pub async fn count(&self, now: i64) -> Result<usize, StateError> {
        let state = self.file.read()?;
        self.counter
            .run(self.module.as_ref(), &state.installed.rules, now)
            .await
    }

    /// Lets updates continue after a rollback.
    pub async fn resume(&self) -> Result<(), StateError> {
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        state.paused = false;
        self.file.write(&state)
    }

    /// Downloads the rules, tries them on past logs and installs those that
    /// pass. With `dry_run`, nothing is installed or saved.
    pub async fn update(&self, now: i64, dry_run: bool) -> Result<Report, UpdateError> {
        let state = self.file.read()?;
        if state.paused && !dry_run {
            return Err(UpdateError::Paused);
        }
        let url = Url::parse(&self.sources.sigma)
            .map_err(|error| DownloadError::from(HttpError::InvalidUrl(error.to_string())))?;
        let received = |bytes| self.progress.show(Step::DownloadingSigma { bytes });
        let bytes = download_with(url, MAX_ARCHIVE, &self.options.retry, received).await?;
        let archive = Archive::read(&bytes)?;
        let mut sentinel_checked = false;
        let mut conversion = convert(&archive, self.module.converter());
        let sentinel_commit = match &self.sources.sentinel {
            None => None,
            Some(sentinel) => match sentinel
                .download(&self.options.retry, self.progress.as_ref())
                .await
            {
                Ok((commit, files)) => {
                    let (rules, skipped) =
                        convert_sentinel(&commit, &files, self.module.converter());
                    conversion.rules.extend(rules);
                    conversion.skipped.extend(skipped);
                    sentinel_checked = true;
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
        let (rules, mut checked) = self.choose(&state, conversion.rules, now).await?;
        checked.skipped = conversion.skipped;
        let next = RuleSet {
            commit: archive.commit,
            sentinel_commit,
            rules,
        };
        if dry_run {
            let report = compare(&state.installed, &next, checked);
            check_count(&state.installed, &next)?;
            return Ok(report);
        }
        self.apply(checked, move |state| {
            state.updated_at = Some(now);
            if sentinel_checked {
                state.sentinel_checked_at = Some(now);
            }
            next
        })
        .await
    }

    /// Updates only Microsoft's rules. Returns `None` if there is nothing new.
    pub async fn update_sentinel(&self, now: i64) -> Result<Option<Report>, UpdateError> {
        let state = self.file.read()?;
        let Some(sentinel) = &self.sources.sentinel else {
            return Ok(None);
        };
        if state.paused {
            return Err(UpdateError::Paused);
        }
        let commit = sentinel.commit(&self.options.retry).await?;
        if state.installed.sentinel_commit.as_ref() == Some(&commit) {
            let _lock = self.lock().await?;
            let mut state = self.file.read()?;
            state.sentinel_checked_at = Some(now);
            self.file.write(&state)?;
            return Ok(None);
        }
        let files = sentinel
            .files_of(&commit, &self.options.retry, self.progress.as_ref())
            .await?;
        let (rules, skipped) = convert_sentinel(&commit, &files, self.module.converter());
        let (new, mut checked) = self.choose(&state, rules, now).await?;
        checked.skipped = skipped;
        let report = self
            .apply(checked, |state| {
                state.sentinel_checked_at = Some(now);
                let mut next = state.installed.clone();
                next.sentinel_commit = Some(commit);
                next.rules.retain(|rule| rule.origin != Origin::Sentinel);
                next.rules.extend(new);
                next
            })
            .await?;
        Ok(Some(report))
    }

    /// Returns the rules to install, and what is wrong with the others.
    async fn choose(
        &self,
        state: &State,
        candidates: Vec<Rule>,
        now: i64,
    ) -> Result<(Vec<Rule>, Checked), UpdateError> {
        let mut checked = Checked::default();
        let mut rules = Vec::new();
        let total = candidates.len();
        for (done, rule) in candidates.into_iter().enumerate() {
            self.progress.show(Step::Trying { done, total });
            if state.disabled.contains(&rule.id) {
                checked.held_back.push((rule, TURNED_OFF.into()));
                continue;
            }
            let history = History::of(self.module.as_ref(), &rule, now).await?;
            let short = history.and_then(History::problem);
            // Everything looks new to it then, so how much it matches says nothing.
            let too_short = history.is_some_and(|history| !history.is_enough());
            let problem = self.problem(&rule, now).await?;
            let problem = problem.filter(|it| !(too_short && matches!(it, Problem::Noisy(_))));
            let Some(problem) = problem else {
                if let Some(short) = short {
                    checked.short_of_logs.push((rule.clone(), short));
                }
                rules.push(rule);
                continue;
            };
            let mut installed = state.installed.rules.iter();
            match installed.find(|old| old.id == rule.id) {
                // It could be seeing an attack that spreads. The installed
                // version stays, because the new one may be what is wrong.
                Some(old) if matches!(problem, Problem::Noisy(_)) => {
                    checked.noisy.push((old.clone(), problem.to_string()));
                    rules.push(old.clone());
                }
                _ => checked.held_back.push((rule, problem.to_string())),
            }
        }
        Ok((rules, checked))
    }

    /// Installs a set and remembers the one before it. `change` makes the set
    /// from the state, and notes in it what was checked.
    ///
    /// Trying the rules takes minutes, and the user can turn one off or go back
    /// in that time. So this reads the state again and keeps what they did.
    async fn apply(
        &self,
        mut checked: Checked,
        change: impl FnOnce(&mut State) -> RuleSet,
    ) -> Result<Report, UpdateError> {
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        if state.paused {
            return Err(UpdateError::Paused);
        }
        let mut next = change(&mut state);
        let (off, rules) = std::mem::take(&mut next.rules)
            .into_iter()
            .partition(|rule| state.disabled.contains(&rule.id));
        next.rules = rules;
        let off: Vec<Rule> = off;
        let off = off.into_iter().map(|rule| (rule, TURNED_OFF.into()));
        checked.held_back.extend(off);
        for list in [&mut checked.noisy, &mut checked.short_of_logs] {
            list.retain(|(rule, _)| !state.disabled.contains(&rule.id));
        }
        let report = compare(&state.installed, &next, checked);

        check_count(&state.installed, &next)?;
        self.progress.show(Step::Installing);
        self.replace(&state.installed, &next).await?;
        let old = std::mem::replace(&mut state.installed, next);
        if !old.rules.is_empty() && old.rules != state.installed.rules {
            state.previous.push(old);
            let extra = state.previous.len().saturating_sub(MAX_PREVIOUS);
            state.previous.drain(..extra);
        }
        self.file.write(&state)?;
        Ok(report)
    }

    /// Has to be held from reading the state until writing it.
    async fn lock(&self) -> Result<StateLock, StateError> {
        StateLock::acquire(&self.state_dir, LOCK_NAME).await
    }

    /// Restores the set before the current one and pauses updates, because the
    /// next one would bring the same rules back.
    pub async fn rollback(&self) -> Result<RuleSet, UpdateError> {
        let _lock = self.lock().await?;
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
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        let mut target = state.installed.clone();
        target.rules.retain(|rule| rule.id != id);
        self.replace(&state.installed, &target).await?;
        state.installed = target;
        state.disabled.insert(id.to_owned());
        Ok(self.file.write(&state)?)
    }

    /// Lets the next update add the rule again. Returns whether it was off.
    pub async fn enable(&self, id: &str) -> Result<bool, StateError> {
        let _lock = self.lock().await?;
        let mut state = self.file.read()?;
        let was_off = state.disabled.remove(id);
        self.file.write(&state)?;
        Ok(was_off)
    }

    /// Tries a rule on past logs. Returns why it cannot be used, if so.
    async fn problem(&self, rule: &Rule, now: i64) -> Result<Option<Problem>, UpdateError> {
        let mut devices = BTreeSet::new();
        for range in self.test_ranges(rule, now) {
            let found = match self.module.search(rule, range, MAX_TEST_ROWS).await {
                Ok(found) => found,
                Err(ModuleError::Rejected(message)) => {
                    return Ok(Some(Problem::Rejected(self.module.name(), message)));
                }
                Err(error) => return Err(error.into()),
            };
            devices.extend(found.iter().map(|row| {
                let device = row.get("device").filter(|device| !device.is_null());
                device.map(ToString::to_string)
            }));
        }
        // A serious rule is never held back for this. If it matches many
        // devices, that may be the attack.
        if rule.level <= Level::Medium && devices.len() > self.options.max_devices {
            return Ok(Some(Problem::Noisy(devices.len())));
        }
        Ok(None)
    }

    /// The past logs to try a rule on. A rule that counts over a long time gets
    /// that much at once, as it will when it runs.
    fn test_ranges(&self, rule: &Rule, now: i64) -> Vec<TimeRange> {
        // One run is enough, because it already searches many days.
        if rule.look_back_minutes.is_some() {
            return vec![rule.range(now)];
        }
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

    /// Changes the log store from one set to the other. If that fails halfway,
    /// it tries to go back.
    async fn replace(&self, old: &RuleSet, new: &RuleSet) -> Result<(), UpdateError> {
        let Err(cause) = self.module.install(&new.rules).await else {
            return Ok(());
        };
        info!("could not install every rule, restoring the earlier ones");
        if let Err(error) = self.module.install(&old.rules).await {
            error!(
                error = &error as &dyn std::error::Error,
                "could not restore the earlier rules, the next update will try again"
            );
        }
        Err(UpdateError::Install(cause))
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

fn compare(old: &RuleSet, new: &RuleSet, checked: Checked) -> Report {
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
        held_back: checked.held_back,
        noisy: checked.noisy,
        short_of_logs: checked.short_of_logs,
        skipped: checked.skipped,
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
