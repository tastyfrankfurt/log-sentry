use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use log_sentry_detection::{DELAY_MINUTES, INTERVAL_MINUTES, State};
use log_sentry_openobserve::{ALERT_STREAM, firewall_summary, pipeline_status, schedules};
use log_sentry_openobserve::{
    OpenObserveClient, OpenObserveConfig, OpenObserveOptions, SearchError,
};
use sentry_core::{REPLAY_STREAM, StateError, TimeRange, http::HttpError};
use serde::{Deserialize, de::DeserializeOwned};
use thiserror::Error;
use tokio::{
    net::TcpStream,
    time::{Instant, sleep, timeout},
};
use tracing::{info, warn};

use crate::{
    dns::{Resolver, record_type},
    past::{Past, Stored, Traffic},
    plan::{Options, Plan, Step, Test},
    report::{Outcome, Report, Tested},
};

const MINUTE: i64 = 60 * 1_000_000;
/// How long OpenObserve can take to run the rules and store the matches.
const SLACK: i64 = 4 * MINUTE;
const MAX_ROWS: usize = 1000;
/// How far back [`Replay::past`] looks, which is as far as the updater does.
const PAST_DAYS: i64 = 7;
const DAY: i64 = 24 * 60 * MINUTE;
/// One row for each rule and device.
const MAX_PAST_ROWS: usize = 20_000;
/// Too short for the system to send a second packet, which would be logged too.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(500);
/// Between the packets of a flood. About 1000 have to fit in a minute.
const FLOOD_GAP: Duration = Duration::from_millis(30);
const ASK_ATTEMPTS: u32 = 3;

#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("no rules are installed in {0}, run \"sentry-cli rules update\" first")]
    NoRules(String),
    #[error("no installed rule has the id {0}")]
    UnknownRule(String),
    #[error("{0} is not on a home network")]
    PublicAddress(Ipv4Addr),
    #[error("cannot look up names at {server}")]
    Resolver {
        server: SocketAddr,
        source: io::Error,
    },
    #[error(
        "{server} answered, but the lookup did not reach the pihole stream in {seconds} seconds, \
         so no rule can work. Nothing else was sent"
    )]
    NotLogged { server: SocketAddr, seconds: u64 },
    #[error("the log shows the sender as {0:?}, which is not an address")]
    Sender(String),
    #[error("cannot read the pipelines")]
    Pipelines(#[from] HttpError),
    #[error("cannot read or write the logs")]
    Search(#[from] SearchError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("the clock is set before 1970")]
    Clock,
}

/// How long to wait for things.
#[derive(Debug, Clone)]
pub struct Timing {
    /// Between two lookups for different rules.
    pub gap: Duration,
    /// Between two looks at OpenObserve.
    pub poll: Duration,
    /// For the first lookup to reach the logs.
    pub log_wait: Duration,
    /// For the matches. Without it, until every rule had time to run.
    pub match_wait: Option<Duration>,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            gap: Duration::from_millis(200),
            poll: Duration::from_secs(20),
            log_wait: Duration::from_secs(3 * 60),
            match_wait: None,
        }
    }
}

/// Tests the rules that the updater installed.
#[derive(Debug, Clone)]
pub struct Replay {
    config: OpenObserveConfig,
    logs: OpenObserveClient,
    server: SocketAddr,
    timing: Timing,
}

#[derive(Deserialize)]
struct Logged {
    client: String,
}

#[derive(Deserialize)]
struct Match {
    rule_id: String,
    device: Option<String>,
    target: Option<String>,
    last_seen: i64,
}

impl Replay {
    /// `server` is the Pi-hole whose log OpenObserve has.
    pub fn new(
        config: &OpenObserveConfig,
        server: SocketAddr,
        timing: Timing,
    ) -> Result<Self, HttpError> {
        Ok(Self {
            config: config.clone(),
            logs: OpenObserveClient::new(config, OpenObserveOptions::default())?,
            server,
            timing,
        })
    }

    /// Works out how to test each rule. This sends no traffic.
    pub async fn plan(&self, state_dir: &Path, options: &Options) -> Result<Plan, ReplayError> {
        if let Some(address) = options.blocked
            && !address.is_private()
        {
            return Err(ReplayError::PublicAddress(address));
        }
        let rules = State::read(state_dir)?.installed.rules;
        if rules.is_empty() {
            return Err(ReplayError::NoRules(state_dir.display().to_string()));
        }
        let known = |id: &&String| !rules.iter().any(|rule| rule.id == **id);
        if let Some(id) = options.only.iter().find(known) {
            return Err(ReplayError::UnknownRule(id.clone()));
        }
        let status = pipeline_status(&self.config, &rules).await?;
        Ok(Plan::new(rules.into_iter().zip(status).collect(), options))
    }

    /// What the rules stored in the last days. This sends no traffic.
    pub async fn past(&self, state_dir: &Path) -> Result<Past, ReplayError> {
        #[derive(Deserialize)]
        struct Device {
            device: String,
        }

        let rules = State::read(state_dir)?.installed.rules;
        if rules.is_empty() {
            return Err(ReplayError::NoRules(state_dir.display().to_string()));
        }
        let status = pipeline_status(&self.config, &rules).await?;
        let installed: Vec<_> = rules
            .into_iter()
            .zip(status)
            // The "rules" service runs the others, without a pipeline.
            .map(|(rule, status)| {
                let status = schedules(&rule).then_some(status);
                (rule, status)
            })
            .collect();
        let now = now()?;
        let range = TimeRange {
            start: now - PAST_DAYS * DAY,
            end: now,
        };
        let traffic: Vec<Traffic> = self.rows(&firewall_summary(), range, MAX_ROWS).await?;
        let devices: Vec<Device> = self
            .rows(
                &format!("SELECT device FROM \"{REPLAY_STREAM}\" GROUP BY device"),
                range,
                MAX_ROWS,
            )
            .await?;
        let devices: Vec<String> = devices.into_iter().map(|row| row.device).collect();
        let sql = format!(
            "SELECT rule_id, max(rule_title) AS rule_title, device, count(*) AS matches, \
             max(_timestamp) AS stored_at FROM \"{ALERT_STREAM}\" GROUP BY rule_id, device"
        );
        let stored: Vec<Stored> = self.rows(&sql, range, MAX_PAST_ROWS).await?;
        Ok(Past::new(
            PAST_DAYS, now, traffic, &installed, stored, &devices,
        ))
    }

    /// Sends the traffic, waits for the matches and stores the report.
    pub async fn run(&self, plan: Plan) -> Result<Report, ReplayError> {
        let failed = |source| ReplayError::Resolver {
            server: self.server,
            source,
        };
        let mut resolver = Resolver::new(self.server).await.map_err(failed)?;
        let started_at = now()?;
        // No rule looks for this name, so it also shows whether a rule matches
        // too much.
        let marker = format!("r{started_at}.log-sentry-replay.test");
        ask(&mut resolver, &marker).await.map_err(failed)?;
        info!("waiting for the first lookup to reach the logs");
        let device = self.sender(&marker, started_at).await?;
        let shared = device != resolver.own_address().map_err(failed)?;

        let mut tests = plan.tests;
        if shared {
            warn!(%device, "other programs use the same address, so nothing is sent in large numbers");
            for test in tests.iter_mut().filter(|test| is_flood(&test.step)) {
                test.step = Step::Skip(format!(
                    "Pi-hole sees this container as {device}, which others use too, and could \
                     stop answering them. Give the container its own address"
                ));
            }
        }
        let mut report = Report {
            device,
            started_at,
            ended_at: started_at,
            sent: 1 + tests.iter().map(|test| test.step.times()).sum::<u64>(),
            false_alarm: false,
            tests: tests.iter().map(expected).collect(),
        };
        // Written first, so that the review of the matches knows about the test
        // even if it is stopped. The longest wait is a little over 20 minutes.
        self.store(&report.running_rows(started_at + 40 * MINUTE))
            .await?;
        self.send(&mut resolver, &tests).await?;
        info!(lines = report.sent, "sent the traffic");

        self.wait(&mut report, &marker).await?;
        for test in &mut report.tests {
            if test.outcome == waiting() {
                test.outcome = self.explain(test, device, started_at).await?;
            }
        }
        report.ended_at = now()?;
        self.store(&report.rows()).await?;
        Ok(report)
    }

    /// The address that the log shows for the first lookup.
    async fn sender(&self, marker: &str, started_at: i64) -> Result<IpAddr, ReplayError> {
        // The name is made here, so it is safe in the query.
        let sql =
            format!("SELECT client FROM \"pihole\" WHERE action = 'query' AND domain = '{marker}'");
        let start = Instant::now();
        loop {
            let rows: Vec<Logged> = self.search(&sql, started_at).await?;
            if let Some(row) = rows.into_iter().next() {
                let address = row.client.parse::<IpAddr>();
                return address.map_err(|_| ReplayError::Sender(row.client));
            }
            if start.elapsed() >= self.timing.log_wait {
                return Err(ReplayError::NotLogged {
                    server: self.server,
                    seconds: self.timing.log_wait.as_secs(),
                });
            }
            sleep(self.timing.poll.min(Duration::from_secs(5))).await;
        }
    }

    async fn send(&self, resolver: &mut Resolver, tests: &[Test]) -> Result<(), ReplayError> {
        for test in tests.iter().filter(|test| !is_flood(&test.step)) {
            match &test.step {
                Step::Lookups { name, number, .. } => {
                    // The log shows whether the lookup arrived.
                    if let Err(error) = resolver.ask(name, *number).await {
                        warn!(name, %error, "a lookup got no answer");
                    }
                }
                Step::Connections { targets } => {
                    for target in targets {
                        // The firewall should block it, so failing is normal.
                        let connect = TcpStream::connect(*target);
                        drop(timeout(CONNECT_TIMEOUT, connect).await);
                    }
                }
                Step::OutsideDns { .. } | Step::Skip(_) | Step::Broken(_) => continue,
            }
            sleep(self.timing.gap).await;
        }
        // The largest is last, because Pi-hole ignores a device for the rest of
        // the minute after 1000 lookups.
        let mut floods: Vec<&Step> = tests
            .iter()
            .map(|test| &test.step)
            .filter(|step| is_flood(step))
            .collect();
        floods.sort_by_key(|step| (matches!(step, Step::OutsideDns { .. }), step.times()));
        for step in floods {
            fit_in_minute(step.times()).await?;
            let sent = match step {
                Step::Lookups {
                    name,
                    number,
                    times,
                    ..
                } => flood(resolver, name, *number, *times).await,
                Step::OutsideDns { target, times } => outside(*target, *times).await,
                Step::Connections { .. } | Step::Skip(_) | Step::Broken(_) => Ok(()),
            };
            if let Err(error) = sent {
                warn!(%error, "could not send everything");
            }
        }
        Ok(())
    }

    /// Looks for matches until all are there or every rule had time to run.
    async fn wait(&self, report: &mut Report, marker: &str) -> Result<(), ReplayError> {
        let sent_at = now()?;
        let local = |test: &Tested| test.outcome == waiting() && !schedules(&test.rule);
        let until = match self.timing.match_wait {
            Some(wait) => sent_at + i64::try_from(wait.as_micros()).unwrap_or(i64::MAX / 2),
            None => deadline(sent_at, report.tests.iter().any(local)),
        };
        info!(
            minutes = (until - sent_at) / MINUTE + 1,
            "waiting for the rules to run, at most this long"
        );
        // The address was parsed, so it is safe in the query.
        let sql = format!(
            "SELECT rule_id, device, target, max(last_seen) AS last_seen \
             FROM \"{ALERT_STREAM}\" WHERE device = '{}' GROUP BY rule_id, device, target",
            report.device
        );
        loop {
            let found: Vec<Match> = self.search(&sql, report.started_at).await?;
            let is_marker = |row: &Match| row.target.as_deref() == Some(marker);
            report.false_alarm |= found.iter().any(is_marker);
            for test in &mut report.tests {
                let seen = |row: &Match| row.rule_id == test.rule.id && is_ours(row, test);
                let new = |row: &&Match| row.last_seen >= report.started_at;
                if test.outcome == waiting() && found.iter().filter(new).any(seen) {
                    test.outcome = Outcome::Passed;
                }
            }
            let left = report
                .tests
                .iter()
                .filter(|test| test.outcome == waiting())
                .count();
            if left == 0 || now()? >= until {
                return Ok(());
            }
            info!(left, "still waiting");
            sleep(self.timing.poll).await;
        }
    }

    /// Finds out where it went wrong, by running the rule's search now.
    async fn explain(
        &self,
        test: &Tested,
        device: IpAddr,
        started_at: i64,
    ) -> Result<Outcome, ReplayError> {
        let found: Vec<Match> = self.search(&test.rule.search, started_at).await?;
        let device = device.to_string();
        // The search starts a little early, so it can find older logs too.
        let matches = found.iter().any(|row| {
            row.last_seen >= started_at
                && row.device.as_ref() == Some(&device)
                && is_ours(row, test)
        });
        let runner = if !schedules(&test.rule) {
            "the \"rules update --watch\" service"
        } else {
            "its pipeline"
        };
        Ok(Outcome::Failed(if matches {
            format!("the logs are there and its search finds them, but {runner} stored no match")
        } else {
            "its search does not find the traffic in the logs, so they are missing or different"
                .into()
        }))
    }

    /// Searches from the start of the test until now.
    async fn search<T: DeserializeOwned>(
        &self,
        sql: &str,
        started_at: i64,
    ) -> Result<Vec<T>, ReplayError> {
        let range = TimeRange {
            // The log can have a slightly different clock.
            start: started_at - MINUTE,
            end: now()? + MINUTE,
        };
        self.rows(sql, range, MAX_ROWS).await
    }

    /// A stream that does not exist yet has no rows.
    async fn rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        range: TimeRange,
        limit: usize,
    ) -> Result<Vec<T>, ReplayError> {
        match self.logs.search(sql, range, limit).await {
            Err(error) if error.is_missing_stream() => Ok(Vec::new()),
            found => Ok(found?.parse()?),
        }
    }

    async fn store(&self, rows: &[serde_json::Value]) -> Result<(), ReplayError> {
        if !rows.is_empty() {
            self.logs.write(REPLAY_STREAM, rows).await?;
        }
        Ok(())
    }
}

/// The outcome of a test that has not reacted yet.
fn waiting() -> Outcome {
    Outcome::Failed(String::new())
}

fn expected(test: &Test) -> Tested {
    let (target, outcome) = match &test.step {
        Step::Lookups { name, times: 1, .. } => (Some(name.clone()), waiting()),
        Step::Lookups { .. } | Step::Connections { .. } | Step::OutsideDns { .. } => {
            (None, waiting())
        }
        Step::Skip(reason) => (None, Outcome::NotTested(reason.clone())),
        Step::Broken(reason) => (None, Outcome::Failed(reason.clone())),
    };
    Tested {
        rule: test.rule.clone(),
        target,
        outcome,
    }
}

fn is_ours(row: &Match, test: &Tested) -> bool {
    test.target.as_ref().is_none_or(|target| {
        let found = row.target.as_ref();
        found.is_some_and(|found| found.eq_ignore_ascii_case(target))
    })
}

fn is_flood(step: &Step) -> bool {
    match step {
        Step::Lookups { times, .. } => *times > 1,
        Step::OutsideDns { .. } => true,
        Step::Connections { .. } | Step::Skip(_) | Step::Broken(_) => false,
    }
}

async fn ask(resolver: &mut Resolver, name: &str) -> io::Result<()> {
    let record = record_type("A").unwrap_or(1);
    let mut attempt = 1;
    loop {
        match resolver.ask(name, record).await {
            Err(_) if attempt < ASK_ATTEMPTS => attempt += 1,
            result => return result,
        }
    }
}

/// Waits for the next minute if the packets do not fit in this one, because
/// the rules count for each minute on the clock.
async fn fit_in_minute(times: u64) -> Result<(), ReplayError> {
    let needed = i64::try_from(times).unwrap_or(0) * micros(FLOOD_GAP) + 5 * 1_000_000;
    let left = MINUTE - now()? % MINUTE;
    if needed > left {
        let wait = u64::try_from(left).unwrap_or(0) + 1_000_000;
        sleep(Duration::from_micros(wait)).await;
    }
    Ok(())
}

async fn flood(resolver: &mut Resolver, name: &str, record: u16, times: u64) -> io::Result<()> {
    // Once Pi-hole has the first answer, it does not ask anyone for the others.
    if resolver.ask(name, record).await.is_err() {
        warn!(name, "a lookup got no answer");
    }
    let mut timer = tokio::time::interval(FLOOD_GAP);
    for _ in 1..times {
        timer.tick().await;
        resolver.send(name, record).await?;
    }
    Ok(())
}

/// Each lookup has its own port, so that the firewall sees new connections.
async fn outside(target: Ipv4Addr, times: u64) -> io::Result<()> {
    let mut timer = tokio::time::interval(FLOOD_GAP);
    for _ in 0..times {
        timer.tick().await;
        let mut resolver = Resolver::new(SocketAddr::from((target, 53))).await?;
        resolver.send("log-sentry-replay.test", 1).await?;
    }
    Ok(())
}

/// When every rule has run on logs from `sent_at`. OpenObserve runs them for
/// each quarter of an hour on the clock, and the `rules` service from when it
/// was started.
fn deadline(sent_at: i64, any_runs_here: bool) -> i64 {
    let interval = i64::from(INTERVAL_MINUTES) * MINUTE;
    let delay = i64::from(DELAY_MINUTES) * MINUTE;
    let end = if any_runs_here {
        sent_at + interval
    } else {
        (sent_at / interval + 1) * interval
    };
    end + delay + SLACK
}

fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}

fn now() -> Result<i64, ReplayError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|time| i64::try_from(time.as_micros()).ok())
        .ok_or(ReplayError::Clock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_until_every_rule_has_run() {
        assert_eq!(deadline(MINUTE, false), 21 * MINUTE);
        assert_eq!(deadline(14 * MINUTE, false), 21 * MINUTE);
        assert_eq!(deadline(15 * MINUTE, false), 36 * MINUTE);
        assert_eq!(deadline(14 * MINUTE, true), 35 * MINUTE);
    }
}
