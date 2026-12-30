//! The searches for a test of the installed rules, and where it is recorded.

use std::net::IpAddr;

use log_sentry_detection::{
    Direction, Domain, ModuleError, ModuleFuture, ReplayLogs, Rule, RuleHit, RuleStatus,
    StoredMatches, TestRecord, Traffic, Trigger,
};
use sentry_core::TimeRange;
use serde::{Deserialize, de::DeserializeOwned};

use crate::{
    OpenObserve,
    sentinel::{ending_at, firewall_summary},
    sql::{Param, render},
    trigger::trigger,
};

/// Where the tests are recorded.
const REPLAY_STREAM: &str = "log_sentry_replay";
const SENDER_SQL: &str = include_str!("../sql/replay_sender.sql");
const DEVICES_SQL: &str = include_str!("../sql/replay_devices.sql");
const MATCHES_SQL: &str = include_str!("../sql/replay_matches.sql");
const STORED_SQL: &str = include_str!("../sql/stored_matches.sql");
const MAX_ROWS: usize = 1000;

#[derive(Deserialize)]
struct SenderRow {
    client: String,
}

#[derive(Deserialize)]
struct DeviceRow {
    device: String,
}

/// With Microsoft's names, see `network_sessions.sql`.
#[derive(Deserialize)]
struct TrafficRow {
    direction: String,
    result: String,
    times: u64,
}

impl OpenObserve {
    /// All the rows, or none if the stream does not exist yet.
    async fn found<T: DeserializeOwned>(
        &self,
        sql: &str,
        range: TimeRange,
        limit: usize,
    ) -> Result<Vec<T>, ModuleError> {
        Ok(self.rows(sql, range, limit).await?.0)
    }
}

impl ReplayLogs for OpenObserve {
    fn status<'a>(&'a self, rules: &'a [Rule]) -> ModuleFuture<'a, Vec<RuleStatus>> {
        Box::pin(async move {
            self.pipelines
                .status(rules)
                .await
                .map_err(ModuleError::other)
        })
    }

    fn trigger(&self, rule: &Rule) -> Result<Trigger, String> {
        trigger(rule)
    }

    fn looked_up_by<'a>(
        &'a self,
        name: &'a Domain,
        range: TimeRange,
    ) -> ModuleFuture<'a, Option<String>> {
        Box::pin(async move {
            let sql = render(SENDER_SQL, &[("domain", Param::Domain(name))]);
            let rows: Vec<SenderRow> = self.found(&sql, range, MAX_ROWS).await?;
            Ok(rows.into_iter().next().map(|row| row.client))
        })
    }

    fn matches_about(
        &self,
        device: IpAddr,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'_, Vec<RuleHit>> {
        Box::pin(async move {
            let sql = render(MATCHES_SQL, &[("device", Param::Address(device))]);
            self.found(&sql, range, limit).await
        })
    }

    fn try_rule<'a>(
        &'a self,
        rule: &'a Rule,
        range: TimeRange,
        limit: usize,
    ) -> ModuleFuture<'a, Vec<RuleHit>> {
        Box::pin(async move {
            let sql = ending_at(&rule.search, range.end);
            self.found(&sql, range, limit).await
        })
    }

    fn stored(&self, range: TimeRange, limit: usize) -> ModuleFuture<'_, Vec<StoredMatches>> {
        Box::pin(async move { self.found(&render(STORED_SQL, &[]), range, limit).await })
    }

    fn traffic(&self, range: TimeRange) -> ModuleFuture<'_, Vec<Traffic>> {
        Box::pin(async move {
            let rows: Vec<TrafficRow> = self.found(&firewall_summary(), range, MAX_ROWS).await?;
            Ok(rows
                .into_iter()
                .map(|row| Traffic {
                    direction: match row.direction.as_str() {
                        "Outbound" => Direction::Outbound,
                        "Inbound" => Direction::Inbound,
                        "Local" => Direction::Local,
                        _ => Direction::External,
                    },
                    blocked: row.result == "Failure",
                    times: row.times,
                })
                .collect())
        })
    }

    fn test_devices(&self, range: TimeRange) -> ModuleFuture<'_, Vec<String>> {
        Box::pin(async move {
            let rows: Vec<DeviceRow> = self
                .found(&render(DEVICES_SQL, &[]), range, MAX_ROWS)
                .await?;
            Ok(rows.into_iter().map(|row| row.device).collect())
        })
    }

    fn store_tests<'a>(&'a self, records: &'a [TestRecord]) -> ModuleFuture<'a, ()> {
        Box::pin(async move {
            let rows = records
                .iter()
                .map(serde_json::to_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(ModuleError::other)?;
            Ok(self.logs.write(REPLAY_STREAM, &rows).await?)
        })
    }
}
