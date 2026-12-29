use std::{cmp::Reverse, collections::BTreeMap, net::IpAddr};

use log_sentry_detection::{CheckLogs, DirectLookup, ModuleError};
use sentry_core::{Case, TimeRange};
use tracing::warn;

use super::{MAX_CASE_LINES, one_line};
use crate::{Detector, DetectorFuture};

const MAX_DEVICES: usize = 200;
const MAX_LOOKUPS: usize = 5000;

/// Finds devices that send DNS straight to the internet on port 53 or 853, and
/// those that ask the network's own resolver without going through Pi-hole.
///
/// It only sees traffic to the internet that matches a firewall rule with
/// logging turned on, and only sees the resolver's lookups if it logs them.
#[derive(Debug)]
pub struct PiholeBypass {
    logs: Box<dyn CheckLogs>,
    allowed: Vec<IpAddr>,
}

impl PiholeBypass {
    /// `allowed` lists the resolvers that may send DNS to the internet, and
    /// that may ask each other.
    pub fn new(logs: impl CheckLogs + 'static, allowed: Vec<IpAddr>) -> Self {
        Self {
            logs: Box::new(logs),
            allowed,
        }
    }

    async fn find(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
        let mut cases = self.outside(range).await?;
        cases.extend(self.direct(range).await?);
        Ok(cases)
    }

    /// Those that ask the network's own resolver.
    async fn direct(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
        let found = self
            .logs
            .direct_lookups(&self.allowed, range, MAX_LOOKUPS)
            .await?;
        if found.truncated {
            warn!(
                MAX_LOOKUPS,
                "too many lookups bypass Pi-hole, some are left out"
            );
        }
        let mut devices: BTreeMap<IpAddr, Vec<DirectLookup>> = BTreeMap::new();
        for lookup in found.rows {
            devices.entry(lookup.device).or_default().push(lookup);
        }
        Ok(devices
            .into_iter()
            .map(|(device, mut lookups)| {
                let last_seen = lookups.iter().map(|row| row.last_seen).max().unwrap_or(0);
                // What Pi-hole would have stopped matters most, then the names
                // asked for most often.
                lookups.sort_by_key(|row| (!row.blocked, Reverse(row.queries)));
                Case {
                    detector: self.name(),
                    // Not the same activity as DNS to the internet.
                    key: format!("{device} direct"),
                    device: Some(device),
                    last_seen,
                    lines: lookups.iter().take(MAX_CASE_LINES).map(line).collect(),
                    ..Case::default()
                }
            })
            .collect())
    }

    /// Those that ask a resolver on the internet.
    async fn outside(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
        let found = self
            .logs
            .dns_senders(&self.allowed, range, MAX_DEVICES)
            .await?;
        if found.truncated {
            warn!(
                MAX_DEVICES,
                "too many devices bypass Pi-hole, some are left out"
            );
        }

        let mut cases = Vec::new();
        for sender in found.rows {
            let lines = self
                .logs
                .sent_dns(sender.device, range, MAX_CASE_LINES)
                .await?;
            cases.push(Case {
                detector: self.name(),
                key: sender.device.to_string(),
                device: Some(sender.device),
                last_seen: sender.last_seen,
                lines: lines.iter().map(|line| one_line(line)).collect(),
                ..Case::default()
            });
        }
        Ok(cases)
    }
}

fn line(lookup: &DirectLookup) -> String {
    let blocked = if lookup.blocked {
        " pihole=blocks_this_name"
    } else {
        ""
    };
    // The name is free text, so it comes last.
    one_line(&format!(
        "direct dns client={} type={} queries={}{blocked} domain={}",
        lookup.device, lookup.qtype, lookup.queries, lookup.domain
    ))
}

impl Detector for PiholeBypass {
    fn name(&self) -> &'static str {
        "pihole_bypass"
    }

    fn detect(&self, range: TimeRange) -> DetectorFuture<'_> {
        Box::pin(self.find(range))
    }
}
