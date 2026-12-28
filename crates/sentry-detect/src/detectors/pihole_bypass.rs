use std::net::IpAddr;

use log_sentry_detection::{CheckLogs, ModuleError};
use sentry_core::{Case, TimeRange};
use tracing::warn;

use super::{MAX_CASE_LINES, one_line};
use crate::{Detector, DetectorFuture};

const MAX_DEVICES: usize = 200;

/// Finds devices that send DNS straight to the internet on port 53 or 853.
///
/// It only sees traffic that matches a firewall rule with logging turned on.
#[derive(Debug)]
pub struct PiholeBypass {
    logs: Box<dyn CheckLogs>,
    allowed: Vec<IpAddr>,
}

impl PiholeBypass {
    /// `allowed` lists the resolvers that may send DNS to the internet.
    pub fn new(logs: impl CheckLogs + 'static, allowed: Vec<IpAddr>) -> Self {
        Self {
            logs: Box::new(logs),
            allowed,
        }
    }

    async fn find(&self, range: TimeRange) -> Result<Vec<Case>, ModuleError> {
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

impl Detector for PiholeBypass {
    fn name(&self) -> &'static str {
        "pihole_bypass"
    }

    fn detect(&self, range: TimeRange) -> DetectorFuture<'_> {
        Box::pin(self.find(range))
    }
}
