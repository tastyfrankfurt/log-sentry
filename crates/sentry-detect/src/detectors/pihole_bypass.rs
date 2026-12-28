use std::net::IpAddr;

use log_sentry_detection::ModuleError;
use log_sentry_openobserve::{
    OpenObserveClient,
    sql::{Param, render},
};
use sentry_core::{Case, TimeRange};
use serde::Deserialize;
use tracing::warn;

use super::{MAX_CASE_LINES, one_line};
use crate::{Detector, DetectorFuture};

const DEVICES_SQL: &str = include_str!("../../sql/bypass_devices.sql");
const LINES_SQL: &str = include_str!("../../sql/bypass_lines.sql");
const MAX_DEVICES: usize = 200;

/// Finds devices that send DNS straight to the internet on port 53 or 853.
///
/// It only sees traffic that matches a firewall rule with logging turned on.
#[derive(Debug, Clone)]
pub struct PiholeBypass {
    allowed: Vec<IpAddr>,
}

#[derive(Deserialize)]
struct Device {
    src_ip: IpAddr,
    last_seen: i64,
}

#[derive(Deserialize)]
struct Line {
    message: String,
}

impl PiholeBypass {
    /// `allowed` lists the resolvers that may send DNS to the internet.
    pub fn new(allowed: Vec<IpAddr>) -> Self {
        Self { allowed }
    }

    async fn find(
        &self,
        client: &OpenObserveClient,
        range: TimeRange,
    ) -> Result<Vec<Case>, ModuleError> {
        let sql = render(
            DEVICES_SQL,
            &[
                ("allowed", Param::Addresses(&self.allowed)),
                ("private", Param::PrivatePattern),
            ],
        );
        let devices = client.search(&sql, range, MAX_DEVICES).await?;
        if devices.truncated {
            warn!(
                MAX_DEVICES,
                "too many devices bypass Pi-hole, some are left out"
            );
        }

        let mut cases = Vec::new();
        for device in devices.parse::<Device>()? {
            let sql = render(
                LINES_SQL,
                &[
                    ("device", Param::Address(device.src_ip)),
                    ("private", Param::PrivatePattern),
                ],
            );
            let lines = client.search(&sql, range, MAX_CASE_LINES).await?;
            cases.push(Case {
                detector: self.name(),
                key: device.src_ip.to_string(),
                device: Some(device.src_ip),
                last_seen: device.last_seen,
                lines: lines
                    .parse::<Line>()?
                    .into_iter()
                    .map(|line| one_line(&line.message))
                    .collect(),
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

    fn detect<'a>(&'a self, client: &'a OpenObserveClient, range: TimeRange) -> DetectorFuture<'a> {
        Box::pin(self.find(client, range))
    }
}
