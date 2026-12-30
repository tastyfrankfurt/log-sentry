use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
    time::Duration,
};

use sentry_core::{StateError, StateFile};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::Config;

const FILE_NAME: &str = "safe_names.json";
/// Names change their addresses, and the logs are older than the answer. In
/// microseconds.
const REMEMBER: i64 = 24 * 60 * 60 * 1_000_000;
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// The addresses of the names on the safe lists.
pub type Resolved = BTreeMap<String, BTreeSet<IpAddr>>;

/// When each address of a name was last seen.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Seen(BTreeMap<String, BTreeMap<IpAddr, i64>>);

/// Looks up the names on the safe lists, and remembers their addresses for a
/// day. A name without any address is in the answer too.
#[derive(Debug, Clone)]
pub struct SafeNames(StateFile<Seen>);

impl SafeNames {
    pub fn new(state_dir: &Path) -> Self {
        Self(StateFile::new(state_dir, FILE_NAME))
    }

    /// With `dry_run`, the addresses are not remembered.
    pub async fn resolve(
        &self,
        config: &Config,
        now: i64,
        dry_run: bool,
    ) -> Result<Resolved, StateError> {
        let names = config.safe_domains();
        let mut seen = self.0.read()?;
        let known = &mut seen.0;
        known.retain(|name, _| names.contains(name.as_str()));
        for name in names {
            let addresses = known.entry(name.to_owned()).or_default();
            let lookup = tokio::net::lookup_host((name, 0));
            match tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
                Ok(Ok(found)) => addresses.extend(found.map(|found| (found.ip(), now))),
                Ok(Err(error)) => warn!(name, %error, "cannot look up a safe name"),
                Err(_) => warn!(name, "looking up a safe name took too long"),
            }
            addresses.retain(|_, last| now.saturating_sub(*last) <= REMEMBER);
        }
        if !dry_run {
            self.0.write(&seen)?;
        }
        Ok(seen
            .0
            .into_iter()
            .map(|(name, addresses)| (name, addresses.into_keys().collect()))
            .collect())
    }
}
