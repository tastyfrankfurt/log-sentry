//! Decides what a firewall should block, from public lists of known bad
//! addresses.
//!
//! [`Audit`] looks at the matches with the lists that `log-sentry-detection`
//! stores. It records what should be blocked, and changes nothing.
//! [`Blocking`] keeps a few rules and address lists on the firewall.
//!
//! Everything here works with any firewall. What depends on one is in a control
//! module: a crate with a type that implements [`Firewall`], which can only
//! read, and one that implements [`Enforcer`]. `log-sentry-unifi` is the first.
#![forbid(unsafe_code)]

mod audit;
mod blocking;
mod config;
mod decide;
mod firewall;
mod plan;
mod safe;
mod wanted;

pub use audit::{Audit, AuditError, AuditReport, CONTROL_STREAM};
pub use blocking::{Blocking, BlockingError, BlockingReport};
pub use config::{Config, ConfigError, Direction, Mode, Position, Safe, ZoneConfig};
pub use decide::{Connection, Decision, decide};
pub use firewall::{
    Action, Applied, Enforcer, Firewall, FirewallError, FirewallFuture, Layout, Rule, Zone,
};
pub use plan::{Place, plan, unknown_zones};
pub use safe::{Resolved, SafeNames};
pub use wanted::{AddressList, BlockRule, Family, NAME_PREFIX, Wanted, is_own_list};
