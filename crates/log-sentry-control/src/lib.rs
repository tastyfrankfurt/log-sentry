//! Decides what a firewall should block, from the matches with the lists of
//! known bad addresses that `log-sentry-detection` stores.
//!
//! So far it only has an audit mode: it records what it would block, and changes
//! nothing. Everything here works with any firewall. What depends on one is in a
//! control module: a crate with a type that implements [`Firewall`].
//! `log-sentry-unifi` is the first one.
#![forbid(unsafe_code)]

mod audit;
mod config;
mod decide;
mod firewall;
mod plan;

pub use audit::{Audit, AuditError, AuditReport, CONTROL_STREAM};
pub use config::{Config, ConfigError, Direction, Mode, Position, Safe, ZoneConfig};
pub use decide::{Connection, Decision, decide};
pub use firewall::{Action, Firewall, FirewallError, FirewallFuture, Layout, Rule, Zone};
pub use plan::{Place, plan, unknown_zones};
