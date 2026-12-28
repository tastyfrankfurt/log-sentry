//! Downloads detection rules from Sigma, Microsoft Sentinel and Spamhaus, and
//! keeps them up to date and running.
//!
//! Everything here works with any log store. What depends on one, such as its
//! query language, is in a detection module: a crate with a type that
//! implements [`DetectionModule`]. `log-sentry-openobserve` is the first one.
#![forbid(unsafe_code)]

mod archive;
mod counter;
mod counting;
mod download;
mod drop;
pub mod kql;
mod module;
mod rule;
mod sentinel;
mod sigma;
mod updater;

pub use archive::{Archive, ArchiveError, RuleFile};
pub use counting::Counting;
pub use download::{DEFAULT_SOURCE, DownloadError};
pub use drop::{DEFAULT_LISTS, DropCheck, DropError, DropList, DropState};
pub use module::{
    Connection, Connections, DetectionModule, Match, ModuleError, ModuleFuture, RuleConverter,
    SentinelSearch, SigmaRequest, SigmaSearch,
};
pub use rule::{Conversion, Details, Level, Origin, Rule, Skipped};
pub use sentinel::{Sentinel, convert_sentinel};
pub use sigma::convert;
pub use updater::{Report, RuleSet, Sources, State, UpdateError, Updater, UpdaterOptions};

/// How often a Sigma rule runs, and how much time each run covers. Those that
/// count over a longer time are the exception.
pub const INTERVAL_MINUTES: u32 = 15;
/// Leaves time for the logs to arrive.
pub const DELAY_MINUTES: u32 = 2;
/// In microseconds, like all times here.
const MINUTE: i64 = 60 * 1_000_000;
