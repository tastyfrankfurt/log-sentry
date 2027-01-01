//! Downloads detection rules from Sigma and Microsoft Sentinel, and keeps them
//! up to date and running. Also compares the logs with public lists of known bad
//! addresses and domains.
//!
//! Everything here works with any log store. What depends on one, such as its
//! query language, is in a detection module: a crate with a type that
//! implements [`DetectionModule`]. `log-sentry-openobserve` is the first one.
#![forbid(unsafe_code)]

mod archive;
mod checks;
mod counter;
mod counting;
mod download;
mod history;
mod known_bad;
pub mod kql;
mod list;
mod module;
mod network;
mod own_lists;
mod progress;
mod replay;
mod review;
mod rule;
mod sentinel;
mod sigma;
mod updater;

pub use archive::{Archive, ArchiveError, RuleFile};
pub use checks::{
    CheckLogs, DirectLookup, DnsSender, FailedLookups, FailedName, IntrusionAlert, Mac,
};
pub use counting::Counting;
pub use download::{DEFAULT_SOURCE, DownloadError};
pub use known_bad::{KnownBad, KnownBadError, KnownBadState, ListState, StoredList};
pub use list::{Format, Index, List, ListError, known_lists};
pub use module::{
    Connection, Connections, DetectionModule, Lookup, Lookups, Match, ModuleError, ModuleFuture,
    RuleConverter, SentinelSearch, SigmaRequest, SigmaSearch,
};
pub use network::Network;
pub use own_lists::{OwnListsError, add_own_lists, read_own_lists};
pub use progress::{Progress, Step};
pub use replay::{
    Activity, Count, Counted, Direction, ReplayLogs, RuleHit, RuleStatus, StoredMatches,
    TestRecord, TestResult, Traffic, Trigger,
};
pub use review::{
    Allowed, Blocked, ConnectionCount, Contact, Domain, Found, LookupCount, LookupName, NearLookup,
    ReviewLogs, RuleMatch, RuleTest, Target,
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
