//! Downloads Sigma rules, turns them into SQL and keeps them installed in
//! OpenObserve as scheduled pipelines.
#![forbid(unsafe_code)]

mod archive;
mod convert;
mod counter;
mod counting;
mod download;
mod pipelines;
mod updater;

pub use archive::{Archive, ArchiveError, RuleFile};
pub use convert::{Conversion, ConvertError, Level, Rule, Skipped, convert};
pub use counter::CountError;
pub use download::{DEFAULT_SOURCE, DownloadError};
pub use pipelines::{ALERT_STREAM, INTERVAL_MINUTES};
pub use updater::{Report, RuleSet, State, UpdateError, Updater, UpdaterOptions};

/// In microseconds, like the times in OpenObserve.
const MINUTE: i64 = 60 * 1_000_000;
