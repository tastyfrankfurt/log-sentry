//! Downloads detection rules from Sigma and Microsoft Sentinel, turns them into
//! SQL and keeps them running on the logs in OpenObserve.
#![forbid(unsafe_code)]

mod archive;
mod convert;
mod counter;
mod counting;
mod download;
mod drop;
mod kql;
mod pipelines;
mod sentinel;
mod trigger;
mod updater;

pub use archive::{Archive, ArchiveError, RuleFile};
pub use convert::{Conversion, ConvertError, Level, Origin, Rule, Skipped, convert};
pub use download::{DEFAULT_SOURCE, DownloadError};
pub use drop::{DEFAULT_LISTS, DropCheck, DropError, DropList, DropState};
pub use pipelines::{
    ALERT_STREAM, DELAY_MINUTES, INTERVAL_MINUTES, PipelineStatus, pipeline_status,
};
pub use sentinel::{Sentinel, convert_sentinel};
pub use trigger::{Activity, Count, Counted, Trigger, trigger};
pub use updater::{Report, RuleSet, Sources, State, UpdateError, Updater, UpdaterOptions};

/// In microseconds, like the times in OpenObserve.
const MINUTE: i64 = 60 * 1_000_000;
