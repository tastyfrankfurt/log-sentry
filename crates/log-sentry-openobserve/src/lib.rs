//! The detection module for OpenObserve. It turns rules into SQL, runs them as
//! scheduled pipelines and stores their matches in a stream. It also has the
//! client that the other crates search and write with.
#![forbid(unsafe_code)]

mod client;
mod module;
mod pipelines;
mod sentinel;
mod sigma;
mod trigger;

pub use client::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions, Row, SearchError,
    SearchResult,
};
pub use module::{ALERT_STREAM, OpenObserve, OpenObserveError, schedules};
pub use pipelines::{PipelineStatus, pipeline_status};
pub use sentinel::firewall_summary;
pub use sigma::{ConvertError, SqlConverter};
pub use trigger::{Activity, Count, Counted, Trigger, trigger};
