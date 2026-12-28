//! The detection module for OpenObserve. It turns rules into SQL, runs them as
//! scheduled pipelines and stores their matches in a stream.
#![forbid(unsafe_code)]

mod module;
mod pipelines;
mod sentinel;
mod sigma;
mod trigger;

pub use module::{ALERT_STREAM, OpenObserve, OpenObserveError, schedules};
pub use pipelines::{PipelineStatus, pipeline_status};
pub use sigma::{ConvertError, SqlConverter};
pub use trigger::{Activity, Count, Counted, Trigger, trigger};
