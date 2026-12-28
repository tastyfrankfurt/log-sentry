//! Tests the installed rules from end to end. It makes real traffic, waits for
//! the logs to pass through OpenObserve, and reports which rules reacted.
#![forbid(unsafe_code)]

mod dns;
mod past;
mod plan;
mod replay;
mod report;

pub use past::{Past, PastRule, Traffic};
pub use plan::{Options, Plan, Step, Test};
pub use replay::{Replay, ReplayError, Timing};
pub use report::{Outcome, Report, Tested};
