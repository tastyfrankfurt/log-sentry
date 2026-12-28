//! Finds suspicious activity in logs stored in OpenObserve.
#![forbid(unsafe_code)]

pub mod cef;
mod detectors;
mod scanner;
mod sql;

pub use detectors::{IpsAlert, MAX_CASE_LINES, PiholeBypass, SigmaMatch};
pub use scanner::{
    Detector, DetectorFuture, Failure, LinesFuture, Scan, ScanOptions, Scanner, WidenFuture,
};
