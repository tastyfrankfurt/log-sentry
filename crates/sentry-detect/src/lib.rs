//! Finds suspicious activity in logs through a detection module.
#![forbid(unsafe_code)]

mod detectors;
mod scanner;

pub use detectors::{IpsAlert, MAX_CASE_LINES, ManyFailedLookups, PiholeBypass, SigmaMatch};
pub use scanner::{
    Detector, DetectorFuture, Failure, LinesFuture, Scan, ScanOptions, Scanner, WidenFuture,
};
