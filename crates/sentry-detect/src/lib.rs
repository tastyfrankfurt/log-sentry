//! Finds suspicious activity in logs stored in OpenObserve.
#![forbid(unsafe_code)]

pub mod cef;
mod client;
mod detectors;
mod scanner;
mod sql;

pub use client::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions, Row, SearchError,
    SearchResult,
};
pub use detectors::{IpsAlert, MAX_CASE_LINES, PiholeBypass, SigmaMatch};
pub use scanner::{
    Detector, DetectorFuture, Failure, LinesFuture, Scan, ScanOptions, Scanner, WidenFuture,
};
