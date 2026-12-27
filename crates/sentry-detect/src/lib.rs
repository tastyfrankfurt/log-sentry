//! Finds suspicious activity in logs stored in OpenObserve.
#![forbid(unsafe_code)]

mod client;
mod scanner;

pub use client::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions, Row, SearchError,
    SearchResult,
};
pub use scanner::{Detector, DetectorFuture, Failure, Scan, ScanOptions, Scanner};
