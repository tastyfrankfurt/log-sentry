//! The detection module for OpenObserve. It turns rules into SQL, runs them as
//! scheduled pipelines, or some of them in a real-time one, and stores their
//! matches in a stream. It also has the client that the other crates search and
//! write with.
#![forbid(unsafe_code)]

pub mod cef;
mod checks;
mod client;
mod dns;
mod module;
mod pipelines;
mod realtime;
mod replay;
mod review;
mod sentinel;
mod sigma;
mod sql;
mod trigger;

pub use client::{
    Credentials, OpenObserveClient, OpenObserveConfig, OpenObserveOptions, Row, SearchError,
    SearchResult,
};
pub use module::{ALERT_STREAM, OpenObserve, OpenObserveError};
pub use sigma::{ConvertError, SqlConverter};
