//! The control module for UniFi gateways, such as the Dream Machine Pro. It
//! uses the UniFi Network API on the gateway itself.
//!
//! It needs the zone-based firewall. There is no support for the older kind of
//! rules.
//!
//! [`UniFi`] can only read: the only request that it can make is a GET.
//! [`UniFiEnforcer`] can also change the rules and address lists of log-sentry.
#![forbid(unsafe_code)]

mod api;
mod client;
mod enforce;
mod export;
mod tls;

pub use client::{UniFi, UniFiConfig, UniFiError};
pub use enforce::UniFiEnforcer;
pub use tls::{Fingerprint, InvalidFingerprint};
