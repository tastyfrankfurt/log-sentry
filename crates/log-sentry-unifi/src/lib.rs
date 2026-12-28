//! The control module for UniFi gateways, such as the Dream Machine Pro. It
//! uses the UniFi Network API on the gateway itself.
//!
//! It needs the zone-based firewall. There is no support for the older kind of
//! rules. For now it can only read: the only request that it can make is a GET.
#![forbid(unsafe_code)]

mod api;
mod client;
mod tls;

pub use client::{UniFi, UniFiConfig, UniFiError};
pub use tls::{Fingerprint, InvalidFingerprint};
