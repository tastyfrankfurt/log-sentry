mod ips_alert;
mod pihole_bypass;

pub use ips_alert::IpsAlert;
pub use pihole_bypass::PiholeBypass;

use std::net::IpAddr;

/// The most log lines that one case can hold.
pub const MAX_CASE_LINES: usize = 50;

/// Whether an address belongs to the home network and not the internet.
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}
