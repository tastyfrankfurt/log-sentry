mod ips_alert;
mod pihole_bypass;
mod sigma_match;

pub use ips_alert::IpsAlert;
pub use pihole_bypass::PiholeBypass;
pub use sigma_match::SigmaMatch;

use std::net::IpAddr;

/// The most log lines that one case can hold.
pub const MAX_CASE_LINES: usize = 50;

/// Escapes control characters, so that text in a log row cannot start a new
/// line and pass for another row.
fn one_line(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            line.extend(character.escape_default());
        } else {
            line.push(character);
        }
    }
    line
}

/// Whether an address belongs to the home network and not the internet.
fn is_private(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    /// UniFi reports `SELECT` with `CONCAT` in a request as a possible SQL
    /// injection, so log-sentry would raise the alerts that it then reads.
    #[test]
    fn queries_do_not_look_like_an_sql_injection() {
        for sql in [
            include_str!("../../sql/bypass_devices.sql"),
            include_str!("../../sql/bypass_lines.sql"),
            include_str!("../../sql/device_addresses.sql"),
        ] {
            assert!(!sql.to_lowercase().contains("concat"), "{sql}");
        }
    }
}
