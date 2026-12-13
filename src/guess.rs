//! A guess at the operating system, from our own few rules. Said as a guess, and only
//! when the signs are clear.

use crate::scan::{Finding, State};

/// The `lang/*.txt` key of the guess for one host. `ttl` is the time to live of its
/// replies, which only a SYN scan sees.
pub fn os(found: &[&Finding], ttl: Option<u8>) -> Option<&'static str> {
    let open = |port| {
        found
            .iter()
            .any(|f| f.state == State::Open && !f.udp && f.port == port)
    };
    let says = |text: &str| {
        found.iter().any(|f| {
            let banner = f.banner.as_deref().map(str::to_ascii_lowercase);
            banner.is_some_and(|banner| banner.contains(text))
        })
    };
    if open(62078) {
        return Some("os_ios");
    }
    if ["openssh_for_windows", "microsoft-iis", "microsoft-httpapi"]
        .iter()
        .any(|sign| says(sign))
        || (open(135) && (open(139) || open(445) || open(3389)))
    {
        return Some("os_windows");
    }
    if ["ubuntu", "debian", "raspbian"]
        .iter()
        .any(|sign| says(sign))
    {
        return Some("os_linux");
    }
    if open(548) {
        return Some("os_apple");
    }
    if open(9100) || (open(515) && open(631)) {
        return Some("os_printer");
    }
    // Systems start at 64, 128 or 255 and each router on the way takes one off.
    match ttl? {
        0..=64 => Some("os_unix"),
        65..=128 => Some("os_windows"),
        _ => Some("os_network"),
    }
}
