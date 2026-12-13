use std::net::Ipv4Addr;

/// "22,80,1000-2000" to a sorted list without duplicates.
pub fn ports(spec: &str) -> Option<Vec<u16>> {
    let mut all = Vec::new();
    for part in spec.split(',') {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        let (a, b): (u16, u16) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        if a == 0 || a > b {
            return None;
        }
        all.extend(a..=b);
    }
    all.sort_unstable();
    all.dedup();
    Some(all)
}

/// "192.168.1.0/24" to its host addresses. Nothing wider than /16.
pub fn cidr(spec: &str) -> Option<Vec<Ipv4Addr>> {
    let (ip, bits) = spec.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let bits: u32 = bits.parse().ok()?;
    if !(16..=32).contains(&bits) {
        return None;
    }
    let mask = u32::MAX << (32 - bits);
    let first = u32::from(ip) & mask;
    let last = first | !mask;
    // /31 and /32 have no network and broadcast addresses to leave out.
    let (first, last) = if bits >= 31 {
        (first, last)
    } else {
        (first + 1, last - 1)
    };
    Some((first..=last).map(Ipv4Addr::from).collect())
}

/// Longest wait (ms), connections at once and SYN packets per second of a template.
pub fn timing(name: &str) -> Option<(u64, u16, u32)> {
    match name {
        "slow" => Some((4000, 100, 500)),
        "normal" => Some((1500, 2000, 10_000)),
        "fast" => Some((750, 4000, 50_000)),
        _ => None,
    }
}
