//! Finds which addresses of a network have a device, before scanning all ports.

use crate::scan::{self, Finding, Options, State};
use crate::syn;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

pub const PORTS: [u16; 11] = [21, 22, 23, 53, 80, 139, 443, 445, 3389, 8080, 62078];

/// Addresses with a completed entry in a Linux `/proc/net/arp` table.
pub fn arp_complete(table: &str) -> HashSet<Ipv4Addr> {
    const COMPLETE: u32 = 0x2;
    table
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let ip = fields.next()?.parse().ok()?;
            let flags = fields.nth(1)?.strip_prefix("0x")?;
            (u32::from_str_radix(flags, 16).ok()? & COMPLETE != 0).then_some(ip)
        })
        .collect()
}

/// Addresses that answered a probe or are known to the local network.
pub fn up(ips: &[IpAddr], answers: &[Finding], arp: &HashSet<Ipv4Addr>) -> Vec<IpAddr> {
    let answered: HashSet<IpAddr> = answers
        .iter()
        .filter(|f| f.state != State::Filtered)
        .map(|f| f.ip)
        .collect();
    ips.iter()
        .copied()
        .filter(|ip| answered.contains(ip) || matches!(ip, IpAddr::V4(v4) if arp.contains(v4)))
        .collect()
}

/// Whether asking who is there first can save anything. With no more ports to scan
/// than to probe it cannot, and it could lose a host that has only those open.
pub fn worthwhile(addresses: usize, ports: usize) -> bool {
    addresses > 1 && ports > PORTS.len()
}

/// Probes a few common ports and keeps the addresses that show a sign of life.
/// With `syn_rate` it asks with SYN packets, if that is permitted.
pub async fn find(ips: &[IpAddr], opts: &Options, syn_rate: Option<u32>) -> Vec<IpAddr> {
    let answers = match syn_rate.and_then(|rate| syn_answers(ips, opts, rate)) {
        Some(answers) => answers,
        None => {
            let opts = Options {
                keep_all: true,
                // Only who is there matters here; greetings are read in the scan.
                banners: false,
                ..*opts
            };
            scan::scan(ips, &PORTS, &opts).await.found
        }
    };
    // Read after the probes: they are what makes the kernel look for each neighbour.
    let arp = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    up(ips, &answers, &arp_complete(&arp))
}

fn syn_answers(ips: &[IpAddr], opts: &Options, rate: u32) -> Option<Vec<Finding>> {
    let v4: Vec<Ipv4Addr> = ips
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(ip) => Some(*ip),
            IpAddr::V6(_) => None,
        })
        .collect::<Option<_>>()?;
    let targets = PORTS
        .iter()
        .flat_map(|&port| v4.iter().map(move |&ip| SocketAddrV4::new(ip, port)));
    let (answers, _) = syn::run(targets, opts.timeout, rate).ok()?;
    Some(
        answers
            .into_iter()
            .map(|(target, state)| Finding::new(SocketAddr::V4(target), state))
            .collect(),
    )
}
