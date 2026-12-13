//! Who a device is: its name (reverse DNS, mDNS, NetBIOS) and the maker of its
//! network card. Only when asked for with `--names`.

use crate::scan::{clean, socket_addr};
use crate::udp::{self, Answer, Kind};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Where Debian's `ieee-data` and the `hwdata` of other systems keep the IEEE list.
const OUI_FILES: [&str; 2] = ["/usr/share/ieee-data/oui.txt", "/usr/share/hwdata/oui.txt"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub ip: IpAddr,
    pub name: Option<String>,
    pub vendor: Option<String>,
}

/// The name the system knows the address by (/etc/hosts, DNS). Blocks.
pub fn reverse(ip: IpAddr) -> Option<String> {
    let address = socket2::SockAddr::from(socket_addr(ip, 0));
    let mut name = [0 as libc::c_char; 256];
    // SAFETY: the address and its length describe `address`; the name is written
    // within its length and NUL terminated on success.
    let text = unsafe {
        let failed = libc::getnameinfo(
            address.as_ptr().cast(),
            address.len(),
            name.as_mut_ptr(),
            name.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        );
        if failed != 0 {
            return None;
        }
        std::ffi::CStr::from_ptr(name.as_ptr())
    };
    Some(clean(&text.to_string_lossy())).filter(|n| !n.is_empty())
}

/// The result of a lookup that may block, or None after `wait`.
pub async fn within(
    wait: Duration,
    lookup: impl FnOnce() -> Option<String> + Send + 'static,
) -> Option<String> {
    let (send, receive) = oneshot::channel();
    // Not the runtime's blocking pool: it is waited for at exit, and the resolver of
    // the system has no deadline of ours. shortcut: a lookup that is given up keeps
    // its thread until the resolver does, too.
    std::thread::spawn(move || send.send(lookup()));
    timeout(wait, receive).await.ok()?.ok()?
}

/// The DNS name at `at` (RFC 1035 4.1), following pointers a limited number of times.
/// Also returns where the name ends.
fn name_at(data: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let length = usize::from(*data.get(at)?);
        match length {
            0 => break,
            1..=63 => {
                let label = data.get(at + 1..at + 1 + length)?;
                labels.push(String::from_utf8_lossy(label).into_owned());
                at += 1 + length;
                if labels.len() > 32 {
                    return None;
                }
            }
            0xc0.. => {
                jumps += 1;
                if jumps > 8 {
                    return None;
                }
                end.get_or_insert(at + 2);
                at = (length & 0x3f) << 8 | usize::from(*data.get(at + 1)?);
            }
            _ => return None,
        }
    }
    Some((labels.join("."), end.unwrap_or(at + 1)))
}

/// The first PTR answer of a DNS reply. The bytes come from the scanned host.
pub fn parse_ptr(data: &[u8]) -> Option<String> {
    let count = |at: usize| Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]));
    let mut at = 12;
    for _ in 0..count(4)? {
        at = name_at(data, at)?.1 + 4;
    }
    for _ in 0..count(6)? {
        at = name_at(data, at)?.1;
        let kind = count(at)?;
        let length = usize::from(count(at + 8)?);
        if kind == 12 {
            let name = clean(&name_at(data, at + 10)?.0);
            return Some(name).filter(|n| !n.is_empty());
        }
        at += 10 + length;
    }
    None
}

/// The question "what is your name" to a device's own mDNS responder.
async fn mdns_name(ip: Ipv4Addr, wait: Duration) -> Option<String> {
    let [a, b, c, d] = ip.octets();
    let mut question = vec![0x42, 0x42, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [&d, &c, &b, &a].map(u8::to_string) {
        question.push(label.len() as u8);
        question.extend(label.as_bytes());
    }
    // An ordinary query from our own port, answered to us alone (RFC 6762 5.1).
    question.extend(b"\x07in-addr\x04arpa\0\0\x0c\0\x01");
    let reply = udp::exchange(socket_addr(ip.into(), 5353), &question, wait).await?;
    parse_ptr(&reply)
}

/// The complete entries of /proc/net/arp.
pub fn arp_macs(table: &str) -> HashMap<Ipv4Addr, [u8; 6]> {
    let entry = |line: &str| {
        let mut fields = line.split_whitespace();
        let ip = fields.next()?.parse().ok()?;
        let flags = u32::from_str_radix(fields.nth(1)?.strip_prefix("0x")?, 16).ok()?;
        let mut mac = [0u8; 6];
        let mut parts = fields.next()?.split(':');
        for byte in &mut mac {
            *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
        }
        (flags & 2 != 0).then_some((ip, mac))
    };
    table.lines().filter_map(entry).collect()
}

/// The maker a hardware address belongs to, from the IEEE list in `oui`.
pub fn vendor(oui: &str, mac: [u8; 6]) -> Option<String> {
    let start = format!("{:02X}-{:02X}-{:02X}", mac[0], mac[1], mac[2]);
    let line = oui.lines().find(|line| line.starts_with(&start))?;
    let name = clean(line.split_once("(hex)")?.1);
    Some(name).filter(|n| !n.is_empty())
}

/// Name and maker of each address that has either.
pub async fn find(ips: &[IpAddr], wait: Duration) -> Vec<Host> {
    let arp = arp_macs(&std::fs::read_to_string("/proc/net/arp").unwrap_or_default());
    let mut tasks = JoinSet::new();
    let mut waiting = ips.iter().copied();
    let mut found = Vec::new();
    loop {
        while tasks.len() < 64 {
            let Some(ip) = waiting.next() else { break };
            tasks.spawn(async move {
                let system = within(wait, move || reverse(ip));
                let IpAddr::V4(v4) = ip else {
                    return (ip, system.await, None);
                };
                let netbios = udp::ask(socket_addr(ip, 137), Kind::Netbios, wait);
                let (system, mdns, netbios) = tokio::join!(system, mdns_name(v4, wait), netbios);
                let (computer, mac) = match netbios {
                    Answer::Reply(reply) => (reply.banner, reply.mac),
                    _ => (None, None),
                };
                (ip, system.or(mdns).or(computer), mac)
            });
        }
        let Some(done) = tasks.join_next().await else {
            break;
        };
        found.push(done.expect("name task panicked"));
    }
    let oui = OUI_FILES
        .iter()
        .find_map(|file| std::fs::read_to_string(file).ok())
        .unwrap_or_default();
    let mut hosts: Vec<Host> = found
        .into_iter()
        .filter_map(|(ip, name, mac)| {
            // The system's own table first: a NetBIOS reply is the device's word.
            let known = match ip {
                IpAddr::V4(ip) => arp.get(&ip).copied(),
                IpAddr::V6(_) => None,
            };
            // All zeros means the device did not say.
            let mac = known.or(mac).filter(|mac| *mac != [0; 6]);
            let vendor = mac.and_then(|mac| vendor(&oui, mac));
            (name.is_some() || vendor.is_some()).then_some(Host { ip, name, vendor })
        })
        .collect();
    hosts.sort_by_key(|h| h.ip);
    hosts
}
