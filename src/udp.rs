//! A few UDP services, each asked one question of its own protocol: DNS, NTP, SNMP,
//! mDNS, SSDP and NetBIOS names. Only when asked for with `--udp`.

use crate::scan::{clean, socket_addr, Finding, State};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;
use tokio::time::{timeout_at, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dns,
    Ntp,
    Netbios,
    Snmp,
    Ssdp,
    Mdns,
}

pub const SERVICES: [(u16, Kind); 6] = [
    (53, Kind::Dns),
    (123, Kind::Ntp),
    (137, Kind::Netbios),
    (161, Kind::Snmp),
    (1900, Kind::Ssdp),
    (5353, Kind::Mdns),
];

#[derive(Debug, Default)]
pub struct Reply {
    pub banner: Option<String>,
    pub mac: Option<[u8; 6]>,
    /// A name server that looks names up for others.
    pub recursive: bool,
}

#[derive(Debug)]
pub enum Answer {
    Reply(Reply),
    /// The host said that nobody listens there (ICMP).
    Closed,
    /// Nothing: dropped on the way, or a program that ignores what we asked.
    Silent,
}

/// The number our queries carry, to tell their replies apart.
const ID: [u8; 2] = [0x42, 0x42];

/// A DNS or NetBIOS query with one question.
fn query(flags: u8, name: &[u8], kind: u16, class: u16) -> Vec<u8> {
    let mut q = vec![ID[0], ID[1], flags, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(name);
    q.extend_from_slice(&kind.to_be_bytes());
    q.extend_from_slice(&class.to_be_bytes());
    q
}

/// The question to ask, written from the protocol's specification.
fn request(kind: Kind) -> Vec<u8> {
    match kind {
        // The name servers of the root (RFC 1035); "recursion desired".
        Kind::Dns => query(1, &[0], 2, 1),
        // NTP version 4, client mode (RFC 5905).
        Kind::Ntp => {
            let mut q = vec![0u8; 48];
            q[0] = 0x23;
            q
        }
        // Node status of "*" (RFC 1002 4.2.17), the name encoded as letters.
        Kind::Netbios => {
            let mut name = vec![32, b'C', b'K'];
            name.extend([b'A'; 30]);
            name.push(0);
            query(0, &name, 0x21, 1)
        }
        // SNMPv3 engine discovery (RFC 3414 4): no user and no password.
        Kind::Snmp => vec![
            0x30, 0x3e, 2, 1, 3, // message, version 3
            0x30, 0x11, 2, 4, 0x42, 0x42, 0x42, 0x42, 2, 3, 0, 0xff, 0xe3, 4, 1, 4, 2, 1, 3, 4,
            0x10, 0x30, 0x0e, 4, 0, 2, 1, 0, 2, 1, 0, 4, 0, 4, 0, 4, 0, // empty security
            0x30, 0x14, 4, 0, 4, 0, 0xa0, 0x0e, 2, 4, 0x42, 0x42, 0x42, 0x42, 2, 1, 0, 2, 1, 0,
            0x30, 0, // an empty get request
        ],
        // A search sent to one device (UPnP device architecture 1.1, 1.3.2).
        Kind::Ssdp => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\
                        MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
            .to_vec(),
        // The list of services (RFC 6763 9), asking for an answer to us alone.
        Kind::Mdns => query(
            0,
            b"\x09_services\x07_dns-sd\x04_udp\x05local\0",
            12,
            0x8001,
        ),
    }
}

/// The computer's name and hardware address from a node status reply.
fn netbios(data: &[u8]) -> Option<Reply> {
    // Header 12, name 34, type, class, time to live and length 10, then the count.
    let count = usize::from(*data.get(56)?);
    let entries = data.get(57..57 + count * 18)?;
    let name = entries
        .chunks(18)
        // Type 0x00 and not a group name: the computer itself.
        .find(|e| e[15] == 0 && e[16] & 0x80 == 0)
        .map(|e| clean(String::from_utf8_lossy(&e[..15]).trim_end()));
    let after = 57 + count * 18;
    Some(Reply {
        banner: name.filter(|n| !n.is_empty()),
        mac: data.get(after..after + 6)?.try_into().ok(),
        recursive: false,
    })
}

/// What a reply means. The bytes come from the scanned host.
pub fn parse(kind: Kind, data: &[u8]) -> Reply {
    let ours = data.len() >= 12 && data[..2] == ID && data[2] & 0x80 != 0;
    let known = match kind {
        Kind::Dns => ours.then(|| Reply {
            recursive: data[3] & 0x80 != 0,
            ..Reply::default()
        }),
        Kind::Ntp => (data.len() >= 48 && matches!(data[0] & 7, 4 | 5)).then(Reply::default),
        Kind::Netbios => netbios(data).filter(|_| ours),
        Kind::Snmp => {
            let version_three = data.iter().take(8).collect::<Vec<_>>();
            (data.first() == Some(&0x30) && version_three.windows(3).any(|w| w == [&2, &1, &3]))
                .then(Reply::default)
        }
        Kind::Ssdp => data.starts_with(b"HTTP/1.1 200").then(|| {
            let text = String::from_utf8_lossy(data);
            let server = text.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("server").then(|| clean(value))
            });
            Reply {
                banner: server,
                ..Reply::default()
            }
        }),
        Kind::Mdns => ours.then(Reply::default),
    };
    // Something else answers there: show what it said.
    known.unwrap_or_else(|| {
        let text = clean(&String::from_utf8_lossy(data));
        Reply {
            banner: Some(text).filter(|t| !t.is_empty()),
            ..Reply::default()
        }
    })
}

/// Sends the question twice, as UDP may lose it, and waits `wait` in all.
pub async fn exchange(addr: SocketAddr, question: &[u8], wait: Duration) -> Option<Vec<u8>> {
    let any: IpAddr = match addr {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).await.ok()?;
    // Connected, so that "port unreachable" comes back as an error.
    socket.connect(addr).await.ok()?;
    let start = Instant::now();
    let mut buf = vec![0u8; 4096];
    for end in [start + wait / 2, start + wait] {
        socket.send(question).await.ok()?;
        match timeout_at(end, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                buf.truncate(n);
                return Some(buf);
            }
            // An empty reply stands for "refused".
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => return Some(Vec::new()),
            Ok(Err(_)) => return None,
            Err(_) => {}
        }
    }
    None
}

pub async fn ask(addr: SocketAddr, kind: Kind, wait: Duration) -> Answer {
    match exchange(addr, &request(kind), wait).await {
        Some(data) if data.is_empty() => Answer::Closed,
        Some(data) => Answer::Reply(parse(kind, &data)),
        None => Answer::Silent,
    }
}

#[derive(Debug, Default)]
pub struct Udp {
    /// The services that answered.
    pub found: Vec<Finding>,
    /// Closed ones are not counted: the summary's numbers are about TCP.
    pub silent: usize,
}

/// Asks every address about the six services, `concurrency` questions at once.
pub async fn scan(ips: &[IpAddr], wait: Duration, concurrency: usize) -> Udp {
    let mut result = Udp::default();
    let mut tasks = JoinSet::new();
    let mut targets = SERVICES
        .iter()
        .flat_map(|&(port, kind)| ips.iter().map(move |&ip| (ip, port, kind)));
    loop {
        while tasks.len() < concurrency.max(1) {
            let Some((ip, port, kind)) = targets.next() else {
                break;
            };
            tasks.spawn(async move { (ip, port, ask(socket_addr(ip, port), kind, wait).await) });
        }
        let Some(done) = tasks.join_next().await else {
            return result;
        };
        match done.expect("probe task panicked") {
            (ip, port, Answer::Reply(reply)) => {
                let mut finding = Finding::new(SocketAddr::new(ip, port), State::Open);
                finding.udp = true;
                finding.banner = reply.banner;
                if reply.recursive {
                    finding.notes.push(crate::script::Note::built_in(
                        "dns",
                        crate::script::Level::Info,
                        "dns_recursive",
                    ));
                }
                result.found.push(finding);
            }
            (_, _, Answer::Closed) => {}
            (_, _, Answer::Silent) => result.silent += 1,
        }
    }
}
