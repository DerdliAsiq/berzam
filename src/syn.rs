//! TCP SYN ("half open") scan over a raw socket. Linux, root or CAP_NET_RAW.

use crate::scan::{socket_addr, State};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::io::{self, ErrorKind};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::Ordering;
use std::thread::sleep;
use std::time::{Duration, Instant};

const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;
/// Silence that ends the wait before the second attempt.
const QUIET: Duration = Duration::from_millis(300);
/// Most times a silent target is asked.
const PASSES: u32 = 6;

/// The Internet checksum (RFC 1071). Every part but the last must have even length.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for part in parts {
        for pair in part.chunks(2) {
            let word = [pair[0], *pair.get(1).unwrap_or(&0)];
            sum += u32::from(u16::from_be_bytes(word));
            sum = (sum & 0xffff) + (sum >> 16);
        }
    }
    !(sum as u16)
}

/// How the probes are sent.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// SYN packets per second.
    pub rate: u32,
    /// The port the probes leave from, to find a firewall that trusts it.
    pub source_port: Option<u16>,
    /// Cut each probe into two IP fragments (IPv4).
    pub fragment: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            rate: 10_000,
            source_port: None,
            fragment: false,
        }
    }
}

/// A SYN with its checksum, which covers the two addresses (RFC 9293, RFC 8200).
/// Both addresses are of one family.
fn syn_segment(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, seq: u32) -> [u8; 24] {
    let mut s = [0u8; 24];
    s[0..2].copy_from_slice(&sport.to_be_bytes());
    s[2..4].copy_from_slice(&dport.to_be_bytes());
    s[4..8].copy_from_slice(&seq.to_be_bytes());
    s[12] = 6 << 4; // header length in 32 bit words
    s[13] = SYN;
    s[14..16].copy_from_slice(&64240u16.to_be_bytes()); // window
    s[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]); // maximum segment size 1460
    let mut pseudo = Vec::with_capacity(40);
    for ip in [src, dst] {
        match ip {
            IpAddr::V4(ip) => pseudo.extend(ip.octets()),
            IpAddr::V6(ip) => pseudo.extend(ip.octets()),
        }
    }
    match src {
        IpAddr::V4(_) => pseudo.extend([0, 6, 0, s.len() as u8]),
        IpAddr::V6(_) => pseudo.extend([0, 0, 0, s.len() as u8, 0, 0, 0, 6]),
    }
    let sum = checksum(&[&pseudo, &s]);
    s[16..18].copy_from_slice(&sum.to_be_bytes());
    s
}

/// One segment as two IPv4 packets: the ports and the number in the first, the flags
/// in the second. The kernel fills in the header checksums.
pub fn fragments(src: Ipv4Addr, dst: Ipv4Addr, id: u16, segment: &[u8; 24]) -> [Vec<u8>; 2] {
    let packet = |flags_offset: u16, data: &[u8]| {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(20 + data.len() as u16).to_be_bytes());
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        p[8] = 64; // time to live
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p.extend_from_slice(data);
        p
    };
    // "More fragments", then offset 1: in units of 8 bytes.
    [packet(0x2000, &segment[..8]), packet(1, &segment[8..])]
}

/// (sender's port, acknowledged number, state) of a TCP header sent to our port.
/// It comes from the network: every index is checked.
fn parse_tcp(tcp: &[u8], sport: u16) -> Option<(u16, u32, State)> {
    let tcp = tcp.get(..20)?;
    if u16::from_be_bytes([tcp[2], tcp[3]]) != sport {
        return None;
    }
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let state = match tcp[13] {
        f if f & RST != 0 => State::Closed,
        f if f & (SYN | ACK) == SYN | ACK => State::Open,
        _ => return None,
    };
    Some((u16::from_be_bytes([tcp[0], tcp[1]]), ack, state))
}

/// The same for an IPv4 packet, with its sender.
pub(crate) fn parse_reply(packet: &[u8], sport: u16) -> Option<(Ipv4Addr, u16, u32, State)> {
    let ip_len = usize::from(packet.first()? & 0x0f) * 4;
    if ip_len < 20 || *packet.get(9)? != 6 {
        return None;
    }
    let from = Ipv4Addr::from(<[u8; 4]>::try_from(packet.get(12..16)?).ok()?);
    let (port, ack, state) = parse_tcp(packet.get(ip_len..)?, sport)?;
    Some((from, port, ack, state))
}

fn raw_socket(domain: Domain) -> io::Result<Socket> {
    Socket::new(domain, Type::RAW, Some(Protocol::TCP))
}

/// Sets an IP option that socket2 has no method for.
fn ip_option(socket: &Socket, name: libc::c_int) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: the pointer and length describe `on`, which outlives the call.
    let failed = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            name,
            std::ptr::from_ref(&on).cast(),
            std::mem::size_of_val(&on) as libc::socklen_t,
        )
    };
    match failed {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// True if this process may open raw sockets.
pub fn available() -> bool {
    raw_socket(Domain::IPV4).is_ok()
}

/// Our sequence number for a target. A reply must acknowledge it, so strangers
/// cannot fake results by guessing.
fn seq_for(secret: &RandomState, target: SocketAddr) -> u32 {
    secret.hash_one(target) as u32
}

/// Keeps a reply's result if it really answers one of our probes. For a target not
/// heard from before, says which pass's SYN it answers.
fn record(
    answers: &mut HashMap<SocketAddr, State>,
    secret: &RandomState,
    (ip, port, ack, state): (IpAddr, u16, u32, State),
) -> Option<u32> {
    let target = SocketAddr::new(ip, port);
    // Each pass sends the next number, so the reply tells which SYN it saw.
    let pass = ack.wrapping_sub(seq_for(secret, target).wrapping_add(1));
    if pass >= PASSES || answers.contains_key(&target) {
        return None;
    }
    answers.insert(target, state);
    Some(pass)
}

/// The address our packets to `dst` will leave from. Sends nothing.
fn source_for(dst: IpAddr) -> io::Result<IpAddr> {
    let any: IpAddr = match dst {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let udp = UdpSocket::bind((any, 0))?;
    udp.connect(socket_addr(dst, 9))?;
    Ok(udp.local_addr()?.ip())
}

struct Probe {
    socket: Socket,
    sport: u16,
    fragment: bool,
    secret: RandomState,
    answers: HashMap<SocketAddr, State>,
    /// The time to live of one reply from each host.
    ttl: HashMap<IpAddr, u8>,
    /// Answers to a repeated SYN: what an earlier pass lost.
    recovered: usize,
}

impl Probe {
    /// Records every reply that is waiting.
    fn drain(&mut self) {
        let mut buf = [MaybeUninit::<u8>::uninit(); 128];
        // Non-blocking: stops with WouldBlock when the queue is empty.
        while let Ok((n, from)) = self.socket.recv_from(&mut buf) {
            // SAFETY: recv_from has written the first n bytes, and n fits the buffer.
            let data = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
            let Some(from) = from.as_socket() else {
                continue;
            };
            // An IPv4 raw socket gets the IP header too, an IPv6 one does not.
            let reply = match from.ip() {
                IpAddr::V4(_) => parse_reply(data, self.sport)
                    .map(|(ip, port, ack, state)| (IpAddr::V4(ip), port, ack, state)),
                ip @ IpAddr::V6(_) => {
                    parse_tcp(data, self.sport).map(|(port, ack, state)| (ip, port, ack, state))
                }
            };
            let Some(reply) = reply else { continue };
            let pass = record(&mut self.answers, &self.secret, reply);
            if pass.is_some() && reply.0.is_ipv4() {
                // Byte 8 of the IPv4 header.
                self.ttl.insert(reply.0, data[8]);
            }
            self.recovered += usize::from(pass.is_some_and(|p| p > 0));
        }
    }

    fn send_to(&mut self, bytes: &[u8], to: &SockAddr) {
        for _ in 0..100 {
            match self.socket.send_to(bytes, to) {
                // The send queue is full (ENOBUFS): wait for room.
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(105) => {
                    self.drain();
                    sleep(Duration::from_millis(1));
                }
                // Anything else (no route, local firewall) leaves the port unanswered.
                _ => return,
            }
        }
    }

    fn send(&mut self, source: IpAddr, target: SocketAddr, pass: u32) {
        let seq = seq_for(&self.secret, target).wrapping_add(pass);
        let segment = syn_segment(source, target.ip(), self.sport, target.port(), seq);
        // A raw socket takes no port in the address.
        let to = SockAddr::from(socket_addr(target.ip(), 0));
        match (source, target.ip()) {
            (IpAddr::V4(source), IpAddr::V4(ip)) if self.fragment => {
                // Any number that differs between probes in flight.
                let id = seq as u16;
                for part in fragments(source, ip, id, &segment) {
                    self.send_to(&part, &to);
                }
            }
            _ => self.send_to(&segment, &to),
        }
    }
}

/// Sends a SYN to every target at the configured rate, then asks the silent
/// ones once more. While that still finds lost answers, it asks again at a quarter of
/// the rate, up to `PASSES` times. Targets that never answer are missing from the result.
/// Replies are never acknowledged: the kernel resets the half open connection.
/// The second map is the time to live seen from each host.
#[allow(clippy::type_complexity)]
/// All targets are of one address family.
pub fn run(
    targets: impl Iterator<Item = SocketAddr> + Clone,
    wait: Duration,
    config: &Config,
) -> io::Result<(HashMap<SocketAddr, State>, HashMap<IpAddr, u8>)> {
    let v6 = targets.clone().next().is_some_and(|t| t.is_ipv6());
    let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = raw_socket(domain)?;
    let fragment = config.fragment && !v6;
    if fragment {
        // Our own IP headers, and no putting together again on the way out.
        ip_option(&socket, libc::IP_HDRINCL)?;
        ip_option(&socket, libc::IP_NODEFRAG)?;
    }
    socket.set_nonblocking(true)?;
    // The system may cap this. Replies lost to a full buffer are asked for again.
    let _ = socket.set_recv_buffer_size(4 << 20);
    // Hold a source port so that no other program uses it while we scan.
    let holder = Socket::new(domain, Type::STREAM, None)?;
    let any: SocketAddr = match v6 {
        true => (Ipv6Addr::UNSPECIFIED, config.source_port.unwrap_or(0)).into(),
        false => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.source_port.unwrap_or(0)).into(),
    };
    let sport = match (holder.bind(&SockAddr::from(any)), config.source_port) {
        (Ok(()), _) => holder.local_addr()?.as_socket().map_or(54321, |a| a.port()),
        // The port the user chose is another program's, as 53 often is: our replies
        // still reach the raw socket, and the system resets the connection as usual.
        (Err(e), Some(chosen)) if e.kind() == ErrorKind::AddrInUse => chosen,
        (Err(e), _) => return Err(e),
    };

    let mut probe = Probe {
        socket,
        sport,
        fragment,
        secret: RandomState::new(),
        answers: HashMap::new(),
        ttl: HashMap::new(),
        recovered: 0,
    };
    let mut sources: HashMap<IpAddr, Option<IpAddr>> = HashMap::new();
    let mut rate = config.rate.max(1);
    for attempt in 0..PASSES {
        let recovered = probe.recovered;
        let start = Instant::now();
        let mut sent = 0u64;
        for target in targets.clone() {
            if probe.answers.contains_key(&target) {
                continue;
            }
            let source = *sources
                .entry(target.ip())
                .or_insert_with(|| source_for(target.ip()).ok());
            let Some(source) = source else { continue };
            let due = Duration::from_secs_f64(sent as f64 / f64::from(rate));
            while start.elapsed() < due {
                probe.drain();
                sleep(Duration::from_millis(1));
            }
            probe.send(source, target, attempt);
            if attempt == 0 {
                crate::scan::FINISHED.fetch_add(1, Ordering::Relaxed);
            }
            probe.drain();
            sent += 1;
        }
        if sent == 0 {
            break;
        }
        // Before asking again, wait only until replies stop. After the last
        // attempt, wait the whole timeout. Late replies count in either case.
        let quiet = if attempt == 0 { QUIET.min(wait) } else { wait };
        let total = targets.clone().count();
        let deadline = Instant::now() + wait;
        let mut last = (probe.answers.len(), Instant::now());
        while Instant::now() < deadline && last.0 < total && last.1.elapsed() < quiet {
            probe.drain();
            if probe.answers.len() != last.0 {
                last = (probe.answers.len(), Instant::now());
            }
            sleep(Duration::from_millis(1));
        }
        if attempt > 0 {
            // Nothing lost turned up: the silent ones are filtered, not dropped.
            if probe.recovered == recovered {
                break;
            }
            // A quarter: a path that drops must be gone below within a few passes.
            rate = (rate / 4).max(rate.min(100));
        }
    }
    Ok((probe.answers, probe.ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    /// An IPv4 packet carrying a TCP header with these fields.
    fn reply(flags: u8, sport: u16, dport: u16, ack: u32, ip_words: u8) -> Vec<u8> {
        let mut p = vec![0u8; usize::from(ip_words) * 4 + 20];
        p[0] = 0x40 | ip_words;
        p[9] = 6;
        p[12..16].copy_from_slice(&B.octets());
        let t = usize::from(ip_words) * 4;
        p[t..t + 2].copy_from_slice(&sport.to_be_bytes());
        p[t + 2..t + 4].copy_from_slice(&dport.to_be_bytes());
        p[t + 8..t + 12].copy_from_slice(&ack.to_be_bytes());
        p[t + 13] = flags;
        p
    }

    fn take(
        answers: &mut HashMap<SocketAddr, State>,
        secret: &RandomState,
        packet: &[u8],
    ) -> Option<u32> {
        let (ip, port, ack, state) = parse_reply(packet, 40000)?;
        record(answers, secret, (ip.into(), port, ack, state))
    }

    #[test]
    fn internet_checksum() {
        // Worked example from RFC 1071.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&[&data]), !0xddf2);
        assert_eq!(checksum(&[&[0xff]]), 0x00ff);
    }

    #[test]
    fn segment_is_a_valid_syn() {
        let s = syn_segment(A.into(), B.into(), 40000, 22, 0x01020304);
        assert_eq!(&s[0..4], [0x9c, 0x40, 0, 22]);
        assert_eq!(&s[4..8], [1, 2, 3, 4]);
        assert_eq!((s[12], s[13]), (0x60, 0x02));
        // Summing a segment that includes its own checksum gives zero.
        let pseudo = [192, 0, 2, 1, 192, 0, 2, 2, 0, 6, 0, 24];
        assert_eq!(checksum(&[&pseudo, &s]), 0);
    }

    #[test]
    fn only_replies_that_know_our_number_count() {
        let secret = RandomState::new();
        let target = SocketAddr::new(B.into(), 22);
        let good = seq_for(&secret, target).wrapping_add(1);
        let mut answers = HashMap::new();
        for forged in [good.wrapping_add(PASSES), good.wrapping_sub(1), !good] {
            take(&mut answers, &secret, &reply(0x12, 22, 40000, forged, 5));
        }
        // The right number for another port is still the wrong number.
        take(&mut answers, &secret, &reply(0x12, 23, 40000, good, 5));
        assert!(answers.is_empty(), "{answers:?}");
        take(&mut answers, &secret, &reply(0x12, 22, 40000, good, 5));
        assert_eq!(answers.get(&target), Some(&State::Open));
        // A reply to the third SYN says so, and the same target counts once.
        answers.clear();
        let third = reply(0x12, 22, 40000, good.wrapping_add(2), 5);
        assert_eq!(take(&mut answers, &secret, &third), Some(2));
        assert_eq!(take(&mut answers, &secret, &third), None);
    }

    #[test]
    fn replies_are_classified() {
        let open = parse_reply(&reply(0x12, 22, 40000, 7, 5), 40000);
        assert_eq!(open, Some((B, 22, 7, State::Open)));
        let closed = parse_reply(&reply(0x14, 23, 40000, 9, 6), 40000);
        assert_eq!(closed, Some((B, 23, 9, State::Closed)));
        assert_eq!(parse_reply(&reply(0x12, 22, 40001, 7, 5), 40000), None);
        assert_eq!(parse_reply(&reply(0x10, 22, 40000, 7, 5), 40000), None);
        assert_eq!(parse_reply(&reply(0x02, 22, 40000, 7, 5), 40000), None);
        let mut udp = reply(0x12, 22, 40000, 7, 5);
        udp[9] = 17;
        assert_eq!(parse_reply(&udp, 40000), None);
        for short in 0..40 {
            assert_eq!(
                parse_reply(&reply(0x12, 22, 40000, 7, 5)[..short], 40000),
                None
            );
        }
    }
}
