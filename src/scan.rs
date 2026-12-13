use crate::syn;
use crate::tls;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Open,
    Closed,
    Filtered,
}

#[derive(Debug)]
pub struct Finding {
    pub ip: IpAddr,
    pub port: u16,
    pub state: State,
    pub banner: Option<String>,
    pub cert: Option<crate::tls::Cert>,
}

#[derive(Debug, Default)]
pub struct Scan {
    pub found: Vec<Finding>,
    pub closed: usize,
    pub filtered: usize,
    /// Addresses that answered nothing at all and were not scanned.
    pub skipped_hosts: usize,
}

#[derive(Clone, Copy)]
pub struct Options {
    pub timeout: Duration,
    pub concurrency: usize,
    /// Also list closed and filtered ports in `found`, not only count them.
    pub keep_all: bool,
    /// Ask open ports what they are: greetings and certificates.
    pub banners: bool,
    /// The scanned host name, sent in TLS handshakes.
    pub sni: Option<&'static str>,
}

/// Ports where the server waits for the client to speak first, in plain HTTP.
const HTTP_PORTS: [u16; 8] = [80, 81, 3000, 5000, 8000, 8008, 8080, 8888];

/// One printable line from what the server sent. The bytes are untrusted:
/// control and text-direction characters must never reach the terminal.
pub fn banner_from(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines().map(clean).filter(|l| !l.is_empty());
    let first = lines.next()?;
    if first.starts_with("HTTP/") {
        let server = lines.find_map(|l| {
            let (name, value) = l.split_once(':')?;
            name.eq_ignore_ascii_case("server")
                .then(|| value.trim().to_string())
        });
        if let Some(server) = server.filter(|s| !s.is_empty()) {
            return Some(server);
        }
    }
    Some(first)
}

pub(crate) fn clean(line: &str) -> String {
    line.chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{fffd}')
        })
        .take(80)
        .collect::<String>()
        .trim()
        .to_string()
}

impl Scan {
    fn add(&mut self, finding: Finding, keep_all: bool) {
        match finding.state {
            State::Open => {}
            State::Closed => self.closed += 1,
            State::Filtered => self.filtered += 1,
        }
        if finding.state == State::Open || keep_all {
            self.found.push(finding);
        }
    }
}

async fn read_banner(stream: &mut TcpStream, port: u16, wait: Duration) -> Option<String> {
    let exchange = async {
        if HTTP_PORTS.contains(&port) {
            stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await.ok()?;
        }
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await.ok()?;
        banner_from(&buf[..n])
    };
    timeout(wait, exchange).await.ok().flatten()
}

/// What the open port says about itself. Takes at most one `opts.timeout`.
async fn identify(mut stream: TcpStream, finding: &mut Finding, opts: Options) {
    let port = finding.port;
    if !tls::PORTS.contains(&port) {
        finding.banner = read_banner(&mut stream, port, opts.timeout).await;
        return;
    }
    // In TLS the client speaks first: waiting for a greeting would be time lost.
    let deadline = Instant::now() + opts.timeout;
    let http = tls::HTTPS_PORTS.contains(&port);
    if let Some((cert, banner)) = tls::read_on(stream, opts.sni, http, opts.timeout).await {
        finding.cert = Some(cert);
        finding.banner = banner;
    } else if let Some(left) = deadline.checked_duration_since(Instant::now()) {
        // Refused at once, so it may not be TLS at all (SSH on 443): ask again, plainly.
        let addr = SocketAddr::new(finding.ip, port);
        if let Ok(Ok(mut again)) = timeout(left, TcpStream::connect(addr)).await {
            finding.banner = read_banner(&mut again, port, left).await;
        }
    }
}

async fn probe(addr: SocketAddr, opts: Options) -> Finding {
    let mut finding = Finding {
        ip: addr.ip(),
        port: addr.port(),
        state: State::Filtered,
        banner: None,
        cert: None,
    };
    // shortcut: one attempt per silent port, add --retries if slow networks lose ports.
    for _ in 0..50 {
        match timeout(opts.timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                // Connecting to a free local port can reach our own socket: not a service.
                if stream.local_addr().ok() == Some(addr) {
                    finding.state = State::Closed;
                } else {
                    finding.state = State::Open;
                    if opts.banners {
                        identify(stream, &mut finding, opts).await;
                    }
                }
            }
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => finding.state = State::Closed,
            // Out of file handles or local ports: our problem, not the target's. Try again.
            Ok(Err(e)) if matches!(e.raw_os_error(), Some(23 | 24 | 99)) => {
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            _ => {}
        }
        break;
    }
    finding
}

/// SYN scan to find the open ports, then an ordinary connection to each open one
/// to read its banner. Fails if raw sockets are not permitted.
/// How long a connect scan takes if nothing ever answers.
pub fn worst_case(probes: usize, opts: &Options) -> Duration {
    let rounds = probes.div_ceil(opts.concurrency.max(1));
    opts.timeout
        .saturating_mul(u32::try_from(rounds).unwrap_or(u32::MAX))
}

pub async fn scan_syn(
    ips: &[Ipv4Addr],
    ports: &[u16],
    opts: &Options,
    rate: u32,
) -> std::io::Result<Scan> {
    // Ports outside, hosts inside, as in `scan`.
    let targets = ports
        .iter()
        .flat_map(|&port| ips.iter().map(move |&ip| SocketAddrV4::new(ip, port)));
    let answers = syn::run(targets.clone(), opts.timeout, rate)?;

    let mut result = Scan::default();
    let mut banners = JoinSet::new();
    for target in targets {
        let state = answers.get(&target).copied().unwrap_or(State::Filtered);
        let finding = Finding {
            ip: IpAddr::V4(*target.ip()),
            port: target.port(),
            state,
            banner: None,
            cert: None,
        };
        if state != State::Open {
            result.add(finding, opts.keep_all);
            continue;
        }
        if banners.len() >= opts.concurrency.max(1) {
            if let Some(done) = banners.join_next().await {
                result.add(done.expect("banner task panicked"), opts.keep_all);
            }
        }
        let opts = *opts;
        banners.spawn(async move {
            let seen = probe(SocketAddr::V4(target), opts).await;
            Finding {
                banner: seen.banner,
                cert: seen.cert,
                ..finding
            }
        });
    }
    while let Some(done) = banners.join_next().await {
        result.add(done.expect("banner task panicked"), opts.keep_all);
    }
    result.found.sort_by_key(|f| (f.ip, f.port));
    Ok(result)
}

pub async fn scan(ips: &[IpAddr], ports: &[u16], opts: &Options) -> Scan {
    let mut result = Scan::default();
    let mut tasks = JoinSet::new();
    // Ports outside, hosts inside, so that one host is not hit with every port at once.
    let mut targets = ports
        .iter()
        .flat_map(|&port| ips.iter().map(move |&ip| SocketAddr::new(ip, port)));
    let opts = *opts;
    loop {
        while tasks.len() < opts.concurrency.max(1) {
            let Some(addr) = targets.next() else { break };
            tasks.spawn(probe(addr, opts));
        }
        let Some(done) = tasks.join_next().await else {
            break;
        };
        result.add(done.expect("probe task panicked"), opts.keep_all);
    }
    result.found.sort_by_key(|f| (f.ip, f.port));
    result
}
