use crate::script::{self, Level, Note, Script};
use crate::syn;
use crate::tls;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout, timeout_at, Instant};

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
    /// What the checks found out.
    pub notes: Vec<Note>,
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
    /// Checks to run against the open ports they are for.
    pub scripts: &'static [Script],
    /// Also ask web servers for their page title.
    pub titles: bool,
}

/// A port waited for less than this has had one SYN only: the kernel sends the
/// next one after a second.
const ONE_SYN: Duration = Duration::from_secs(1);

/// How often a pending connection looks at the host's clock again.
const TICK: Duration = Duration::from_millis(100);

/// How fast one host answers: smoothed round trip and its variation, as in RFC 6298.
#[derive(Default)]
struct Clock(Mutex<Option<(Duration, Duration)>>);

impl Clock {
    fn sample(&self, rtt: Duration) {
        let mut seen = self.0.lock().expect("clock poisoned");
        *seen = Some(match *seen {
            None => (rtt, rtt / 2),
            Some((smooth, variation)) => (
                (smooth * 7 + rtt) / 8,
                (variation * 3 + smooth.abs_diff(rtt)) / 4,
            ),
        });
    }

    /// How long to wait for this host now: `longest` until it has answered once.
    fn wait(&self, longest: Duration) -> Duration {
        let Some((smooth, variation)) = *self.0.lock().expect("clock poisoned") else {
            return longest;
        };
        let shortest = (longest / 5).max(Duration::from_millis(300));
        (smooth + variation * 4).max(shortest).min(longest)
    }
}

/// How long to listen for a server that speaks first. It does so at once or never,
/// and a longer `--timeout` still buys a longer wait.
fn greeting_wait(longest: Duration) -> Duration {
    (longest / 3).max(Duration::from_millis(500)).min(longest)
}

/// Ports where the server waits for the client to speak first, in plain HTTP.
const HTTP_PORTS: [u16; 8] = [80, 81, 3000, 5000, 8000, 8008, 8080, 8888];

/// One printable line from what the server sent. The bytes are untrusted:
/// control and text-direction characters must never reach the terminal.
pub fn banner_from(bytes: &[u8]) -> Option<String> {
    let bytes = mysql_version(bytes).unwrap_or(bytes);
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

/// A MySQL greeting is binary: length, sequence 0, protocol 10, then the version
/// ending in a zero byte. Without this the fields after it show up as noise.
fn mysql_version(bytes: &[u8]) -> Option<&[u8]> {
    let [_, _, _, 0, 10, rest @ ..] = bytes else {
        return None;
    };
    let version = &rest[..rest.iter().position(|&b| b == 0)?];
    version.first()?.is_ascii_digit().then_some(version)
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

/// What a server says about itself.
#[derive(Debug, Default)]
pub struct Web {
    pub banner: Option<String>,
    /// The title of a web server's front page.
    pub title: Option<String>,
}

/// Most bytes of a page read in search of its title.
const PAGE_LIMIT: usize = 8192;

/// Position of `needle`, ignoring ASCII case.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w.eq_ignore_ascii_case(needle))
}

/// The page is untrusted: the title is cleaned like a banner.
pub(crate) fn html_title(page: &[u8]) -> Option<String> {
    let tag = &page[find(page, b"<title")?..];
    let inside = &tag[tag.iter().position(|&b| b == b'>')? + 1..];
    let text = String::from_utf8_lossy(&inside[..find(inside, b"</title")?]);
    let words: Vec<_> = text.split_whitespace().collect();
    Some(clean(&words.join(" "))).filter(|t| !t.is_empty())
}

/// Whether the status line says 2xx.
fn succeeded(page: &[u8]) -> bool {
    page.starts_with(b"HTTP/")
        && page.split(|&b| b == b' ').nth(1).and_then(|s| s.first()) == Some(&b'2')
}

/// Asks a web server who it is and, with `title`, what its front page is called.
/// Whatever arrived before the deadline counts.
pub(crate) async fn ask_http<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    title: bool,
    deadline: Instant,
) -> Web {
    let method = if title { "GET" } else { "HEAD" };
    let request = format!("{method} / HTTP/1.0\r\n\r\n");
    let sent = timeout_at(deadline, stream.write_all(request.as_bytes())).await;
    if !matches!(sent, Ok(Ok(()))) {
        return Web::default();
    }
    let mut page = Vec::new();
    let mut chunk = [0u8; 1024];
    while page.len() < PAGE_LIMIT {
        match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => page.extend_from_slice(&chunk[..n]),
            _ => break,
        }
        let not_http = page.len() >= 5 && !page.starts_with(b"HTTP/");
        if !title || not_http || find(&page, b"</title").is_some() {
            break;
        }
    }
    // Only the headers name the server, whatever the page itself says.
    let head = find(&page, b"\r\n\r\n").map_or(&page[..], |end| &page[..end]);
    Web {
        banner: banner_from(head),
        // A redirect or error page is titled after the error, not after the device.
        title: (title && succeeded(&page))
            .then(|| html_title(&page))
            .flatten(),
    }
}

async fn read_banner(stream: &mut TcpStream, port: u16, title: bool, wait: Duration) -> Web {
    if HTTP_PORTS.contains(&port) {
        return ask_http(stream, title, Instant::now() + wait).await;
    }
    let exchange = async {
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await.ok()?;
        banner_from(&buf[..n])
    };
    Web {
        banner: timeout(greeting_wait(wait), exchange).await.ok().flatten(),
        title: None,
    }
}

fn heard(finding: &mut Finding, web: Web) {
    finding.banner = web.banner;
    if let Some(title) = web.title {
        finding.notes.push(Note {
            script: "http-title".into(),
            builtin: true,
            level: Level::Quote,
            text: title,
        });
    }
}

/// What the open port says about itself. Takes at most one `opts.timeout`.
async fn identify(mut stream: TcpStream, finding: &mut Finding, opts: Options) {
    let port = finding.port;
    if !tls::PORTS.contains(&port) {
        let web = read_banner(&mut stream, port, opts.titles, opts.timeout).await;
        heard(finding, web);
        return;
    }
    // In TLS the client speaks first: waiting for a greeting would be time lost.
    let deadline = Instant::now() + opts.timeout;
    let ask = tls::HTTPS_PORTS.contains(&port).then_some(opts.titles);
    if let Some((cert, web)) = tls::read_on(stream, opts.sni, ask, opts.timeout).await {
        finding.cert = Some(cert);
        heard(finding, web);
    } else if let Some(left) = deadline.checked_duration_since(Instant::now()) {
        // Refused at once, so it may not be TLS at all (SSH on 443): ask again, plainly.
        let addr = SocketAddr::new(finding.ip, port);
        if let Ok(Ok(mut again)) = timeout(left, TcpStream::connect(addr)).await {
            let web = read_banner(&mut again, port, opts.titles, left).await;
            heard(finding, web);
        }
    }
}

/// Connects, giving up when the wait for this host is over. The wait shrinks while
/// this connection is pending, as other ports of the host answer.
async fn connect(
    addr: SocketAddr,
    clock: &Clock,
    longest: Duration,
) -> Option<std::io::Result<TcpStream>> {
    let start = Instant::now();
    let mut pending = pin!(TcpStream::connect(addr));
    loop {
        let left = clock.wait(longest).saturating_sub(start.elapsed());
        if left.is_zero() {
            return None;
        }
        if let Ok(result) = timeout(left.min(TICK), &mut pending).await {
            return Some(result);
        }
    }
}

/// One port. The second value says it stayed silent after a single SYN.
async fn probe(addr: SocketAddr, opts: Options, clock: Arc<Clock>) -> (Finding, bool) {
    let mut finding = Finding {
        ip: addr.ip(),
        port: addr.port(),
        state: State::Filtered,
        banner: None,
        cert: None,
        notes: Vec::new(),
    };
    let mut hurried = false;
    for _ in 0..50 {
        let start = Instant::now();
        let answer = connect(addr, &clock, opts.timeout).await;
        let took = start.elapsed();
        // An answer after a repeated SYN says nothing about the round trip.
        let timed = matches!(&answer, Some(Ok(_)))
            || matches!(&answer, Some(Err(e)) if e.kind() == ErrorKind::ConnectionRefused);
        if timed && took < ONE_SYN {
            clock.sample(took);
        }
        match answer {
            Some(Ok(stream)) => {
                // Connecting to a free local port can reach our own socket: not a service.
                if stream.local_addr().ok() == Some(addr) {
                    finding.state = State::Closed;
                } else {
                    finding.state = State::Open;
                    if opts.banners {
                        let checks = script::run(opts.scripts, addr, opts.timeout);
                        let ((), notes) =
                            tokio::join!(identify(stream, &mut finding, opts), checks);
                        finding.notes.extend(notes);
                    }
                }
            }
            Some(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                finding.state = State::Closed
            }
            // Out of file handles or local ports: our problem, not the target's. Try again.
            Some(Err(e)) if matches!(e.raw_os_error(), Some(23 | 24 | 99)) => {
                sleep(Duration::from_millis(100)).await;
                continue;
            }
            Some(Err(_)) => {}
            None => hurried = took < ONE_SYN,
        }
        break;
    }
    (finding, hurried)
}

/// How long a connect scan takes if nothing ever answers.
pub fn worst_case(probes: usize, opts: &Options) -> Duration {
    let rounds = probes.div_ceil(opts.concurrency.max(1));
    let asked = if opts.timeout < ONE_SYN { 2 } else { 1 };
    opts.timeout
        .saturating_mul(u32::try_from(rounds).unwrap_or(u32::MAX))
        .saturating_mul(asked)
}

/// SYN scan to find the open ports, then an ordinary connection to each open one
/// to read its banner. Fails if raw sockets are not permitted.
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
            notes: Vec::new(),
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
            let (seen, _) = probe(SocketAddr::V4(target), opts, Arc::default()).await;
            Finding {
                banner: seen.banner,
                cert: seen.cert,
                notes: seen.notes,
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
    let clocks: HashMap<IpAddr, Arc<Clock>> = ips.iter().map(|&ip| (ip, Arc::default())).collect();
    // Ports outside, hosts inside, so that one host is not hit with every port at once.
    let mut targets = ports
        .iter()
        .flat_map(|&port| ips.iter().map(move |&ip| SocketAddr::new(ip, port)));
    // Silent ports that had a single SYN: asked once more when the others are sent.
    let mut again = VecDeque::new();
    let opts = *opts;
    loop {
        while tasks.len() < opts.concurrency.max(1) {
            let (addr, first) = match targets.next() {
                Some(addr) => (addr, true),
                None => match again.pop_front() {
                    Some(addr) => (addr, false),
                    None => break,
                },
            };
            let asked = probe(addr, opts, clocks[&addr.ip()].clone());
            tasks.spawn(async move { (asked.await, first) });
        }
        let Some(done) = tasks.join_next().await else {
            break;
        };
        let ((finding, hurried), first) = done.expect("probe task panicked");
        if hurried && first {
            again.push_back(SocketAddr::new(finding.ip, finding.port));
        } else {
            result.add(finding, opts.keep_all);
        }
    }
    result.found.sort_by_key(|f| (f.ip, f.port));
    result
}
