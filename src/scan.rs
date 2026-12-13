use crate::lang;
use crate::script::{self, Level, Note, Script};
use crate::syn;
use crate::tls;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::pin::pin;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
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
    /// A UDP service; false for a TCP port.
    pub udp: bool,
    /// The banner came in an HTTP reply: a web server, whatever it calls itself.
    pub http: bool,
    pub cert: Option<crate::tls::Cert>,
    /// What the checks found out.
    pub notes: Vec<Note>,
}

impl Finding {
    /// A port about which only its state is known.
    pub fn new(addr: SocketAddr, state: State) -> Finding {
        Finding {
            ip: addr.ip(),
            port: addr.port(),
            state,
            udp: false,
            banner: None,
            http: false,
            cert: None,
            notes: Vec::new(),
        }
    }
}

#[derive(Debug, Default)]
pub struct Scan {
    pub found: Vec<Finding>,
    pub closed: usize,
    pub filtered: usize,
    /// Addresses that answered nothing at all and were not scanned.
    pub skipped_hosts: usize,
    /// The ports that were asked for, for reports and comparisons.
    pub ports: Vec<u16>,
    /// The time to live of each host's replies; only a SYN scan sees it.
    pub ttl: HashMap<IpAddr, u8>,
    /// UDP services that stayed silent.
    pub udp_silent: usize,
    /// Names and makers, only asked for with `--names`.
    pub hosts: Vec<crate::names::Host>,
}

/// The network card of the link-local (fe80::) addresses of this run; 0 if none.
pub static SCOPE: AtomicU32 = AtomicU32::new(0);

pub fn is_link_local(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80)
}

/// Where to connect: a link-local address also needs to know the card.
pub fn socket_addr(ip: IpAddr, port: u16) -> SocketAddr {
    match ip {
        IpAddr::V6(v6) if is_link_local(&ip) => {
            SocketAddrV6::new(v6, port, 0, SCOPE.load(Ordering::Relaxed)).into()
        }
        _ => SocketAddr::new(ip, port),
    }
}

/// Ports dealt with so far, for the progress line.
pub static FINISHED: AtomicUsize = AtomicUsize::new(0);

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

/// Fewest connections open at once, however much is lost.
const NARROWEST: usize = 16;

/// How many connections may be open at once. A path (a VPN above all) drops what
/// it cannot carry, so the number follows what is lost: a silent port that answers
/// when asked again had its SYN or the reply dropped. A filtered one never does.
struct Pace {
    window: usize,
    most: usize,
    /// Loss was seen: grow slowly from now on.
    lost: bool,
    done: usize,
    answered: usize,
    recovered: usize,
}

impl Pace {
    fn new(most: usize) -> Pace {
        Pace {
            window: most.min(256),
            most,
            lost: false,
            done: 0,
            answered: 0,
            recovered: 0,
        }
    }

    /// Counts one finished probe; decides again after each windowful.
    fn count(&mut self, answered: bool, asked_again: bool) {
        self.done += 1;
        self.answered += usize::from(answered);
        self.recovered += usize::from(answered && asked_again);
        if self.done < self.window.max(64) {
            return;
        }
        // Some random loss is normal and no reason to slow down.
        if self.recovered >= 3 && self.recovered * 20 > self.answered {
            self.window = (self.window / 2).max(NARROWEST.min(self.most));
            self.lost = true;
        } else if self.lost {
            self.window = (self.window + (self.window / 8).max(4)).min(self.most);
        } else {
            self.window = (self.window * 2).min(self.most);
        }
        (self.done, self.answered, self.recovered) = (0, 0, 0);
    }
}

/// Ports where the server waits for the client to speak first, in plain HTTP.
const HTTP_PORTS: [u16; 8] = [80, 81, 3000, 5000, 8000, 8008, 8080, 8888];

/// One printable line from what the server sent. The bytes are untrusted:
/// control and text-direction characters must never reach the terminal.
pub fn banner_from(bytes: &[u8]) -> Option<String> {
    let version = mysql_version(bytes);
    let text = String::from_utf8_lossy(version.unwrap_or(bytes));
    let mut lines = text.lines().map(clean).filter(|l| !l.is_empty());
    let first = lines.next()?;
    // A MariaDB version names itself; a MySQL one is only a number.
    if version.is_some() && !first.to_ascii_lowercase().contains("maria") {
        return Some(format!("MySQL {first}"));
    }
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
    pub http: bool,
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
        http: page.starts_with(b"HTTP/"),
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
        ..Web::default()
    }
}

fn heard(finding: &mut Finding, web: Web) {
    finding.banner = web.banner;
    finding.http = web.http;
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
        let listen = read_banner(&mut stream, port, opts.titles, opts.timeout);
        // A silent port may be a web server, which waits to be asked. Not with
        // --no-checks, and within the same --timeout.
        let web = if opts.titles && lang::may_ask_web(port) {
            let addr = socket_addr(finding.ip, port);
            either(listen, ask_web_later(addr, opts.timeout)).await
        } else {
            listen.await
        };
        heard(finding, web);
        // Mail servers switch to TLS when asked. A second connection, like a check.
        if let Some(kind) = tls::mail(port).filter(|_| opts.titles) {
            let addr = socket_addr(finding.ip, port);
            let deadline = Instant::now() + opts.timeout;
            if let Ok(Ok(tcp)) = timeout_at(deadline, TcpStream::connect(addr)).await {
                match tls::starttls(tcp, kind, opts.sni, opts.timeout).await {
                    Some(tls::StartTls::Cert(cert)) => finding.cert = Some(cert),
                    Some(tls::StartTls::NotOffered) => {
                        finding
                            .notes
                            .push(Note::built_in("starttls", Level::Warn, "no_starttls"))
                    }
                    None => {}
                }
            }
        }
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
        let addr = socket_addr(finding.ip, port);
        if let Ok(Ok(mut again)) = timeout(left, TcpStream::connect(addr)).await {
            let web = read_banner(&mut again, port, opts.titles, left).await;
            heard(finding, web);
        }
    }
}

/// Asks for a web page on a second connection, once half the greeting wait is over.
async fn ask_web_later(addr: SocketAddr, longest: Duration) -> Web {
    let pause = greeting_wait(longest) / 2;
    sleep(pause).await;
    let deadline = Instant::now() + greeting_wait(longest).min(longest - pause);
    match timeout_at(deadline, TcpStream::connect(addr)).await {
        Ok(Ok(mut stream)) => ask_http(&mut stream, true, deadline).await,
        _ => Web::default(),
    }
}

/// The first of the two that heard something; if neither did, the second to finish.
async fn either(one: impl Future<Output = Web>, other: impl Future<Output = Web>) -> Web {
    let (mut one, mut other) = (pin!(one), pin!(other));
    tokio::select! {
        web = &mut one => match web.banner {
            Some(_) => web,
            None => other.await,
        },
        web = &mut other => match web.banner {
            Some(_) => web,
            None => one.await,
        },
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
    let mut finding = Finding::new(addr, State::Filtered);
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
    ips: &[IpAddr],
    ports: &[u16],
    opts: &Options,
    config: &syn::Config,
) -> std::io::Result<Scan> {
    // Ports outside, hosts inside, as in `scan`.
    let targets = ports
        .iter()
        .flat_map(|&port| ips.iter().map(move |&ip| SocketAddr::new(ip, port)));
    let (answers, ttl) = syn::run(targets.clone(), opts.timeout, config)?;

    let mut result = Scan {
        ttl,
        ..Scan::default()
    };
    let mut banners = JoinSet::new();
    for target in targets {
        let state = answers.get(&target).copied().unwrap_or(State::Filtered);
        let finding = Finding::new(target, state);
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
            let addr = socket_addr(target.ip(), target.port());
            let (seen, _) = probe(addr, opts, Arc::default()).await;
            Finding {
                banner: seen.banner,
                http: seen.http,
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
        .flat_map(|&port| ips.iter().map(move |&ip| socket_addr(ip, port)));
    // Silent ports to ask again, and those given up on.
    let mut again = VecDeque::new();
    let mut silent = Vec::new();
    let opts = *opts;
    let mut pace = Pace::new(opts.concurrency.max(1));
    for sweep in 0..4 {
        let mut late = 0;
        loop {
            while tasks.len() < pace.window {
                // Asked again first: the sooner a loss shows, the sooner we slow down.
                let (addr, second) = match again.pop_front() {
                    Some(addr) => (addr, true),
                    None => match targets.next() {
                        Some(addr) => (addr, false),
                        None => break,
                    },
                };
                // Where packets are lost or queued, the second try is a patient one.
                let clock = if second && pace.lost {
                    Arc::default()
                } else {
                    Arc::clone(&clocks[&addr.ip()])
                };
                let asked = probe(addr, opts, clock);
                tasks.spawn(async move { (asked.await, second) });
            }
            let Some(done) = tasks.join_next().await else {
                break;
            };
            let ((finding, hurried), second) = done.expect("probe task panicked");
            FINISHED.fetch_add(usize::from(!second), Ordering::Relaxed);
            let answered = finding.state != State::Filtered;
            pace.count(answered, second);
            if answered {
                late += usize::from(second);
                result.add(finding, opts.keep_all);
            } else if hurried && !second {
                again.push_back(socket_addr(finding.ip, finding.port));
            } else {
                // Only the address: a firewalled network has millions of these.
                silent.push(socket_addr(finding.ip, finding.port));
            }
        }
        // Where SYNs were lost, silence proves little: ask the silent ones once
        // more, at the pace found by now, while that still turns something up.
        if !pace.lost || (sweep > 0 && late == 0) || sweep == 3 {
            break;
        }
        again.extend(silent.drain(..));
    }
    for addr in silent {
        result.add(Finding::new(addr, State::Filtered), opts.keep_all);
    }
    result.found.sort_by_key(|f| (f.ip, f.port));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One windowful in which `answered` ports answered, `recovered` of them when
    /// asked a second time.
    fn windowful(pace: &mut Pace, answered: usize, recovered: usize) {
        for i in 0..pace.window.max(64) {
            pace.count(i < answered, i < recovered);
        }
    }

    #[test]
    fn the_pace_follows_loss() {
        let mut pace = Pace::new(2000);
        assert_eq!(pace.window, 256);
        windowful(&mut pace, 256, 0);
        assert_eq!(pace.window, 512);
        // One in a hundred is ordinary loss.
        windowful(&mut pace, 500, 5);
        assert_eq!(pace.window, 1024);
        // Half of the answers needed a second try.
        windowful(&mut pace, 100, 50);
        assert_eq!(pace.window, 512);
        // After a loss it grows slowly.
        windowful(&mut pace, 512, 0);
        assert_eq!(pace.window, 576);
        for _ in 0..20 {
            windowful(&mut pace, 60, 30);
        }
        assert_eq!(pace.window, NARROWEST);
    }

    #[test]
    fn silence_alone_does_not_slow_the_scan() {
        // A firewall: nothing answers, also not the second time.
        let mut pace = Pace::new(2000);
        for _ in 0..8 {
            windowful(&mut pace, 0, 0);
        }
        assert_eq!(pace.window, 2000);
        // A limit asked for by the user is never exceeded.
        let mut narrow = Pace::new(4);
        windowful(&mut narrow, 64, 0);
        assert_eq!(narrow.window, 4);
        windowful(&mut narrow, 64, 64);
        assert_eq!(narrow.window, 4);
    }
}
