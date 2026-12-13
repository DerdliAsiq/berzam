//! Port checks written in Rhai, run in a closed engine.

use crate::scan::clean;
use crate::tls;
use rhai::packages::{
    ArithmeticPackage, BasicArrayPackage, BasicBlobPackage, BasicIteratorPackage, BasicMapPackage,
    BasicStringPackage, LogicPackage, MoreStringPackage, Package,
};
use rhai::{Array, Blob, CallFnOptions, Engine, Scope, AST};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::cell::RefCell;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::task::spawn_blocking;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Something is wrong.
    Warn,
    /// A finding that needs no action.
    Info,
    /// Text taken from the scanned host, never translated.
    Quote,
    /// Which service answered, as its usual port number: nothing to show.
    Service,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub script: String,
    /// Our own scripts give translation keys; a user's script gives plain text.
    pub builtin: bool,
    pub level: Level,
    pub text: String,
}

impl Note {
    /// A finding of Berzam's own, as a translation key.
    pub fn built_in(script: &str, level: Level, key: &str) -> Note {
        Note {
            script: script.to_string(),
            builtin: true,
            level,
            text: key.to_string(),
        }
    }
}

#[derive(Debug)]
pub struct Script {
    name: String,
    builtin: bool,
    ports: Vec<u16>,
    categories: Vec<String>,
    /// Its own time limit, instead of the scan's.
    wait: Option<Duration>,
    ast: AST,
}

/// Most bytes one script may receive.
const RECEIVE_LIMIT: usize = 65_536;
const NOTE_LIMIT: usize = 8;
/// Most bytes `recv_exact` waits for at once.
const EXACT_LIMIT: usize = 8192;
/// Time to draw a conclusion after the last read has given up at the deadline.
const GRACE: Duration = Duration::from_millis(100);

/// What the running script may reach: the one address being scanned, until `deadline`.
struct Run {
    addr: SocketAddr,
    deadline: Instant,
    stream: Option<Conn>,
    buffer: Vec<u8>,
    received: usize,
    notes: Vec<(Level, String)>,
}

/// A connection that gives up at the deadline, however the bytes trickle: the time
/// left is set again before every read and write, also those TLS makes.
struct Timed {
    tcp: TcpStream,
    deadline: Instant,
}

impl Timed {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.checked_duration_since(Instant::now());
        left.filter(|left| !left.is_zero())
            .ok_or_else(|| ErrorKind::TimedOut.into())
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(Some(self.left()?))?;
        self.tcp.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(self.left()?))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

enum Conn {
    Plain(Timed),
    Tls(Box<StreamOwned<ClientConnection, Timed>>),
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(stream) => stream.read(buf),
            Conn::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Conn::Plain(stream) => stream.write(buf),
            Conn::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Conn::Plain(stream) => stream.flush(),
            Conn::Tls(stream) => stream.flush(),
        }
    }
}

thread_local! {
    static RUN: RefCell<Option<Run>> = const { RefCell::new(None) };
}

fn with_run<T>(default: T, f: impl FnOnce(&mut Run) -> T) -> T {
    RUN.with_borrow_mut(|run| run.as_mut().map_or(default, f))
}

impl Run {
    fn new(addr: SocketAddr, wait: Duration) -> Run {
        Run {
            addr,
            deadline: Instant::now() + wait,
            stream: None,
            buffer: Vec::new(),
            received: 0,
            notes: Vec::new(),
        }
    }

    /// The connection, opened on first use. Nothing once the deadline has passed.
    fn stream(&mut self) -> Option<&mut Conn> {
        let left = self.deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        if self.stream.is_none() {
            let tcp = TcpStream::connect_timeout(&self.addr, left).ok()?;
            let deadline = self.deadline;
            self.stream = Some(Conn::Plain(Timed { tcp, deadline }));
        }
        self.stream.as_mut()
    }

    /// Turns the connection into a TLS one. The certificate is not verified, as when
    /// it is read: nothing secret may be sent.
    fn start_tls(&mut self) -> bool {
        if self.stream().is_none() {
            return false;
        }
        let Some(Conn::Plain(timed)) = self.stream.take() else {
            return false;
        };
        let name = ServerName::IpAddress(self.addr.ip().into());
        let Ok(connection) = ClientConnection::new(tls::config(), name) else {
            return false;
        };
        let mut stream = Box::new(StreamOwned::new(connection, timed));
        while stream.conn.is_handshaking() {
            if stream.conn.complete_io(&mut stream.sock).is_err() {
                return false;
            }
        }
        self.stream = Some(Conn::Tls(stream));
        true
    }

    fn send(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match self.stream().map(|stream| stream.write(bytes)) {
                Some(Ok(n)) if n > 0 => bytes = &bytes[n..],
                _ => return,
            }
        }
        if let Some(stream) = self.stream() {
            let _ = stream.flush();
        }
    }

    /// Reads once into the buffer. False if nothing came.
    fn fill(&mut self) -> bool {
        let room = RECEIVE_LIMIT.saturating_sub(self.received).min(4096);
        let mut chunk = [0u8; 4096];
        let n = match self.stream() {
            Some(stream) if room > 0 => stream.read(&mut chunk[..room]).unwrap_or(0),
            _ => 0,
        };
        self.received += n;
        self.buffer.extend_from_slice(&chunk[..n]);
        n > 0
    }

    /// `n` bytes, or fewer if the other side stops first.
    fn recv_exact(&mut self, n: i64) -> Vec<u8> {
        let n = usize::try_from(n).unwrap_or(0).min(EXACT_LIMIT);
        while self.buffer.len() < n && self.fill() {}
        let n = n.min(self.buffer.len());
        self.buffer.drain(..n).collect()
    }

    fn recv(&mut self) -> Vec<u8> {
        if self.buffer.is_empty() {
            self.fill();
        }
        std::mem::take(&mut self.buffer)
    }

    fn recv_line(&mut self) -> Vec<u8> {
        loop {
            if let Some(end) = self.buffer.iter().position(|&b| b == b'\n') {
                return self.buffer.drain(..=end).collect();
            }
            if !self.fill() {
                return std::mem::take(&mut self.buffer);
            }
        }
    }

    fn note(&mut self, level: Level, text: &str) {
        let text = clean(text);
        if !text.is_empty() && self.notes.len() < NOTE_LIMIT {
            self.notes.push((level, text));
        }
    }
}

fn text(bytes: Vec<u8>) -> String {
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex(digits: &str) -> Blob {
    let nibbles: Vec<u8> = digits
        .chars()
        .filter_map(|c| c.to_digit(16))
        .map(|d| d as u8)
        .collect();
    nibbles
        .chunks(2)
        .filter_map(|pair| match pair {
            [high, low] => Some(high << 4 | low),
            _ => None,
        })
        .collect()
}

/// The only ways out of a script. None of them takes an address.
fn add_api(engine: &mut Engine) {
    engine.register_fn("send", |s: &str| with_run((), |r| r.send(s.as_bytes())));
    engine.register_fn("send", |b: Blob| with_run((), |r| r.send(&b)));
    engine.register_fn("recv", || with_run(String::new(), |r| text(r.recv())));
    engine.register_fn("recv_bytes", || with_run(Blob::new(), Run::recv));
    engine.register_fn("recv_line", || {
        with_run(String::new(), |r| text(r.recv_line()))
    });
    engine.register_fn("recv_exact", |n: i64| {
        with_run(Blob::new(), |r| r.recv_exact(n))
    });
    engine.register_fn("text", |b: Blob| text(b));
    engine.register_fn("start_tls", || with_run(false, Run::start_tls));
    engine.register_fn("service", |port: i64| {
        if let Ok(port) = u16::try_from(port) {
            with_run((), |r| r.note(Level::Service, &port.to_string()));
        }
    });
    engine.register_fn("hex", hex);
    for (name, level) in [
        ("warn", Level::Warn),
        ("info", Level::Info),
        ("quote", Level::Quote),
    ] {
        engine.register_fn(name, move |s: &str| with_run((), |r| r.note(level, s)));
    }
}

fn engine() -> &'static Engine {
    static ENGINE: OnceLock<Engine> = OnceLock::new();
    ENGINE.get_or_init(|| {
        // Package by package: the standard ones also bring `sleep` and `exit`, and
        // nothing can interrupt a sleeping script.
        let mut engine = Engine::new_raw();
        ArithmeticPackage::new().register_into_engine(&mut engine);
        LogicPackage::new().register_into_engine(&mut engine);
        BasicIteratorPackage::new().register_into_engine(&mut engine);
        BasicArrayPackage::new().register_into_engine(&mut engine);
        BasicBlobPackage::new().register_into_engine(&mut engine);
        BasicMapPackage::new().register_into_engine(&mut engine);
        BasicStringPackage::new().register_into_engine(&mut engine);
        MoreStringPackage::new().register_into_engine(&mut engine);
        engine
            .disable_symbol("eval")
            .on_print(|_| {})
            .on_debug(|_, _, _| {})
            .set_max_operations(200_000)
            .set_max_call_levels(16)
            .set_max_expr_depths(64, 32)
            .set_max_string_size(RECEIVE_LIMIT)
            .set_max_array_size(8192)
            .set_max_map_size(256)
            .set_max_variables(256)
            .set_max_functions(64)
            .on_progress(|_| {
                let late = with_run(false, |run| Instant::now() > run.deadline + GRACE);
                late.then_some(rhai::Dynamic::UNIT)
            });
        add_api(&mut engine);
        engine
    })
}

/// Calls a script function with the run's limits in force.
fn call<T: Clone + Send + Sync + 'static>(
    ast: &AST,
    name: &str,
    run: Run,
) -> (Result<T, String>, Run) {
    RUN.set(Some(run));
    let options = CallFnOptions::new().eval_ast(false);
    let result = engine()
        .call_fn_with_options::<T>(options, &mut Scope::new(), ast, name, ())
        .map_err(|e| e.to_string());
    let run = RUN.take().expect("the run stays for the whole call");
    (result, run)
}

impl Script {
    pub fn ports(&self) -> &[u16] {
        &self.ports
    }

    pub fn categories(&self) -> &[String] {
        &self.categories
    }

    /// Gives this script a time limit of its own.
    pub fn set_wait(&mut self, wait: Duration) {
        self.wait = Some(wait);
    }

    /// Whether `pattern` names this script: its name, a category, or "smb*".
    fn matches(&self, pattern: &str) -> bool {
        match pattern.strip_suffix('*') {
            Some(start) => self.name.starts_with(start),
            None => self.name == pattern || self.categories.iter().any(|c| c == pattern),
        }
    }
}

/// The checks asked for: those `only` names (all if it names none), less those `skip`
/// names. None if a pattern names no check, so that a typing mistake is not silent.
pub fn choose(mut checks: Vec<Script>, only: &[String], skip: &[String]) -> Option<Vec<Script>> {
    let known = |pattern: &String| checks.iter().any(|s| s.matches(pattern));
    if !only.iter().chain(skip).all(known) {
        return None;
    }
    let named = |patterns: &[String], s: &Script| patterns.iter().any(|p| s.matches(p));
    checks.retain(|s| (only.is_empty() || named(only, s)) && !named(skip, s));
    Some(checks)
}

/// Every `*.rhai` file of a folder, in name order.
pub fn load_dir(dir: &Path) -> Result<Vec<Script>, String> {
    let entries = std::fs::read_dir(dir).map_err(|e| e.to_string())?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|e| e == "rhai") {
            paths.push(path);
        }
    }
    paths.sort();
    let load =
        |path: &std::path::PathBuf| load(path).map_err(|e| format!("{}: {e}", path.display()));
    paths.iter().map(load).collect()
}

/// The checks that ship with Berzam.
pub fn builtins() -> Vec<Script> {
    macro_rules! builtin {
        ($name:literal) => {
            ($name, include_str!(concat!("../scripts/", $name, ".rhai")))
        };
    }
    [
        builtin!("redis"),
        builtin!("ftp-anonymous"),
        builtin!("smb-signing"),
        builtin!("smb1"),
        builtin!("telnet"),
        builtin!("vnc"),
        builtin!("rdp"),
        builtin!("mongodb"),
        builtin!("postgresql"),
        builtin!("elasticsearch"),
        builtin!("memcached"),
        builtin!("docker"),
        builtin!("mqtt"),
        builtin!("ssh-algorithms"),
        builtin!("http-login"),
        builtin!("http-headers"),
        builtin!("old-tls"),
    ]
    .map(|(name, source)| Script::compile(name, source, true).expect("our scripts compile"))
    .into()
}

/// Reads a user's script. The size is limited so that a wrong path cannot fill memory.
pub fn load(path: &Path) -> Result<Script, String> {
    let mut source = String::new();
    File::open(path)
        .and_then(|file| {
            file.take(RECEIVE_LIMIT as u64 + 1)
                .read_to_string(&mut source)
        })
        .map_err(|e| e.to_string())?;
    if source.len() > RECEIVE_LIMIT {
        return Err("the file is larger than 64 KiB".into());
    }
    let name = path.file_stem().unwrap_or_default().to_string_lossy();
    Script::compile(&clean(&name), &source, false)
}

/// Runs every script meant for this port, at the same time and each on its own connection.
pub async fn run(scripts: &'static [Script], addr: SocketAddr, wait: Duration) -> Vec<Note> {
    let tasks: Vec<_> = scripts
        .iter()
        .filter(|s| s.claims(addr.port()))
        .map(|s| spawn_blocking(move || execute(s, addr, s.wait.unwrap_or(wait))))
        .collect();
    let mut notes = Vec::new();
    // No time limit here on purpose. A script's own starts when its thread does, and a
    // large scan has more scripts than threads: a limit from now would drop findings.
    for task in tasks {
        if let Ok(found) = task.await {
            notes.extend(found);
        }
    }
    notes
}

impl Script {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn compile(name: &str, source: &str, builtin: bool) -> Result<Script, String> {
        let ast = engine().compile(source).map_err(|e| e.to_string())?;
        if !ast
            .iter_functions()
            .any(|f| f.name == "check" && f.params.is_empty())
        {
            return Err("fn check() is missing".into());
        }
        // Nothing is scanned yet: port 0 gives ports() nobody to talk to.
        let idle = || {
            Run::new(
                SocketAddr::from(([127, 0, 0, 1], 0)),
                Duration::from_secs(1),
            )
        };
        let (ports, _) = call::<Array>(&ast, "ports", idle());
        let ports = ports?
            .into_iter()
            .map(|p| p.as_int().ok().and_then(|p| u16::try_from(p).ok()))
            .collect::<Option<Vec<u16>>>()
            .ok_or("ports() must list port numbers")?;
        let mut categories = Vec::new();
        if ast.iter_functions().any(|f| f.name == "categories") {
            let (listed, _) = call::<Array>(&ast, "categories", idle());
            categories = listed?.into_iter().map(|c| c.to_string()).collect();
        }
        Ok(Script {
            name: name.to_string(),
            builtin,
            ports,
            categories,
            wait: None,
            ast,
        })
    }

    pub fn claims(&self, port: u16) -> bool {
        self.ports.contains(&port)
    }
}

/// Runs one script against one open port. Blocks for at most about `wait`.
pub fn execute(script: &Script, addr: SocketAddr, wait: Duration) -> Vec<Note> {
    let (result, mut run) = call::<rhai::Dynamic>(&script.ast, "check", Run::new(addr, wait));
    if let Err(error) = result {
        // The writer of a script needs to know why it stopped; ours must not fail.
        if !script.builtin {
            run.note(Level::Info, &error);
        }
    }
    run.notes
        .into_iter()
        .map(|(level, text)| Note {
            script: script.name.clone(),
            builtin: script.builtin,
            level,
            text,
        })
        .collect()
}
