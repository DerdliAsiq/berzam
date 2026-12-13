//! Port checks written in Rhai, run in a closed engine.

use crate::scan::clean;
use rhai::packages::{
    ArithmeticPackage, BasicArrayPackage, BasicBlobPackage, BasicIteratorPackage, BasicMapPackage,
    BasicStringPackage, LogicPackage, MoreStringPackage, Package,
};
use rhai::{Array, Blob, CallFnOptions, Engine, Scope, AST};
use std::cell::RefCell;
use std::fs::File;
use std::io::{Read, Write};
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Note {
    pub script: String,
    /// Our own scripts give translation keys; a user's script gives plain text.
    pub builtin: bool,
    pub level: Level,
    pub text: String,
}

#[derive(Debug)]
pub struct Script {
    name: String,
    builtin: bool,
    ports: Vec<u16>,
    ast: AST,
}

/// Most bytes one script may receive.
const RECEIVE_LIMIT: usize = 65_536;
const NOTE_LIMIT: usize = 8;
/// Time to draw a conclusion after the last read has given up at the deadline.
const GRACE: Duration = Duration::from_millis(100);

/// What the running script may reach: the one address being scanned, until `deadline`.
struct Run {
    addr: SocketAddr,
    deadline: Instant,
    stream: Option<TcpStream>,
    buffer: Vec<u8>,
    received: usize,
    notes: Vec<(Level, String)>,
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

    /// The connection, opened on first use, set to give up at the deadline.
    fn stream(&mut self) -> Option<&mut TcpStream> {
        let left = self.deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        if self.stream.is_none() {
            self.stream = TcpStream::connect_timeout(&self.addr, left).ok();
        }
        let stream = self.stream.as_mut()?;
        stream.set_read_timeout(Some(left)).ok()?;
        stream.set_write_timeout(Some(left)).ok()?;
        Some(stream)
    }

    fn send(&mut self, mut bytes: &[u8]) {
        // Not write_all: a slow reader must not get a fresh wait for every piece.
        while !bytes.is_empty() {
            match self.stream().map(|stream| stream.write(bytes)) {
                Some(Ok(n)) if n > 0 => bytes = &bytes[n..],
                _ => return,
            }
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
}

/// The checks that ship with Berzam.
pub fn builtins() -> Vec<Script> {
    [
        ("redis", include_str!("../scripts/redis.rhai")),
        (
            "ftp-anonymous",
            include_str!("../scripts/ftp-anonymous.rhai"),
        ),
        ("smb-signing", include_str!("../scripts/smb-signing.rhai")),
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
        .map(|s| spawn_blocking(move || execute(s, addr, wait)))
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
        let idle = Run::new(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Duration::from_secs(1),
        );
        let (ports, _) = call::<Array>(&ast, "ports", idle);
        let ports = ports?
            .into_iter()
            .map(|p| p.as_int().ok().and_then(|p| u16::try_from(p).ok()))
            .collect::<Option<Vec<u16>>>()
            .ok_or("ports() must list port numbers")?;
        Ok(Script {
            name: name.to_string(),
            builtin,
            ports,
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
