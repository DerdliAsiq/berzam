//! The script engine's closed environment, against listeners on 127.0.0.1 only.

use berzam::script::{self, Level, Note, Script};
use berzam::{lang, output, scan};
use socket2::{Domain, Socket, Type};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_millis(500);

/// Runs a script on its own thread, so one that never stops fails the test.
fn run_on(addr: SocketAddr, body: &str) -> Vec<Note> {
    let source = format!("fn ports() {{ [9] }}\nfn check() {{ {body} }}");
    let script = Script::compile("t", &source, false).expect("script compiles");
    let (done, result) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(script::execute(&script, addr, WAIT)));
    result
        .recv_timeout(WAIT * 4)
        .expect("the script did not stop")
}

fn run(body: &str) -> Vec<Note> {
    run_on("127.0.0.1:9".parse().unwrap(), body)
}

fn only(notes: &[Note]) -> &str {
    assert_eq!(notes.len(), 1, "{notes:?}");
    &notes[0].text
}

fn server(talk: fn(TcpStream)) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || talk(stream));
        }
    });
    addr
}

fn refused(body: &str) -> bool {
    let source = format!("fn ports() {{ [9] }}\nfn check() {{ {body} }}");
    Script::compile("t", &source, false).is_err()
}

#[test]
fn a_script_says_which_ports_it_is_for() {
    let script = Script::compile("t", "fn ports() { [6379, 9] } fn check() {}", false).unwrap();
    assert!(script.claims(6379) && script.claims(9) && !script.claims(80));
    assert!(Script::compile("t", "fn check() {}", false).is_err());
    assert!(Script::compile("t", "fn ports() { [70000] } fn check() {}", false).is_err());
}

#[test]
fn a_script_talks_to_the_scanned_port() {
    let addr = server(|mut c| {
        let mut buf = [0u8; 64];
        if c.read(&mut buf).is_ok() {
            let _ = c.write_all(b"+PONG\r\n");
        }
    });
    assert_eq!(
        only(&run_on(addr, r#"send("PING\r\n"); info(recv_line())"#)),
        "+PONG"
    );
}

#[test]
fn bytes_go_both_ways() {
    let addr = server(|mut c| {
        let mut buf = [0u8; 2];
        if c.read_exact(&mut buf).is_ok() {
            let _ = c.write_all(&[buf[1], buf[0]]);
        }
    });
    let body = r#"send(hex("fe 53")); let r = recv_bytes(); info(`${r[0]} ${r.len()}`)"#;
    assert_eq!(only(&run_on(addr, body)), "83 2");
}

#[test]
fn what_a_script_says_is_cleaned() {
    assert_eq!(only(&run(r#"warn("a\x1b[31mb")"#)), "a[31mb");
    assert!(run(r#"print("x"); debug("x")"#).is_empty());
}

#[test]
fn a_script_cannot_sleep() {
    let notes = run(r#"sleep(30); info("slept")"#);
    assert!(only(&notes).contains("sleep"), "{notes:?}");
}

#[test]
fn an_endless_loop_is_stopped() {
    let started = Instant::now();
    assert_ne!(only(&run("loop {}")), "");
    assert!(started.elapsed() < WAIT * 2);
}

#[test]
fn eval_and_import_are_refused() {
    assert!(refused(r#"eval("1")"#));
    assert!(refused(r#"import "x" as y;"#));
}

#[test]
fn values_have_a_size_limit() {
    let notes = run(r#"let s = "x"; for i in 0..20 { s += s; } info(`${s.len()}`)"#);
    assert_ne!(only(&notes), "1048576");
    let notes = run(r#"let b = blob(10_000_000); info(`${b.len()}`)"#);
    assert_ne!(only(&notes), "10000000");
}

#[test]
fn a_silent_server_does_not_hold_a_script() {
    let addr = server(|c| {
        std::thread::sleep(Duration::from_secs(30));
        drop(c);
    });
    let started = Instant::now();
    assert_eq!(
        only(&run_on(addr, r#"let r = recv(); info(`got ${r.len()}`)"#)),
        "got 0"
    );
    assert!(started.elapsed() < WAIT * 2, "{:?}", started.elapsed());
}

#[test]
fn a_trickling_server_does_not_hold_a_script() {
    let addr = server(|mut c| {
        while c.write_all(b"a").is_ok() {
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let started = Instant::now();
    let body = r#"loop { if recv() == "" { break; } } info("done")"#;
    assert!(!run_on(addr, body).is_empty());
    assert!(started.elapsed() < WAIT * 2, "{:?}", started.elapsed());
}

fn builtin(name: &str, addr: SocketAddr) -> Vec<(Level, String)> {
    let scripts = script::builtins();
    let script = scripts.iter().find(|s| s.name() == name).expect("built in");
    let mut notes = script::execute(script, addr, WAIT);
    // What it recognised is not something it says.
    notes.retain(|n| n.level != Level::Service);
    for note in &notes {
        assert!(note.builtin && note.script == name, "{note:?}");
        for code in lang::CODES {
            assert_ne!(
                lang::Lang(code).text(&note.text),
                "?",
                "{code}: {}",
                note.text
            );
        }
    }
    notes.into_iter().map(|n| (n.level, n.text)).collect()
}

#[test]
fn redis_is_asked_only_whether_it_wants_a_password() {
    let answer = |reply: &'static str| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (heard, asked) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut c = listener.accept().unwrap().0;
            let mut all = Vec::new();
            let mut buf = [0u8; 64];
            let n = c.read(&mut buf).unwrap();
            all.extend_from_slice(&buf[..n]);
            c.write_all(reply.as_bytes()).unwrap();
            // Anything else the script sends before it hangs up is recorded too.
            let _ = c.read_to_end(&mut all);
            heard.send(all).unwrap();
        });
        let notes = builtin("redis", addr);
        assert_eq!(asked.recv().unwrap(), b"PING\r\n");
        notes
    };
    assert_eq!(answer("+PONG\r\n"), [(Level::Warn, "redis_no_auth".into())]);
    let auth = "-NOAUTH Authentication required.\r\n";
    assert_eq!(answer(auth), [(Level::Info, "redis_auth".into())]);
    let denied = "-DENIED Redis is running in protected mode\r\n";
    assert_eq!(answer(denied), [(Level::Info, "redis_protected".into())]);
    assert!(answer("HTTP/1.1 400 Bad Request\r\n").is_empty());
}

fn open_port(port: u16, notes: Vec<Note>) -> scan::Scan {
    scan::Scan {
        found: vec![scan::Finding {
            ip: "127.0.0.1".parse().unwrap(),
            port,
            state: scan::State::Open,
            banner: Some("srv".into()),
            udp: false,
            http: false,
            cert: None,
            notes,
        }],
        ..Default::default()
    }
}

fn note(builtin: bool, level: Level, text: &str) -> Note {
    Note {
        script: "mine".into(),
        builtin,
        level,
        text: text.into(),
    }
}

#[test]
fn findings_are_shown_under_and_beside_the_port() {
    let en = lang::Lang("en");
    let result = open_port(
        6379,
        vec![
            note(true, Level::Warn, "redis_no_auth"),
            note(true, Level::Quote, "My panel"),
            note(false, Level::Warn, "redis_no_auth"),
            note(false, Level::Info, "version 7"),
        ],
    );
    let table = output::table(&result, en, false, None);
    let row = table.lines().find(|l| l.starts_with("6379/tcp")).unwrap();
    assert!(
        row.contains("«My panel»") && row.contains("mine: version 7"),
        "{table}"
    );
    let warning = format!("! {}", en.text("redis_no_auth"));
    assert!(table.contains(&warning), "{table}");
    // A user's text is never taken for one of our keys.
    assert!(table.contains("! mine: redis_no_auth"), "{table}");

    let json: serde_json::Value = serde_json::from_str(&output::json(&result, en)).unwrap();
    let scripts = &json["ports"][0]["scripts"];
    assert_eq!(scripts[0]["name"], "mine");
    assert_eq!(scripts[0]["level"], "warn");
    assert_eq!(scripts[0]["text"], en.text("redis_no_auth"));
    assert_eq!(scripts[1]["level"], "quote");
    assert_eq!(scripts[1]["text"], "My panel");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_runs_the_scripts_for_its_open_ports() {
    let addr = server(|mut c| {
        let _ = c.write_all(b"hello\n");
    });
    let source = format!(
        "fn ports() {{ [{}] }} fn check() {{ info(recv_line()) }}",
        addr.port()
    );
    let scripts = vec![Script::compile("mine", &source, false).unwrap()];
    let opts = scan::Options {
        timeout: WAIT,
        concurrency: 10,
        keep_all: false,
        banners: true,
        sni: None,
        scripts: scripts.leak(),
        titles: false,
    };
    let result = scan::scan(&[addr.ip()], &[addr.port()], &opts).await;
    assert_eq!(result.found[0].banner.as_deref(), Some("hello"));
    assert_eq!(result.found[0].notes[0].text, "hello");
}

/// An FTP server with fixed replies, one per command. Reports what it heard.
fn ftp(replies: &'static [&'static str]) -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (heard, commands) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut c = listener.accept().unwrap().0;
        let mut lines = std::io::BufReader::new(c.try_clone().unwrap());
        let mut all = String::new();
        for reply in replies {
            c.write_all(reply.as_bytes()).unwrap();
            if std::io::BufRead::read_line(&mut lines, &mut all).unwrap_or(0) == 0 {
                break;
            }
        }
        let _ = heard.send(all);
    });
    (addr, commands)
}

#[test]
fn ftp_is_reported_only_if_it_lets_anyone_in() {
    let open = [(Level::Warn, "ftp_anonymous".to_string())];
    let (addr, heard) = ftp(&[
        "220-Welcome\r\n 220 is not the end\r\n220 ready\r\n",
        "331 Password please\r\n",
        "230 Logged in\r\n",
        "221 Bye\r\n",
    ]);
    assert_eq!(builtin("ftp-anonymous", addr), open);
    assert_eq!(
        heard.recv().unwrap(),
        "USER anonymous\r\nPASS anonymous@\r\nQUIT\r\n"
    );
    let (addr, _heard) = ftp(&["220 ready\r\n", "230 No password needed\r\n", "221 Bye\r\n"]);
    assert_eq!(builtin("ftp-anonymous", addr), open);
    let (addr, _heard) = ftp(&[
        "220 ready\r\n",
        "331 Password\r\n",
        "530 No\r\n",
        "221 Bye\r\n",
    ]);
    assert!(builtin("ftp-anonymous", addr).is_empty());
    let (addr, _heard) = ftp(&["220 ready\r\n", "530 Anonymous is off\r\n", "221 Bye\r\n"]);
    assert!(builtin("ftp-anonymous", addr).is_empty());
    // Something else on the port is left alone.
    let (addr, heard) = ftp(&["SSH-2.0-x\r\n"]);
    assert!(builtin("ftp-anonymous", addr).is_empty());
    assert_eq!(heard.recv().unwrap(), "");
}

/// An SMB2 server answering NEGOTIATE with `mode`, in two pieces.
fn smb(mode: u8, status: u8) -> (SocketAddr, std::sync::mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (heard, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut c = listener.accept().unwrap().0;
        let mut request = vec![0u8; 112];
        c.read_exact(&mut request).unwrap();
        heard.send(request).unwrap();
        // MS-SMB2: transport header, 64 byte packet header, NEGOTIATE response.
        let mut reply = vec![0, 0, 0, 128];
        reply.extend_from_slice(&[0xfe, b'S', b'M', b'B', 64, 0, 0, 0, status, 0, 0, 0]);
        reply.resize(4 + 64, 0);
        reply.extend_from_slice(&[65, 0, mode, 0, 0x02, 0x03]);
        reply.resize(4 + 128, 0);
        c.write_all(&reply[..40]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        c.write_all(&reply[40..]).unwrap();
        let _ = c.read(&mut [0u8; 8]);
    });
    (addr, requests)
}

#[test]
fn smb_signing_is_read_from_the_negotiate_reply() {
    let (addr, requests) = smb(0x01, 0);
    assert_eq!(
        builtin("smb-signing", addr),
        [(Level::Warn, "smb_signing_off".into())]
    );
    let request = requests.recv().unwrap();
    assert_eq!(request[..4], [0, 0, 0, 108]);
    assert_eq!(request[4..10], [0xfe, b'S', b'M', b'B', 64, 0]);
    assert_eq!(request[16..18], [0, 0], "NEGOTIATE");
    assert_eq!(request[68..74], [36, 0, 4, 0, 1, 0]);
    assert_eq!(
        request[104..112],
        [0x02, 0x02, 0x10, 0x02, 0x00, 0x03, 0x02, 0x03]
    );
    let (addr, _requests) = smb(0x03, 0);
    assert_eq!(
        builtin("smb-signing", addr),
        [(Level::Info, "smb_signing_on".into())]
    );
    // A refusal says nothing about signing.
    let (addr, _requests) = smb(0x00, 0xc0);
    assert!(builtin("smb-signing", addr).is_empty());
}

fn berzam(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(args)
        .args(["--lang", "en"])
        .output()
        .unwrap()
}

/// Writes a script for one test and returns its path.
fn script_file(name: &str, source: &str) -> String {
    let path = format!("{}/{name}.rhai", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(&path, source).unwrap();
    path
}

#[test]
fn your_own_script_runs_from_the_command_line() {
    let addr = server(|mut c| {
        let _ = c.write_all(b"hello\n");
    });
    let port = addr.port().to_string();
    let source = format!(
        r#"fn ports() {{ [{port}] }}
        fn check() {{ print("PRINTED"); debug("DEBUGGED"); warn("seen " + recv_line()) }}"#
    );
    let path = script_file("greeter", &source);
    let out = berzam(&["127.0.0.1", "-p", &port, "--script", &path]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("! greeter: seen hello"), "{text}");
    assert!(
        !text.contains("PRINTED") && !text.contains("DEBUGGED"),
        "{text}"
    );
    // A script you name runs even with the built-in checks off.
    let out = berzam(&["127.0.0.1", "-p", &port, "--no-checks", "--script", &path]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("greeter: seen"));
}

#[test]
fn a_broken_script_stops_before_scanning() {
    let path = script_file("broken", "fn ports() { [80] } fn check() {");
    for bad in [path.as_str(), "no-such-file.rhai"] {
        let out = berzam(&["127.0.0.1", "-p", "9", "--script", bad]);
        let text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{text}");
        assert!(text.contains(lang::Lang("en").text("bad_script")), "{text}");
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn checks_can_be_turned_off() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:8008") else {
        println!("SKIPPED: port 8008 is taken");
        return;
    };
    let (ask, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let mut buf = [0u8; 256];
            let n = c.read(&mut buf).unwrap_or(0);
            let _ = ask.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = c.write_all(b"HTTP/1.0 200 OK\r\n\r\n<title>Panel</title>");
        }
    });
    let asked = || requests.recv_timeout(WAIT * 4).expect("a request");
    let out = berzam(&["127.0.0.1", "-p", "8008"]);
    assert!(String::from_utf8_lossy(&out.stdout).contains("«Panel»"));
    assert!(asked().starts_with("GET"));
    // The password-page check asked too.
    while requests.try_recv().is_ok() {}
    let out = berzam(&["127.0.0.1", "-p", "8008", "--no-checks"]);
    assert!(!String::from_utf8_lossy(&out.stdout).contains("Panel"));
    assert!(asked().starts_with("HEAD"));
}

#[test]
fn a_script_waiting_for_a_free_thread_still_reports() {
    // One thread, so the scripts run one after another, as when a large scan has
    // more of them than there are threads.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let addr = server(|c| {
        std::thread::sleep(WAIT * 4);
        drop(c);
    });
    let source = format!(
        "fn ports() {{ [{}] }} fn check() {{ recv(); info(\"done\") }}",
        addr.port()
    );
    let scripts: &'static [Script] =
        vec![Script::compile("t", &source, false).expect("script compiles")].leak();
    runtime.block_on(async {
        let runs: Vec<_> = (0..4)
            .map(|_| tokio::spawn(script::run(scripts, addr, WAIT)))
            .collect();
        for run in runs {
            assert_eq!(only(&run.await.unwrap()), "done");
        }
    });
}

#[test]
fn a_slow_reader_does_not_hold_a_script() {
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    // A tiny buffer read slowly: every write makes a little progress, so only the
    // script's deadline can end the sending.
    listener.set_recv_buffer_size(1024).unwrap();
    listener
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    listener.listen(1).unwrap();
    let listener = TcpListener::from(listener);
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut c, _) = listener.accept().unwrap();
        let mut buf = [0u8; 256];
        while matches!(c.read(&mut buf), Ok(n) if n > 0) {
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    let start = Instant::now();
    run_on(
        addr,
        r#"let s = "xxxxxxxx"; for i in 0..13 { s += s; } loop { send(s); }"#,
    );
    let took = start.elapsed();
    assert!(took < WAIT * 2, "{took:?}");
}
