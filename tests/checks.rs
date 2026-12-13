//! The built-in checks, each against a small server that speaks its protocol, on
//! 127.0.0.1 only. The servers check the request: it must be what the protocol's
//! specification says.

use berzam::script::{self, Level, Note};
use berzam::{lang, output, scan};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const WAIT: Duration = Duration::from_millis(1500);

fn server(talk: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let talk = Arc::new(talk);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let talk = talk.clone();
            std::thread::spawn(move || talk(stream));
        }
    });
    addr
}

fn check(name: &str, addr: SocketAddr) -> Vec<Note> {
    let checks = script::builtins();
    let script = checks
        .iter()
        .find(|s| s.name() == name)
        .unwrap_or_else(|| panic!("no check named {name}"));
    script::execute(script, addr, WAIT)
}

/// The keys a check reported, without what it recognised.
fn said(name: &str, addr: SocketAddr) -> Vec<(Level, String)> {
    let notes = check(name, addr);
    notes
        .into_iter()
        .filter(|n| n.level != Level::Service)
        .map(|n| (n.level, n.text))
        .collect()
}

fn warns(key: &str) -> Vec<(Level, String)> {
    vec![(Level::Warn, key.to_string())]
}

fn informs(key: &str) -> Vec<(Level, String)> {
    vec![(Level::Info, key.to_string())]
}

fn read_some(c: &mut TcpStream) -> Vec<u8> {
    let mut buf = [0u8; 4096];
    let n = c.read(&mut buf).unwrap_or(0);
    buf[..n].to_vec()
}

/// Reads one request and answers it, if it starts as expected.
fn answering(start: &'static [u8], reply: Vec<u8>) -> SocketAddr {
    server(move |mut c| {
        if read_some(&mut c).starts_with(start) {
            let _ = c.write_all(&reply);
        }
    })
}

#[test]
fn telnet_is_warned_about() {
    let telnet = server(|mut c| {
        // IAC DO TERMINAL-TYPE, as a Telnet server starts.
        let _ = c.write_all(&[0xff, 0xfd, 0x18]);
        let _ = read_some(&mut c);
    });
    assert_eq!(said("telnet", telnet), warns("telnet_open"));
    let other = server(|mut c| {
        let _ = c.write_all(b"220 ready\r\n");
    });
    assert_eq!(said("telnet", other), []);
}

#[test]
fn smb1_is_warned_about_when_the_server_takes_it() {
    let reply = |dialect: u8| {
        let mut reply = vec![0, 0, 0, 37, 0xff, b'S', b'M', b'B', 0x72];
        reply.extend([0u8; 27]);
        reply.extend([1, dialect, dialect, 0, 0]);
        reply
    };
    let old = answering(b"\0\0\0\x2f\xffSMB\x72", reply(0));
    assert_eq!(said("smb1", old), warns("smb1_on"));
    let refused = answering(b"\0\0\0\x2f\xffSMB\x72", reply(0xff));
    assert_eq!(said("smb1", refused), []);
    let closes = server(drop);
    assert_eq!(said("smb1", closes), []);
}

#[test]
fn vnc_without_a_password_is_warned_about() {
    let vnc = |types: &'static [u8]| {
        server(move |mut c| {
            let _ = c.write_all(b"RFB 003.008\n");
            if read_some(&mut c) == b"RFB 003.008\n" {
                let _ = c.write_all(&[types.len() as u8]);
                let _ = c.write_all(types);
            }
        })
    };
    assert_eq!(said("vnc", vnc(&[2, 1])), warns("vnc_no_auth"));
    assert_eq!(said("vnc", vnc(&[2])), informs("vnc_auth"));
    // Version 3.3 names the one method itself.
    let old = server(|mut c| {
        let _ = c.write_all(b"RFB 003.003\n");
        if read_some(&mut c) == b"RFB 003.003\n" {
            let _ = c.write_all(&[0, 0, 0, 1]);
        }
    });
    assert_eq!(said("vnc", old), warns("vnc_no_auth"));
}

#[test]
fn remote_desktop_without_network_level_authentication_is_warned_about() {
    let rdp = |kind: u8, value: u8| {
        let mut reply = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0];
        reply.extend([kind, 0, 8, 0, value, 0, 0, 0]);
        answering(b"\x03\0\0\x13\x0e\xe0", reply)
    };
    // It takes TLS alone: no network level authentication is asked for.
    assert_eq!(said("rdp", rdp(2, 1)), warns("rdp_nla_off"));
    // Failure 5: the server requires it. Failure 2: it does not even speak TLS.
    assert_eq!(said("rdp", rdp(3, 5)), informs("rdp_nla_required"));
    assert_eq!(said("rdp", rdp(3, 2)), warns("rdp_nla_off"));
    let old = answering(b"\x03\0\0\x13", vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0]);
    assert_eq!(said("rdp", old), warns("rdp_nla_off"));
}

#[test]
fn an_open_mongodb_is_warned_about() {
    let mongo = |body: &'static str| {
        server(move |mut c| {
            let request = read_some(&mut c);
            // OP_MSG (2013), and a message as long as it says.
            if request.len() == 71 && request[0] == 71 && request[12..14] == [0xdd, 0x07] {
                let _ = c.write_all(body.as_bytes());
            }
        })
    };
    assert_eq!(
        said("mongodb", mongo("....databases\0....")),
        warns("mongodb_no_auth")
    );
    let locked = mongo("errmsg\0command listDatabases requires authentication\0Unauthorized");
    assert_eq!(said("mongodb", locked), informs("mongodb_auth"));
}

#[test]
fn postgresql_is_recognised_and_missing_encryption_said() {
    let postgres = |answer: u8| answering(b"\0\0\0\x08\x04\xd2\x16\x2f", vec![answer]);
    let notes = check("postgresql", postgres(b'N'));
    assert!(
        notes
            .iter()
            .any(|n| n.level == Level::Service && n.text == "5432"),
        "{notes:?}"
    );
    assert_eq!(
        said("postgresql", postgres(b'N')),
        informs("postgres_no_tls")
    );
    assert_eq!(said("postgresql", postgres(b'S')), []);
    assert_eq!(
        check("postgresql", answering(b"", b"HTTP/1.1 400".to_vec())),
        []
    );
}

fn http(path: &'static str, reply: &'static str) -> SocketAddr {
    server(move |mut c| {
        let request = read_some(&mut c);
        if request.starts_with(format!("GET {path} HTTP/1.0\r\n").as_bytes()) {
            let _ = c.write_all(reply.as_bytes());
        }
    })
}

#[test]
fn open_elasticsearch_docker_and_memcached_are_warned_about() {
    let open = http(
        "/",
        "HTTP/1.0 200 OK\r\n\r\n{\"cluster_name\":\"a\",\"tagline\":\"You Know, for Search\"}",
    );
    assert_eq!(said("elasticsearch", open), warns("es_no_auth"));
    let locked = http(
        "/",
        "HTTP/1.0 401 Unauthorized\r\n\r\n{\"error\":\"security_exception\"}",
    );
    assert_eq!(said("elasticsearch", locked), informs("es_auth"));
    let docker = http(
        "/version",
        "HTTP/1.0 200 OK\r\n\r\n{\"ApiVersion\":\"1.45\"}",
    );
    assert_eq!(said("docker", docker), warns("docker_open"));
    let other = http("/version", "HTTP/1.0 404 Not Found\r\n\r\n");
    assert_eq!(said("docker", other), []);
    let cache = answering(b"version\r\n", b"VERSION 1.6.21\r\n".to_vec());
    assert_eq!(said("memcached", cache), warns("memcached_open"));
}

#[test]
fn mqtt_that_lets_anyone_connect_is_warned_about() {
    let broker = |code: u8| answering(b"\x10\x12\0\x04MQTT\x04\x02", vec![0x20, 2, 0, code]);
    assert_eq!(said("mqtt", broker(0)), warns("mqtt_anonymous"));
    assert_eq!(said("mqtt", broker(5)), informs("mqtt_auth"));
}

/// A server's list of algorithms, as RFC 4253 lays it out.
fn kex_init(lists: [&str; 10]) -> Vec<u8> {
    let mut payload = vec![20u8];
    payload.extend([0u8; 16]);
    for list in lists {
        payload.extend((list.len() as u32).to_be_bytes());
        payload.extend(list.as_bytes());
    }
    payload.extend([0u8; 5]);
    let mut packet = ((payload.len() + 1 + 4) as u32).to_be_bytes().to_vec();
    packet.push(4);
    packet.extend(payload);
    packet.extend([0u8; 4]);
    packet
}

#[test]
fn old_ssh_algorithms_are_warned_about() {
    let ssh = |kex: &'static str, cipher: &'static str| {
        server(move |mut c| {
            let _ = c.write_all(b"SSH-2.0-Test\r\n");
            if read_some(&mut c).starts_with(b"SSH-2.0-") {
                let lists = [
                    kex,
                    "rsa-sha2-512",
                    cipher,
                    cipher,
                    "hmac-sha2-256",
                    "hmac-sha2-256",
                    "none",
                    "none",
                    "",
                    "",
                ];
                let _ = c.write_all(&kex_init(lists));
                let _ = read_some(&mut c);
            }
        })
    };
    let modern = ssh(
        "curve25519-sha256,diffie-hellman-group14-sha256",
        "aes256-gcm@openssh.com",
    );
    assert_eq!(said("ssh-algorithms", modern), []);
    let old = ssh("diffie-hellman-group1-sha1", "aes256-ctr");
    assert_eq!(said("ssh-algorithms", old), warns("ssh_weak"));
    let old = ssh("curve25519-sha256", "aes128-ctr,3des-cbc");
    assert_eq!(said("ssh-algorithms", old), warns("ssh_weak"));
}

#[test]
fn a_password_form_without_encryption_is_warned_about() {
    let form = http(
        "/",
        "HTTP/1.0 200 OK\r\n\r\n<form><input TYPE=\"password\" name=p></form>",
    );
    assert_eq!(said("http-login", form), warns("plain_login"));
    let basic = http(
        "/",
        "HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=x\r\n\r\n",
    );
    assert_eq!(said("http-login", basic), warns("plain_login"));
    let page = http("/", "HTTP/1.0 200 OK\r\n\r\n<p>Forgot your password?</p>");
    assert_eq!(said("http-login", page), []);
}

/// A TLS server that answers one HTTP request.
fn https(reply: &'static str) -> SocketAddr {
    let key = rcgen::generate_simple_self_signed(["localhost".into()]).unwrap();
    #[allow(deprecated)] // see src/tls.rs
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into()),
        )
        .unwrap();
    let config = Arc::new(config);
    server(move |tcp| {
        let connection = rustls::ServerConnection::new(config.clone()).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, tcp);
        let mut request = [0u8; 256];
        if tls.read(&mut request).is_ok_and(|n| n > 0) {
            let _ = tls.write_all(reply.as_bytes());
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    })
}

#[test]
fn https_without_strict_transport_security_is_said() {
    let bare = https("HTTP/1.0 200 OK\r\nServer: x\r\n\r\n");
    assert_eq!(said("http-headers", bare), informs("no_hsts"));
    let strict = https("HTTP/1.0 200 OK\r\nStrict-Transport-Security: max-age=1\r\n\r\n");
    assert_eq!(said("http-headers", strict), []);
}

#[test]
fn every_check_is_described_and_translated() {
    let checks = script::builtins();
    assert!(checks.len() >= 15, "{}", checks.len());
    for check in &checks {
        assert!(!check.ports().is_empty(), "{}", check.name());
        assert!(!check.categories().is_empty(), "{}", check.name());
        for code in lang::CODES {
            let text = lang::Lang(code).text(&format!("check_{}", check.name()));
            assert_ne!(text, "?", "{code} {}", check.name());
        }
    }
    let scripts = std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/scripts")).unwrap();
    for entry in scripts {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rhai") {
            continue;
        }
        let name = path.file_stem().unwrap().to_str().unwrap();
        assert!(
            checks.iter().any(|c| c.name() == name),
            "not shipped: {name}"
        );
        let source = std::fs::read_to_string(&path).unwrap();
        assert!(source.contains("GPL-3.0-or-later"), "{name}");
        // Every key the script can report has a text, and every warning an action.
        for (call, action) in [("warn(\"", true), ("info(\"", false)] {
            for key in source
                .split(call)
                .skip(1)
                .filter_map(|r| r.split('"').next())
            {
                for code in lang::CODES {
                    assert_ne!(lang::Lang(code).text(key), "?", "{code} {key}");
                    let todo = lang::Lang(code).text(&format!("{key}_do"));
                    assert!(!action || todo != "?", "{code} {key}_do");
                }
            }
        }
    }
}

/// What a check recognised counts as an answer from the service.
#[test]
fn a_probe_names_a_silent_service() {
    let mut finding = scan::Finding::new("127.0.0.1:5432".parse().unwrap(), scan::State::Open);
    finding.notes.push(Note {
        script: "postgresql".into(),
        builtin: true,
        level: Level::Service,
        text: "5432".into(),
    });
    let result = scan::Scan {
        found: vec![finding],
        ..scan::Scan::default()
    };
    let en = lang::Lang("en");
    let json: serde_json::Value = serde_json::from_str(&output::json(&result, en)).unwrap();
    assert_eq!(json["ports"][0]["identified"], "reply");
    assert_eq!(json["ports"][0]["scripts"], serde_json::json!([]));
    assert!(!output::table(&result, en, false, None).contains("5432\n"));
}

#[test]
fn product_and_version_are_read_from_a_banner() {
    let of = |banner| output::product(banner);
    let is = |name: &str, version: &str| Some((name.to_string(), version.to_string()));
    assert_eq!(of("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"), is("OpenSSH", "9.6p1"));
    assert_eq!(of("nginx/1.24.0"), is("nginx", "1.24.0"));
    assert_eq!(of("Apache/2.4.62 (Debian)"), is("Apache", "2.4.62"));
    assert_eq!(of("220 (vsFTPd 3.0.5)"), is("vsFTPd", "3.0.5"));
    assert_eq!(of("MySQL 8.0.36"), is("MySQL", "8.0.36"));
    assert_eq!(of("5.5.5-10.11.6-MariaDB"), is("MariaDB", "10.11.6"));
    assert_eq!(of("220 mail.example ESMTP Postfix"), None);
    assert_eq!(of("RFB 003.008"), None);
    assert_eq!(of("HELLO"), None);
}

#[test]
fn checks_are_chosen_by_name_category_or_pattern() {
    let chosen = |only: &[&str], skip: &[&str]| {
        let own = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        script::choose(script::builtins(), &own(only), &own(skip)).map(|checks| {
            checks
                .iter()
                .map(|c| c.name().to_string())
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(chosen(&["smb*"], &[]).unwrap(), ["smb-signing", "smb1"]);
    assert_eq!(chosen(&["smb*"], &["smb1"]).unwrap(), ["smb-signing"]);
    let quiet = chosen(&[], &["login"]).unwrap();
    assert!(
        !quiet.iter().any(|n| n == "ftp-anonymous" || n == "mqtt"),
        "{quiet:?}"
    );
    assert!(quiet.iter().any(|n| n == "redis"));
    assert_eq!(chosen(&["nonsense"], &[]), None);
    assert_eq!(chosen(&[], &["x*"]), None);
}

/// A check reads bytes from the scanned host: cut short or wrong, they must not stop
/// it with an error. Compiled as a user's script, an error would be reported.
#[test]
fn checks_survive_replies_that_are_cut_short_or_wrong() {
    let replies: [&[u8]; 11] = [
        b"",
        b"\0",
        &[0xff; 200],
        b"\x03\0\0\x13\x0e\xd0",
        b"\0\0\0\x25\xffSMB\x72",
        b"RFB 003.008\n",
        b"RFB 003.008\n\xff",
        b"SSH-2.0-x\r\n\0\0\x1f\x3f\x04\x14",
        b"HTTP/1.0 200",
        b"\x20\x02",
        b"+",
    ];
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts");
    for check in script::builtins() {
        let source = std::fs::read_to_string(format!("{folder}/{}.rhai", check.name())).unwrap();
        let loud = script::Script::compile(check.name(), &source, false).unwrap();
        for reply in replies {
            let addr = server(move |mut c| {
                let _ = c.write_all(reply);
                let _ = c.shutdown(std::net::Shutdown::Write);
                let _ = c.read(&mut [0u8; 256]);
            });
            for note in script::execute(&loud, addr, Duration::from_millis(300)) {
                let key = lang::Lang("en").text(&note.text);
                assert!(
                    note.level == Level::Service || key != "?",
                    "{} on {reply:?}: {}",
                    check.name(),
                    note.text
                );
            }
        }
    }
}

/// A server that sends its TLS handshake a byte at a time does not hold a check
/// beyond its time.
#[test]
fn a_trickled_tls_handshake_ends_at_the_deadline() {
    let slow = server(|mut c| {
        // The header of a handshake record that claims 16 KiB.
        let _ = c.write_all(&[22, 3, 3, 0x3f, 0xff]);
        for _ in 0..100 {
            std::thread::sleep(Duration::from_millis(100));
            if c.write_all(&[0]).is_err() {
                return;
            }
        }
    });
    let start = std::time::Instant::now();
    assert_eq!(said("http-headers", slow), []);
    assert!(
        start.elapsed() < WAIT + Duration::from_millis(500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_folder_of_scripts_and_a_time_limit_for_them() {
    let dir = std::env::temp_dir().join(format!("berzam-scripts-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            std::thread::spawn(move || {
                // Says its name late: after one second.
                std::thread::sleep(Duration::from_secs(1));
                let _ = c.write_all(b"late\r\n");
                std::thread::sleep(Duration::from_secs(2));
            });
        }
    });
    let source = format!("fn ports() {{ [{port}] }}\nfn check() {{ info(recv_line()) }}");
    std::fs::write(dir.join("b-late.rhai"), &source).unwrap();
    std::fs::write(dir.join("a-late.rhai"), &source).unwrap();
    std::fs::write(dir.join("notes.txt"), "not a script").unwrap();
    let run = |extra: &[&str]| {
        let port = port.to_string();
        let mut args = vec!["127.0.0.1", "-p", &port, "--timeout", "500", "--lang", "en"];
        args.extend(["--script-dir", dir.to_str().unwrap()]);
        args.extend(extra);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
            .args(args)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(!run(&[]).contains("late"));
    let patient = run(&["--script-timeout", "2500"]);
    let (a, b) = (patient.find("a-late: late"), patient.find("b-late: late"));
    assert!(a.is_some() && a < b, "{patient}");
    std::fs::write(dir.join("broken.rhai"), "fn check(").unwrap();
    let port = port.to_string();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args([
            "127.0.0.1",
            "-p",
            &port,
            "--script-dir",
            dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("broken.rhai"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_server_that_takes_old_tls_is_warned_about() {
    let answering = |reply: &'static [u8]| {
        server(move |mut c| {
            let mut hello = [0u8; 256];
            let n = c.read(&mut hello).unwrap_or(0);
            // A ClientHello that offers TLS 1.1 at most, as long as it says.
            if n == 87 && hello[0] == 22 && hello[5] == 1 && hello[9..11] == [3, 2] {
                let _ = c.write_all(reply);
            }
        })
    };
    let old = answering(&[22, 3, 2, 0, 4, 2, 0, 0, 38, 3, 2]);
    assert_eq!(said("old-tls", old), [(Level::Warn, "old_tls".to_string())]);
    let new = answering(&[22, 3, 3, 0, 4, 2, 0, 0, 38, 3, 3]);
    assert_eq!(said("old-tls", new), []);
    // An alert: protocol version not supported.
    let refused = answering(&[21, 3, 2, 0, 2, 2, 70]);
    assert_eq!(said("old-tls", refused), []);
}
