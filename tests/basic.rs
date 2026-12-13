//! Network tests only ever touch listeners opened here on 127.0.0.1.
use berzam::{discovery, lang, output, parse, scan, syn, tls};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::time::Duration;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[test]
fn port_specs() {
    assert_eq!(parse::ports("80,22,20-23"), Some(vec![20, 21, 22, 23, 80]));
    assert_eq!(parse::ports("65535"), Some(vec![65535]));
    for bad in ["", "0", "65536", "10-1", "a", "1-", "22,,80", "0-5"] {
        assert_eq!(parse::ports(bad), None, "{bad:?}");
    }
}

#[test]
fn cidr_blocks() {
    let hosts = parse::cidr("192.168.1.77/30").unwrap();
    assert_eq!(
        hosts,
        [
            Ipv4Addr::new(192, 168, 1, 77),
            Ipv4Addr::new(192, 168, 1, 78)
        ]
    );
    assert_eq!(parse::cidr("10.0.0.0/24").unwrap().len(), 254);
    assert_eq!(parse::cidr("10.0.0.5/32").unwrap().len(), 1);
    assert_eq!(parse::cidr("10.0.0.4/31").unwrap().len(), 2);
    for bad in ["10.0.0.0/15", "10.0.0.0/33", "host/24", "10.0.0.0"] {
        assert_eq!(parse::cidr(bad), None, "{bad:?}");
    }
}

#[test]
fn banners_are_untrusted() {
    let dirty = b"\r\nSSH-2.0-x\x1b[2J\x07\x00\xc2\x9b\xe2\x80\xae end\r\nsecond";
    assert_eq!(scan::banner_from(dirty).unwrap(), "SSH-2.0-x[2J end");
    let http = b"HTTP/1.1 200 OK\r\nDate: x\r\nSeRvEr: nginx/1.24\r\n\r\n";
    assert_eq!(scan::banner_from(http).unwrap(), "nginx/1.24");
    assert_eq!(
        scan::banner_from(b"HTTP/1.0 404 Not Found\r\n\r\n").unwrap(),
        "HTTP/1.0 404 Not Found"
    );
    assert_eq!(scan::banner_from(&[b'a'; 500]).unwrap().len(), 80);
    assert_eq!(scan::banner_from(b"\r\n \x1b\r\n"), None);
    assert_eq!(scan::banner_from("a\u{61c}b".as_bytes()).unwrap(), "ab");
}

#[test]
fn every_language_is_complete() {
    let mut english = lang::keys("en");
    english.sort();
    assert!(english.len() > 100);
    for code in lang::CODES {
        let mut keys = lang::keys(code);
        keys.sort();
        assert_eq!(keys, english, "{code}");
    }
    let known = lang::known_ports();
    assert!(known.len() >= 90, "{}", known.len());
    for port in known {
        assert!(lang::service(port).is_some(), "no service name: {port}");
        for code in lang::CODES {
            let (short, detail) = lang::Lang(code).port(port).expect("explanation");
            assert!(!short.is_empty() && !detail.is_empty(), "{code} {port}");
        }
    }
}

#[test]
fn language_from_locale() {
    assert_eq!(lang::from_locale("tr_TR.UTF-8").0, "tr");
    assert_eq!(lang::from_locale("az_AZ").0, "az");
    assert_eq!(lang::from_locale("de_DE.UTF-8").0, "en");
    assert_eq!(lang::from_locale("C").0, "en");
}

fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test(flavor = "multi_thread")]
async fn scans_local_listeners() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in server.incoming().flatten() {
            let _ = c.write_all(b"SSH-2.0-Test\x1b[31m\r\n");
        }
    });
    let closed = closed_port();
    let opts = scan::Options {
        timeout: Duration::from_secs(1),
        concurrency: 1,
        keep_all: false,
        banners: true,
        sni: None,
        scripts: &[],
        titles: false,
    };
    let result = scan::scan(&[LOCAL], &[open, closed], &opts).await;
    assert_eq!(
        (result.found.len(), result.closed, result.filtered),
        (1, 1, 0)
    );
    assert_eq!(result.found[0].port, open);
    assert_eq!(result.found[0].state, scan::State::Open);
    assert_eq!(result.found[0].banner.as_deref(), Some("SSH-2.0-Test[31m"));

    let all = scan::scan(
        &[LOCAL],
        &[closed],
        &scan::Options {
            keep_all: true,
            banners: true,
            sni: None,
            scripts: &[],
            titles: false,
            ..opts
        },
    )
    .await;
    assert_eq!(all.found[0].state, scan::State::Closed);
}

#[test]
fn output_explains_in_the_chosen_language() {
    let found = vec![scan::Finding {
        ip: LOCAL,
        port: 22,
        state: scan::State::Open,
        banner: Some("SSH-2.0-OpenSSH".into()),
        udp: false,
        http: false,
        cert: None,
        notes: Vec::new(),
    }];
    let result = scan::Scan {
        found,
        closed: 3,
        filtered: 0,
        skipped_hosts: 0,
        ports: Vec::new(),
        ttl: Default::default(),
        udp_silent: 0,
        hosts: Vec::new(),
    };
    let tr = lang::Lang("tr");
    let table = output::table(&result, tr, false, None);
    for part in [
        "22/tcp",
        "ssh",
        "OpenSSH",
        tr.port(22).unwrap().0,
        tr.text("open"),
        "--explain 22 --lang tr",
    ] {
        assert!(table.contains(part), "missing {part:?} in\n{table}");
    }
    let json: serde_json::Value = serde_json::from_str(&output::json(&result, tr)).unwrap();
    assert_eq!(json["ports"][0]["port"], 22);
    assert_eq!(json["ports"][0]["state"], "open");
    assert_eq!(json["ports"][0]["explanation"], tr.port(22).unwrap().0);
    assert_eq!(json["closed"], 3);
}

#[test]
fn silent_hosts_are_explained() {
    let en = lang::Lang("en");
    let silent = scan::Scan {
        found: vec![],
        closed: 0,
        filtered: 5,
        skipped_hosts: 0,
        ports: Vec::new(),
        ttl: Default::default(),
        udp_silent: 0,
        hosts: Vec::new(),
    };
    assert!(output::table(&silent, en, false, None).contains(en.text("no_answer")));
}

#[test]
fn closed_pipe_is_not_a_crash() {
    use std::process::{Command, Stdio};
    let mut child = Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(["--explain", "22"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take()); // like `berzam ... | head -0`
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn banners_identify_services() {
    let id = |port, banner| lang::recognise(port, Some(banner), false).id;
    assert_eq!(id(2200, "SSH-2.0-OpenSSH_9.6"), Some(22));
    assert_eq!(id(8080, "SSH-2.0-dropbear"), Some(22));
    assert_eq!(id(2525, "220 mail.example ESMTP Postfix"), Some(25));
    assert_eq!(id(2100, "220 (vsFTPd 3.0.5)"), Some(21));
    assert_eq!(id(5901, "RFB 003.008"), Some(5900));
    assert_eq!(id(3307, "5.5.5-10.11.6-MariaDB"), Some(3306));
    assert_eq!(id(3307, "MySQL 8.0.36"), Some(3306));
    assert_eq!(id(12345, "nginx/1.24.0"), Some(80));
    // A web server on a port with its own note keeps that note.
    assert_eq!(id(8080, "nginx/1.24.0"), Some(8080));
    assert_eq!(id(443, "Apache"), Some(443));
    assert_eq!(id(4000, "hello"), Some(4000));
    assert_eq!(lang::recognise(4000, None, false).id, Some(4000));
}

#[test]
fn output_uses_the_banner_and_suggests_a_full_scan() {
    let found = vec![scan::Finding {
        ip: LOCAL,
        port: 2200,
        state: scan::State::Open,
        banner: Some("SSH-2.0-OpenSSH".into()),
        udp: false,
        http: false,
        cert: None,
        notes: Vec::new(),
    }];
    let result = scan::Scan {
        found,
        closed: 0,
        filtered: 0,
        skipped_hosts: 0,
        ports: Vec::new(),
        ttl: Default::default(),
        udp_silent: 0,
        hosts: Vec::new(),
    };
    let en = lang::Lang("en");
    let table = output::table(&result, en, false, Some("myhost"));
    for part in [
        "ssh",
        en.port(22).unwrap().0,
        "--explain 22",
        "berzam myhost -p 1-65535",
    ] {
        assert!(table.contains(part), "missing {part:?} in\n{table}");
    }
    assert!(!output::table(&result, en, false, None).contains("1-65535"));
    let json: serde_json::Value = serde_json::from_str(&output::json(&result, en)).unwrap();
    assert_eq!(json["ports"][0]["service"], "ssh");
    assert_eq!(json["ports"][0]["explanation"], en.port(22).unwrap().0);
}

/// Needs CAP_NET_RAW. Run all tests with it, without root:
/// unshare -rn sh -c 'ip link set lo up && cargo test --offline'
#[tokio::test(flavor = "multi_thread")]
async fn syn_scans_local_listeners() {
    if !syn::available() {
        eprintln!("SKIPPED: no CAP_NET_RAW");
        return;
    }
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut c in server.incoming().flatten() {
            let _ = c.write_all(b"SSH-2.0-Test\r\n");
        }
    });
    let closed = closed_port();
    let opts = scan::Options {
        timeout: Duration::from_secs(1),
        concurrency: 10,
        keep_all: true,
        banners: true,
        sni: None,
        scripts: &[],
        titles: false,
    };
    let result = scan::scan_syn(&[LOCAL], &[open, closed], &opts, &Default::default())
        .await
        .unwrap();
    assert_eq!((result.closed, result.filtered), (1, 0));
    let state = |port| result.found.iter().find(|f| f.port == port).unwrap();
    assert_eq!(state(open).state, scan::State::Open);
    assert_eq!(state(open).banner.as_deref(), Some("SSH-2.0-Test"));
    assert_eq!(state(closed).state, scan::State::Closed);
}

#[test]
fn syn_without_permission_falls_back() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args([
            "127.0.0.1",
            "-p",
            &closed_port().to_string(),
            "--syn",
            "--lang",
            "en",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let notice = lang::Lang("en").text("syn_needs_root");
    assert_ne!(notice, "?");
    let said = String::from_utf8_lossy(&out.stderr).contains(notice);
    assert_eq!(said, !syn::available());
}

fn finding(port: u16, state: scan::State, banner: Option<&str>) -> scan::Finding {
    scan::Finding {
        ip: LOCAL,
        port,
        state,
        banner: banner.map(Into::into),
        udp: false,
        http: false,
        cert: None,
        notes: Vec::new(),
    }
}

#[test]
fn full_scan_hint_only_for_one_host_that_answered() {
    let en = lang::Lang("en");
    let hint =
        |scan: &scan::Scan, many| output::table(scan, en, many, Some("h")).contains("-p 1-65535");
    let answered = scan::Scan {
        found: vec![],
        closed: 5,
        filtered: 0,
        skipped_hosts: 0,
        ports: Vec::new(),
        ttl: Default::default(),
        udp_silent: 0,
        hosts: Vec::new(),
    };
    let silent = scan::Scan {
        found: vec![],
        closed: 0,
        filtered: 5,
        skipped_hosts: 0,
        ports: Vec::new(),
        ttl: Default::default(),
        udp_silent: 0,
        hosts: Vec::new(),
    };
    assert!(hint(&answered, false));
    assert!(!hint(&silent, false), "silent host");
    assert!(!hint(&answered, true), "a whole network");
}

#[test]
fn encrypted_ports_explain_the_missing_banner() {
    let en = lang::Lang("en");
    let note = en.text("tls_no_banner");
    assert_ne!(note, "?");
    let table = |f| {
        output::table(
            &scan::Scan {
                found: vec![f],
                closed: 0,
                filtered: 0,
                skipped_hosts: 0,
                ports: Vec::new(),
                ttl: Default::default(),
                udp_silent: 0,
                hosts: Vec::new(),
            },
            en,
            false,
            None,
        )
    };
    assert!(table(finding(443, scan::State::Open, None)).contains(note));
    assert!(!table(finding(443, scan::State::Open, Some("x"))).contains(note));
    assert!(!table(finding(443, scan::State::Closed, None)).contains(note));
    assert!(!table(finding(80, scan::State::Open, None)).contains(note));
}

#[test]
fn long_scans_are_announced() {
    let opts = scan::Options {
        timeout: Duration::from_millis(1500),
        concurrency: 500,
        keep_all: false,
        banners: true,
        sni: None,
        scripts: &[],
        titles: false,
    };
    assert_eq!(scan::worst_case(1083, &opts), Duration::from_millis(4500));
    let all = scan::worst_case(65535, &opts);
    assert_eq!(all, Duration::from_secs(198));
    let tr = lang::Lang("tr");
    assert_eq!(output::long_scan(Duration::from_secs(29), tr, true), None);
    let warning = output::long_scan(all, tr, true).unwrap();
    assert!(
        warning.contains("3 dk") && warning.contains("--syn"),
        "{warning}"
    );
    assert!(!output::long_scan(all, tr, false).unwrap().contains("--syn"));
    assert!(output::long_scan(Duration::from_secs(45), tr, true)
        .unwrap()
        .contains("45 sn"));
    assert!(output::long_scan(Duration::from_secs(50_000), tr, true)
        .unwrap()
        .contains("14 saat"));
}

#[test]
fn arp_table_lists_only_completed_entries() {
    let table = "IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0
192.168.1.7      0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.9      0x1         0x6         11:22:33:44:55:66     *        wlan0
rubbish
";
    let found = discovery::arp_complete(table);
    let ip = |d| Ipv4Addr::new(192, 168, 1, d);
    assert_eq!(found, [ip(1), ip(9)].into_iter().collect());
}

#[test]
fn a_host_is_up_if_it_answered_or_is_known() {
    let host = |d| IpAddr::V4(Ipv4Addr::new(10, 0, 0, d));
    let hosts = [host(1), host(2), host(3), host(4)];
    let answer = |d, state| scan::Finding {
        ip: host(d),
        ..finding(80, state, None)
    };
    let answers = [
        answer(1, scan::State::Open),
        answer(2, scan::State::Closed),
        answer(3, scan::State::Filtered),
        answer(4, scan::State::Filtered),
    ];
    let arp = [Ipv4Addr::new(10, 0, 0, 4)].into_iter().collect();
    assert_eq!(
        discovery::up(&hosts, &answers, &arp),
        [host(1), host(2), host(4)]
    );
}

#[test]
fn skipped_hosts_are_reported() {
    let en = lang::Lang("en");
    let nothing = scan::Scan {
        skipped_hosts: 246,
        ports: Vec::new(),
        ttl: Default::default(),
        udp_silent: 0,
        hosts: Vec::new(),
        ..Default::default()
    };
    let table = output::table(&nothing, en, true, None);
    let line = en.text("skipped").replace("{n}", "246");
    assert!(
        table.contains(&line) && table.contains("--all-hosts"),
        "{table}"
    );
    assert!(table.contains(en.text("no_answer")), "{table}");
    let json: serde_json::Value = serde_json::from_str(&output::json(&nothing, en)).unwrap();
    assert_eq!(json["skipped_hosts"], 246);
    assert!(!output::table(&scan::Scan::default(), en, true, None).contains("--all-hosts"));
}

fn cert(days_left: i64) -> tls::Cert {
    tls::Cert {
        weak: false,
        name: "router.local".into(),
        issuer: "router.local".into(),
        self_signed: true,
        days_left,
        version: "TLSv1_3".into(),
    }
}

#[test]
fn certificate_is_mentioned_only_when_something_is_wrong() {
    let en = lang::Lang("en");
    let with = |days| scan::Scan {
        found: vec![scan::Finding {
            udp: false,
            http: false,
            cert: Some(cert(days)),
            ..finding(443, scan::State::Open, None)
        }],
        ..Default::default()
    };
    let table = |days| output::table(&with(days), en, false, None);
    let expiring = en.text("cert_expiring").replace("{d}", "12");
    assert!(table(12).contains(&expiring), "{}", table(12));
    assert!(table(-3).contains(en.text("cert_expired")));
    assert!(!table(400).contains('!'), "{}", table(400));
    // The handshake worked, so there is nothing to apologise for.
    assert!(!table(400).contains(en.text("tls_no_banner")));
    let json: serde_json::Value = serde_json::from_str(&output::json(&with(12), en)).unwrap();
    assert_eq!(json["ports"][0]["cert"]["name"], "router.local");
    assert_eq!(json["ports"][0]["cert"]["self_signed"], true);
    assert_eq!(json["ports"][0]["cert"]["expires_in_days"], 12);
}

#[test]
fn explaining_a_tls_port_warns_against_false_comfort() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(["--explain", "443", "--lang", "en"])
        .output()
        .unwrap();
    let note = lang::Lang("en").text("tls_note");
    assert_ne!(note, "?");
    assert!(String::from_utf8_lossy(&out.stdout).contains(note));
}

const DAY: Duration = Duration::from_secs(86_400);

/// A TLS server on 127.0.0.1 whose certificate expires `from_now` (or `ago`).
async fn tls_server(expires: std::time::SystemTime, signed_by_other: bool) -> std::net::SocketAddr {
    tls_server_on(0, expires, signed_by_other).await.unwrap()
}

/// None if the port is taken.
async fn tls_server_on(
    port: u16,
    expires: std::time::SystemTime,
    signed_by_other: bool,
) -> Option<std::net::SocketAddr> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::rustls::{self, pki_types::PrivateKeyDer};

    let mut params = rcgen::CertificateParams::new(vec!["router.local".into()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "router.local\u{1b}[31m");
    params.not_before = (std::time::SystemTime::now() - 400 * DAY).into();
    params.not_after = expires.into();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = if signed_by_other {
        let mut ca = rcgen::CertificateParams::default();
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        let issuer = rcgen::Issuer::new(ca, rcgen::KeyPair::generate().unwrap());
        params.signed_by(&key, &issuer).unwrap()
    } else {
        params.self_signed(&key).unwrap()
    };
    #[allow(deprecated)] // see src/tls.rs
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
        .await
        .ok()?;
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let _ = tls.read(&mut [0u8; 256]).await;
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nServer: test/1\r\n\r\n<title>Panel</title>")
                .await;
            let _ = tls.shutdown().await;
        }
    });
    Some(addr)
}

/// The certificate and server name of a TLS port, on its own connection.
async fn read_cert(
    addr: std::net::SocketAddr,
    server_name: Option<&str>,
    http: bool,
    wait: Duration,
) -> Option<(tls::Cert, Option<String>)> {
    let connect = tokio::net::TcpStream::connect(addr);
    let tcp = tokio::time::timeout(wait, connect).await.ok()?.ok()?;
    let (cert, web) = tls::read_on(tcp, server_name, http.then_some(false), wait).await?;
    Some((cert, web.banner))
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_certificates() {
    let now = std::time::SystemTime::now();
    let wait = Duration::from_secs(5);
    let hour = Duration::from_secs(3600);

    // A little under 12 days left is still "12 days" to a person.
    let soon = tls_server(now + 12 * DAY - hour, false).await;
    let (cert, banner) = read_cert(soon, Some("router.local"), true, wait)
        .await
        .unwrap();
    // Text from the certificate is cleaned like a banner.
    assert_eq!(cert.name, "router.local[31m");
    assert_eq!((cert.days_left, cert.self_signed), (12, true));
    assert_eq!(banner.as_deref(), Some("test/1"));

    let old = tls_server(now - DAY, false).await;
    let (cert, banner) = read_cert(old, None, false, wait).await.unwrap();
    assert!(cert.days_left < 0, "{cert:?}");
    assert_eq!(banner, None);

    let signed = tls_server(now + 365 * DAY, true).await;
    let (cert, _) = read_cert(signed, None, false, wait).await.unwrap();
    assert_eq!((cert.self_signed, cert.issuer.as_str()), (false, "Test CA"));
}

#[tokio::test(flavor = "multi_thread")]
async fn no_certificate_without_a_handshake() {
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let plain_addr = plain.local_addr().unwrap();
    std::thread::spawn(move || {
        for mut c in plain.incoming().flatten() {
            let _ = c.write_all(b"SSH-2.0-Test\r\n");
        }
    });
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let wait = Duration::from_millis(500);
    assert_eq!(read_cert(plain_addr, None, false, wait).await, None);
    assert_eq!(
        read_cert(silent.local_addr().unwrap(), None, true, wait).await,
        None
    );
}

// Certificates are only read on fixed ports, so these tests each take one of the
// unprivileged ones and skip if something else already listens there.

fn local() -> [IpAddr; 1] {
    [IpAddr::V4(Ipv4Addr::LOCALHOST)]
}

fn quick() -> scan::Options {
    scan::Options {
        timeout: Duration::from_millis(500),
        concurrency: 10,
        keep_all: false,
        banners: true,
        sni: None,
        scripts: &[],
        titles: false,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_tls_port_is_waited_for_once() {
    let Ok(_silent) = TcpListener::bind("127.0.0.1:6443") else {
        println!("SKIPPED: port 6443 is taken");
        return;
    };
    let opts = quick();
    let started = std::time::Instant::now();
    let result = scan::scan(&local(), &[6443], &opts).await;
    let took = started.elapsed();
    assert_eq!(result.found[0].state, scan::State::Open);
    assert!(took < opts.timeout * 3 / 2, "waited {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_scan_reads_certificates() {
    let later = std::time::SystemTime::now() + 365 * DAY;
    if tls_server_on(8443, later, false).await.is_none() {
        println!("SKIPPED: port 8443 is taken");
        return;
    }
    let opts = scan::Options {
        titles: true,
        ..quick()
    };
    let result = scan::scan(&local(), &[8443], &opts).await;
    assert!(result.found[0].cert.is_some());
    assert_eq!(result.found[0].banner.as_deref(), Some("test/1"));
    assert_eq!(result.found[0].notes[0].text, "Panel");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_greeting_on_a_tls_port_is_still_read() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:10250") else {
        println!("SKIPPED: port 10250 is taken");
        return;
    };
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let _ = c.write_all(b"SSH-2.0-Test\r\n");
        }
    });
    let result = scan::scan(&local(), &[10250], &quick()).await;
    assert_eq!(result.found[0].banner.as_deref(), Some("SSH-2.0-Test"));
    assert_eq!(result.found[0].cert, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_syn_scan_reads_certificates() {
    if !syn::available() {
        println!("SKIPPED: no raw socket");
        return;
    }
    let later = std::time::SystemTime::now() + 365 * DAY;
    if tls_server_on(5986, later, false).await.is_none() {
        println!("SKIPPED: port 5986 is taken");
        return;
    }
    let result = scan::scan_syn(&[LOCAL], &[5986], &quick(), &Default::default())
        .await
        .unwrap();
    assert!(result.found[0].cert.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_does_not_wait_for_greetings() {
    let Ok(_silent) = TcpListener::bind("127.0.0.1:8080") else {
        println!("SKIPPED: port 8080 is taken");
        return;
    };
    let opts = quick();
    let started = std::time::Instant::now();
    assert_eq!(discovery::find(&local(), &opts, None).await, local());
    let took = started.elapsed();
    assert!(took < opts.timeout / 2, "waited {took:?}");
}

/// A web server that reports what it was asked and then leaves the connection open.
fn web_server(port: u16) -> Option<std::sync::mpsc::Receiver<String>> {
    let listener = TcpListener::bind(("127.0.0.1", port)).ok()?;
    let (asked, requests) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for mut c in listener.incoming().flatten() {
            let mut buf = [0u8; 256];
            let n = std::io::Read::read(&mut c, &mut buf).unwrap_or(0);
            let _ = asked.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nServer: web/2\r\n\r\n<html><head>");
            std::thread::sleep(Duration::from_millis(50));
            let _ = c.write_all(b"<TITLE lang=tr>\n  Modem   y\xc3\xb6netim\x1b\n paneli </Title>");
            held.push(c);
        }
    });
    Some(requests)
}

#[tokio::test(flavor = "multi_thread")]
async fn web_pages_are_named_by_their_title() {
    let Some(requests) = web_server(8888) else {
        println!("SKIPPED: port 8888 is taken");
        return;
    };
    let opts = scan::Options {
        titles: true,
        ..quick()
    };
    let started = std::time::Instant::now();
    let result = scan::scan(&local(), &[8888], &opts).await;
    assert!(
        started.elapsed() < opts.timeout,
        "the title was not the end"
    );
    assert!(requests.recv().unwrap().starts_with("GET / "));
    assert_eq!(result.found[0].banner.as_deref(), Some("web/2"));
    let note = &result.found[0].notes[0];
    assert_eq!(note.text, "Modem yönetim paneli");
    assert_eq!(note.level, berzam::script::Level::Quote);

    let result = scan::scan(&local(), &[8888], &quick()).await;
    assert!(requests.recv().unwrap().starts_with("HEAD / "));
    assert!(result.found[0].notes.is_empty());
}

#[test]
fn a_mysql_greeting_shows_only_the_version() {
    // Length, sequence 0, protocol 10, version, then binary fields.
    let greeting = |version: &str| {
        let mut body = vec![10u8];
        body.extend_from_slice(version.as_bytes());
        body.extend_from_slice(b"\0\x08\0\0\0abcdefgh\0\xff\xf7\x21\x02\0");
        let mut packet = vec![body.len() as u8, 0, 0, 0];
        packet.extend(body);
        packet
    };
    for (version, shown) in [
        ("8.0.36", "MySQL 8.0.36"),
        ("5.5.5-10.11.2-MariaDB", "5.5.5-10.11.2-MariaDB"),
    ] {
        assert_eq!(
            scan::banner_from(&greeting(version)).as_deref(),
            Some(shown)
        );
    }
    // Text that merely has a line break in the same place is left alone.
    assert_eq!(scan::banner_from(b"220 \nready").as_deref(), Some("220"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_or_error_page_does_not_name_the_device() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:3000") else {
        println!("SKIPPED: port 3000 is taken");
        return;
    };
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            let _ = std::io::Read::read(&mut c, &mut [0u8; 256]);
            let _ = c.write_all(
                b"HTTP/1.1 301 Moved Permanently\r\nServer: web/3\r\n\r\n<title>301 Moved Permanently</title>",
            );
        }
    });
    let opts = scan::Options {
        titles: true,
        ..quick()
    };
    let result = scan::scan(&local(), &[3000], &opts).await;
    assert_eq!(result.found[0].banner.as_deref(), Some("web/3"));
    assert!(
        result.found[0].notes.is_empty(),
        "{:?}",
        result.found[0].notes
    );
}

#[test]
fn every_port_of_a_windows_machine_is_explained() {
    // The open ports of a real Windows target, and other ones often seen.
    let windows = [
        135, 139, 445, 3389, 5985, 47001, 49152, 49153, 49154, 49155, 49171, 49172, 49199,
    ];
    let others = [
        464, 593, 1099, 2869, 3269, 3632, 4369, 5040, 5357, 7680, 9300, 9389, 33060,
    ];
    for code in lang::CODES {
        for port in windows.into_iter().chain(others) {
            assert!(lang::Lang(code).port(port).is_some(), "{code} {port}");
        }
    }
}

#[test]
fn a_high_port_is_still_known_by_what_it_says() {
    let en = lang::Lang("en");
    assert!(en.port(65535).is_some());
    // Below the range of temporary ports nothing is guessed.
    assert!(en.port(40000).is_none());
    assert_eq!(
        lang::recognise(50000, Some("nginx/1.24"), false).id,
        Some(80)
    );
    assert_eq!(lang::recognise(50000, None, false).id, Some(50000));
}

fn run_berzam(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(args)
        .args(["--lang", "en"])
        .output()
        .unwrap()
}

/// Needs a machine with no route, as under the `unshare` command above.
#[test]
fn no_route_is_not_called_a_silent_device() {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if probe.connect("192.0.2.1:9").is_ok() {
        eprintln!("SKIPPED: this machine has a route");
        return;
    }
    let out = run_berzam(&["192.0.2.1", "-p", "22"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(said.trim(), lang::Lang("en").text("no_route"));
}

#[test]
fn a_full_disk_is_not_success() {
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(["--explain", "22", "--lang", "en"])
        .stdout(full)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!out.stderr.is_empty());
}

#[test]
fn discovery_is_skipped_when_it_would_cost_more_than_the_scan() {
    let probes = discovery::PORTS.len();
    assert!(!discovery::worthwhile(1, 1000));
    assert!(!discovery::worthwhile(254, 1));
    assert!(!discovery::worthwhile(254, probes));
    assert!(discovery::worthwhile(254, probes + 1));
}

#[test]
fn explaining_an_unnamed_port_shows_no_question_mark() {
    let out = run_berzam(&["--explain", "50000"]);
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(said.lines().next(), Some("50000/tcp"), "{said}");
}

#[test]
fn an_option_that_would_be_ignored_is_refused() {
    let out = run_berzam(&["--explain", "22", "--json"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_host_name_is_followed_by_the_scanned_address() {
    use std::net::ToSocketAddrs;
    // A build machine may have no such name.
    let known = ("localhost", 0).to_socket_addrs();
    if !known.is_ok_and(|mut all| all.any(|a| a.ip() == std::net::Ipv4Addr::LOCALHOST)) {
        eprintln!("SKIPPED: localhost does not name 127.0.0.1");
        return;
    }
    let port = closed_port().to_string();
    let out = run_berzam(&["localhost", "-p", &port]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("localhost: 127.0.0.1"), "{said}");
    // An address as typed needs no such line.
    let out = run_berzam(&["127.0.0.1", "-p", &port]);
    assert!(out.stderr.is_empty());
}
