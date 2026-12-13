//! Network tests only ever touch listeners opened here on 127.0.0.1.
use berzam::{lang, output, parse, scan, syn};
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
        banner: Some("OpenSSH".into()),
    }];
    let result = scan::Scan {
        found,
        closed: 3,
        filtered: 0,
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
    let id = |port, banner| lang::identify(port, Some(banner));
    assert_eq!(id(2200, "SSH-2.0-OpenSSH_9.6"), 22);
    assert_eq!(id(8080, "SSH-2.0-dropbear"), 22);
    assert_eq!(id(2525, "220 mail.example ESMTP Postfix"), 25);
    assert_eq!(id(2100, "220 (vsFTPd 3.0.5)"), 21);
    assert_eq!(id(5901, "RFB 003.008"), 5900);
    assert_eq!(id(3307, "5.5.5-10.11.6-MariaDB"), 3306);
    assert_eq!(id(12345, "nginx/1.24.0"), 80);
    // A web server on a port with its own note keeps that note.
    assert_eq!(id(8080, "nginx/1.24.0"), 8080);
    assert_eq!(id(443, "Apache"), 443);
    assert_eq!(id(4000, "hello"), 4000);
    assert_eq!(lang::identify(4000, None), 4000);
}

#[test]
fn output_uses_the_banner_and_suggests_a_full_scan() {
    let found = vec![scan::Finding {
        ip: LOCAL,
        port: 2200,
        state: scan::State::Open,
        banner: Some("SSH-2.0-OpenSSH".into()),
    }];
    let result = scan::Scan {
        found,
        closed: 0,
        filtered: 0,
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
    };
    let result = scan::scan_syn(&[Ipv4Addr::LOCALHOST], &[open, closed], &opts, 1000)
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
    };
    let silent = scan::Scan {
        found: vec![],
        closed: 0,
        filtered: 5,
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
