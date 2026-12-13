//! What to do, other output formats, comparing two scans, and the guesses.
//! Listeners opened here on 127.0.0.1 only.

use berzam::guess;
use berzam::lang::{self, Lang};
use berzam::mynet::{self, Interface};
use berzam::scan::{Finding, Scan, State};
use berzam::{output, report};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::process::{Command, Output};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const EN: Lang = Lang("en");

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(args)
        .args(["--lang", "en"])
        .output()
        .unwrap()
}

fn open(port: u16, banner: Option<&str>) -> Finding {
    let mut finding = Finding::new(SocketAddr::new(LOCAL, port), State::Open);
    finding.banner = banner.map(Into::into);
    finding
}

fn scan_of(found: Vec<Finding>) -> Scan {
    Scan {
        found,
        ..Scan::default()
    }
}

#[test]
fn every_warning_says_what_to_do() {
    let scripts = [
        include_str!("../scripts/redis.rhai"),
        include_str!("../scripts/ftp-anonymous.rhai"),
        include_str!("../scripts/smb-signing.rhai"),
    ];
    let mut warnings = vec!["cert_expired", "cert_expiring", "port_mismatch"];
    for script in scripts {
        let quoted = script.split("warn(\"").skip(1);
        warnings.extend(quoted.filter_map(|rest| rest.split('"').next()));
    }
    assert!(warnings.len() >= 6, "{warnings:?}");
    for warning in warnings {
        for code in lang::CODES {
            let action = Lang(code).text(&format!("{warning}_do"));
            assert_ne!(action, "?", "{code} {warning}");
        }
    }
}

#[test]
fn a_warning_is_followed_by_what_to_do() {
    let scan = scan_of(vec![open(22, Some("220 (vsFTPd 3.0.5)"))]);
    let table = output::table(&scan, EN, false, None);
    assert!(table.contains(EN.text("port_mismatch_do")), "{table}");
}

#[test]
fn explaining_a_port_says_what_to_do_if_it_is_open() {
    for port in lang::known_ports() {
        for code in lang::CODES {
            assert_ne!(Lang(code).advice(port), "?", "{code} {port}");
        }
    }
    assert_ne!(EN.advice(3389), EN.advice(3306));
    let out = run(&["--explain", "3389"]);
    let said = String::from_utf8_lossy(&out.stdout);
    let expected = format!("{}\n{}", EN.text("todo_label"), EN.advice(3389));
    assert!(said.contains(&expected), "{said}");
}

/// A banner that tries to be something else in each format.
const HOSTILE: &str = "=cmd|' /C calc'!A0 <script>alert(\"x\")</script> & \t end";

#[test]
fn csv_cells_cannot_become_formulas() {
    let text = report::csv(&scan_of(vec![open(80, Some(HOSTILE))]), EN);
    let mut lines = text.lines();
    assert!(
        lines.next().unwrap().starts_with("\"ip\",\"port\""),
        "{text}"
    );
    let row = lines.next().unwrap();
    assert!(row.contains("\"'=cmd|"), "{row}");
    assert!(row.contains("alert(\"\"x\"\")"), "{row}");
    for start in ["+1", "-1", "@SUM", "\tx", "\rx"] {
        let text = report::csv(&scan_of(vec![open(80, Some(start))]), EN);
        assert!(text.contains(&format!("\"'{start}\"")), "{start:?}: {text}");
    }
}

#[test]
fn xml_and_html_show_hostile_text_as_text() {
    let scan = scan_of(vec![open(80, Some("<script>a\u{1b}b&\"'"))]);
    let xml = report::xml(&scan, EN);
    assert!(xml.contains("&lt;script&gt;ab&amp;&quot;&apos;"), "{xml}");
    assert!(!xml.contains("<script>") && !xml.contains('\u{1b}'));
    let html = report::html(&scan, EN, "<img src=x>");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("&lt;script&gt;"), "{html}");
    assert!(
        !html.contains("<script") && !html.contains("<img"),
        "{html}"
    );
    // One file: nothing is fetched from anywhere.
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("http://") && !html.contains("https://"));
}

#[test]
fn a_grep_line_is_one_line() {
    let scan = scan_of(vec![open(80, Some("a\tb\nc"))]);
    let text = report::grep(&scan, EN);
    assert_eq!(text.lines().count(), 1, "{text:?}");
    assert_eq!(
        text.trim_end().split('\t').collect::<Vec<_>>(),
        ["127.0.0.1:80", "open", "http", "guess", "a b c"]
    );
}

#[test]
fn two_scans_are_compared_where_both_looked() {
    let before = r#"{"ports_scanned": "22,80,443,9999", "ports": [
        {"ip": "127.0.0.1", "port": 22, "state": "open"},
        {"ip": "127.0.0.1", "port": 80, "state": "open"},
        {"ip": "127.0.0.1", "port": 9999, "state": "open"},
        {"ip": "192.0.2.1", "port": 22, "state": "open"}]}"#;
    let now = scan_of(vec![open(80, None), open(443, None), open(8000, None)]);
    let changes = report::changes(before, &now, &[LOCAL], &[22, 80, 443, 8000]).unwrap();
    // 8000 was not looked at before, 9999 is not looked at now, 192.0.2.1 is not asked.
    assert_eq!(changes.opened, [(LOCAL, 443)]);
    assert_eq!(changes.closed, [(LOCAL, 22)]);
    let text = report::changes_text(&changes, "last.json", EN);
    assert!(text.contains("127.0.0.1 443/tcp"), "{text}");
    assert!(report::changes("not json", &now, &[LOCAL], &[22]).is_none());
    assert!(report::changes("{}", &now, &[LOCAL], &[22]).is_none());
}

#[test]
fn the_operating_system_is_only_guessed_from_clear_signs() {
    let guess = |found: &[Finding], ttl| guess::os(&found.iter().collect::<Vec<_>>(), ttl);
    assert_eq!(
        guess(&[open(135, None), open(445, None)], None),
        Some("os_windows")
    );
    assert_eq!(guess(&[open(135, None)], None), None);
    let ubuntu = open(22, Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"));
    assert_eq!(guess(&[ubuntu], None), Some("os_linux"));
    assert_eq!(guess(&[open(62078, None)], None), Some("os_ios"));
    assert_eq!(guess(&[open(9100, None)], None), Some("os_printer"));
    let web = [open(80, None)];
    assert_eq!(guess(&web, None), None);
    assert_eq!(guess(&web, Some(128)), Some("os_windows"));
    assert_eq!(guess(&web, Some(63)), Some("os_unix"));
    assert_eq!(guess(&web, Some(254)), Some("os_network"));
    let mut shut = open(62078, None);
    shut.state = State::Closed;
    assert_eq!(guess(&[shut], None), None);
    for key in [
        "os_windows",
        "os_linux",
        "os_ios",
        "os_printer",
        "os_unix",
        "os_network",
        "os_apple",
    ] {
        for code in lang::CODES {
            assert_ne!(Lang(code).text(key), "?", "{code} {key}");
        }
    }
}

fn card(name: &str, ip: [u8; 4], prefix: u8) -> Interface {
    Interface {
        name: name.into(),
        ip: ip.into(),
        prefix,
        point_to_point: false,
    }
}

#[test]
fn my_network_is_the_local_card_not_a_tunnel_or_a_bridge() {
    let lo = card("lo", [127, 0, 0, 1], 8);
    let wifi = card("wlan0", [192, 168, 1, 5], 24);
    let net =
        |cards: &[Interface], from: Option<[u8; 4]>| mynet::choose(cards, from.map(Into::into));
    assert_eq!(
        net(&[lo.clone(), wifi.clone()], None).as_deref(),
        Some("192.168.1.0/24")
    );
    let docker = card("docker0", [172, 17, 0, 1], 16);
    // Wider than /24 is cut down to the part around this machine.
    let wired = card("enp3s0", [10, 0, 5, 9], 16);
    assert_eq!(
        net(&[docker.clone(), wired.clone()], None).as_deref(),
        Some("10.0.5.0/24")
    );
    let tunnel = Interface {
        point_to_point: true,
        ..card("tun0", [10, 8, 0, 2], 24)
    };
    assert_eq!(
        net(&[tunnel, wifi.clone()], Some([10, 8, 0, 2])).as_deref(),
        Some("192.168.1.0/24")
    );
    assert_eq!(
        net(&[wired, wifi], Some([192, 168, 1, 5])).as_deref(),
        Some("192.168.1.0/24")
    );
    assert_eq!(
        net(&[card("eth0", [10, 1, 1, 2], 30)], None).as_deref(),
        Some("10.1.1.0/30")
    );
    assert_eq!(
        net(&[lo, docker, card("eth0", [203, 0, 113, 7], 24)], None),
        None
    );
}

#[test]
fn colour_marks_warnings_and_the_open_state_only() {
    let scan = scan_of(vec![open(22, Some("220 open for business"))]);
    let plain = output::table(&scan, EN, false, None);
    assert!(!plain.contains('\u{1b}'));
    let painted = output::paint(&plain, EN);
    assert!(
        painted.contains("/tcp  \u{1b}[32mopen\u{1b}[0m"),
        "{painted}"
    );
    assert!(painted.contains("[220 open for business]"), "{painted}");
    assert!(painted.contains("\u{1b}[33m         ! "), "{painted}");
    let stripped = painted
        .replace("\u{1b}[32m", "")
        .replace("\u{1b}[33m", "")
        .replace("\u{1b}[0m", "");
    assert_eq!(stripped, plain);
}

#[test]
fn checks_are_listed_and_named_when_skipped() {
    let out = run(&["--list-checks"]);
    let said = String::from_utf8_lossy(&out.stdout);
    for name in ["redis (6379)", "ftp-anonymous (21)", "smb-signing (445)"] {
        assert!(said.contains(name), "{said}");
    }
    let out = run(&["127.0.0.1", "-p", "1", "--skip-check", "nonsense"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn a_skipped_check_is_not_run() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:6379") else {
        eprintln!("SKIPPED: port 6379 is taken");
        return;
    };
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut request = [0u8; 64];
                if c.read(&mut request).is_ok_and(|n| n > 0) {
                    let _ = c.write_all(b"+PONG\r\n");
                }
            });
        }
    });
    let run_it = |extra: &[&str]| {
        let mut args = vec!["127.0.0.1", "-p", "6379", "--timeout", "600"];
        args.extend(extra);
        String::from_utf8_lossy(&run(&args).stdout).into_owned()
    };
    let asked = run_it(&[]);
    assert!(asked.contains(EN.text("redis_no_auth")), "{asked}");
    assert!(asked.contains(EN.text("redis_no_auth_do")), "{asked}");
    let skipped = run_it(&["--skip-check", "redis"]);
    assert!(!skipped.contains(EN.text("redis_no_auth")), "{skipped}");
}

#[test]
fn a_scan_is_saved_reported_and_compared() {
    let dir = std::env::temp_dir().join(format!("berzam-report-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let (save, html) = (file("last.json"), file("report.html"));
    let base = [
        "127.0.0.1",
        "-p",
        port.as_str(),
        "--timeout",
        "400",
        "--no-checks",
    ];
    let out = run(&[&base[..], &["--save", &save, "--html", &html]].concat());
    assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
    assert!(std::fs::read_to_string(&html)
        .unwrap()
        .contains(&format!("{port}/tcp")));
    let saved = std::fs::read_to_string(&save).unwrap();
    assert!(saved.contains("\"ports_scanned\""), "{saved}");
    drop(listener);
    let out = run(&[&base[..], &["--compare", &save]].concat());
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(said.contains(&format!("- 127.0.0.1 {port}/tcp")), "{said}");
    assert!(!said.contains('\u{1b}'));
    let out = run(&[&base[..], &["--compare", &file("missing.json")]].concat());
    assert_eq!(out.status.code(), Some(2));
    let csv = run(&[&base[..], &["--csv"]].concat());
    assert!(String::from_utf8_lossy(&csv.stdout).starts_with("\"ip\""));
    let both = run(&[&base[..], &["--csv", "--json"]].concat());
    assert_eq!(both.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}
