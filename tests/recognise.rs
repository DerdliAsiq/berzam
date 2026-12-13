//! Knowing a service by what it says, not only by its port number. Listeners opened
//! here on 127.0.0.1 only.

use berzam::lang::{self, Source};
use berzam::{output, scan};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::time::Duration;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn said(port: u16, banner: Option<&str>, http: bool) -> (Option<u16>, Source) {
    let found = lang::recognise(port, banner, http);
    (found.id, found.source)
}

#[test]
fn whatever_answers_on_port_21_is_not_simply_called_ftp() {
    use Source::{Different, Guess, Reply};
    let ftp = said(21, Some("220 (vsFTPd 3.0.5)"), false);
    assert_eq!(ftp, (Some(21), Reply));
    let ssh = said(21, Some("SSH-2.0-OpenSSH_9.6"), false);
    assert_eq!(ssh, (Some(22), Different));
    let web = said(21, Some("nginx/1.24.0"), true);
    assert_eq!(web, (Some(80), Different));
    let mail = said(21, Some("220 mail.example ESMTP Postfix"), false);
    assert_eq!(mail, (Some(25), Different));
    let database = said(21, Some("5.5.5-10.11.6-MariaDB"), false);
    assert_eq!(database, (Some(3306), Different));
    let unknown = said(21, Some("HELLO THERE"), false);
    assert_eq!(unknown, (None, Different));
    assert_eq!(said(21, None, false), (Some(21), Guess));
    // It could be FTP, but nothing says so.
    let plain = said(21, Some("220 Welcome"), false);
    assert_eq!(plain, (Some(21), Guess));
}

#[test]
fn a_port_keeps_its_own_name_when_the_reply_allows_it() {
    use Source::{Different, Guess, Reply};
    let ssh = Some("SSH-2.0-OpenSSH_9.6");
    assert_eq!(said(2222, ssh, false), (Some(2222), Reply));
    assert_eq!(said(80, ssh, false), (Some(22), Different));
    let mail = Some("220 mail ESMTP");
    assert_eq!(said(587, mail, false), (Some(587), Reply));
    assert_eq!(said(80, Some("nginx"), true), (Some(80), Reply));
    assert_eq!(said(8080, Some("Jetty(9.4)"), true), (Some(8080), Reply));
    // A word in a web server's name does not make it another service.
    let crush = Some("CrushFTP HTTP Server");
    assert_eq!(said(8080, crush, true), (Some(8080), Reply));
    // Windows management and search databases talk HTTP and keep their names.
    let httpapi = Some("Microsoft-HTTPAPI/2.0");
    assert_eq!(said(5985, httpapi, true), (Some(5985), Guess));
    assert_eq!(
        said(9200, Some("HTTP/1.1 200 OK"), true),
        (Some(9200), Guess)
    );
    assert_eq!(said(4000, Some("HELLO"), false), (Some(4000), Guess));
    assert_eq!(said(4000, Some("Foo/1"), true), (Some(80), Reply));
    let redis = Some("-ERR wrong number of arguments for 'get' command");
    assert_eq!(said(6379, redis, false), (Some(6379), Reply));
    assert_eq!(
        said(5432, Some("220 ftp ready"), false),
        (Some(21), Different)
    );
    assert_eq!(said(50000, None, false), (Some(50000), Guess));
}

#[test]
fn printers_and_named_quiet_ports_are_not_asked() {
    for printer in 9100..=9107 {
        assert!(!lang::may_ask_web(printer), "{printer}");
    }
    assert!(lang::may_ask_web(21));
    assert!(lang::may_ask_web(4000));
    assert!(!lang::may_ask_web(5432));
}

/// Says nothing until asked, as a web server does.
fn web_server(listener: TcpListener) {
    std::thread::spawn(move || {
        for mut c in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut request = [0u8; 256];
                if matches!(c.read(&mut request), Ok(n) if request[..n].starts_with(b"GET ")) {
                    let _ = c.write_all(b"HTTP/1.0 200 OK\r\nServer: test/1\r\n\r\n");
                }
            });
        }
    });
}

fn options(titles: bool) -> scan::Options {
    scan::Options {
        timeout: Duration::from_millis(1500),
        concurrency: 10,
        keep_all: false,
        banners: true,
        sni: None,
        scripts: &[],
        titles,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_web_server_on_an_ftp_port_is_not_called_ftp() {
    let Ok(listener) = TcpListener::bind("127.0.0.1:2121") else {
        eprintln!("SKIPPED: port 2121 is taken");
        return;
    };
    web_server(listener);
    let result = scan::scan(&[LOCAL], &[2121], &options(true)).await;
    assert_eq!(result.found[0].banner.as_deref(), Some("test/1"));
    let en = lang::Lang("en");
    let table = output::table(&result, en, false, None);
    let warning = en
        .text("port_mismatch")
        .replace("{p}", "2121")
        .replace("{e}", "ftp-alt");
    assert!(table.contains(&warning), "{table}");
    assert!(table.contains(en.text("source_different")), "{table}");
    let json: serde_json::Value = serde_json::from_str(&output::json(&result, en)).unwrap();
    assert_eq!(json["ports"][0]["identified"], "different");
    assert_eq!(json["ports"][0]["service"], "http");
}

#[tokio::test(flavor = "multi_thread")]
async fn without_checks_a_silent_port_is_not_asked() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    web_server(listener);
    let asked = scan::scan(&[LOCAL], &[port], &options(true)).await;
    assert!(asked.found[0].http);
    let quiet = scan::scan(&[LOCAL], &[port], &options(false)).await;
    assert_eq!(
        (quiet.found[0].banner.as_deref(), quiet.found[0].http),
        (None, false)
    );
}

/// The web question starts while the greeting is still waited for, so a port that
/// stays silent to both costs little more than it did before.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_port_is_not_waited_for_twice() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    // Never accepted: the connection is made, and nothing is ever said.
    let start = std::time::Instant::now();
    let opts = scan::Options {
        timeout: Duration::from_millis(3000),
        ..options(true)
    };
    let result = scan::scan(&[LOCAL], &[port], &opts).await;
    // A greeting is waited for 1 s; the question starts at 0.5 s and takes as long.
    assert!(
        start.elapsed() < Duration::from_millis(1800),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(result.found[0].banner, None);
}
