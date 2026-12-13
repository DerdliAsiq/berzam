//! UDP services and host names, against small servers on 127.0.0.1 only.

use berzam::names;
use berzam::scan::{Finding, Scan, State};
use berzam::udp::{self, Answer, Kind};
use berzam::{lang, output, report};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const WAIT: Duration = Duration::from_millis(600);

/// Answers each request with what `reply` makes of it; nothing for an empty reply.
fn server(reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 1500];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let answer = reply(&buf[..n]);
            if !answer.is_empty() {
                let _ = socket.send_to(&answer, from);
            }
        }
    });
    addr
}

async fn ask(kind: Kind, reply: impl Fn(&[u8]) -> Vec<u8> + Send + 'static) -> Answer {
    udp::ask(server(reply), kind, WAIT).await
}

fn banner(answer: Answer) -> Option<String> {
    match answer {
        Answer::Reply(reply) => reply.banner,
        other => panic!("no reply: {other:?}"),
    }
}

/// A NetBIOS node status reply (RFC 1002 4.2.18) with a group name and a computer name.
fn node_status() -> Vec<u8> {
    let mut reply = vec![0x42, 0x42, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 32];
    reply.extend(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    reply.extend([0, 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 65, 2]);
    reply.extend(b"WORKGROUP      \0\x84\0");
    reply.extend(b"OFFICE-PC      \0\x04\0");
    reply.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    reply
}

#[tokio::test(flavor = "multi_thread")]
async fn each_service_is_asked_in_its_own_protocol() {
    let dns = ask(Kind::Dns, |q| {
        // A query for the name servers of the root.
        assert_eq!(&q[2..], [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]);
        [&q[..2], &[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]].concat()
    });
    assert!(matches!(dns.await, Answer::Reply(r) if r.recursive));
    let ntp = ask(Kind::Ntp, |q| {
        assert_eq!((q.len(), q[0]), (48, 0x23));
        let mut reply = vec![0u8; 48];
        reply[0] = 0x24;
        reply
    });
    assert!(matches!(ntp.await, Answer::Reply(_)));
    let netbios = ask(Kind::Netbios, |q| {
        assert_eq!((q.len(), &q[46..]), (50, &[0, 0x21, 0, 1][..]));
        node_status()
    });
    match netbios.await {
        Answer::Reply(r) => {
            assert_eq!(r.banner.as_deref(), Some("OFFICE-PC"));
            assert_eq!(r.mac, Some([0, 0x11, 0x22, 0x33, 0x44, 0x55]));
        }
        other => panic!("{other:?}"),
    }
    let snmp = ask(Kind::Snmp, |q| {
        // SNMP version 3, and the message is as long as it says. No password inside.
        assert_eq!(
            (q[0], usize::from(q[1]), &q[2..5]),
            (0x30, q.len() - 2, &[2, 1, 3][..])
        );
        assert!(!q.windows(6).any(|w| w == b"public"));
        // BER: a number carries no needless leading zero byte.
        assert!(!q
            .windows(4)
            .any(|w| w[0] == 2 && w[1] == 4 && w[2] == 0 && w[3] < 0x80));
        vec![0x30, 3, 2, 1, 3]
    });
    assert!(matches!(snmp.await, Answer::Reply(_)));
    let ssdp = ask(Kind::Ssdp, |q| {
        assert!(q.starts_with(b"M-SEARCH * HTTP/1.1\r\n"));
        b"HTTP/1.1 200 OK\r\nSERVER: Linux/5 UPnP/1.0 Router\x1b[31m/2\r\n\r\n".to_vec()
    });
    assert_eq!(
        banner(ssdp.await).as_deref(),
        Some("Linux/5 UPnP/1.0 Router[31m/2")
    );
    let mdns = ask(Kind::Mdns, |q| {
        assert_eq!(&q[12..22], b"\x09_services");
        assert_eq!(&q[q.len() - 4..], [0, 12, 0x80, 1]);
        [&q[..2], &[0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]].concat()
    });
    assert!(matches!(mdns.await, Answer::Reply(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_closed_or_silent_udp_port_is_told_apart() {
    let closed = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert!(matches!(
        udp::ask(closed, Kind::Dns, WAIT).await,
        Answer::Closed
    ));
    let silent = ask(Kind::Dns, |_| Vec::new()).await;
    assert!(matches!(silent, Answer::Silent));
    // Another program on the port is still a program on the port.
    let other = ask(Kind::Ntp, |_| b"hello".to_vec()).await;
    assert_eq!(banner(other).as_deref(), Some("hello"));
}

#[test]
fn udp_results_are_marked_as_udp_everywhere() {
    let mut finding = Finding::new(SocketAddr::new(LOCAL, 53), State::Open);
    finding.udp = true;
    let scan = Scan {
        found: vec![finding],
        udp_silent: 3,
        ports: vec![22, 53],
        ..Scan::default()
    };
    let en = lang::Lang("en");
    let table = output::table(&scan, en, false, None);
    assert!(table.contains("53/udp"), "{table}");
    assert!(
        table.contains(&en.text("udp_silent").replace("{n}", "3")),
        "{table}"
    );
    let json: serde_json::Value = serde_json::from_str(&output::json(&scan, en)).unwrap();
    assert_eq!(json["ports"][0]["protocol"], "udp");
    assert_eq!(json["ports"][0]["identified"], "reply");
    assert_eq!(json["udp_silent"], 3);
    assert!(report::csv(&scan, en).contains("\"53\",\"udp\""));
    assert!(report::html(&scan, en, "x").contains("53/udp"));
    // A saved comparison is about TCP: UDP 53 is not TCP 53.
    let before = r#"{"ports": [{"ip": "127.0.0.1", "port": 53, "protocol": "tcp", "state": "open"},
        {"ip": "127.0.0.1", "port": 123, "protocol": "udp", "state": "open"}]}"#;
    let changes = report::changes(before, &scan, &[LOCAL], &[22, 53, 123]).unwrap();
    assert_eq!(changes.opened, []);
    assert_eq!(changes.closed, [(LOCAL, 53)]);
}

#[test]
fn a_name_is_read_from_a_reply_with_compressed_names() {
    // Question "1.0.0.127.in-addr.arpa", answer PTR "my-host.local".
    let mut reply = vec![0, 0, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0];
    for label in ["1", "0", "0", "127", "in-addr", "arpa"] {
        reply.push(label.len() as u8);
        reply.extend(label.as_bytes());
    }
    reply.extend([0, 0, 12, 0, 1]);
    let local_at = reply.len() + 12 + 8;
    reply.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, 15]);
    reply.extend([7]);
    reply.extend(b"my-host");
    reply.push(5);
    reply.extend(b"local");
    reply.push(0);
    assert_eq!(names::parse_ptr(&reply).as_deref(), Some("my-host.local"));
    assert!(local_at > 0);
    // A name that points at itself must not loop.
    let looped = [
        0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 0, 0, 2, 0xc0, 24,
    ];
    assert_eq!(names::parse_ptr(&looped), None);
}

#[test]
fn the_maker_is_found_from_the_hardware_address() {
    let list = "00-11-22   (hex)\t\tCIMSYS Inc\n001122     (base 16)\t\tCIMSYS Inc\n\n\
                AA-BB-CC   (hex)\t\tOther\n";
    assert_eq!(
        names::vendor(list, [0, 0x11, 0x22, 9, 9, 9]).as_deref(),
        Some("CIMSYS Inc")
    );
    assert_eq!(names::vendor(list, [1, 2, 3, 4, 5, 6]), None);
    let arp = "IP address HW type Flags HW address Mask Device\n\
               192.168.1.1 0x1 0x2 00:11:22:33:44:55 * eth0\n\
               192.168.1.2 0x1 0x0 00:00:00:00:00:00 * eth0\n";
    let macs = names::arp_macs(arp);
    assert_eq!(macs.len(), 1);
    assert_eq!(
        macs[&Ipv4Addr::new(192, 168, 1, 1)],
        [0, 0x11, 0x22, 0x33, 0x44, 0x55]
    );
}

#[test]
fn udp_services_do_not_join_the_default_tcp_scan() {
    let ports = lang::default_ports();
    assert!(ports.contains(&53) && ports.contains(&8080));
    assert!(!ports.contains(&1900) && !ports.contains(&5353));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_name_server_is_not_waited_for() {
    let start = std::time::Instant::now();
    let slow = || {
        std::thread::sleep(Duration::from_secs(3));
        Some("late".to_string())
    };
    assert_eq!(names::within(Duration::from_millis(200), slow).await, None);
    assert!(start.elapsed() < Duration::from_secs(1));
    let quick = names::within(WAIT, || Some("soon".to_string())).await;
    assert_eq!(quick.as_deref(), Some("soon"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_line_says_the_name_and_the_maker() {
    // From /etc/hosts: no network is asked.
    match names::reverse(LOCAL) {
        Some(name) => assert!(name.starts_with("localhost"), "{name}"),
        None => eprintln!("SKIPPED: the system has no name for 127.0.0.1"),
    }
    let scan = Scan {
        hosts: vec![names::Host {
            ip: LOCAL,
            name: Some("printer".into()),
            vendor: Some("ACME".into()),
        }],
        ..Scan::default()
    };
    let en = lang::Lang("en");
    let table = output::table(&scan, en, false, None);
    assert!(table.contains("127.0.0.1: printer, ACME"), "{table}");
    let json: serde_json::Value = serde_json::from_str(&output::json(&scan, en)).unwrap();
    assert_eq!(json["hosts"][0]["name"], "printer");
}

/// Needs to bind UDP port 53: only as root in a namespace of its own.
#[test]
fn udp_is_scanned_only_when_asked() {
    let Ok(socket) = UdpSocket::bind("127.0.0.1:53") else {
        eprintln!("SKIPPED: cannot bind port 53");
        return;
    };
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let reply = [&buf[..2.min(n)], &[0x81, 0, 0, 1, 0, 0, 0, 0, 0, 0]].concat();
            let _ = socket.send_to(&reply, from);
        }
    });
    let run = |extra: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
            .args(["127.0.0.1", "-p", "1", "--lang", "en", "--timeout", "400"])
            .args(extra)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(!run(&[]).contains("udp"));
    let said = run(&["--udp"]);
    assert!(said.contains("53/udp") && said.contains("domain"), "{said}");
}

#[test]
fn explaining_a_udp_service_does_not_call_it_tcp() {
    let explain = |port: &str| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_berzam"))
            .args(["--explain", port, "--lang", "en"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(explain("161").starts_with("161/udp"), "{}", explain("161"));
    assert!(explain("22").starts_with("22/tcp"));
}
