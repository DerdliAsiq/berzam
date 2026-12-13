//! IPv6, link-local addresses, timing templates and the two firewall tests.
//! Listeners on loopback only; the raw socket tests need CAP_NET_RAW.

use berzam::scan::State;
use berzam::{parse, syn};
use socket2::{Domain, Protocol, Socket, Type};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::process::Command;
use std::time::Duration;

const WAIT: Duration = Duration::from_secs(1);

fn berzam(args: &[&str]) -> (Option<i32>, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_berzam"))
        .args(args)
        .args(["--lang", "en"])
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

fn syn_states(ip: IpAddr, ports: &[u16], config: &syn::Config) -> Vec<Option<State>> {
    let targets: Vec<SocketAddr> = ports.iter().map(|&p| SocketAddr::new(ip, p)).collect();
    let (answers, _) = syn::run(targets.clone().into_iter(), WAIT, config).unwrap();
    targets.iter().map(|t| answers.get(t).copied()).collect()
}

fn closed_port(ip: IpAddr) -> u16 {
    TcpListener::bind((ip, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn a_syn_scan_works_over_ipv6() {
    if !syn::available() {
        eprintln!("SKIPPED: no CAP_NET_RAW");
        return;
    }
    let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let Ok(listener) = TcpListener::bind((ip, 0)) else {
        eprintln!("SKIPPED: no IPv6 on loopback");
        return;
    };
    let ports = [listener.local_addr().unwrap().port(), closed_port(ip)];
    assert_eq!(
        syn_states(ip, &ports, &syn::Config::default()),
        [Some(State::Open), Some(State::Closed)]
    );
    let (code, said, errors) = berzam(&["::1", "-p", &ports[0].to_string(), "--syn"]);
    assert_eq!(code, Some(0));
    assert!(said.contains("open"), "{said}");
    assert!(errors.is_empty(), "{errors}");
}

#[test]
fn probes_can_leave_from_a_chosen_port_and_in_fragments() {
    if !syn::available() {
        eprintln!("SKIPPED: no CAP_NET_RAW");
        return;
    }
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let listener = TcpListener::bind((ip, 0)).unwrap();
    let ports = [listener.local_addr().unwrap().port(), closed_port(ip)];
    // Sees every TCP packet on loopback, ours among them.
    let mut watch = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)).unwrap();
    watch.set_read_timeout(Some(WAIT)).unwrap();
    // How often this network namespace has put a fragmented packet together again.
    let put_together = || -> u64 {
        let table = std::fs::read_to_string("/proc/net/snmp").unwrap();
        let mut ip = table.lines().filter_map(|line| line.strip_prefix("Ip: "));
        let (names, values) = (ip.next().unwrap(), ip.next().unwrap());
        let mut pairs = names.split(' ').zip(values.split(' '));
        let found = pairs.find(|(name, _)| *name == "ReasmOKs").unwrap();
        found.1.parse().unwrap()
    };
    for fragment in [false, true] {
        let before = put_together();
        let config = syn::Config {
            source_port: Some(20),
            fragment,
            ..syn::Config::default()
        };
        assert_eq!(
            syn_states(ip, &ports, &config),
            [Some(State::Open), Some(State::Closed)],
            "fragment: {fragment}"
        );
        let mut packet = [0u8; 128];
        let from_twenty = std::iter::from_fn(|| watch.read(&mut packet).ok().map(|_| packet))
            .any(|p| p[20..22] == [0, 20] && p[33] == 0x02);
        assert!(from_twenty, "fragment: {fragment}");
        if fragment {
            assert!(put_together() >= before + 2, "the probes were not cut");
        }
    }
}

#[test]
fn a_fragmented_probe_is_the_same_segment_in_two_pieces() {
    let segment: [u8; 24] = std::array::from_fn(|i| i as u8);
    let (from, to) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
    let [first, second] = syn::fragments(from, to, 0x1234, &segment);
    for part in [&first, &second] {
        assert_eq!((part[0], part[9]), (0x45, 6));
        assert_eq!(part[4..6], [0x12, 0x34]);
        assert_eq!(part[12..20], [192, 0, 2, 1, 192, 0, 2, 2]);
        assert_eq!(
            usize::from(u16::from_be_bytes([part[2], part[3]])),
            part.len()
        );
    }
    // "More fragments" at offset 0, then the rest at offset 8 (in units of 8).
    assert_eq!(
        (first[6..8].to_vec(), second[6..8].to_vec()),
        (vec![0x20, 0], vec![0, 1])
    );
    assert_eq!([&first[20..], &second[20..]].concat(), segment);
}

#[test]
fn firewall_tests_need_a_syn_scan() {
    for args in [
        ["127.0.0.1", "--source-port", "53"].as_slice(),
        &["127.0.0.1", "--fragment"],
    ] {
        assert_eq!(berzam(args).0, Some(2), "{args:?}");
    }
}

#[test]
fn timing_templates_set_the_three_speeds() {
    let slow = parse::timing("slow").unwrap();
    let normal = parse::timing("normal").unwrap();
    let fast = parse::timing("fast").unwrap();
    assert_eq!(normal, (1500, 2000, 10_000));
    assert!(
        slow.0 > normal.0 && slow.1 < normal.1 && slow.2 < normal.2,
        "{slow:?}"
    );
    assert!(
        fast.0 < normal.0 && fast.1 > normal.1 && fast.2 > normal.2,
        "{fast:?}"
    );
    assert_eq!(parse::timing("warp"), None);
    assert_eq!(
        berzam(&["127.0.0.1", "-p", "1", "--timing", "fast"]).0,
        Some(0)
    );
    assert_eq!(berzam(&["127.0.0.1", "--timing", "warp"]).0, Some(2));
}

/// Needs to add an address to loopback: only as root in a namespace of its own.
#[test]
fn a_link_local_address_is_scanned_through_its_card() {
    let added = syn::available()
        && Command::new("ip")
            .args(["-6", "addr", "add", "fe80::1/128", "dev", "lo", "nodad"])
            .status()
            .is_ok_and(|s| s.success());
    let (code, _, errors) = berzam(&["fe80::1", "-p", "1"]);
    assert_eq!(code, Some(2), "without a card it must be refused");
    assert!(errors.contains("fe80::1%"), "{errors}");
    assert_eq!(berzam(&["fe80::1%nonsense0", "-p", "1"]).0, Some(2));
    if !added {
        eprintln!("SKIPPED: cannot add an address to loopback");
        return;
    }
    let listener = TcpListener::bind(std::net::SocketAddrV6::new(
        "fe80::1".parse().unwrap(),
        0,
        0,
        1,
    ))
    .unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    for extra in [&[][..], &["--syn"]] {
        let args = [&["fe80::1%lo", "-p", &port][..], extra].concat();
        let (code, said, errors) = berzam(&args);
        assert_eq!(code, Some(0), "{errors}");
        assert!(
            said.contains(&format!("{port}/tcp")) && said.contains("open: 1"),
            "{said}{errors}"
        );
    }
}

/// Port 53 is often taken by a local resolver, and it is the one worth trying.
#[test]
fn a_source_port_that_another_program_holds_still_works() {
    if !syn::available() {
        eprintln!("SKIPPED: no CAP_NET_RAW");
        return;
    }
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let taken = TcpListener::bind((ip, 0)).unwrap();
    let listener = TcpListener::bind((ip, 0)).unwrap();
    let ports = [listener.local_addr().unwrap().port(), closed_port(ip)];
    let config = syn::Config {
        source_port: Some(taken.local_addr().unwrap().port()),
        ..syn::Config::default()
    };
    assert_eq!(
        syn_states(ip, &ports, &config),
        [Some(State::Open), Some(State::Closed)]
    );
}
