//! How long ports are waited for. Listeners opened here on 127.0.0.1 only.
use berzam::scan::{self, State};
use berzam::syn;
use socket2::{Domain, Socket, Type};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::time::{Duration, Instant};

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn opts(timeout_ms: u64, banners: bool) -> scan::Options {
    scan::Options {
        timeout: Duration::from_millis(timeout_ms),
        concurrency: 100,
        keep_all: true,
        banners,
        sni: None,
        scripts: &[],
        titles: false,
    }
}

/// A port that drops every new SYN, because its queue is full, until `accept` is
/// called once.
fn full_queue() -> (Socket, TcpStream, u16) {
    let listener = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    listener.bind(&SocketAddr::new(LOCAL, 0).into()).unwrap();
    listener.listen(0).unwrap();
    let port = listener.local_addr().unwrap().as_socket().unwrap().port();
    let filler = TcpStream::connect((LOCAL, port)).unwrap();
    (listener, filler, port)
}

fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Accepts everyone and says `greeting` after `delay`, or nothing at all.
fn server(delay: Duration, greeting: &'static [u8]) -> u16 {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for mut c in server.incoming().flatten() {
            std::thread::sleep(delay);
            let _ = c.write_all(greeting);
            held.push(c);
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_port_is_asked_again_when_it_had_little_time() {
    let (listener, _filler, port) = full_queue();
    let room = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        let _first = listener.accept().unwrap();
        (listener, _first)
    });
    let result = scan::scan(&[LOCAL], &[port], &opts(600, false)).await;
    assert_eq!(result.found[0].state, State::Open);
    drop(room.join().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_quick_host_is_not_waited_for_long() {
    let (_listener, _filler, silent) = full_queue();
    let ports = [closed_port(), silent];
    let start = Instant::now();
    let result = scan::scan(&[LOCAL], &ports, &opts(1500, false)).await;
    let took = start.elapsed();
    assert_eq!((result.closed, result.filtered), (1, 1));
    assert!(took < Duration::from_millis(1200), "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_greeting_is_not_waited_for_in_full() {
    let port = server(Duration::ZERO, b"");
    let start = Instant::now();
    let result = scan::scan(&[LOCAL], &[port], &opts(1500, true)).await;
    let took = start.elapsed();
    assert_eq!(result.found[0].state, State::Open);
    assert!(took < Duration::from_millis(1000), "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_longer_timeout_also_waits_longer_for_a_greeting() {
    let port = server(Duration::from_millis(800), b"SSH-2.0-Slow\r\n");
    let result = scan::scan(&[LOCAL], &[port], &opts(3000, true)).await;
    assert_eq!(result.found[0].banner.as_deref(), Some("SSH-2.0-Slow"));
}

#[test]
fn a_low_open_file_limit_is_raised() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = server.local_addr().unwrap().port().to_string();
    let mut child = Command::new("sh")
        .args(["-c", r#"ulimit -Sn 128; exec "$0" "$@""#])
        .arg(env!("CARGO_BIN_EXE_berzam"))
        .args(["127.0.0.1", "-p", &port, "--timeout", "5000"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    // While the connection is held the scanner is still running.
    let connection = server.accept().unwrap();
    let limits = std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
    drop(connection);
    child.wait().unwrap();
    let mut fields = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))
        .unwrap()
        .split_whitespace();
    let (soft, hard) = (fields.next(), fields.next());
    assert_eq!(soft, hard, "soft limit was not raised to the hard one");
}

/// Needs CAP_NET_RAW, like the other SYN tests. The first port is free again for
/// the second SYN and the second port only for the third one.
#[test]
fn a_syn_scan_asks_again_while_asking_again_helps() {
    if !syn::available() {
        eprintln!("SKIPPED: no CAP_NET_RAW");
        return;
    }
    let (first, _a, early) = full_queue();
    let (second, _b, late) = full_queue();
    let room = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        let x = first.accept().unwrap();
        std::thread::sleep(Duration::from_millis(550));
        let y = second.accept().unwrap();
        (first, second, x, y)
    });
    let targets = [early, late].map(|port| SocketAddr::new(LOCAL, port));
    let config = syn::Config {
        rate: 1000,
        ..syn::Config::default()
    };
    let (answers, _) = syn::run(targets.into_iter(), Duration::from_secs(1), &config).unwrap();
    assert_eq!(answers.len(), 2, "{answers:?}");
    drop(room.join().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn asking_again_does_not_wait_for_slow_greetings() {
    let slow = server(Duration::ZERO, b"");
    let (_listener, _filler, silent) = full_queue();
    let ports = [closed_port(), slow, silent];
    let start = Instant::now();
    // The greeting is waited for 1 s; the silent port twice for 600 ms.
    scan::scan(&[LOCAL], &ports, &opts(3000, true)).await;
    let took = start.elapsed();
    assert!(took < Duration::from_millis(1450), "{took:?}");
}

/// Six ports answer only when asked again, which is loss. Two more answer later still:
/// only the sweep over the silent ones, made because of that loss, finds them.
#[tokio::test(flavor = "multi_thread")]
async fn silent_ports_are_swept_again_once_loss_is_seen() {
    let early: Vec<_> = (0..6).map(|_| full_queue()).collect();
    let late: Vec<_> = (0..2).map(|_| full_queue()).collect();
    let mut ports: Vec<u16> = early.iter().chain(&late).map(|q| q.2).collect();
    // Held together so that no number is handed out twice. With these fifty, the
    // sixty-fourth finished probe is the last of the six, and the loss is counted.
    let closed: Vec<_> = (0..50)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    ports.extend(closed.iter().map(|l| l.local_addr().unwrap().port()));
    drop(closed);
    let free = |queues: Vec<(Socket, TcpStream, u16)>, after: u64| {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(after));
            let taken: Vec<_> = queues.iter().map(|q| q.0.accept().unwrap()).collect();
            (queues, taken)
        })
    };
    let held = [free(early, 150), free(late, 450)];
    let opts = scan::Options {
        concurrency: 64,
        ..opts(900, false)
    };
    let result = scan::scan(&[LOCAL], &ports, &opts).await;
    let open = result
        .found
        .iter()
        .filter(|f| f.state == State::Open)
        .count();
    assert_eq!(open, 8, "filtered: {}", result.filtered);
    for thread in held {
        drop(thread.join().unwrap());
    }
}
