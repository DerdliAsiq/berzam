//! Everything that reads bytes from the network or the user, fed with noise. A
//! panic or an unclean text fails the test. Fixed seeds, so a failure repeats.

use crate::{discovery, lang, names, parse, scan, script, syn, tls, udp};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

/// xorshift: enough for noise, and no dependency.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn bytes(&mut self, longest: usize) -> Vec<u8> {
        let length = self.below(longest + 1);
        (0..length).map(|_| self.next() as u8).collect()
    }

    /// A real sample with a few places changed, so that it gets past the first
    /// checks of a parser; sometimes plain noise.
    fn spoil(&mut self, sample: &[u8]) -> Vec<u8> {
        if self.below(5) == 0 {
            return self.bytes(600);
        }
        let mut out = sample.to_vec();
        for _ in 0..=self.below(8) {
            if out.is_empty() {
                break;
            }
            let at = self.below(out.len());
            match self.below(4) {
                0 => out[at] = self.next() as u8,
                1 => out.truncate(at),
                2 => out.insert(at, self.next() as u8),
                _ => {
                    let tail = out[at..].to_vec();
                    out.extend(tail);
                }
            }
            out.truncate(4000);
        }
        out
    }
}

/// What may reach the terminal.
fn printable(text: &str) {
    assert!(text.chars().count() <= 80, "too long: {text:?}");
    let hidden =
        |c: char| c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    assert!(!text.chars().any(hidden), "unclean: {text:?}");
}

const PAGE: &[u8] = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<title>\xc3\xb6 panel</title>";
const MYSQL: &[u8] = b"\x4a\x00\x00\x00\x0a8.0.36\x00\x08\x00\x00\x00abc";
const SSH: &[u8] = b"SSH-2.0-OpenSSH_9.9\r\n";

#[test]
fn banners_and_titles() {
    let mut noise = Noise(1);
    for _ in 0..20_000 {
        for sample in [PAGE, MYSQL, SSH] {
            let data = noise.spoil(sample);
            if let Some(banner) = scan::banner_from(&data) {
                printable(&banner);
                lang::recognise(80, Some(&banner), false);
                lang::recognise(21, Some(&banner), true);
                crate::output::product(&banner);
            }
            if let Some(title) = scan::html_title(&data) {
                printable(&title);
            }
        }
    }
}

#[test]
fn certificates() {
    let made = rcgen::generate_simple_self_signed(vec!["fuzz.example".into()]).unwrap();
    let sample = made.cert.der().to_vec();
    assert!(tls::parse(&sample, "TLSv1_3".into()).is_some());
    let mut noise = Noise(2);
    for _ in 0..20_000 {
        if let Some(cert) = tls::parse(&noise.spoil(&sample), "TLSv1_3".into()) {
            printable(&cert.name);
            printable(&cert.issuer);
        }
    }
}

#[test]
fn packets() {
    let mut sample = vec![0u8; 40];
    sample[0] = 0x45;
    sample[9] = 6;
    sample[33] = 0x12;
    let mut noise = Noise(3);
    for _ in 0..100_000 {
        syn::parse_reply(&noise.spoil(&sample), 0);
    }
}

#[test]
fn what_the_user_and_the_system_type() {
    let mut noise = Noise(4);
    let pick = |noise: &mut Noise, alphabet: &[u8]| -> String {
        let length = noise.below(24);
        (0..length)
            .map(|_| alphabet[noise.below(alphabet.len())] as char)
            .collect()
    };
    for _ in 0..20_000 {
        if let Some(ports) = parse::ports(&pick(&mut noise, b"0123456789,- x")) {
            assert!(!ports.is_empty() && !ports.contains(&0));
        }
        parse::cidr(&pick(&mut noise, b"0123456789./ x"));
        discovery::arp_complete(&pick(&mut noise, b"0123456789. x:\n"));
    }
}

#[test]
fn checks_against_nonsense() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = server.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut noise = Noise(5);
        let samples: [&[u8]; 4] = [
            b"220 ready\r\n230-hello\r\n230 ok\r\n",
            b"-NOAUTH Authentication required.\r\n",
            b"\x00\x00\x00\x80\xfeSMB\x40\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
            PAGE,
        ];
        for mut client in server.incoming().flatten() {
            let sample = samples[noise.below(samples.len())];
            let reply = noise.spoil(sample);
            let _ = client.write_all(&reply);
            let _ = client.shutdown(std::net::Shutdown::Write);
            // Read what was asked, so that closing does not reset the connection.
            let _ = client.set_read_timeout(Some(Duration::from_millis(5)));
            let _ = client.read(&mut [0; 512]);
        }
    });
    for script in script::builtins() {
        for _ in 0..100 {
            for note in script::execute(&script, addr, Duration::from_millis(200)) {
                printable(&note.text);
            }
        }
    }
}

#[test]
fn datagrams() {
    let sample = [
        0x42, 0x42, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, b'a', 0, 0, 12, 0, 1, 0, 0, 0, 9, 0, 2,
        0xc0, 12,
    ];
    let mut noise = Noise(9);
    for _ in 0..100_000 {
        let spoiled = noise.spoil(&sample);
        if let Some(name) = names::parse_ptr(&spoiled) {
            printable(&name);
        }
        for (_, kind) in udp::SERVICES {
            if let Some(banner) = udp::parse(kind, &spoiled).banner {
                printable(&banner);
            }
        }
    }
}
