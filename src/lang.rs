//! Texts live in lang/<code>.txt as `key=value` lines. A port's key is its number
//! and its value is `short|detail`. A literal `\n` in a value is a line break.

use std::collections::HashMap;
use std::sync::OnceLock;

/// First port of the range systems hand out on demand (IANA).
const TEMPORARY: u16 = 49152;

pub const CODES: [&str; 3] = ["tr", "az", "en"];
const FILES: [&str; 3] = [
    include_str!("../lang/tr.txt"),
    include_str!("../lang/az.txt"),
    include_str!("../lang/en.txt"),
];
const SERVICES: &str = include_str!("../lang/services.txt");
/// Which advice a port gets.
const ADVICE: &str = include_str!("../lang/advice.txt");
/// Our own `port=text` hints. `^` means the banner starts with the text.
const SIGNATURES: &str = include_str!("../lang/signatures.txt");

#[derive(Clone, Copy)]
pub struct Lang(pub &'static str);

/// "tr_TR.UTF-8" is Turkish. Anything we do not speak is English.
pub fn from_locale(locale: &str) -> Lang {
    let code = locale.split(['_', '.', '@', '-']).next().unwrap_or("");
    Lang(CODES.iter().find(|&&c| c == code).copied().unwrap_or("en"))
}

fn lines(file: &'static str) -> impl Iterator<Item = (&'static str, &'static str)> {
    file.lines().filter_map(|l| l.split_once('='))
}

fn table(code: &str) -> &'static HashMap<&'static str, String> {
    static TABLES: OnceLock<[HashMap<&'static str, String>; 3]> = OnceLock::new();
    let tables = TABLES.get_or_init(|| {
        FILES.map(|f| lines(f).map(|(k, v)| (k, v.replace("\\n", "\n"))).collect())
    });
    let english = CODES.len() - 1;
    &tables[CODES.iter().position(|&c| c == code).unwrap_or(english)]
}

/// All `key=value` keys of one language file.
pub fn keys(code: &str) -> Vec<&'static str> {
    table(code).keys().copied().collect()
}

impl Lang {
    fn get(self, key: &str) -> Option<&'static str> {
        table(self.0)
            .get(key)
            .or_else(|| table("en").get(key))
            .map(String::as_str)
    }

    pub fn text(self, key: &str) -> &'static str {
        self.get(key).unwrap_or("?")
    }

    /// Short and detailed explanation of a well-known port, or of the range of
    /// temporary ports it is in.
    pub fn port(self, port: u16) -> Option<(&'static str, &'static str)> {
        self.own(port)
            .or_else(|| self.get("high_port").filter(|_| port >= TEMPORARY))?
            .split_once('|')
    }

    /// What to do if this port is open.
    pub fn advice(self, port: u16) -> &'static str {
        let port = port.to_string();
        let group = lines(ADVICE)
            .find(|(_, ports)| ports.split(',').any(|p| p == port))
            .map_or("default", |(group, _)| group);
        self.text(&format!("advice_{group}"))
    }

    /// The explanation written for this very port.
    fn own(self, port: u16) -> Option<&'static str> {
        self.get(&port.to_string())
    }
}

fn services() -> &'static HashMap<u16, &'static str> {
    static MAP: OnceLock<HashMap<u16, &'static str>> = OnceLock::new();
    MAP.get_or_init(|| {
        lines(SERVICES)
            .filter_map(|(k, v)| Some((k.parse().ok()?, v)))
            .collect()
    })
}

pub fn service(port: u16) -> Option<&'static str> {
    services().get(&port).copied()
}

/// Where a port's name and explanation come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The reply says so.
    Reply,
    /// Only the port number: nothing was heard, or nothing that settles it.
    Guess,
    /// The reply is not what one expects on this port.
    Different,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// The port whose name and explanation fit. None for a program we do not know.
    pub id: Option<u16>,
    pub source: Source,
}

const WEB: u16 = 80;

/// Protocols where the server speaks first: the usual port, other ports for the same
/// protocol, and how a first line may start. Anything else there is not that protocol.
type Greeter = (u16, &'static [u16], &'static [&'static str]);
const GREETERS: [Greeter; 7] = [
    (21, &[990, 2121], &["220", "120", "421"]),
    (22, &[2222], &["ssh-"]),
    (25, &[465, 587], &["220", "421", "554"]),
    (110, &[995], &["+ok", "-err"]),
    (143, &[993], &["* ok", "* preauth", "* bye"]),
    (3306, &[33060], &["mysql ", "5.5.5-", "host "]),
    (5900, &[], &["rfb "]),
];

/// Ports where any web server is what one expects.
const WEB_PORTS: [u16; 11] = [80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888];

fn greeter(port: u16) -> Option<&'static Greeter> {
    GREETERS
        .iter()
        .find(|(usual, others, _)| *usual == port || others.contains(&port))
}

/// The first signature the banner fits.
fn signature(banner: &str) -> Option<u16> {
    lines(SIGNATURES)
        .filter_map(|(id, text)| Some((id.parse().ok()?, text)))
        .find(|(_, text)| match text.strip_prefix('^') {
            Some(start) => banner.starts_with(start),
            None => banner.contains(text),
        })
        .map(|(id, _)| id)
}

/// What answers on `port`. `http` says the banner came in an HTTP reply.
pub fn recognise(port: u16, banner: Option<&str>, http: bool) -> Identity {
    let banner = banner.map(str::to_ascii_lowercase);
    // A web server is one, whatever words its name has.
    let said = if http {
        Some(WEB)
    } else {
        banner.as_deref().and_then(signature)
    };
    let found = |id, source| Identity {
        id: Some(id),
        source,
    };
    let own = Lang("en").own(port).is_some();
    match (said, greeter(port)) {
        (None, Some((_, _, starts))) => match &banner {
            Some(line) if !starts.iter().any(|start| line.starts_with(start)) => Identity {
                id: None,
                source: Source::Different,
            },
            _ => found(port, Source::Guess),
        },
        (None, None) => found(port, Source::Guess),
        (Some(said), Some(&(usual, ..))) if said == usual => found(port, Source::Reply),
        (Some(said), Some(_)) => found(said, Source::Different),
        (Some(said), None) if !own => found(said, Source::Reply),
        (Some(WEB), None) if WEB_PORTS.contains(&port) => found(port, Source::Reply),
        // Many services talk HTTP (Windows management, search databases): keep the name.
        (Some(WEB), None) => found(port, Source::Guess),
        (Some(said), None) if said == port => found(port, Source::Reply),
        (Some(said), None) => found(said, Source::Different),
    }
}

/// A check spoke the service's own protocol and got the answer of port `id`.
pub fn probed(port: u16, id: u16) -> Identity {
    let usual = greeter(port).map(|&(usual, ..)| usual);
    let expected = port == id || usual == Some(id) || Lang("en").own(port).is_none();
    Identity {
        id: Some(if usual == Some(id) { port } else { id }),
        source: if expected {
            Source::Reply
        } else {
            Source::Different
        },
    }
}

/// Whether to send an HTTP request to a port that stayed silent: only where a greeting
/// was expected or nothing is known. Never to printers, which print what they receive.
pub fn may_ask_web(port: u16) -> bool {
    !(9100..=9107).contains(&port) && (greeter(port).is_some() || Lang("en").own(port).is_none())
}

pub fn known_ports() -> Vec<u16> {
    services().keys().copied().collect()
}

/// What is scanned without `-p`: 1-1024 and the explained TCP ports.
pub fn default_ports() -> Vec<u16> {
    // Explained for `--udp`; nobody serves them over TCP.
    const UDP_ONLY: [u16; 2] = [1900, 5353];
    let known = known_ports()
        .into_iter()
        .filter(|port| !UDP_ONLY.contains(port));
    let mut ports: Vec<u16> = (1..=1024).chain(known).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_signature_has_an_explanation() {
        for (id, _) in lines(SIGNATURES) {
            assert!(Lang("en").port(id.parse().unwrap()).is_some(), "{id}");
        }
    }
}
