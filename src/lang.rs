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

/// The port whose explanation fits: what the banner says, else the port number.
/// A port with its own explanation keeps it, unless the server plainly speaks SSH.
pub fn identify(port: u16, banner: Option<&str>) -> u16 {
    let Some(banner) = banner.map(str::to_ascii_lowercase) else {
        return port;
    };
    let found = lines(SIGNATURES).find(|(_, text)| match text.strip_prefix('^') {
        Some(start) => banner.starts_with(start),
        None => banner.contains(text),
    });
    match found.and_then(|(id, _)| id.parse().ok()) {
        Some(id) if id == 22 || Lang("en").own(port).is_none() => id,
        _ => port,
    }
}

pub fn known_ports() -> Vec<u16> {
    services().keys().copied().collect()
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
