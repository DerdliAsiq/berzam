use crate::guess;
use crate::lang::{self, Identity, Lang, Source};
use crate::scan::{Finding, Scan, State};
use crate::script::{Level, Note};
use crate::tls::{self, Cert};
use serde_json::json;
use std::net::IpAddr;
use std::time::Duration;

/// Something to worry about, and what to do about it.
pub(crate) struct Warning {
    pub text: String,
    /// None for a user's script: we do not know what it found.
    pub action: Option<&'static str>,
}

fn warning(key: &str, lang: Lang) -> Warning {
    Warning {
        text: lang.text(key).to_string(),
        action: Some(lang.text(&format!("{key}_do"))),
    }
}

/// What a beginner should hear about a certificate, if anything.
fn cert_problem(cert: &Cert, lang: Lang) -> Option<Warning> {
    match cert.days_left {
        ..0 => Some(warning("cert_expired", lang)),
        0..=30 => {
            let mut said = warning("cert_expiring", lang);
            said.text = said.text.replace("{d}", &cert.days_left.to_string());
            Some(said)
        }
        _ => None,
    }
}

/// A finding as the user reads it. Our scripts give keys; a user's script gives text.
fn say(note: &Note, lang: Lang) -> String {
    match (note.builtin, note.level) {
        (false, _) => format!("{}: {}", note.script, note.text),
        (true, Level::Quote) => format!("«{}»", note.text),
        (true, _) => lang.text(&note.text).to_string(),
    }
}

/// What one port says to the user, the same in every output format.
pub(crate) struct Line<'a> {
    pub f: &'a Finding,
    pub found: Identity,
    pub warnings: Vec<Warning>,
    /// Script findings that are not warnings.
    pub asides: Vec<String>,
}

pub(crate) fn line(f: &Finding, lang: Lang) -> Line<'_> {
    // What a check found out by speaking the protocol beats the greeting.
    let probed = f.notes.iter().find(|n| n.level == Level::Service);
    let found = match probed.and_then(|n| n.text.parse().ok()) {
        Some(id) => lang::probed(f.port, id),
        None => lang::recognise(f.port, f.banner.as_deref(), f.http),
    };
    let mut warnings: Vec<Warning> = f
        .cert
        .as_ref()
        .and_then(|c| cert_problem(c, lang))
        .into_iter()
        .collect();
    if found.source == Source::Different {
        let usual = lang::service(f.port).unwrap_or("?");
        let mut said = warning("port_mismatch", lang);
        said.text = said
            .text
            .replace("{p}", &f.port.to_string())
            .replace("{e}", usual);
        warnings.push(said);
    }
    let mut asides = Vec::new();
    for note in f.notes.iter().filter(|n| n.level != Level::Service) {
        if note.level != Level::Warn {
            asides.push(say(note, lang));
        } else if note.builtin {
            warnings.push(warning(&note.text, lang));
        } else {
            warnings.push(Warning {
                text: say(note, lang),
                action: None,
            });
        }
    }
    Line {
        f,
        found,
        warnings,
        asides,
    }
}

impl Line<'_> {
    pub(crate) fn service(&self) -> Option<&'static str> {
        self.found.id.and_then(lang::service)
    }

    /// Short explanation of what answers, or that we do not know it.
    pub(crate) fn explanation(&self, lang: Lang) -> &'static str {
        match self.found.id {
            Some(id) => lang
                .port(id)
                .map_or(lang.text("unknown_port"), |port| port.0),
            None => lang.text("unknown_reply"),
        }
    }

    /// A closed or silent port has told us nothing, so it has no source.
    pub(crate) fn source(&self) -> Option<Source> {
        (self.f.state == State::Open).then_some(self.found.source)
    }

    pub(crate) fn banner(&self, lang: Lang) -> Option<&str> {
        let unread = self.f.state == State::Open
            && self.f.banner.is_none()
            && self.f.cert.is_none()
            && tls::PORTS.contains(&self.f.port);
        match self.f.banner.as_deref() {
            None if unread => Some(lang.text("tls_no_banner")),
            banner => banner,
        }
    }
}

fn source_key(source: Source) -> &'static str {
    match source {
        Source::Reply => "source_reply",
        Source::Guess => "source_guess",
        Source::Different => "source_different",
    }
}

pub(crate) fn state_key(state: State) -> &'static str {
    match state {
        State::Open => "open",
        State::Closed => "closed",
        State::Filtered => "filtered",
    }
}

/// The guessed system of each host that shows clear signs of one.
pub(crate) fn guesses(scan: &Scan, lang: Lang) -> Vec<(IpAddr, &'static str)> {
    let mut hosts: Vec<(IpAddr, Vec<&Finding>)> = Vec::new();
    // `found` is sorted by address.
    for f in scan.found.iter().filter(|f| f.state == State::Open) {
        match hosts.last_mut() {
            Some((ip, ports)) if *ip == f.ip => ports.push(f),
            _ => hosts.push((f.ip, vec![f])),
        }
    }
    hosts
        .into_iter()
        .filter_map(|(ip, ports)| {
            let key = guess::os(&ports, scan.ttl.get(&ip).copied())?;
            Some((ip, lang.text(key)))
        })
        .collect()
}

/// Pads by characters, so that non-ASCII words stay aligned.
fn cell(text: &str, width: usize) -> String {
    format!("{text:<width$}  ")
}

/// `common_only` is the target as typed, when only the default ports were scanned.
pub fn table(scan: &Scan, lang: Lang, show_host: bool, common_only: Option<&str>) -> String {
    let mut out = String::new();
    if !scan.found.is_empty() {
        let lines: Vec<Line> = scan.found.iter().map(|f| line(f, lang)).collect();
        let mut rows = vec![[
            "col_port",
            "col_state",
            "col_service",
            "col_source",
            "col_explanation",
        ]
        .map(|k| lang.text(k).to_string())];
        let mut hosts = vec![lang.text("col_host").to_string()];
        for line in &lines {
            rows.push([
                format!("{}/tcp", line.f.port),
                lang.text(state_key(line.f.state)).to_string(),
                line.service().unwrap_or("?").to_string(),
                line.source()
                    .map_or("", |source| lang.text(source_key(source)))
                    .to_string(),
                line.explanation(lang).to_string(),
            ]);
            hosts.push(line.f.ip.to_string());
        }
        let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
        let widths = [width(0), width(1), width(2), width(3)];
        let host_width = hosts.iter().map(|h| h.chars().count()).max().unwrap_or(0);
        // The first row is the heading, which has no line of its own.
        let under = std::iter::once(None).chain(lines.iter().map(Some));
        for ((row, host), line) in rows.iter().zip(&hosts).zip(under) {
            if show_host {
                out += &cell(host, host_width);
            }
            for i in 0..4 {
                out += &cell(&row[i], widths[i]);
            }
            out += &row[4];
            let Some(line) = line else {
                out.push('\n');
                continue;
            };
            if let Some(banner) = line.banner(lang) {
                out += &format!("  [{banner}]");
            }
            for aside in &line.asides {
                out += &format!("  {aside}");
            }
            out.push('\n');
            for warning in &line.warnings {
                out += &format!("         ! {}\n", warning.text);
                if let Some(action) = warning.action {
                    out += &format!("         → {action}\n");
                }
            }
        }
        out.push('\n');
    }
    for (ip, guess) in guesses(scan, lang) {
        if show_host {
            out += &format!("{ip}: ");
        }
        out += &format!("{guess}\n");
    }

    let open: Vec<_> = scan
        .found
        .iter()
        .filter(|f| f.state == State::Open)
        .collect();
    out += &format!(
        "{}: {}  {}: {}  {}: {}\n",
        lang.text("open"),
        open.len(),
        lang.text("closed"),
        scan.closed,
        lang.text("filtered"),
        scan.filtered
    );
    if scan.skipped_hosts > 0 {
        let skipped = lang.text("skipped");
        out += &skipped.replace("{n}", &scan.skipped_hosts.to_string());
        out.push('\n');
    }
    let explainable = open
        .iter()
        .filter_map(|f| line(f, lang).found.id)
        .find(|&id| lang.port(id).is_some());
    if let Some(id) = explainable {
        out += &format!(
            "{}\n{} berzam --explain {id} --lang {}\n",
            lang.text("not_a_vuln"),
            lang.text("more"),
            lang.0
        );
    } else if !open.is_empty() {
        out += &format!("{}\n", lang.text("not_a_vuln"));
    } else if scan.closed == 0 && (scan.filtered > 0 || scan.skipped_hosts > 0) {
        out += &format!("{}\n", lang.text("no_answer"));
    } else {
        out += &format!("{}\n", lang.text("none_open"));
    }
    // Not for a silent host or a whole network: all ports there could take hours.
    let answered = !show_host && open.len() + scan.closed > 0;
    if let Some(target) = common_only.filter(|_| answered) {
        out += &format!(
            "{} berzam {target} -p 1-65535 --lang {}\n",
            lang.text("all_ports"),
            lang.0
        );
    }
    out
}

/// Colours a table for a terminal: warnings yellow, the open state green. Banners
/// are cleaned of control characters, so they cannot add codes of their own.
pub fn paint(table: &str, lang: Lang) -> String {
    let open = lang.text("open");
    let lines = table.split('\n').map(|line| {
        if line.starts_with("         ! ") {
            return format!("\u{1b}[33m{line}\u{1b}[0m");
        }
        // The state is the word after the first "/tcp" and its padding.
        let state = line.find("/tcp ").and_then(|at| {
            let rest = line[at + 4..].trim_start_matches(' ');
            rest.starts_with(open).then(|| line.len() - rest.len())
        });
        match state {
            Some(at) => format!(
                "{}\u{1b}[32m{open}\u{1b}[0m{}",
                &line[..at],
                &line[at + open.len()..]
            ),
            None => line.to_string(),
        }
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// A warning for a scan that may take long. None if it cannot.
pub fn long_scan(worst: Duration, lang: Lang, syn_would_help: bool) -> Option<String> {
    let secs = worst.as_secs();
    let (amount, unit) = match secs {
        0..30 => return None,
        30..120 => (secs, "unit_sec"),
        120..7200 => ((secs + 30) / 60, "unit_min"),
        _ => ((secs + 1800) / 3600, "unit_hour"),
    };
    let time = format!("{amount} {}", lang.text(unit));
    let mut warning = lang.text("long_scan").replace("{t}", &time);
    if syn_would_help {
        warning = format!("{warning} {}", lang.text("try_syn"));
    }
    Some(warning)
}

/// The program and its version, where a greeting or `Server` header says both.
pub fn product(banner: &str) -> Option<(String, String)> {
    let starts_with_digit = |v: &str| v.starts_with(|c: char| c.is_ascii_digit());
    let named = |name: &str, version: &str| {
        let version = version.trim_end_matches([')', ',', ';']);
        (!name.is_empty() && starts_with_digit(version))
            .then(|| (name.to_string(), version.to_string()))
    };
    if let Some(software) = banner.strip_prefix("SSH-2.0-") {
        let (name, version) = software.split(' ').next()?.split_once('_')?;
        return named(name, version);
    }
    if banner.contains("MariaDB") {
        let version = banner.strip_prefix("5.5.5-").unwrap_or(banner);
        return named("MariaDB", version.split('-').next()?);
    }
    if let Some(version) = banner.strip_prefix("MySQL ") {
        return named("MySQL", version);
    }
    // "nginx/1.24.0", and "220 (vsFTPd 3.0.5)".
    let first = banner.split(' ').next()?;
    if let Some((name, version)) = first.split_once('/') {
        if name.chars().all(|c| c.is_ascii_alphabetic() || c == '-') {
            return named(name, version);
        }
    }
    let inside = banner.split_once('(')?.1.split_once(')')?.0;
    let (name, version) = inside.split_once(' ')?;
    named(name, version)
}

/// "1-1024,3306": what `parse::ports` reads back.
fn ranges(ports: &[u16]) -> String {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for &port in ports {
        match ranges.last_mut() {
            Some((_, last)) if last.checked_add(1) == Some(port) => *last = port,
            _ => ranges.push((port, port)),
        }
    }
    let written: Vec<String> = ranges
        .iter()
        .map(|&(a, b)| match a == b {
            true => a.to_string(),
            false => format!("{a}-{b}"),
        })
        .collect();
    written.join(",")
}

pub fn json(scan: &Scan, lang: Lang) -> String {
    let ports: Vec<_> = scan
        .found
        .iter()
        .map(|f| {
            let line = line(f, lang);
            json!({
                "ip": f.ip.to_string(),
                "port": f.port,
                "protocol": "tcp",
                "state": state_key(f.state),
                "service": line.service(),
                "identified": line.source().map(|source| match source {
                    Source::Reply => "reply",
                    Source::Guess => "guess",
                    Source::Different => "different",
                }),
                "banner": f.banner,
                "cert": f.cert.as_ref().map(|c| json!({
                    "name": c.name,
                    "issuer": c.issuer,
                    "self_signed": c.self_signed,
                    "expires_in_days": c.days_left,
                    "tls": c.version,
                })),
                "product": f.banner.as_deref().and_then(product).map(|p| p.0),
                "version": f.banner.as_deref().and_then(product).map(|p| p.1),
                "scripts": f.notes.iter().filter(|n| n.level != Level::Service).map(|n| json!({
                    "name": n.script,
                    "level": match n.level {
                        Level::Warn => "warn",
                        Level::Info => "info",
                        Level::Quote => "quote",
                        Level::Service => "service",
                    },
                    "text": if n.builtin && n.level != Level::Quote {
                        lang.text(&n.text)
                    } else {
                        &n.text
                    },
                })).collect::<Vec<_>>(),
                "warnings": line.warnings.iter().map(|w| json!({
                    "text": w.text,
                    "action": w.action,
                })).collect::<Vec<_>>(),
                "explanation": line.found.id.and_then(|id| lang.port(id)).map(|p| p.0),
            })
        })
        .collect();
    let guesses: Vec<_> = guesses(scan, lang)
        .into_iter()
        .map(|(ip, guess)| json!({"ip": ip.to_string(), "guess": guess}))
        .collect();
    let report = json!({
        "ports": ports,
        "closed": scan.closed,
        "filtered": scan.filtered,
        "skipped_hosts": scan.skipped_hosts,
        "ports_scanned": ranges(&scan.ports),
        "os_guesses": guesses,
    });
    serde_json::to_string_pretty(&report).expect("plain JSON values")
}
