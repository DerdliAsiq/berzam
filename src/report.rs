//! CSV, XML, grep and HTML output, and the comparison with a saved scan. Banners and
//! certificate names come from the scanned host: each format escapes them its own way.

use crate::lang::{self, Lang, Source};
use crate::output::{self, Line};
use crate::parse;
use crate::scan::{Scan, State};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

fn lines(scan: &Scan, lang: Lang) -> impl Iterator<Item = Line<'_>> {
    scan.found.iter().map(move |f| output::line(f, lang))
}

fn identified(line: &Line) -> &'static str {
    match line.source() {
        Some(Source::Reply) => "reply",
        Some(Source::Guess) => "guess",
        Some(Source::Different) => "different",
        None => "",
    }
}

fn warnings(line: &Line) -> Vec<String> {
    let said = line.warnings.iter().map(|w| match w.action {
        Some(action) => format!("{} {action}", w.text),
        None => w.text.clone(),
    });
    said.collect()
}

/// Quoted, and never a formula when a spreadsheet opens the file.
fn csv_cell(text: &str) -> String {
    let guard = match text.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        true => "'",
        false => "",
    };
    format!("\"{guard}{}\"", text.replace('"', "\"\""))
}

pub fn csv(scan: &Scan, lang: Lang) -> String {
    let row = |cells: &[&str]| {
        let cells: Vec<String> = cells.iter().map(|c| csv_cell(c)).collect();
        cells.join(",") + "\n"
    };
    let mut out = row(&[
        "ip",
        "port",
        "protocol",
        "state",
        "service",
        "identified",
        "banner",
        "explanation",
        "warnings",
    ]);
    for line in lines(scan, lang) {
        out += &row(&[
            &line.f.ip.to_string(),
            &line.f.port.to_string(),
            output::protocol(line.f),
            output::state_key(line.f.state),
            line.service().unwrap_or(""),
            identified(&line),
            line.f.banner.as_deref().unwrap_or(""),
            line.explanation(lang),
            &warnings(&line).join(" "),
        ]);
    }
    out
}

/// For XML and HTML, in text and in attributes.
fn markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&apos;",
            // Not allowed in XML at all.
            '\u{fffe}' | '\u{ffff}' => {}
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

pub fn xml(scan: &Scan, lang: Lang) -> String {
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <berzam closed=\"{}\" filtered=\"{}\" skipped_hosts=\"{}\">\n",
        scan.closed, scan.filtered, scan.skipped_hosts
    );
    for line in lines(scan, lang) {
        out += &format!(
            "  <port ip=\"{}\" port=\"{}\" protocol=\"{}\" state=\"{}\" service=\"{}\" identified=\"{}\">\n",
            line.f.ip,
            line.f.port,
            output::protocol(line.f),
            output::state_key(line.f.state),
            markup(line.service().unwrap_or("")),
            identified(&line),
        );
        if let Some(banner) = &line.f.banner {
            out += &format!("    <banner>{}</banner>\n", markup(banner));
        }
        out += &format!(
            "    <explanation>{}</explanation>\n",
            markup(line.explanation(lang))
        );
        for warning in warnings(&line) {
            out += &format!("    <warning>{}</warning>\n", markup(&warning));
        }
        out += "  </port>\n";
    }
    out + "</berzam>\n"
}

/// One port on one line: address, state, service, source, banner, between tabs.
pub fn grep(scan: &Scan, lang: Lang) -> String {
    let mut out = String::new();
    for line in lines(scan, lang) {
        let banner = line.f.banner.as_deref().unwrap_or("");
        out += &format!(
            "{}{}\t{}\t{}\t{}\t{}\n",
            SocketAddr::new(line.f.ip, line.f.port),
            if line.f.udp { "/udp" } else { "" },
            output::state_key(line.f.state),
            line.service().unwrap_or("?"),
            identified(&line),
            banner.replace(char::is_control, " "),
        );
    }
    out
}

const STYLE: &str = "body{font:15px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem}\
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}\
.warn{color:#8a4b00;margin:.3rem 0 0}code{overflow-wrap:anywhere}\
@media(prefers-color-scheme:dark){body{background:#111;color:#eee}th,td{border-color:#333}.warn{color:#ffb454}}";

/// The whole report as one page that fetches nothing.
pub fn html(scan: &Scan, lang: Lang, target: &str) -> String {
    let title = format!("{}: {}", lang.text("report_title"), target);
    let mut out = format!(
        "<!DOCTYPE html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<h1>{}</h1>\n",
        lang.0,
        markup(&title),
        markup(&title)
    );
    out += &format!(
        "<p>{}: {} &nbsp; {}: {} &nbsp; {}: {}</p>\n",
        lang.text("open"),
        scan.found.iter().filter(|f| f.state == State::Open).count(),
        lang.text("closed"),
        scan.closed,
        lang.text("filtered"),
        scan.filtered
    );
    for (ip, guess) in output::guesses(scan, lang) {
        out += &format!("<p>{ip}: {}</p>\n", markup(guess));
    }
    out += "<table>\n<tr>";
    for column in [
        "col_host",
        "col_port",
        "col_state",
        "col_service",
        "col_explanation",
    ] {
        out += &format!("<th>{}</th>", markup(lang.text(column)));
    }
    out += "</tr>\n";
    for line in lines(scan, lang) {
        out += &format!(
            "<tr><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td><td>{}",
            line.f.ip,
            line.f.port,
            output::protocol(line.f),
            markup(lang.text(output::state_key(line.f.state))),
            markup(line.service().unwrap_or("?")),
            markup(line.explanation(lang)),
        );
        if let Some(banner) = line.banner(lang) {
            out += &format!(" <code>{}</code>", markup(banner));
        }
        for aside in &line.asides {
            out += &format!(" {}", markup(aside));
        }
        for warning in &line.warnings {
            out += &format!("<p class=\"warn\">! {}", markup(&warning.text));
            if let Some(action) = warning.action {
                out += &format!("<br>→ {}", markup(action));
            }
            out += "</p>";
        }
        out += "</td></tr>\n";
    }
    out += &format!(
        "</table>\n<p>{}</p>\n</body>\n</html>\n",
        markup(lang.text("not_a_vuln"))
    );
    out
}

#[derive(Debug, Default)]
pub struct Changes {
    pub opened: Vec<(IpAddr, u16)>,
    pub closed: Vec<(IpAddr, u16)>,
}

/// What opened and closed since the scan saved in `previous` (a `--json` report),
/// judged only where both scans looked. None if `previous` is not such a report.
pub fn changes(previous: &str, scan: &Scan, ips: &[IpAddr], ports: &[u16]) -> Option<Changes> {
    let previous: serde_json::Value = serde_json::from_str(previous).ok()?;
    let before: BTreeSet<(IpAddr, u16)> = previous["ports"]
        .as_array()?
        .iter()
        .filter(|p| p["state"] == "open" && p["protocol"] != "udp")
        .filter_map(|p| {
            let ip = p["ip"].as_str()?.parse().ok()?;
            Some((ip, u16::try_from(p["port"].as_u64()?).ok()?))
        })
        .collect();
    let looked_at = previous["ports_scanned"].as_str().and_then(parse::ports);
    let now: BTreeSet<(IpAddr, u16)> = scan
        .found
        .iter()
        .filter(|f| f.state == State::Open && !f.udp)
        .map(|f| (f.ip, f.port))
        .collect();
    let ips: BTreeSet<&IpAddr> = ips.iter().collect();
    let ports: BTreeSet<u16> = ports.iter().copied().collect();
    Some(Changes {
        opened: now
            .difference(&before)
            .filter(|(_, port)| {
                looked_at
                    .as_ref()
                    .is_none_or(|p| p.binary_search(port).is_ok())
            })
            .copied()
            .collect(),
        closed: before
            .difference(&now)
            .filter(|(ip, port)| ips.contains(ip) && ports.contains(port))
            .copied()
            .collect(),
    })
}

pub fn changes_text(changes: &Changes, file: &str, lang: Lang) -> String {
    let mut out = lang.text("since").replace("{f}", file);
    let marked = [
        ('+', "new_open", &changes.opened),
        ('-', "gone", &changes.closed),
    ];
    for (mark, key, ports) in marked {
        for &(ip, port) in ports {
            out += &format!(
                "\n{mark} {ip} {port}/tcp  {}  {}",
                lang::service(port).unwrap_or("?"),
                lang.text(key)
            );
        }
    }
    if changes.opened.is_empty() && changes.closed.is_empty() {
        out += &format!("\n{}", lang.text("unchanged"));
    }
    out
}
