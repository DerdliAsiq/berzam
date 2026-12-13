use crate::lang::{self, Lang};
use crate::scan::{Scan, State};
use crate::tls::{self, Cert};
use serde_json::json;
use std::time::Duration;

/// What a beginner should hear about a certificate, if anything.
fn cert_problem(cert: &Cert, lang: Lang) -> Option<String> {
    match cert.days_left {
        ..0 => Some(lang.text("cert_expired").to_string()),
        0..=30 => Some(
            lang.text("cert_expiring")
                .replace("{d}", &cert.days_left.to_string()),
        ),
        _ => None,
    }
}

fn state_key(state: State) -> &'static str {
    match state {
        State::Open => "open",
        State::Closed => "closed",
        State::Filtered => "filtered",
    }
}

/// Pads by characters, so that non-ASCII words stay aligned.
fn cell(text: &str, width: usize) -> String {
    format!("{text:<width$}  ")
}

/// `common_only` is the target as typed, when only the default ports were scanned.
pub fn table(scan: &Scan, lang: Lang, show_host: bool, common_only: Option<&str>) -> String {
    let mut out = String::new();
    if !scan.found.is_empty() {
        let mut rows = vec![["col_port", "col_state", "col_service", "col_explanation"]
            .map(|k| lang.text(k).to_string())];
        let mut banners = vec![None];
        let mut problems = vec![None];
        let mut hosts = vec![lang.text("col_host").to_string()];
        for f in &scan.found {
            let id = lang::identify(f.port, f.banner.as_deref());
            rows.push([
                format!("{}/tcp", f.port),
                lang.text(state_key(f.state)).to_string(),
                lang::service(id).unwrap_or("?").to_string(),
                lang.port(id)
                    .map_or(lang.text("unknown_port"), |p| p.0)
                    .to_string(),
            ]);
            let unread = f.state == State::Open
                && f.banner.is_none()
                && f.cert.is_none()
                && tls::PORTS.contains(&f.port);
            problems.push(f.cert.as_ref().and_then(|c| cert_problem(c, lang)));
            banners.push(match f.banner.as_deref() {
                None if unread => Some(lang.text("tls_no_banner")),
                banner => banner,
            });
            hosts.push(f.ip.to_string());
        }
        let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
        let widths = [width(0), width(1), width(2)];
        let host_width = hosts.iter().map(|h| h.chars().count()).max().unwrap_or(0);
        let lines = rows.iter().zip(&banners).zip(&hosts).zip(&problems);
        for (((row, banner), host), problem) in lines {
            if show_host {
                out += &cell(host, host_width);
            }
            for i in 0..3 {
                out += &cell(&row[i], widths[i]);
            }
            out += &row[3];
            if let Some(banner) = banner {
                out += &format!("  [{banner}]");
            }
            out.push('\n');
            if let Some(problem) = problem {
                out += &format!("         ! {problem}\n");
            }
        }
        out.push('\n');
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
        .map(|f| lang::identify(f.port, f.banner.as_deref()))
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

pub fn json(scan: &Scan, lang: Lang) -> String {
    let ports: Vec<_> = scan
        .found
        .iter()
        .map(|f| {
            let id = lang::identify(f.port, f.banner.as_deref());
            json!({
                "ip": f.ip.to_string(),
                "port": f.port,
                "protocol": "tcp",
                "state": state_key(f.state),
                "service": lang::service(id),
                "banner": f.banner,
                "cert": f.cert.as_ref().map(|c| json!({
                    "name": c.name,
                    "issuer": c.issuer,
                    "self_signed": c.self_signed,
                    "expires_in_days": c.days_left,
                    "tls": c.version,
                })),
                "explanation": lang.port(id).map(|p| p.0),
            })
        })
        .collect();
    let report = json!({
        "ports": ports,
        "closed": scan.closed,
        "filtered": scan.filtered,
        "skipped_hosts": scan.skipped_hosts,
    });
    serde_json::to_string_pretty(&report).expect("plain JSON values")
}
