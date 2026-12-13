use crate::lang::{self, Lang};
use crate::scan::{Scan, State};
use serde_json::json;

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
            banners.push(f.banner.as_deref());
            hosts.push(f.ip.to_string());
        }
        let width = |i: usize| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0);
        let widths = [width(0), width(1), width(2)];
        let host_width = hosts.iter().map(|h| h.chars().count()).max().unwrap_or(0);
        for ((row, banner), host) in rows.iter().zip(&banners).zip(&hosts) {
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
    } else if scan.closed == 0 && scan.filtered > 0 {
        out += &format!("{}\n", lang.text("no_answer"));
    } else {
        out += &format!("{}\n", lang.text("none_open"));
    }
    if let Some(target) = common_only {
        out += &format!(
            "{} berzam {target} -p 1-65535 --lang {}\n",
            lang.text("all_ports"),
            lang.0
        );
    }
    out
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
                "explanation": lang.port(id).map(|p| p.0),
            })
        })
        .collect();
    let report = json!({ "ports": ports, "closed": scan.closed, "filtered": scan.filtered });
    serde_json::to_string_pretty(&report).expect("plain JSON values")
}
