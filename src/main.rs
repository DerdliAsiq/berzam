use berzam::lang::{self, Lang};
use berzam::{discovery, output, parse, scan, script, tls};
use clap::Parser;
use std::io::{ErrorKind, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Port scanner that explains what it finds. Scan only systems you are allowed to.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// IP address, host name or network such as 192.168.1.0/24
    target: Option<String>,
    /// Ports, e.g. 22,80,1000-2000 [default: 1-1024 and well-known services]
    #[arg(short, long)]
    ports: Option<String>,
    /// Output language [default: system language]
    #[arg(long, value_parser = lang::CODES)]
    lang: Option<String>,
    /// Explain one port in detail, without scanning
    #[arg(long, value_name = "PORT", conflicts_with = "target")]
    explain: Option<u16>,
    /// In a network, scan every address, also those that show no sign of life
    #[arg(long)]
    all_hosts: bool,
    /// Also run your own check script (may be given more than once)
    #[arg(long, value_name = "FILE")]
    script: Vec<PathBuf>,
    /// No built-in checks and no web page titles
    #[arg(long)]
    no_checks: bool,
    /// Half open (SYN) scan. Needs root or CAP_NET_RAW, else scans normally
    #[arg(long)]
    syn: bool,
    /// SYN packets per second
    #[arg(long, default_value_t = 10_000, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    rate: u32,
    /// Machine readable output
    #[arg(long)]
    json: bool,
    /// Longest wait per port, in milliseconds; shorter once the host has answered
    #[arg(long, default_value_t = 1500, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    timeout: u64,
    /// Connections open at the same time
    #[arg(long, default_value_t = 2000, value_parser = clap::value_parser!(u16).range(1..=10_000))]
    concurrency: u16,
}

fn system_lang() -> Lang {
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()));
    lang::from_locale(&locale.unwrap_or_default())
}

/// Raises the soft limit on open files to the hard one and returns it, so that we
/// do not ask for more sockets than we get.
fn open_file_limit() -> Option<usize> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both calls only read or write the struct passed to them.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return None;
        }
        let raised = libc::rlimit {
            rlim_cur: limit.rlim_max,
            ..limit
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
            limit = raised;
        }
    }
    usize::try_from(limit.rlim_cur).ok()
}

/// Unlike println!, does not panic when the reader (`head`, a closed pager) has gone.
fn print(text: &str) {
    let _ = writeln!(std::io::stdout(), "{}", text.trim_end());
}

fn warn_if_long(probes: usize, opts: &scan::Options, lang: Lang, ipv4: bool) {
    let worst = scan::worst_case(probes, opts);
    if let Some(warning) = output::long_scan(worst, lang, ipv4) {
        eprintln!("{warning}");
    }
}

async fn resolve(target: &str) -> Option<Vec<IpAddr>> {
    if target.contains('/') {
        return Some(parse::cidr(target)?.into_iter().map(IpAddr::V4).collect());
    }
    if let Ok(ip) = target.parse() {
        return Some(vec![ip]);
    }
    let found: Vec<IpAddr> = tokio::net::lookup_host((target, 0))
        .await
        .ok()?
        .map(|a| a.ip())
        .collect();
    let best = found.iter().find(|ip| ip.is_ipv4()).or(found.first())?;
    Some(vec![*best])
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    let lang = match &args.lang {
        Some(code) => lang::from_locale(code),
        None => system_lang(),
    };
    let fail = |key: &str| {
        eprintln!("{}", lang.text(key));
        ExitCode::from(2)
    };

    if let Some(port) = args.explain {
        let Some((short, detail)) = lang.port(port) else {
            return fail("unknown_port");
        };
        let mut text = format!(
            "{port}/tcp  {}\n{short}\n\n{detail}",
            lang::service(port).unwrap_or("?")
        );
        if tls::PORTS.contains(&port) {
            text = format!("{text}\n{}", lang.text("tls_note"));
        }
        print(&text);
        return ExitCode::SUCCESS;
    }
    let Some(target) = &args.target else {
        return fail("usage");
    };
    let ports = match &args.ports {
        Some(spec) => match parse::ports(spec) {
            Some(ports) => ports,
            None => return fail("bad_ports"),
        },
        None => {
            let mut ports: Vec<u16> = (1..=1024).chain(lang::known_ports()).collect();
            ports.sort_unstable();
            ports.dedup();
            ports
        }
    };
    let Some(ips) = resolve(target).await else {
        return fail("bad_target");
    };

    let mut scripts = if args.no_checks {
        Vec::new()
    } else {
        script::builtins()
    };
    for path in &args.script {
        match script::load(path) {
            Ok(script) => scripts.push(script),
            Err(error) => {
                eprintln!("{}: {}: {error}", lang.text("bad_script"), path.display());
                return ExitCode::from(2);
            }
        }
    }

    let mut opts = scan::Options {
        timeout: Duration::from_millis(args.timeout),
        concurrency: (args.concurrency as usize)
            .min(open_file_limit().map_or(500, |n| n.saturating_sub(64))),
        keep_all: false,
        banners: true,
        scripts: scripts.leak(),
        titles: !args.no_checks,
        // A name, unlike an address, is something the server can choose a certificate by.
        // shortcut: leaked once per run; the program exits afterwards.
        sni: (!target.contains('/') && target.parse::<IpAddr>().is_err())
            .then(|| &*target.clone().leak()),
    };
    let ipv4 = ips.iter().all(IpAddr::is_ipv4);
    let addresses = ips.len();
    let ips = if addresses > 1 && !args.all_hosts {
        warn_if_long(addresses * discovery::PORTS.len(), &opts, lang, ipv4);
        discovery::find(&ips, &opts, args.syn.then_some(args.rate)).await
    } else {
        ips
    };
    opts.keep_all = ips.len() * ports.len() <= 20;
    let mut half_open = None;
    if args.syn {
        let v4: Option<Vec<Ipv4Addr>> = ips
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(ip) => Some(*ip),
                IpAddr::V6(_) => None,
            })
            .collect();
        match v4 {
            None => eprintln!("{}", lang.text("syn_ipv4_only")),
            Some(v4) => match scan::scan_syn(&v4, &ports, &opts, args.rate).await {
                Ok(result) => half_open = Some(result),
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    eprintln!("{}", lang.text("syn_needs_root"))
                }
                Err(e) => eprintln!("{}: {e}", lang.text("syn_failed")),
            },
        }
    }
    let mut result = match half_open {
        Some(result) => result,
        None => {
            warn_if_long(ips.len() * ports.len(), &opts, lang, ipv4);
            scan::scan(&ips, &ports, &opts).await
        }
    };
    result.skipped_hosts = addresses - ips.len();
    if args.json {
        print(&output::json(&result, lang));
    } else {
        print(&output::table(
            &result,
            lang,
            addresses > 1,
            args.ports.is_none().then_some(target.as_str()),
        ));
    }
    ExitCode::SUCCESS
}
