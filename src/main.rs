use berzam::lang::{self, Lang};
use berzam::{discovery, mynet, names, output, parse, report, scan, script, syn, tls, udp, update};
use clap::Parser;
use std::io::{ErrorKind, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;

/// Port scanner that explains what it finds. Scan only systems you are allowed to.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// IP address, host name or network such as 192.168.1.0/24
    target: Option<String>,
    /// Scan the local network this machine is on
    #[arg(long, conflicts_with = "target")]
    my_network: bool,
    /// Ports, e.g. 22,80,1000-2000 [default: 1-1024 and well-known services]
    #[arg(short, long)]
    ports: Option<String>,
    /// Output language [default: system language]
    #[arg(long, value_parser = lang::CODES)]
    lang: Option<String>,
    /// Explain one port in detail, without scanning
    #[arg(long, value_name = "PORT", conflicts_with_all = ["target", "my_network", "format"])]
    explain: Option<u16>,
    /// Install the newest release (only after cargo install, never as root)
    #[arg(long, conflicts_with_all = ["target", "my_network", "explain"])]
    update: bool,
    /// Also ask the UDP services: DNS, NTP, SNMP, mDNS, SSDP, NetBIOS
    #[arg(long)]
    udp: bool,
    /// Show each device's name and maker (asks your name server too)
    #[arg(long)]
    names: bool,
    /// In a network, scan every address, also those that show no sign of life
    #[arg(long)]
    all_hosts: bool,
    /// Also run your own check script (may be given more than once)
    #[arg(long, value_name = "FILE")]
    script: Vec<PathBuf>,
    /// No built-in checks and no web page titles
    #[arg(long)]
    no_checks: bool,
    /// Run only these built-in checks: a name, a category or "smb*" (repeatable)
    #[arg(long, value_name = "NAME", conflicts_with = "no_checks")]
    only_check: Vec<String>,
    /// Turn built-in checks off, named the same way (repeatable)
    #[arg(long, value_name = "NAME")]
    skip_check: Vec<String>,
    /// Also run every check script in a folder
    #[arg(long, value_name = "DIR")]
    script_dir: Vec<PathBuf>,
    /// Longest time a check script may take, in milliseconds [default: --timeout]
    #[arg(long, value_name = "MS", value_parser = clap::value_parser!(u64).range(1..=60_000))]
    script_timeout: Option<u64>,
    /// List the built-in checks
    #[arg(long, conflicts_with_all = ["target", "my_network", "explain", "update"])]
    list_checks: bool,
    /// Half open (SYN) scan. Needs root or CAP_NET_RAW, else scans normally
    #[arg(long)]
    syn: bool,
    /// SYN packets per second [default: 10000]
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1_000_000))]
    rate: Option<u32>,
    /// Send the SYN probes from this port, to find a firewall that trusts it
    #[arg(long, value_name = "PORT", requires = "syn", value_parser = clap::value_parser!(u16).range(1..))]
    source_port: Option<u16>,
    /// Cut the SYN probes into IP fragments, to test a firewall (IPv4)
    #[arg(long, requires = "syn")]
    fragment: bool,
    /// Speed: slow is gentle on weak devices and lossy paths, fast for a quiet network
    #[arg(long, default_value = "normal", value_parser = ["slow", "normal", "fast"])]
    timing: String,
    /// Print JSON
    #[arg(long, group = "format")]
    json: bool,
    /// Print CSV, for a spreadsheet
    #[arg(long, group = "format")]
    csv: bool,
    /// Print XML
    #[arg(long, group = "format")]
    xml: bool,
    /// Print one tab separated line per port
    #[arg(long, group = "format")]
    grep: bool,
    /// Also write the report as one HTML page
    #[arg(long, value_name = "FILE")]
    html: Option<PathBuf>,
    /// Also save the scan, to compare a later one with
    #[arg(long, value_name = "FILE")]
    save: Option<PathBuf>,
    /// Say what opened and closed since a saved scan
    #[arg(long, value_name = "FILE", conflicts_with = "format")]
    compare: Option<PathBuf>,
    /// Longest wait per port, in milliseconds; shorter once the host has answered
    /// [default: 1500]
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    timeout: Option<u64>,
    /// Connections open at the same time [default: 2000]
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..=10_000))]
    concurrency: Option<u16>,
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
/// Any other failure, such as a full disk, must not look like success.
fn print(text: &str, lang: Lang) -> ExitCode {
    let mut out = std::io::stdout().lock();
    match writeln!(out, "{}", text.trim_end()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != ErrorKind::BrokenPipe => {
            eprintln!("{}: {e}", lang.text("write_failed"));
            ExitCode::FAILURE
        }
        _ => ExitCode::SUCCESS,
    }
}

/// Sends nothing: connecting a UDP socket only looks up the route.
fn no_route(ip: IpAddr) -> bool {
    let any = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    UdpSocket::bind((any, 0))
        .and_then(|socket| socket.connect(scan::socket_addr(ip, 9)))
        .is_err_and(|e| e.raw_os_error() == Some(libc::ENETUNREACH))
}

/// Shows on a terminal how far a long scan is, until the returned value is called.
fn progress(total: usize, wanted: bool) -> impl FnOnce() {
    scan::FINISHED.store(0, Ordering::Relaxed);
    let (stop, stopped) = mpsc::channel::<()>();
    let shown = wanted && std::io::stderr().is_terminal();
    let thread = shown.then(|| {
        std::thread::spawn(move || {
            let mut printed = false;
            let pause = Duration::from_millis(500);
            while stopped.recv_timeout(pause) == Err(mpsc::RecvTimeoutError::Timeout) {
                let done = scan::FINISHED.load(Ordering::Relaxed).min(total) as u64;
                let percent = done * 100 / (total as u64).max(1);
                eprint!("\r{done}/{total} ({percent}%)");
                printed = true;
            }
            if printed {
                eprint!("\r\u{1b}[K");
            }
        })
    });
    move || {
        drop(stop);
        if let Some(thread) = thread {
            let _ = thread.join();
        }
    }
}

/// Writes a report the user asked for. False, with the reason said, if it failed.
fn write_file(path: &Path, text: &str, lang: Lang) -> bool {
    let written = std::fs::write(path, text);
    if let Err(e) = &written {
        eprintln!("{}: {}: {e}", lang.text("write_failed"), path.display());
    }
    written.is_ok()
}

fn list_checks(lang: Lang) -> ExitCode {
    let mut text = String::new();
    for check in script::builtins() {
        let ports: Vec<String> = check.ports().iter().map(u16::to_string).collect();
        text += &format!(
            "{} ({}) [{}]: {}\n",
            check.name(),
            ports.join(", "),
            check.categories().join(", "),
            lang.text(&format!("check_{}", check.name()))
        );
    }
    text += lang.text("checks_note");
    print(&text, lang)
}

fn warn_if_long(probes: usize, opts: &scan::Options, lang: Lang, ipv4: bool) {
    let worst = scan::worst_case(probes, opts);
    if let Some(warning) = output::long_scan(worst, lang, ipv4) {
        eprintln!("{warning}");
    }
}

fn card_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    // SAFETY: the pointer is a NUL terminated string that outlives the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

async fn resolve(target: &str) -> Option<Vec<IpAddr>> {
    if target.contains('/') {
        return Some(parse::cidr(target)?.into_iter().map(IpAddr::V4).collect());
    }
    if let Ok(ip) = target.parse() {
        return Some(vec![ip]);
    }
    // "fe80::1%eth0": the card a link-local address is on.
    if let Some((ip, card)) = target.split_once('%') {
        let ip: IpAddr = ip.parse().ok()?;
        let index = card.parse().ok().or_else(|| card_index(card))?;
        scan::SCOPE.store(index, Ordering::Relaxed);
        return scan::is_link_local(&ip).then(|| vec![ip]);
    }
    let found: Vec<IpAddr> = tokio::net::lookup_host((target, 0))
        .await
        .ok()?
        .map(|a| a.ip())
        .collect();
    let best = found
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| found.iter().find(|ip| !scan::is_link_local(ip)))
        .or(found.first())?;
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

    if args.update {
        return update::run(lang);
    }
    if args.list_checks {
        return list_checks(lang);
    }
    if let Some(port) = args.explain {
        let Some((short, detail)) = lang.port(port) else {
            return fail("unknown_port");
        };
        let name = lang::service(port).map_or(String::new(), |name| format!("  {name}"));
        // Those only `--udp` asks about; 53 is served over both.
        let protocol = match udp::SERVICES.iter().any(|&(p, _)| p == port && p != 53) {
            true => "udp",
            false => "tcp",
        };
        let mut text = format!(
            "{port}/{protocol}{name}\n{short}\n\n{detail}\n\n{}\n{}",
            lang.text("todo_label"),
            lang.advice(port)
        );
        if tls::PORTS.contains(&port) {
            text = format!("{text}\n{}", lang.text("tls_note"));
        }
        return print(&text, lang);
    }
    let mine = match args.my_network {
        true => match mynet::mine() {
            Some(network) => {
                eprintln!("{}", lang.text("my_network").replace("{n}", &network));
                Some(network)
            }
            None => return fail("no_network"),
        },
        false => None,
    };
    let Some(target) = args.target.as_ref().or(mine.as_ref()) else {
        return fail("usage");
    };
    let ports = match &args.ports {
        Some(spec) => match parse::ports(spec) {
            Some(ports) => ports,
            None => return fail("bad_ports"),
        },
        None => lang::default_ports(),
    };
    let Some(ips) = resolve(target).await else {
        return fail("bad_target");
    };
    // Scanned anyway, both would report every port as silent: a wrong explanation.
    if ips.iter().any(scan::is_link_local) && scan::SCOPE.load(Ordering::Relaxed) == 0 {
        return fail("link_local");
    }
    if ips.first().is_some_and(|&ip| no_route(ip)) {
        return fail("no_route");
    }
    // A name stands for an address the user did not see.
    if !target.contains(['/', '%']) && target.parse::<IpAddr>().is_err() {
        eprintln!("{target}: {}", ips[0]);
    }

    let chosen = script::choose(script::builtins(), &args.only_check, &args.skip_check);
    let Some(mut scripts) = chosen else {
        return fail("unknown_check");
    };
    if args.no_checks {
        scripts.clear();
    }
    let bad = |error: String| {
        eprintln!("{}: {error}", lang.text("bad_script"));
        ExitCode::from(2)
    };
    for path in &args.script {
        match script::load(path) {
            Ok(script) => scripts.push(script),
            Err(error) => return bad(format!("{}: {error}", path.display())),
        }
    }
    for dir in &args.script_dir {
        match script::load_dir(dir) {
            Ok(found) => scripts.extend(found),
            Err(error) => return bad(error),
        }
    }
    if let Some(ms) = args.script_timeout {
        let wait = Duration::from_millis(ms);
        scripts.iter_mut().for_each(|s| s.set_wait(wait));
    }

    // Read before scanning: a wrong file name must not cost a whole scan.
    let previous = match &args.compare {
        Some(path) => {
            let read = std::fs::read_to_string(path).ok();
            let usable =
                |text: &String| report::changes(text, &scan::Scan::default(), &[], &[]).is_some();
            match read.filter(usable) {
                Some(text) => Some((path, text)),
                None => return fail("bad_report"),
            }
        }
        None => None,
    };
    let machine = args.json || args.csv || args.xml || args.grep;

    let (timeout, concurrency, rate) = parse::timing(&args.timing).expect("clap checked");
    let syn_config = syn::Config {
        rate: args.rate.unwrap_or(rate),
        source_port: args.source_port,
        fragment: args.fragment,
    };
    let mut opts = scan::Options {
        timeout: Duration::from_millis(args.timeout.unwrap_or(timeout)),
        concurrency: (args.concurrency.unwrap_or(concurrency) as usize)
            .min(open_file_limit().map_or(500, |n| n.saturating_sub(64))),
        keep_all: false,
        banners: true,
        scripts: scripts.leak(),
        titles: !args.no_checks,
        // A name, unlike an address, is something the server can choose a certificate by.
        // shortcut: leaked once per run; the program exits afterwards.
        sni: (!target.contains(['/', '%']) && target.parse::<IpAddr>().is_err())
            .then(|| &*target.clone().leak()),
    };
    let ipv4 = ips.iter().all(IpAddr::is_ipv4);
    let addresses = ips.len();
    let asked = previous.is_some().then(|| ips.clone());
    let ips = if discovery::worthwhile(addresses, ports.len()) && !args.all_hosts {
        warn_if_long(addresses * discovery::PORTS.len(), &opts, lang, ipv4);
        discovery::find(&ips, &opts, args.syn.then_some(syn_config)).await
    } else {
        ips
    };
    opts.keep_all = ips.len() * ports.len() <= 20;
    let done = progress(ips.len() * ports.len(), !machine);
    let mut half_open = None;
    if args.syn {
        if args.fragment && !ipv4 {
            eprintln!("{}", lang.text("fragment_ipv4_only"));
        }
        match scan::scan_syn(&ips, &ports, &opts, &syn_config).await {
            Ok(result) => half_open = Some(result),
            Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                eprintln!("{}", lang.text("syn_needs_root"))
            }
            Err(e) => eprintln!("{}: {e}", lang.text("syn_failed")),
        }
    }
    let mut result = match half_open {
        Some(result) => result,
        None => {
            warn_if_long(ips.len() * ports.len(), &opts, lang, ipv4);
            scan::scan(&ips, &ports, &opts).await
        }
    };
    done();
    if args.udp {
        let udp = udp::scan(&ips, opts.timeout, opts.concurrency).await;
        result.found.extend(udp.found);
        result.udp_silent = udp.silent;
        result.found.sort_by_key(|f| (f.ip, f.udp, f.port));
    }
    if args.names {
        result.hosts = names::find(&ips, opts.timeout).await;
    }
    result.skipped_hosts = addresses - ips.len();
    result.ports = ports;
    let mut report = if args.json {
        output::json(&result, lang)
    } else if args.csv {
        report::csv(&result, lang)
    } else if args.xml {
        report::xml(&result, lang)
    } else if args.grep {
        report::grep(&result, lang)
    } else {
        output::table(
            &result,
            lang,
            addresses > 1,
            args.ports.is_none().then_some(target.as_str()),
        )
    };
    let no_colour = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    if !machine && !no_colour && std::io::stdout().is_terminal() {
        report = output::paint(&report, lang);
    }
    if let (Some((path, text)), Some(asked)) = (&previous, &asked) {
        let changes = report::changes(text, &result, asked, &result.ports);
        let changes = changes.expect("checked before the scan");
        let file = path.display().to_string();
        report = format!(
            "{}\n\n{}",
            report.trim_end(),
            report::changes_text(&changes, &file, lang)
        );
    }
    let mut written = true;
    if let Some(path) = &args.html {
        written &= write_file(path, &report::html(&result, lang, target), lang);
    }
    if let Some(path) = &args.save {
        written &= write_file(path, &output::json(&result, lang), lang);
    }
    let printed = print(&report, lang);
    if written {
        printed
    } else {
        ExitCode::FAILURE
    }
}
