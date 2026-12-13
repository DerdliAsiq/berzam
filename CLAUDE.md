# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Current state

Versions 0.1 to 0.11 are implemented. New product work is planned in `PLAN.md` first and waits for the user to write START. `TODO.md` (in Turkish; local, never committed) is the checklist of open items. `PLAN.md` (in Turkish) holds the scope of each version. Published at https://github.com/DerdliAsiq/berzam, branch `main`.

The user writes Turkish; reply in Turkish.

## Commands

```
cargo build --release
cargo test
cargo test port_specs      # one test
unshare -rn sh -c 'ip link set lo up && cargo test --offline'   # includes the SYN test
unshare -rn sh -c 'ip link set lo up && python3 -I bench/lab.py "$PWD/target/release/berzam"'   # benchmark, after a release build
sudo python3 -I bench/laptop.py   # same checks on the real machine (127.0.0.2, temporary nftables table); the user runs it
cargo clippy --all-targets
cargo fmt
```

## What is being built

Berzam (command `berzam`) is an open-source port scanner in Rust whose goal is inclusion in Kali Linux. Its distinguishing feature is explaining every result on the command line, in plain words, in the user's language, for people who do not know networking. Speed is a secondary goal that must be measured, because Kali weighs overlap with existing tools and already ships RustScan.

## Architecture

`src/main.rs` parses arguments (`clap`), resolves the target and picks the language. `parse.rs` handles port lists and CIDR, `scan.rs` the `tokio` connect scan and banner cleaning, `lang.rs` the texts, `output.rs` the table and JSON (and `output::line`, what one port says in every format), `report.rs` CSV, XML, grep, HTML and `--compare`, `guess.rs` the operating system guess, `mynet.rs` `--my-network`, `udp.rs` `--udp` (six services, each with a request built from its specification and a parser of untrusted replies), `names.rs` `--names`. Every warning key `k` has a `k_do` action in `lang/*.txt`, and `lang/advice.txt` groups ports for the advice `--explain` gives. The scanner is our own engine, not a wrapper around Nmap.

`--help` texts are `help_<field>` keys in `lang/*.txt`, applied in `main.rs` `command()`: an option has no doc comment. Every option must also be in `man/berzam.1` and the three files of `completions/` (`tests/help.rs`), and the man page and `debian/changelog` carry the version of `Cargo.toml`. A new crate or crate feature also goes into `Build-Depends` in `debian/control`. CI (`.github/workflows/ci.yml`) builds the package in `debian:sid`; there is no Debian tool on the user's machine. `docs/ARCHITECTURE.md` is for contributors.

Texts are not in the code: `lang/{tr,az,en}.txt` hold `key=value` lines, where a port's value is `short|detail`, and `lang/services.txt` names the explained ports. They are embedded at compile time. A new port or key must be added to all three languages or `every_language_is_complete` fails. A port from 49152 up without a note of its own gets the `high_port` text; `recognise` looks only at a port's own note. `lang/services.txt` also extends the default scan (1-1024 plus these ports, `lang::default_ports`, which leaves out the UDP-only ones), and every port named in `lang/signatures.txt` needs an explanation. For a new language see "Adding a language" in `README.md`, and also raise the array size in `lang::table`; English stays last.

`update.rs` is `--update`, the only code that talks to anything but the target (`--names` does ask the system's name server). It refuses root and non-`cargo install` copies before any network access, which is also what keeps its tests offline. To try an install for real, point the repository address at a local mirror with git's `url.insteadOf`.

`tests/*.rs` use the library crate, so what they test must be public through `src/lib.rs`. `bench/*.py` read the `--json` fields, so renaming one breaks them.

`syn.rs` is the `--syn` engine (raw socket, IPv4 and IPv6; `syn::Config` carries rate, source port and fragmenting): paced SYNs, a second pass for silent ports, replies checked against a per-run cookie. `scan::scan_syn` then connects to open ports for banners; without `CAP_NET_RAW` `main.rs` falls back to the connect scan. `lang/signatures.txt` (our own `port=text` hints) lets a banner override the port number's explanation (`lang::recognise`, which also says whether the name is from the reply, a guess, or unexpected there).

A link-local address needs its network card (`scan::SCOPE`, `scan::socket_addr`: use it instead of `SocketAddr::new` wherever we connect). `tls::starttls` reads mail servers' certificates on a second connection. A name lookup goes through `names::within`, because the system resolver has no deadline of ours.

For more than one address, and more ports than it probes itself (`discovery::worthwhile`), `discovery.rs` first keeps those that answer on a few ports or have a complete ARP entry. On `tls::PORTS` the probe does a TLS handshake instead of waiting for a greeting (`scan::identify`, one `--timeout` in all); a quick failure means it is asked again in plain text, so SSH on 443 is still recognised. A port that stays silent where `lang::may_ask_web` allows it gets one HTTP request on a second connection, within the same `--timeout` and not with `--no-checks`. The verifier accepts everything because the certificate is only displayed. Discovery sets `banners: false`: it only needs to know who is there. Loopback cannot show a silent or missing host, so discovery is checked end to end by `bench/lab.py`.

Waiting (`scan.rs`): each host has a `Clock` (RFC 6298) fed by answered connects, and pending connects shorten to it, never below `max(timeout/5, 300 ms)`. A port that stayed silent for less than a second had one SYN only and is asked once more, in the same loop. Greeting ports are listened to for `max(timeout/3, 500 ms)`; HTTP, TLS and scripts keep the full `--timeout`. `Pace` limits the connections open at once: a port that answers only when asked again was lost on the way, so the window halves (never for a firewall, which does not answer the second time either). `syn::run` adds passes at a quarter of the rate while repeated SYNs find new answers (the acknowledged number says which pass). `tests/timing.rs` makes a port drop SYNs with a full listen queue. `src/fuzz.rs` feeds noise to everything that parses network bytes.

`script.rs` runs Rhai checks: the built-in ones in `scripts/*.rhai` (they give `lang/*.txt` keys, so a new message goes into all three) and the user's `--script` files (plain text, shown with the script's name). `scan::probe` runs them on their own connections alongside the banner read, so they add no waiting. The engine is `Engine::new_raw()` plus chosen packages: never add `LanguageCorePackage`, `CorePackage` or `StandardPackage` (they bring `sleep`, which nothing can interrupt) or the `unchecked` feature. Every helper that blocks must respect the run's deadline: `script::run` has no outer limit on purpose, because a script's deadline starts when its thread does and the thread pool queues the rest. `tests/scripts.rs` covers these limits. A new built-in script must also be listed in `script::builtins()`, declare `categories()`, have a `check_<name>` text, a test against a fake server in `tests/checks.rs` and a row in `scripts/PROVENANCE.md`. `service(port)` in a script is what `lang::probed` turns into "recognised from the reply". Built-in checks only gather information (no password guessing, no exploits, nothing that changes data), and their protocol messages come from the protocol's specification, never from another scanner's scripts. Page titles are not a script but part of the HTTP request in `scan::ask_http`.

`cargo test` passes without `CAP_NET_RAW` by skipping the SYN tests, and on a machine with a route by skipping the no-route test, so use the `unshare` command after touching `syn.rs` or `main.rs`.

## Versions

`MAJOR.MINOR.PATCH`. The annotated tag `vX.Y.Z` equals `version` in `Cargo.toml`: bump it and add a `CHANGELOG.md` entry in the commit you tag. Before 1.0, MINOR is for features and PATCH for fixes only.

## Constraints

- Never copy or read Nmap's `nmap-service-probes` or `nmap-os-db`: they are under the NPSL. `lang/services.txt` is a hand-written list of common service names, not all of them IANA names.
- Banner text comes from the scanned host and is untrusted: strip terminal control characters before printing.
- Automated tests scan only listeners they open on `127.0.0.1`.
- Keep dependencies few and the build working offline, for Debian packaging. Stay on versions Debian ships, and keep `default-features = false` on `rustls`, `tokio-rustls` and `rcgen`: their defaults pull in `aws-lc-rs`, which needs a C toolchain. Kali needs tagged releases, not a git head.
- A speed comparison (against RustScan and `nmap -T4`, all 65,535 ports) must compare the number of open ports found, not only the time.
