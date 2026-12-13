# Changelog

Versions are `MAJOR.MINOR.PATCH`. Before 1.0, MINOR adds features and PATCH only fixes bugs.

## 0.11.0 - 2026-12-13

- `--help` is in Turkish, Azerbaijani or English, like the results.
- A man page and completions for bash, zsh and fish.
- Debian packaging in `debian/`, built with packaged crates and without the network. Needs
  Rust 1.88 or newer.
- Automated tests on GitHub, `SECURITY.md`, a code of conduct, issue templates and
  `docs/ARCHITECTURE.md`.

## 0.10.0 - 2026-12-13

- `--udp` also asks six UDP services: DNS, NTP, SNMP (version 3 only, no password), mDNS, SSDP
  and NetBIOS names. Off by default. `--json` has `"protocol": "udp"` and `udp_silent`.
- `--names` shows each device's name (reverse DNS, mDNS, NetBIOS) and the maker of its network
  card, if `ieee-data` or `hwdata` is installed. `--json` has `hosts`.
- Mail ports 25, 587, 143 and 110 are asked to switch to TLS: their certificate is read, and a
  server that offers no encryption is warned about. A check warns when TLS 1.0 or 1.1 is accepted
  (17 checks now), and a certificate signed with SHA-1 or MD5, or with a short RSA key, too.
- `--syn` works over IPv6. Link-local addresses are scanned when the card is given: `fe80::1%eth0`.
- `--timing slow|normal|fast`; with `--syn`, `--source-port` and `--fragment` to test a firewall.
- UDP ports 1900 and 5353 have explanations but are not added to the default TCP scan.

## 0.9.0 - 2026-12-13

- 13 new checks, 16 in all: Telnet, SMB version 1, VNC without a password, Remote Desktop without
  Network Level Authentication, MongoDB, PostgreSQL encryption, Elasticsearch, memcached, the
  Docker API, MQTT, weak SSH algorithms, a password page without encryption and HSTS.
- A check that speaks a service's protocol also recognises it, so a silent service is named from
  its answer. `--json` has `product` and `version` where a greeting says both.
- `--only-check`, `--skip-check` by name, category or `smb*`; `--script-dir`, `--script-timeout`.
- Scripts have `recv_exact`, `text`, `start_tls`, `service` and `categories`.

## 0.8.0 - 2026-12-13

- A service is recognised from what it answers, not only from its port number. Each open port says
  whether it was recognised from the reply, only guessed from the number, or answers differently
  from what one expects there, with a warning for the last one. `--json` has `identified`.
- A port that stays silent where a greeting was expected, or with no note of its own, is asked
  for a web page, so a web server on port 21 is no longer called FTP. `--no-checks` turns this
  off; printer ports 9100-9107 are never asked.
- A MySQL greeting is shown as `MySQL <version>`.
- Every warning is followed by what to do, and `--explain` says what to do if the port is open.
- `--my-network` scans the local network this machine is on.
- `--csv`, `--xml`, `--grep`, `--html FILE`; `--save FILE` and `--compare FILE` say what opened and
  closed since an earlier scan.
- A guess at the operating system, from open ports, banners and, with `--syn`, the reply's TTL.
- `--list-checks`, `--skip-check NAME`; colour (not with `NO_COLOR`) and a progress line, both
  only on a terminal.

## 0.7.1 - 2026-12-13

- A network scan of 11 ports or fewer now asks every address for them: host discovery could skip a
  device that had only those open.
- A firewalled network no longer needs memory for every silent port.
- A host name is followed by the address that was scanned. `--explain` with `--json` is refused
  instead of ignoring `--json`, and an unnamed port is no longer headed with `?`.

## 0.7.0 - 2026-12-13

- `--update` installs the newest tagged release over a `cargo install` copy. Only when asked,
  never as root; a scan never checks for updates.
- Explanations for 14 more ports: what a Windows machine typically has open (47001 among them),
  distcc, RMI, Erlang, Elasticsearch and others. A port from 49152 up without its own note is
  explained as a temporary port.
- Fixes check warnings lost without a word on large networks, where scripts wait for a free thread.
- Fixes `fe80::` addresses, and targets this computer has no route to, being shown as silent ports.
  Both now stop with a message.
- Fixes a result that could not be written (a full disk) ending with success.
- Fixes a script sending to a slowly reading target running past its time limit.

## 0.6.1 - 2026-12-13

- Fixes 0.6.0 missing open ports where packets are dropped, a VPN above all: the connect scan now
  notices lost SYNs (a silent port that answers when asked again) and opens fewer connections,
  starting at 256. `--syn` asks again at a quarter of the rate, up to six passes.
- Slower than 0.6.0 where there is loss.

## 0.6.0 - 2026-12-13

- Faster: the wait for a port shrinks once the host has answered, ports that stayed silent are
  asked again, and 2000 connections are open at once (was 500). On a weak device or network
  lower it with `--concurrency`.
- A server that says nothing is listened to for a third of `--timeout`, at least 500 ms. A very
  late greeting is missed; a longer `--timeout` also waits longer.
- The limit on open files is raised as far as the system allows.
- `--syn` asks again at half the rate while asking again still finds lost answers.
- Tests that feed noise to everything that reads from the network.
- New direct dependency: `libc`.

## 0.5.0 - 2026-12-13

- Checks run against open ports by default: does Redis ask for a password, does FTP allow an
  anonymous login (**one login is tried**), is SMB signing required, what is the web page called.
  `--no-checks` turns them off.
- Your own checks in Rhai with `--script`, in a closed environment. See `scripts/README.md`.
- MySQL greetings show only the version.
- New dependency: `rhai`.

## 0.4.0 - 2026-12-13

- Open TLS ports: the certificate is read; the table warns if it has expired or expires within
  30 days. All fields are in `--json`. HTTPS ports also report the server's name.
- Networks: addresses with no sign of life are skipped and counted; `--all-hosts` scans them all.
- New dependencies: `rustls` (with `ring`), `tokio-rustls`, `x509-parser`.

## 0.3.0 - 2026-12-13

- The full scan hint is shown only for a single host that answered.
- A warning before a scan that may take long, with `--syn` as the faster way.
- Open TLS ports say why they have no banner.
- Test that SYN replies with a wrong acknowledgement number are ignored.

## 0.2.0 - 2026-12-13

- SYN scan (`--syn`, `--rate`), falling back to a normal scan without `CAP_NET_RAW`.
- Banners identify services on unusual ports.
- A hint to scan all ports when only the common ones were scanned.

## 0.1.0 - 2026-12-13 (not tagged)

- TCP connect scan, banners, table and JSON output.
- Explanations in Turkish, Azerbaijani and English, chosen from the system language.
