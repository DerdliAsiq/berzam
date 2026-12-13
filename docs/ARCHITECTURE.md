# How Berzam is put together

## The path of a scan

1. `main.rs` reads the command line, picks the language and resolves the target.
2. In a network, `discovery.rs` first keeps the addresses that show a sign of life.
3. `scan.rs` connects to every port (or `syn.rs` sends half open probes and `scan.rs` then
   connects to the open ones).
4. On each open port `scan.rs` listens for a greeting, or asks for a web page, or does a TLS
   handshake (`tls.rs`); `script.rs` runs the checks for that port on their own connections.
5. `udp.rs` (`--udp`) and `names.rs` (`--names`) add UDP services and device names.
6. `output.rs` turns each finding into one line with its explanation and warnings;
   `report.rs` writes that line as CSV, XML, grep or HTML and compares two scans.

The binary is `main.rs` alone; everything else is a library, so the tests in `tests/` use it.

## Texts

No sentence shown to a user is in the code. `lang/{tr,az,en}.txt` hold `key=value` lines and are
built into the program; a test fails when a language misses a key. `lang/services.txt` names the
explained ports, `lang/signatures.txt` recognises programs by their replies and `lang/advice.txt`
groups ports for the advice.

## Rules

- **Everything from the network is hostile.** Parsers check every index, printed text is cleaned of
  control characters, and `src/fuzz.rs` feeds them noise.
- **Checks only gather information.** No password guessing, no exploits, nothing that changes data.
  Protocol messages are written from the specification.
- **Scripts are closed in.** The Rhai engine has no file, process or address access, and every
  blocking helper has a deadline. See `scripts/README.md`.
- **Few dependencies**, at the versions Debian ships, buildable without the network.
- **No Nmap data files**: their licence differs.

## Adding things

A port explanation: a line in `lang/services.txt` and in each language. A check: a file in
`scripts/`, its name in `script::builtins()`, a `check_<name>` text, a test with a fake server in
`tests/checks.rs` and a row in `scripts/PROVENANCE.md`. A command line option: a field in `main.rs`,
a `help_<field>` text in each language, the man page and the three files in `completions/`. A new
crate or crate feature: also `Build-Depends` in `debian/control`.
