# Berzam

A TCP port scanner that explains what it finds, in Turkish, Azerbaijani or English.

Açık portları bulur ve ne anlama geldiklerini sade bir dille anlatır.
Açıq portları tapır və nə demək olduqlarını sadə dillə izah edir.

```
cargo build --release
./target/release/berzam 192.168.1.1
./target/release/berzam 192.168.1.0/24 -p 22,80,443 --lang az
./target/release/berzam --explain 3389 --lang tr
sudo ./target/release/berzam 192.168.1.1 -p 1-65535 --syn
```

`berzam --help` lists all options.

**Scan only systems you own or have permission to test.**

## SYN scan

`--syn` sends half open probes (`--rate` packets per second, default 10000). It needs
root or `CAP_NET_RAW`; without it Berzam says so and scans normally. It pays off on
hosts whose firewall drops packets. On a quiet local network the normal scan is faster.

## Limits of version 0.3

- No UDP or operating system detection. SYN scan is IPv4 only.
- After a SYN scan, open ports get one full connection to read the banner.
- A silent port is tried once (twice with `--syn`). On a lossy network raise `--timeout`.
- No TLS: services on ports such as 443 show no banner, and the table says so.
- `--help` and option errors are in English.
- The port explanations have not yet been reviewed by native speakers.

## Adding a language

1. Copy `lang/en.txt` to `lang/<code>.txt` and translate the values.
2. In `src/lang.rs`, add the code to `CODES` and the file to `FILES`, before `en`, and raise the array sizes. English must stay last.
3. Run `cargo test`: it fails on any missing key.

See `CONTRIBUTING.md` before sending a change.

## Tests

`cargo test` skips the SYN test without `CAP_NET_RAW`. To run everything without root:

```
unshare -rn sh -c 'ip link set lo up && cargo test --offline'
```

## Versions

Versions are `MAJOR.MINOR.PATCH` with a matching tag `vX.Y.Z`; see `CHANGELOG.md`. Before 1.0, MINOR adds features and PATCH only fixes bugs.

## License

GPL-3.0-or-later, see `LICENSE`.
