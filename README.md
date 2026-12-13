# Berzam

A port scanner that explains what it finds, in Turkish, Azerbaijani or English.

Açık portları bulur ve ne anlama geldiklerini sade bir dille anlatır.
Açıq portları tapır və nə demək olduqlarını sadə dillə izah edir.

```
cargo build --release
./target/release/berzam 192.168.1.1
./target/release/berzam 192.168.1.0/24 -p 22,80,443 --lang az
./target/release/berzam --explain 3389 --lang tr
./target/release/berzam 192.168.1.0/24 --all-hosts
./target/release/berzam 192.168.1.10 --no-checks
./target/release/berzam --my-network --html report.html
./target/release/berzam --my-network --udp --names
./target/release/berzam 192.168.1.1 --save last.json --compare last.json
./target/release/berzam 192.168.1.10 --script mysmtp.rhai
sudo ./target/release/berzam 192.168.1.1 -p 1-65535 --syn
```

`berzam --help` lists all options, in your language.

**Scan only systems you own or have permission to test.**

## Updating

If you installed with `cargo install`, `berzam --update` installs the newest tagged release. It
needs `git`, `cargo` and an internet connection, and does not run as root. Nothing is checked or
downloaded unless you ask. Other copies (a package, a build folder) are left alone.

The first line below installs the newest development state; `--update` then follows releases only.

```
cargo install --git https://github.com/DerdliAsiq/berzam
berzam --update
```

## Debian package

`dpkg-buildpackage -us -uc -b` builds a package from packaged crates only, after
`apt-get build-dep ./`. It installs the man page (`man berzam`) and shell completions. From source
without a network: `cargo vendor` once, then `cargo build --frozen` with the printed settings.

## Reports

`--json`, `--csv`, `--xml` and `--grep` (one tab separated line per port) print for programs;
`--html FILE` also writes a page that fetches nothing. Text from the scanned machine is escaped
for each format.

`--save FILE` keeps a scan; `--compare FILE` then says which ports opened or closed, judging only
the ports both scans looked at. The two names may be the same file.

The guess at the operating system comes from a few clear signs (open ports, banners, the TTL of
a `--syn` reply). It is a guess, and often there is none.

## What answers on a port

Each open port says where its name comes from: `reply` (the program said so), `guess` (only the
port number, because nothing was heard or nothing settles it) or `differs` (the reply is not what
one expects on that port, with a warning under it). A program that imitates another one's
greeting is taken at its word.

Where a greeting was expected, or the port has no note of its own, a silent port is asked for a
web page on a second connection. `--no-checks` turns this off; printer ports are never asked.
The signatures are in `lang/signatures.txt`, which describes its own format.

## UDP and device names

`--udp` asks DNS (53), NTP (123), NetBIOS (137), SNMP (161), SSDP (1900) and mDNS (5353) one
question each, in that protocol. A UDP port that stays silent may be filtered or empty, so it is
not listed, only counted. SNMP is asked for version 3 only: no password such as `public` is tried,
so devices that speak only the older versions stay silent. In a network, only the hosts found over
TCP are asked.

`--names` asks your name server, and each device by mDNS and NetBIOS, what the device is called.
The maker comes from the first half of the hardware address (local network only) and the IEEE list
of Debian's `ieee-data` or of `hwdata`.

## Testing a firewall

With `--syn` only. `--source-port 53` sends the probes from a port that a careless rule may trust.
`--fragment` cuts each probe into two IP fragments (IPv4), to see whether a filter or an intrusion
detector puts them together. Both change only our own packets.

## SYN scan

`--syn` sends half open probes (`--rate` packets per second, default 10000). It needs
root or `CAP_NET_RAW`, and works over IPv4 and IPv6; without it Berzam says so and scans normally. It pays off on
hosts whose firewall drops packets. On a quiet local network the normal scan is faster.

## Checks

On some open ports Berzam asks one more question and tells you if something is wrong. Each
connects on its own; `--list-checks` names them all.

| Port | Check |
|---|---|
| 21 | FTP: is anonymous login allowed? **One login is tried and appears in the server's log** |
| 22, 2222 | SSH: are weak encryption methods offered? |
| 23 | Telnet: everything travels unencrypted |
| 445 | SMB: is message signing required? Is the old version 1 on? |
| 1883 | MQTT: can anyone connect? **One connection is tried and appears in the broker's log** |
| 2375 | Docker: is the API open? |
| 3389 | Remote Desktop: is Network Level Authentication required? |
| 5432 | PostgreSQL: can the connection be encrypted? |
| 5900, 5901 | VNC: is a password asked? |
| 6379 | Redis: is a password asked? Only `PING` is sent |
| 9200 | Elasticsearch: is a password asked? |
| 11211 | memcached: does it answer anyone? |
| 27017 | MongoDB: is a password asked? |
| web ports | Does an unencrypted page ask for a password? The front page's title |
| 443, 8443 | Does the site send the HSTS header? |
| TLS ports | Is TLS 1.0 or 1.1 still accepted? |

No password is guessed and nothing is changed or written.

They run by default; `--no-checks` turns them off. `--only-check` and `--skip-check` choose them
by name, category (`info`, `login`) or `smb*`. To write your own, see
[scripts/README.md](scripts/README.md).

**Run only scripts you trust.** The closed environment is one layer of defence, not a guarantee,
and it does not protect the target: a script can send any bytes to its port.

## Certificates

On open TLS ports (443, 993, 8443 and others) the certificate is read, not verified, and on mail
ports 25, 587, 143 and 110 after asking for TLS (STARTTLS). The table mentions it only if it has
expired or expires within 30 days, or is weak: SHA-1 or MD5 signature, RSA under 2048 bits. A mail
server that offers no encryption is warned about. No warning does not mean the connection is safe.

## Networks

For more than one address and more than 11 ports, Berzam first tries a few common ports. An address that neither answers
nor appears in the local ARP table is skipped, and the number skipped is printed. Outside the local
network this can miss a device behind a strict firewall: use `--all-hosts`.

## Waiting and speed

`--timing slow` is gentle on weak devices and lossy paths, `--timing fast` is for a quiet network;
the options below, when given, override it.

`--timeout` (1500 ms) is the longest wait for a port. Once a host has answered, its silent ports
are waited for less, at least a fifth of `--timeout` and never under 300 ms, and then asked a
second time. `--concurrency` (2000) is the most connections open at once. The scan starts with
256 and follows the path: when a port answers only on the second try, something was dropped, and
it opens fewer. On a narrow path, a VPN for one, a full scan takes minutes. Raise `--timeout`
for a lossy network.

If a port you expect is missing, raise `--timeout`, lower `--concurrency`, or try `--syn` (needs
root).

## Not an Nmap replacement

Check scripts are written in Rhai and are not compatible with Nmap's NSE, on purpose: Berzam
explains a few things well instead of covering everything.

## Limits of version 0.11

- UDP: six services only, asked by `--udp`. The operating system is only guessed.
- After a SYN scan, open ports get one full connection to read the banner.
- On a very lossy network or a VPN a port can still be missed: raise `--timeout`.
- The certificate of a server that speaks only TLS older than 1.2 is not read.
- `--fragment` is IPv4 only. A link-local address needs its card: `fe80::1%eth0`.
- Messages about a wrong command line are in English, and so is the man page.
- The port explanations have not yet been reviewed by native speakers.

## Çeviri incelemesine yardım edin

Türkçe açıklamalar henüz ana dili Türkçe olan biri tarafından incelenmedi. `lang/tr.txt` dosyasında
yanlış, korkutucu veya anlaşılmaz bir satır görürseniz bir issue açın ya da düzeltme gönderin.

## Tərcüməni yoxlamağa kömək edin

Azərbaycanca izahları hələ ana dili Azərbaycan dili olan biri yoxlamayıb. `lang/az.txt` faylında
səhv, qorxuducu və ya anlaşılmaz sətir görsəniz, issue açın və ya düzəliş göndərin.

## Adding a language

1. Copy `lang/en.txt` to `lang/<code>.txt` and translate the values.
2. In `src/lang.rs`, add the code to `CODES` and the file to `FILES`, before `en`, and raise the array sizes. English must stay last.
3. Run `cargo test`: it fails on any missing key.

See `CONTRIBUTING.md` before sending a change; `docs/ARCHITECTURE.md` explains the code.

## Tests

`cargo test` skips the SYN test without `CAP_NET_RAW`, and the no-route test on a machine with a
route. To run everything without root:

```
unshare -rn sh -c 'ip link set lo up && cargo test --offline'
```

## Versions

Versions are `MAJOR.MINOR.PATCH` with a matching tag `vX.Y.Z`; see `CHANGELOG.md`. Before 1.0, MINOR adds features and PATCH only fixes bugs.

## License

GPL-3.0-or-later, see `LICENSE`.
