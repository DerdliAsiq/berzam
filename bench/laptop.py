#!/usr/bin/env python3
"""Real-machine check of berzam on this computer's loopback, with a temporary firewall.

    cargo build --release
    sudo python3 -I bench/laptop.py          (--quick leaves out the slow runs)

It only touches 127.0.0.2: test listeners are opened there (not reachable from the
network) and the drop rules match that address alone, in its own nftables table
`berzam_test`, which is removed on exit. Existing firewall rules are not changed.
"""
import json, os, signal, socket, subprocess, sys, time
from pathlib import Path

ADDR, TABLE = "127.0.0.2", "berzam_test"
PORTS = [22, 80, 443, 1234, 5432, 8080, 20000, 40000, 55555, 65535]
BLOCKED = [22, 80, 443]
BERZAM = str(Path(__file__).resolve().parent.parent / "target/release/berzam")

def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)

def nft(rules):
    r = subprocess.run(["nft", "-f", "-"], input=rules, capture_output=True, text=True)
    if r.returncode:
        sys.exit("nft: " + r.stderr)

def firewall(match):
    """Replaces our table with one that drops the matching packets to ADDR."""
    sh(["nft", "delete", "table", "ip", TABLE])
    if match:
        nft(f"table ip {TABLE} {{ chain input {{ type filter hook input priority -10; "
            f"ip daddr {ADDR} {match} drop; }}; }}")

def run(name, cmd, want):
    start = time.time()
    r = sh(cmd)
    took = time.time() - start
    if r.returncode:
        print(f"  {name:12} HATA: {r.stderr.strip()}")
        return
    note = r.stderr.strip() if "--syn" in cmd else ""
    if cmd[0] == "nmap":
        found = {int(l.split("/")[0]) for l in r.stdout.splitlines() if "/tcp" in l and " open " in l}
    else:
        report = json.loads(r.stdout)
        found = {p["port"] for p in report["ports"] if p["state"] == "open"}
        note = f"filtreli={report['filtered']} {note}"
    print(f"  {name:12} {took:7.2f} sn  acik={len(found)}  kacan={sorted(want - found)}  "
          f"fazla={sorted(found - want)}  {note}", flush=True)

def scenario(title, want, quick):
    print(f"--- {title}", flush=True)
    base = [BERZAM, ADDR, "-p", "1-65535", "--json"]
    run("berzam --syn", base + ["--syn"], want)
    run("nmap ayarli", ["nmap", "-sS", "-Pn", "-n", "-p", "1-65535", "--min-rate", "10000",
                        "--max-retries", "1", ADDR], want)
    if not (quick and "sessiz" in title):
        run("berzam", base, want)

def main():
    if os.geteuid() != 0:
        sys.exit("Root gerekli: sudo python3 -I bench/laptop.py")
    if not Path(BERZAM).exists():
        sys.exit("Once derle: cargo build --release")
    quick = "--quick" in sys.argv
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    listeners = []
    for port in PORTS:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((ADDR, port))
            s.listen(128)
            listeners.append(s)
        except OSError:
            pass  # a real service already listens there, so the port is open anyway
    # Services listening on every address ("*" is IPv4 and IPv6) answer on ADDR too.
    real = set()
    for line in sh(["ss", "-ltnH"]).stdout.splitlines():
        address, _, port = line.split()[3].rpartition(":")
        if address.split("%")[0] in ("0.0.0.0", "*", ADDR):
            real.add(int(port))
    want = real | set(PORTS)
    print(f"Beklenen acik portlar ({len(want)}): {sorted(want)}")
    try:
        firewall(None)
        scenario("guvenlik duvari kurali yok", want, quick)
        blocked = ", ".join(map(str, BLOCKED))
        firewall(f"tcp dport {{ {blocked} }}")
        scenario(f"{blocked} portlari engelli", want - set(BLOCKED), quick)
        kept = ", ".join(map(str, sorted(want)))
        firewall(f"tcp dport != {{ {kept} }}")
        scenario("acik olmayan her port sessiz", want, quick)
    finally:
        firewall(None)
        left = sh(["nft", "list", "table", "ip", TABLE]).returncode == 0
        print(f"UYARI: kural kaldi, sil: sudo nft delete table ip {TABLE}" if left
              else "Gecici guvenlik duvari kurali kaldirildi.")

main()
