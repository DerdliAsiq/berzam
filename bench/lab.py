#!/usr/bin/env python3
"""Speed and accuracy benchmark between two throwaway network namespaces.

Needs unshare, nsenter, ip, nft, tc with netem, and nmap. Root is not needed, and
only 10.9.0.0/24 inside the new namespaces is scanned. Each scan runs 3 times. About 11 minutes; with
--only-discovery only the host discovery check runs:

For quick experiments, --try "ARGS" (repeatable) runs only berzam with those extra arguments, and
--only temiz,kayip,duvar,dar picks the networks. "dar" is a path that drops SYNs above a limit, as
a VPN can; it is scanned on about 10,000 ports.

    cargo build --release
    unshare -rn sh -c 'ip link set lo up && python3 -I bench/lab.py "$PWD/target/release/berzam"'
"""
import json, socket, statistics, subprocess, sys, time
BERZAM, TARGET = sys.argv[1], "10.9.0.2"
# Optional comparison: --rustscan /path/to/rustscan (port discovery only, no banners).
RUSTSCAN = sys.argv[sys.argv.index("--rustscan") + 1] if "--rustscan" in sys.argv else None
REPEAT = 3
TRY = [sys.argv[i + 1] for i, a in enumerate(sys.argv) if a == "--try"]
ONLY = sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else ["temiz", "kayip", "duvar", "dar"]
def sh(cmd): return subprocess.run(cmd, shell=True, capture_output=True, text=True)
server = '''
import socket, sys, time
socks = []
for p in [22, 80, 443, 1234, 5432, 8080, 20000, 40000, 55555, 65535]:
    s = socket.socket(); s.bind(("0.0.0.0", p)); s.listen(128); socks.append(s)
print("ready", flush=True)
time.sleep(3600)  # outlives the whole run; killed at the end
'''
peer = subprocess.Popen(["unshare", "-n", "python3", "-I", "-c", server], stdout=subprocess.PIPE, text=True)
try:
    assert peer.stdout.readline().strip() == "ready"
    n = f"nsenter -t {peer.pid} -n "
    for c in ["ip link add v0 type veth peer name v1", f"ip link set v1 netns {peer.pid}",
              "ip addr add 10.9.0.1/24 dev v0", "ip link set v0 up",
              n + "ip addr add 10.9.0.2/24 dev v1", n + "ip link set v1 up", n + "ip link set lo up",
              n + "nft add table ip t", n + "nft 'add chain ip t in { type filter hook input priority 0; }'",
              n + "nft add rule ip t in tcp dport 3306 drop"]:
        r = sh(c); assert r.returncode == 0, (c, r.stderr)
    time.sleep(1)
    want = {22, 80, 443, 1234, 5432, 8080, 20000, 40000, 55555, 65535}
    def once(args):
        t = time.time(); r = sh(args); took = time.time() - t
        assert r.returncode == 0, (args, r.stderr)
        if args.startswith("nmap"):
            found = {int(l.split("/")[0]) for l in r.stdout.splitlines() if "/tcp" in l and " open " in l}
        elif RUSTSCAN and args.startswith(RUSTSCAN):
            # Greppable output: "10.9.0.2 -> [22,80]", nothing at all if no port is open.
            listed = r.stdout.partition("[")[2].partition("]")[0]
            found = {int(port) for port in listed.split(",") if port}
        else:
            found = {p["port"] for p in json.loads(r.stdout)["ports"] if p["state"] == "open"}
            # A silent fall back to the connect scan would make the --syn numbers lies.
            assert "--syn" not in args or "SYN" not in r.stderr, r.stderr
        silent = json.loads(r.stdout).get("filtered") if args.startswith(BERZAM) else None
        return took, want - found, silent
    def run(name, args):
        results = [once(args)]
        # Runs over a minute are repeated no further.
        while len(results) < REPEAT and results[0][0] < 60:
            results.append(once(args))
        times = sorted(t for t, _, _ in results)
        missed = set().union(*(m for _, m, _ in results))
        silent = [s for _, _, s in results if s is not None]
        print(f"{name:14} median {statistics.median(times):7.2f}s  min {times[0]:7.2f}  max {times[-1]:7.2f}"
              f"  n={len(times)}  missed={sorted(missed)}  silent={silent}", flush=True)
    print(sh("nmap --version").stdout.splitlines()[0])
    if "--only-discovery" not in sys.argv:
        full = f"{BERZAM} {TARGET} -p 1-65535 --json"
        nmap = f"nmap -sS -Pn -n -p 1-65535 {TARGET}"
        def all_runs(key, label):
            if key not in ONLY:
                return
            print(f"--- {label}", flush=True)
            if TRY:
                for extra in TRY:
                    ports = "" if "-p " in extra else "-p 1-65535"
                    run(extra or "(varsayilan)", f"{BERZAM} {TARGET} {ports} --json {extra}")
                return
            run("berzam connect", full)
            run("berzam --syn", full + " --syn")
            run("nmap -T4", nmap + " -T4")
            run("nmap ayarli", nmap + " --min-rate 10000 --max-retries 1")
            if RUSTSCAN:
                run("rustscan", f"{RUSTSCAN} -a {TARGET} -r 1-65535 -g -n")
        all_runs("temiz", "temiz ag")
        assert sh(n + "tc qdisc add dev v1 root netem delay 20ms loss 1%").returncode == 0
        sh("tc qdisc add dev v0 root netem delay 20ms")
        all_runs("kayip", "40ms gecikme, %1 kayip")
        sh(n + "tc qdisc del dev v1 root"); sh("tc qdisc del dev v0 root")
        ports = ",".join(map(str, sorted(want)))
        assert sh(n + f"nft add rule ip t in tcp dport != '{{{ports}}}' drop").returncode == 0
        all_runs("duvar", "guvenlik duvarli cihaz (acik olmayan her port sessiz)")
    if "dar" in ONLY and "--only-discovery" not in sys.argv:
        sh(n + "nft flush chain ip t in"); sh(n + "tc qdisc del dev v1 root"); sh("tc qdisc del dev v0 root")
        assert sh(n + "tc qdisc add dev v1 root netem delay 47ms limit 20000").returncode == 0
        assert sh("tc qdisc add dev v0 root netem delay 47ms limit 20000").returncode == 0
        few = "-p 1-10000,20000,40000,55555,65535"
        for limit in [300, 1000, 3000]:
            print(f"--- dar yol: 94ms gecikme, saniyede {limit} SYN'den fazlasi dusuyor", flush=True)
            sh(n + "nft flush chain ip t in")
            policer = f"tcp flags '&' '(syn|ack)' == syn limit rate over {limit}/second burst 100 packets drop"
            r = sh(n + f"nft add rule ip t in {policer}"); assert r.returncode == 0, r.stderr
            for extra in TRY or ["--timeout 3000", "--timeout 3000 --syn"]:
                ports = "" if "-p " in extra else few
                run(extra, f"{BERZAM} {TARGET} {ports} --json {extra}")
        sh(n + "nft flush chain ip t in"); sh(n + "tc qdisc del dev v1 root"); sh("tc qdisc del dev v0 root")
    # Host discovery: the peer drops everything here, so only ARP can show it exists.
    assert sh(n + "nft add rule ip t in ip protocol tcp drop").returncode == 0
    r = sh(f"{BERZAM} 10.9.0.0/29 -p 22,80 --json")
    report = json.loads(r.stdout)
    hosts = {p["ip"] for p in report["ports"]}
    print(f"--- cihaz bulma /29: taranan={sorted(hosts)} atlanan={report['skipped_hosts']}")
    assert TARGET in hosts, "a firewalled neighbour was skipped"
    assert report["skipped_hosts"] == 4, "empty addresses should be skipped"
finally:
    peer.kill()
