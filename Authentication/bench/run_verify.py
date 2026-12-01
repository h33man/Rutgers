#!/usr/bin/env python3
"""M1 verify throughput on the DUT (run as root on srv4).

For each system, core count N and packet size: 5 repetitions of
10 s warm-up + 30 s measured window. Writes one JSON line per repetition.

  bench/run_verify.py --out results/raw/headline/verify.jsonl \
      --systems A B Lc L W G M --cores 1 12 --sizes 64 1500 8192 --reps 5

Systems
  A   no XDP program                         TRex plain   (srv3 + srv6)
  B   xdp_parse_pass (Baseline B)            TRex plain
  Bd  xdp_parse_drop (floor for Lc)          TRex plain
  Lc  LiHA verify-and-count (mode i)         TRex valid
  L   LiHA verify-and-deliver (mode ii)      TRex valid
  W   WireGuard                              blaster through wg (srv3, srv6, srv7)
  G   IPsec ESP AES-GCM-128                  blaster through xfrm
  M   IPsec ESP AES-GMAC (integrity only)    blaster through xfrm
Delivered = packets reaching IP prerouting (nft counter, GRO-aware), or for
Lc the per-CPU verified counter. LiHA uses use_kfunc = 2 (sha256_crypto.ko).
"""
import argparse
import json
import os
import re
import subprocess
import threading
import time

ROOT = "/root/Rutgers/Authentication"
PS = f"{ROOT}/packet-solutions"
B = f"{ROOT}/bench"
IF = "DATA1a"
NET, VAULT = "10.8.9.0/24", "https://10.8.9.28:8200"
TREX_HOSTS = {"srv3": 0, "srv6": 64}           # host -> source offset (64 sources each)
PEERS = {"srv3": 3, "srv6": 6, "srv7": 7}
TREX_NSRC = 64
PEER_K = {"srv3": 8, "srv6": 8, "srv7": 8}     # tunnel flows per peer
# Equal-flow mode (LIHA_FLOWS=64): every system offers the same 64 flows from the
# same 64 source addresses 10.8.9.190-253 -- TRex sources for A/B/Bd/Lc/L,
# IPsec outer addresses (22+21+21 SAs), and 64 WireGuard peers.
if os.environ.get("LIHA_FLOWS") == "64":
    TREX_HOSTS = {"srv3": 90, "srv6": 122}     # 10.8.9.(100+offset) .. +31
    TREX_NSRC = 32
    PEER_K = {"srv3": 22, "srv6": 21, "srv7": 21}
    os.environ["KS"] = " ".join(str(PEER_K[h]) for h in PEERS)
    os.environ["OUTER_BASE"] = "190"
NFLOWS_TUN = sum(PEER_K.values())
WARM, WIN = 10, 30
WG_AFTER_UP = None


def sh(cmd, check=True, **kw):
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}\n{r.stdout}\n{r.stderr}")
    return r.stdout


def ssh(host, cmd, check=True, timeout=None):
    return sh(f"ssh -o BatchMode=yes root@{host}.sb9.cosmos-lab.org {json.dumps(cmd)}", check=check, timeout=timeout)


# ---------- system setup ----------
def xdp_detach():
    sh(f"{PS}/xdp_loader {IF} detach", check=False)


def xdp_attach(obj="xdp_prog_kern_05.o", prog=None):
    xdp_detach()
    sh(f"cd {PS} && ./xdp_loader {IF} attach {obj} {prog or ''}")
    if prog is None:   # LiHA verifier: key + mode
        out = sh(f"cd {PS} && ./xdp_bpf_user add-key {NET} {VAULT} 2>&1")
        assert "Added" in out, "key load failed"
        sh(f"cd {PS} && ./xdp_use_kfunc config_map 2")


def trex(state):
    for h in TREX_HOSTS:
        if state == "start":
            ssh(h, "pgrep -x _t-rex-64 >/dev/null || systemd-run --unit=trex --collect "
                   "--working-directory=/root/trex/v3.08 /root/trex/v3.08/t-rex-64 -i --no-ofed-check --no-scapy-server >/dev/null", timeout=30)
        else:
            ssh(h, "systemctl stop trex 2>/dev/null; pkill -x _t-rex-64; true", timeout=30)
    if state == "start":
        for h in TREX_HOSTS:
            for _ in range(60):
                if ssh(h, "ss -ltn | grep -c :4501 || true", check=False).strip() not in ("", "0"):
                    break
                time.sleep(2)
            else:
                raise RuntimeError(f"TRex did not come up on {h}")
    else:
        time.sleep(5)


SETUP = {
    "A":  lambda: (xdp_detach(), trex("start")),
    "B":  lambda: (xdp_attach("xdp_prog_kern_05.o", "xdp_parse_pass_func"), trex("start")),
    "Bd": lambda: (xdp_attach("xdp_prog_kern_05.o", "xdp_parse_drop_func"), trex("start")),
    "Lc": lambda: (xdp_attach("xdp_prog_kern_05_count.o"), trex("start")),
    "L":  lambda: (xdp_attach(), trex("start")),
    "W":  lambda: (xdp_detach(), trex("stop")),          # tunnels are rebuilt per point: wg_fresh_tunnels()
    "G":  lambda: (xdp_detach(), trex("stop"), sh(f"{B}/tunnels.sh ipsec gcm up")),
    "M":  lambda: (xdp_detach(), trex("stop"), sh(f"{B}/tunnels.sh ipsec gmac up")),
}
TEARDOWN = {
    "W": lambda: sh(f"{B}/tunnels.sh wg down", check=False),
    "G": lambda: sh(f"{B}/tunnels.sh ipsec gcm down", check=False),
    "M": lambda: sh(f"{B}/tunnels.sh ipsec gmac down", check=False),
}


# ---------- generators ----------
def gen_cmds(system, size, secs):
    if system in ("A", "B", "Bd", "Lc", "L"):
        kind = "plain" if system in ("A", "B", "Bd") else "valid"
        return {h: (f"python3 /root/liha/bench/trex/liha_stl.py --kind {kind} --size {size} --rate 100% "
                    f"--duration {secs} --nsrc {TREX_NSRC} --src-offset {off} --key-file /root/bench-secrets/liha.key")
                for h, off in TREX_HOSTS.items()}
    net, dst = ("10.9", "10.9.0.24") if system == "W" else ("10.10", "10.10.0.24")
    if system == "W":
        cpus = ",".join(str(c) for c in range(1, 32, 2))      # 16 threads on node 1 (WG keeps per-peer order)
    else:
        # IPsec: exactly one sender thread per SA. Two threads sharing an SA send its
        # sequence numbers out of order, and the DUT's anti-replay check then drops
        # valid packets before decryption (seen in the first M1 run: XfrmInStateSeqError).
        cpus = ",".join(str(c) for c in range(1, 16, 2))      # 8 threads = 8 SAs per peer
    return {h: (f"/root/liha/bench/blaster -d {dst} -s {size} -t {secs} -c {cpus} "
                f"-S {','.join(f'{net}.{p}.{k}' for k in range(1, PEER_K[h] + 1))}")
            for h, p in PEERS.items()}


def run_gens(cmds):
    res = {}

    def one(h, c):
        try:
            out = ssh(h, c, timeout=WARM + WIN + 120)
            res[h] = json.loads(out.strip().splitlines()[-1])
        except Exception as e:      # recorded, the point is flagged invalid
            res[h] = {"error": str(e)[-500:]}
    th = [threading.Thread(target=one, args=(h, c)) for h, c in cmds.items()]
    for t in th:
        t.start()
    return th, res


# ---------- DUT counters ----------
def ethtool_stats():
    d = {}
    for line in sh(f"ethtool -S {IF}").splitlines():
        m = re.match(r"\s*(\S+):\s+(\d+)$", line)
        if m:
            d[m.group(1)] = int(m.group(2))
    return d


def nft_delivered():
    m = re.search(r"packets (\d+) bytes (\d+)", sh("nft list counter inet liha_bench delivered"))
    return int(m.group(1)), int(m.group(2))


def verified_cnt():
    out = sh("bpftool map dump name verified_cnt", check=False)
    vals = re.findall(r'"value":\s*(\d+)', out)
    return sum(map(int, vals)) if vals else None


def xdp_prog_stats():
    m = re.search(r"prog/xdp id (\d+)", sh(f"ip -d link show {IF}"))
    if not m:
        return None
    o = sh(f"bpftool prog show id {m.group(1)}")
    t = re.search(r"run_time_ns (\d+) run_cnt (\d+)", o)
    return (int(t.group(1)), int(t.group(2))) if t else None


def cpu_times(cpus):
    d = {}
    for line in open("/proc/stat"):
        p = line.split()
        if re.fullmatch(r"cpu\d+", p[0]) and int(p[0][3:]) in cpus:
            v = list(map(int, p[1:]))
            d[int(p[0][3:])] = (sum(v), v[3] + v[4])      # total, idle+iowait
    return d


def xfrm_stat():
    return {l.split()[0]: int(l.split()[1]) for l in open("/proc/net/xfrm_stat")}


def snapshot(cpus):
    return {"xs": xfrm_stat(), "eth": ethtool_stats(), "nft": nft_delivered(), "vc": verified_cnt(),
            "xdp": xdp_prog_stats(), "cpu": cpu_times(cpus), "t": time.time()}


def wg_handshakes():
    """{peer pubkey: latest handshake unix time} on the DUT's wg0."""
    out = sh("wg show wg0 latest-handshakes", check=False)
    return {l.split()[0]: int(l.split()[1]) for l in out.splitlines() if len(l.split()) == 2}


def wg_fresh_tunnels(tries=3):
    """Bring WireGuard up with new keys and complete every peer's handshake *before*
    any load starts. Without this, at N=1 the flood fills the only core and the
    handshake packets are dropped, so no session ever forms and nothing is delivered.
    A fresh session per point also keeps every 40 s window clear of WireGuard's
    120 s rekey, matching IPsec's static SAs. Returns the handshake check result."""
    for attempt in range(1, tries + 1):
        sh(f"{B}/tunnels.sh wg up")
        if WG_AFTER_UP:          # M10: extra configured peers, added before the handshakes
            WG_AFTER_UP()
        t0 = int(time.time())
        for h, p in PEERS.items():      # one ping per flow triggers that interface's handshake
            ssh(h, " ".join(f"ping -c1 -W2 -I 10.9.{p}.{k} 10.9.0.24 >/dev/null 2>&1 &" for k in range(1, PEER_K[h] + 1)) + " wait",
                check=False, timeout=30)
        deadline = time.time() + 15
        while time.time() < deadline:
            hs = wg_handshakes()
            ok = sum(1 for v in hs.values() if v >= t0)
            if ok == NFLOWS_TUN:      # extra M10 peers have no endpoint and never handshake
                return {"peers": len(hs), "handshaked": ok, "attempt": attempt}
            time.sleep(0.5)
    raise RuntimeError(f"WireGuard: only {ok}/{len(hs)} peers completed a handshake after {tries} tries")


def point(system, n, cpus, size, rep):
    wg = wg_fresh_tunnels() if system == "W" else None
    sh("nft reset counter inet liha_bench delivered")
    th, gres = run_gens(gen_cmds(system, size, WARM + WIN + 2))
    time.sleep(WARM)
    s0 = snapshot(cpus)
    perf = subprocess.Popen(f"perf stat -a -x, -e cycles,instructions -- sleep {WIN}", shell=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    _, perr = perf.communicate()
    s1 = snapshot(cpus)
    for t in th:
        t.join()
    el = s1["t"] - s0["t"]
    e0, e1 = s0["eth"], s1["eth"]
    def d(k):
        v = e1.get(k, 0) - e0.get(k, 0)
        return v + (1 << 32) if v < 0 else v      # 32-bit firmware counters (rx_out_of_buffer) wrap
    pk = s1["nft"][0] - s0["nft"][0]
    by = s1["nft"][1] - s0["nft"][1]
    if system == "Lc":
        delivered = (s1["vc"] or 0) - (s0["vc"] or 0)
    elif system == "Bd":
        delivered = d("rx_xdp_drop")      # every packet is parsed then dropped in XDP
    else:
        delivered = round((by - 28 * pk) / (size - 28)) if pk else 0
    busy = {c: 100.0 * (1 - (s1["cpu"][c][1] - s0["cpu"][c][1]) / max(1, s1["cpu"][c][0] - s0["cpu"][c][0]))
            for c in cpus if c in s0["cpu"] and c in s1["cpu"]}
    perf_v = {}
    for line in perr.splitlines():
        f = line.split(",")
        if len(f) > 2 and f[0].replace(".", "").isdigit():
            perf_v[f[2]] = float(f[0])
    queues = {k: d(k) for k in e1 if re.fullmatch(r"rx\d+_packets", k)}
    xs = None
    if s0["xdp"] and s1["xdp"]:
        dt, dc = s1["xdp"][0] - s0["xdp"][0], s1["xdp"][1] - s0["xdp"][1]
        xs = {"run_time_ns": dt, "run_cnt": dc, "ns_per_pkt": dt / dc if dc else None}
    nic_rx = d("rx_packets_phy")
    r = {
        "system": system, "cores": n, "cpus": cpus, "size": size, "rep": rep, "window_s": round(el, 3),
        "delivered_pkts": delivered, "delivered_mpps": delivered / el / 1e6,
        "delivered_gbps_ip": delivered * size * 8 / el / 1e9,
        "nic_rx_pkts": nic_rx, "nic_rx_mpps": nic_rx / el / 1e6,
        "rx_out_of_buffer": d("rx_out_of_buffer"), "rx_discards_phy": d("rx_discards_phy"),
        "rx_xdp_drop": d("rx_xdp_drop"), "nft_skbs": pk,
        "cpu_busy_pct": busy, "cpu_busy_mean": sum(busy.values()) / len(busy) if busy else None,
        "perf": perf_v, "cycles_per_delivered_pkt": perf_v.get("cycles", 0) / delivered if delivered else None,
        "xdp_prog": xs, "queues": queues, "generators": gres,
        "xfrm_stat_delta": {k: s1["xs"][k] - s0["xs"][k] for k in s1["xs"] if s1["xs"][k] != s0["xs"][k]},
    }
    mean_busy = r["cpu_busy_mean"] or 0
    r["dut_bottleneck"] = bool(mean_busy >= 95 and (r["rx_out_of_buffer"] + r["rx_discards_phy"] > 0 or nic_rx > delivered * 1.01))
    r["gen_error"] = any("error" in g for g in gres.values())
    if wg is not None:
        hs1 = wg_handshakes()   # a handshake inside the window would mean a rekey under load
        wg["rekeyed_in_window"] = sum(1 for v in hs1.values() if v > s0["t"])
        r["wg_handshake"] = wg
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--systems", nargs="+", default=["A", "B", "Bd", "Lc", "L", "W", "G", "M"])
    ap.add_argument("--cores", nargs="+", type=int, default=[1, 12])
    ap.add_argument("--sizes", nargs="+", type=int, default=[64, 1500, 8192])
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--warm", type=int, default=10)
    ap.add_argument("--win", type=int, default=30)
    a = ap.parse_args()
    global WARM, WIN
    WARM, WIN = a.warm, a.win
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    sh("sysctl -qw kernel.bpf_stats_enabled=1")
    try:
        for system in a.systems:
            for n in a.cores:
                sh(f"{B}/cores.sh set {n}")
                cpus = [int(c) for c in sh(f"{B}/cores.sh list {n}").strip().split(",")]
                SETUP[system]()          # after cores: tunnels/XDP see the final queue layout
                for size in a.sizes:
                    for rep in range(1, a.reps + 1):
                        r = point(system, n, cpus, size, rep)
                        r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        with open(a.out, "a") as f:
                            f.write(json.dumps(r) + "\n")
                        print(f"{r['ts']} {system:>2} N={n:<2} {size:>5}B rep{rep}: "
                              f"{r['delivered_mpps']:.3f} Mpps {r['delivered_gbps_ip']:.2f} Gbps "
                              f"busy {r['cpu_busy_mean'] or 0:.0f}% nic {r['nic_rx_mpps']:.2f} Mpps "
                              f"oob {r['rx_out_of_buffer']} dut_bottleneck={r['dut_bottleneck']}"
                              f"{' GEN_ERROR' if r['gen_error'] else ''}", flush=True)
                TEARDOWN.get(system, lambda: None)()
    finally:
        xdp_detach()
        sh("sysctl -qw kernel.bpf_stats_enabled=0", check=False)


if __name__ == "__main__":
    main()
