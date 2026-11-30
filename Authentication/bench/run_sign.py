#!/usr/bin/env python3
"""M2 sign (transmit) throughput on the DUT (run as root on srv4).

srv4 is the sender: one blaster thread pinned to each measured core, so the
DUT's CPUs are the bottleneck. Packets go out DATA1a to srv3, srv6 and srv7,
which drop them in nft prerouting (no ICMP comes back to load the DUT).

  bench/run_sign.py --out results/raw/headline/sign.jsonl \
      --systems A L W G M --cores 1 12 --sizes 64 1500 8192 --reps 5

Systems
  A   plain UDP, no program (the stack's send ceiling)
  L   LiHA TC egress signer (tc_prog_kern_02.o, use_kfunc = 2)
  W   WireGuard encryption (fresh handshakes before every point, as in M1)
  G   IPsec ESP AES-GCM-128
  M   IPsec ESP AES-GMAC (integrity only)
Sent = packets leaving the NIC (ethtool tx_packets_phy) in the 30 s window;
the blaster's own count (packets the stack accepted) is kept as well.
Same core sets (bench/cores.sh), warm-up, window and repetitions as M1.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_verify as rv  # noqa: E402  (shared helpers: sh, ssh, cores, tunnels, counters)

PEER_OUT = {"srv3": "10.8.9.23", "srv6": "10.8.9.26", "srv7": "10.8.9.27"}
BLASTER = f"{rv.B}/blaster"
SINK = ("nft delete table inet liha_bench 2>/dev/null; nft add table inet liha_bench && "
        "nft add counter inet liha_bench rx && "
        "nft add chain inet liha_bench pre '{ type filter hook prerouting priority -300; }' && "
        "nft add rule inet liha_bench pre udp dport 9000 counter name rx drop")   # one line: sent over ssh


def peers_sink(on):
    for h in rv.PEERS:
        rv.ssh(h, SINK if on else "nft delete table inet liha_bench 2>/dev/null; true", timeout=30)


def tc_detach():
    rv.sh(f"tc qdisc del dev {rv.IF} clsact 2>/dev/null; true", check=False)


def tc_attach():
    tc_detach()
    rv.sh(f"tc qdisc add dev {rv.IF} clsact && tc filter add dev {rv.IF} egress bpf da "
          f"obj {rv.PS}/tc_prog_kern_02.o sec tc_ip_hash")
    out = rv.sh(f"cd {rv.PS} && ./xdp_bpf_user add-key {rv.NET} {rv.VAULT} 2>&1")
    assert "Added" in out, "key load failed"
    rv.sh(f"cd {rv.PS} && ./xdp_use_kfunc config_map 2")


def tc_prog_stats():
    out = rv.sh(f"tc filter show dev {rv.IF} egress", check=False)
    m = re.search(r" id (\d+)", out)
    if not m:
        return None
    s = rv.sh(f"bpftool prog show id {m.group(1)}", check=False)
    t, c = re.search(r"run_time_ns (\d+)", s), re.search(r"run_cnt (\d+)", s)
    return (int(t.group(1)), int(c.group(1))) if t and c else None


SETUP = {
    "A": lambda: (tc_detach(),),
    "L": lambda: (tc_attach(),),
    "W": lambda: (tc_detach(),),                                    # rebuilt per point
    "G": lambda: (tc_detach(), rv.sh(f"{rv.B}/tunnels.sh ipsec gcm up")),
    "M": lambda: (tc_detach(), rv.sh(f"{rv.B}/tunnels.sh ipsec gmac up")),
}
TEARDOWN = {
    "L": tc_detach,
    "W": lambda: rv.sh(f"{rv.B}/tunnels.sh wg down", check=False),
    "G": lambda: rv.sh(f"{rv.B}/tunnels.sh ipsec gcm down", check=False),
    "M": lambda: rv.sh(f"{rv.B}/tunnels.sh ipsec gmac down", check=False),
}


def dsts(system):
    if system in ("A", "L"):
        return list(PEER_OUT.values())
    net = "10.9" if system == "W" else "10.10"
    return [f"{net}.{p}.{k}" for k in range(1, 9) for p in rv.PEERS.values()]   # interleaved over peers


def snap(cpus):
    return {"eth": rv.ethtool_stats(), "cpu": rv.cpu_times(cpus), "tc": tc_prog_stats(), "t": time.time()}


def point(system, n, cpus, size, rep):
    wg = rv.wg_fresh_tunnels() if system == "W" else None
    secs = rv.WARM + rv.WIN + 2
    g = subprocess.Popen(f"{BLASTER} -D {','.join(dsts(system))} -s {size} -t {secs} -c {','.join(map(str, cpus))}",
                         shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(rv.WARM)
    s0 = snap(cpus)
    perf = subprocess.Popen(f"perf stat -a -x, -e cycles,instructions -- sleep {rv.WIN}", shell=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    _, perr = perf.communicate()
    s1 = snap(cpus)
    gout, gerr = g.communicate()
    el = s1["t"] - s0["t"]

    def d(k):
        v = s1["eth"].get(k, 0) - s0["eth"].get(k, 0)
        return v + (1 << 32) if v < 0 else v
    sent = d("tx_packets_phy")
    busy = {c: 100.0 * (1 - (s1["cpu"][c][1] - s0["cpu"][c][1]) / max(1, s1["cpu"][c][0] - s0["cpu"][c][0]))
            for c in cpus if c in s0["cpu"] and c in s1["cpu"]}
    perf_v = {}
    for line in perr.splitlines():
        f = line.split(",")
        if len(f) > 2 and f[0].replace(".", "").isdigit():
            perf_v[f[2]] = float(f[0])
    try:
        gres = json.loads(gout.strip().splitlines()[-1])
    except Exception:
        gres = {"error": (gerr or gout)[-500:]}
    tcs = None
    if s0["tc"] and s1["tc"]:
        dt, dc = s1["tc"][0] - s0["tc"][0], s1["tc"][1] - s0["tc"][1]
        tcs = {"run_time_ns": dt, "run_cnt": dc, "ns_per_pkt": dt / dc if dc else None}
    r = {
        "system": system, "cores": n, "cpus": cpus, "size": size, "rep": rep, "window_s": round(el, 3),
        "sent_pkts": sent, "sent_mpps": sent / el / 1e6, "sent_gbps_ip": sent * size * 8 / el / 1e9,
        "nic_tx_bytes": d("tx_bytes_phy"), "tx_queues": {k: d(k) for k in s1["eth"] if re.fullmatch(r"tx\d+_packets", k)},
        "cpu_busy_pct": busy, "cpu_busy_mean": sum(busy.values()) / len(busy) if busy else None,
        "perf": perf_v, "cycles_per_sent_pkt": perf_v.get("cycles", 0) / sent if sent else None,
        "tc_prog": tcs, "blaster": gres,
    }
    wire_gbps = r["nic_tx_bytes"] * 8 / el / 1e9
    r["line_bound"] = wire_gbps > 95
    r["dut_bottleneck"] = bool((r["cpu_busy_mean"] or 0) >= 95 and not r["line_bound"])
    r["gen_error"] = "error" in gres
    if wg is not None:
        r["wg_handshake"] = dict(wg, rekeyed_in_window=sum(1 for v in rv.wg_handshakes().values() if v > s0["t"]))
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--systems", nargs="+", default=["A", "L", "W", "G", "M"])
    ap.add_argument("--cores", nargs="+", type=int, default=[1, 12])
    ap.add_argument("--sizes", nargs="+", type=int, default=[64, 1500, 8192])
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--warm", type=int, default=10)
    ap.add_argument("--win", type=int, default=30)
    a = ap.parse_args()
    rv.WARM, rv.WIN = a.warm, a.win
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    rv.xdp_detach()
    rv.trex("stop")                 # peers' NICs must be in the kernel to receive
    peers_sink(True)
    rv.sh("sysctl -qw kernel.bpf_stats_enabled=1")
    try:
        for system in a.systems:
            for n in a.cores:
                rv.sh(f"{rv.B}/cores.sh set {n}")
                cpus = [int(c) for c in rv.sh(f"{rv.B}/cores.sh list {n}").strip().split(",")]
                SETUP[system]()
                for size in a.sizes:
                    for rep in range(1, a.reps + 1):
                        r = point(system, n, cpus, size, rep)
                        r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        with open(a.out, "a") as f:
                            f.write(json.dumps(r) + "\n")
                        print(f"{r['ts']} {system:>2} N={n:<2} {size:>5}B rep{rep}: {r['sent_mpps']:.3f} Mpps "
                              f"{r['sent_gbps_ip']:.2f} Gbps busy {r['cpu_busy_mean'] or 0:.0f}% "
                              f"dut_bottleneck={r['dut_bottleneck']} line_bound={r['line_bound']}"
                              f"{' GEN_ERROR' if r['gen_error'] else ''}", flush=True)
                TEARDOWN.get(system, lambda: None)()
    finally:
        tc_detach()
        peers_sink(False)
        rv.sh("sysctl -qw kernel.bpf_stats_enabled=0", check=False)


if __name__ == "__main__":
    main()
