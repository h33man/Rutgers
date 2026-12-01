#!/usr/bin/env python3
"""M5 latency: sockperf ping-pong RTT, srv6 (client) <-> srv4 (server).

Run as root on srv4. srv4 at 12 cores (bench/cores.sh), same tuning as M1.
Every system protects both directions:
  A  plain UDP
  L  LiHA both ways: srv6 signs (TC) + verifies replies (XDP); srv4 verifies
     (XDP) + signs replies (TC) -- bench/liha_both.sh on each host
  W  WireGuard (srv6 wgb0 10.9.6.1 <-> 10.9.0.24)
  G  IPsec AES-GCM, M IPsec GMAC (10.10.6.1 <-> 10.10.0.24)
Probe rate fixed at 10,000 messages/s (--mps 10000: sockperf 3.7 without a fixed rate often
reports "No valid observations"). Probe sizes 64, 512, 1500 B (IP length before authentication). Each point:
--reps runs of sockperf ping-pong --full-rtt for --secs; p50 / p99 / p99.9 RTT.
Loaded: background traffic from srv3 at 50% of that system's own M1 maximum at
12 cores and 1500 B (TRex for A/L as in M1; blaster through the tunnel with one
thread per flow for W/G/M), 1500-byte packets, for every probe size.
The client is srv6 rather than srv7 (srv6 holds the Vault client certs and the
kfunc module needed to sign and verify); recorded as a deviation.
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_verify as rv  # noqa: E402

CLIENT, BG = "srv6", "srv3"
ADDR = {"A": ("10.8.9.26", "10.8.9.24"), "L": ("10.8.9.26", "10.8.9.24"),
        "W": ("10.9.6.1", "10.9.0.24"), "G": ("10.10.6.1", "10.10.0.24"), "M": ("10.10.6.1", "10.10.0.24")}
PORT = 11111
H = f"{rv.ROOT}/results/raw/headline"


def m1_max(system):
    files = {"A": "verify.jsonl", "L": "verify.jsonl", "W": "verify_W_v2.jsonl",
             "G": "verify_GM_v2.jsonl", "M": "verify_GM_v2.jsonl"}
    v = sorted(r["delivered_mpps"] for r in map(json.loads, open(f"{H}/{files[system]}"))
               if r["system"] == system and r["cores"] == 12 and r["size"] == 1500)
    if not v:
        raise RuntimeError(f"no M1 result for {system} at 12 cores / 1500 B")
    return v[len(v) // 2]


def trex_on(h, on):
    if on:
        rv.ssh(h, "pgrep -x _t-rex-64 >/dev/null || systemd-run --unit=trex --collect --working-directory=/root/trex/v3.08 "
                  "/root/trex/v3.08/t-rex-64 -i --no-ofed-check --no-scapy-server >/dev/null", timeout=30)
        for _ in range(60):
            if rv.ssh(h, "ss -ltn | grep -c :4501 || true", check=False).strip() not in ("", "0"):
                return
            time.sleep(2)
        raise RuntimeError(f"TRex did not come up on {h}")
    rv.ssh(h, "systemctl stop trex 2>/dev/null; pkill -x _t-rex-64; true", timeout=30)
    time.sleep(5)


def bg_cmd(system, mpps, secs):
    if system in ("A", "L"):
        kind = "plain" if system == "A" else "valid"
        return (f"python3 /root/liha/bench/trex/liha_stl.py --kind {kind} --size 1500 --rate {mpps:.4f}mpps "
                f"--duration {secs} --nsrc 64 --src-offset 0 --key-file /root/bench-secrets/liha.key")
    net = "10.9" if system == "W" else "10.10"
    dst = "10.9.0.24" if system == "W" else "10.10.0.24"
    per_thread = int(mpps * 1e6 / 8)
    return (f"/root/liha/bench/blaster -d {dst} -s 1500 -t {secs} -c 1,3,5,7,9,11,13,15 -r {per_thread} "
            f"-S {','.join(f'{net}.3.{k}' for k in range(1, 9))}")


def sockperf(system, size, secs):
    cli, srv = ADDR[system]
    out = rv.ssh(CLIENT, f"sockperf ping-pong -i {srv} -p {PORT} --client_ip {cli} -t {secs} -m {size - 28} --mps 10000 --full-rtt",
                 check=False, timeout=secs + 60)
    pct = {k: float(v) for k, v in re.findall(r"percentile\s+([\d.]+)\s*=\s*([\d.]+)", out)}
    obs = re.search(r"(\d+) observations", out)
    return {"p50_us": pct.get(50.0), "p99_us": pct.get(99.0), "p999_us": pct.get(99.9),
            "observations": int(obs.group(1)) if obs else None, "raw_tail": out[-400:] if not pct else None}


def setup(system):
    rv.xdp_detach()
    if system == "L":
        rv.sh(f"{rv.B}/liha_both.sh up {rv.NET} {rv.VAULT}")
        rv.ssh(CLIENT, f"/root/liha/bench/liha_both.sh up {rv.NET} {rv.VAULT}", timeout=120)
    elif system == "W":
        rv.wg_fresh_tunnels()
    elif system in "GM":
        rv.sh(f"{rv.B}/tunnels.sh ipsec {'gcm' if system == 'G' else 'gmac'} up")


def teardown(system):
    if system == "L":
        rv.sh(f"{rv.B}/liha_both.sh down", check=False)
        rv.ssh(CLIENT, "/root/liha/bench/liha_both.sh down", check=False, timeout=60)
    elif system == "W":
        rv.sh(f"{rv.B}/tunnels.sh wg down", check=False)
    elif system in "GM":
        rv.sh(f"{rv.B}/tunnels.sh ipsec gcm down", check=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--systems", nargs="+", default=["A", "L", "W", "G", "M"])
    ap.add_argument("--sizes", nargs="+", type=int, default=[64, 512, 1500])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--secs", type=int, default=20)
    a = ap.parse_args()
    for h in rv.TREX_HOSTS:
        trex_on(h, False)
    rv.sh(f"{rv.B}/cores.sh set 12")
    rv.sh("nft delete table inet liha_bench_m5 2>/dev/null; true", check=False)
    try:
        for system in a.systems:
            bg_mpps = 0.5 * m1_max(system)
            for load in ("unloaded", "loaded"):
                setup(system)
                if load == "loaded" and system in ("A", "L"):
                    trex_on(BG, True)
                for size in a.sizes:
                    for rep in range(1, a.reps + 1):
                        if system == "W":                       # fresh session: no rekey inside a point
                            rv.wg_fresh_tunnels()
                        # server per point, bound to the system's address (wg0 is rebuilt for W)
                        srv = subprocess.Popen(f"exec sockperf server -i {ADDR[system][1]} -p {PORT}", shell=True,
                                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        time.sleep(1)
                        bg, bgres = None, {}
                        if load == "loaded":
                            secs = a.secs + 10
                            bg = threading.Thread(target=lambda: bgres.update(
                                out=rv.ssh(BG, bg_cmd(system, bg_mpps, secs), check=False, timeout=secs + 120)))
                            bg.start()
                            time.sleep(4)
                        e0 = rv.ethtool_stats()
                        r = sockperf(system, size, a.secs)
                        e1 = rv.ethtool_stats()
                        srv.terminate()
                        srv.wait()
                        if bg:
                            bg.join()
                        r.update({"system": system, "load": load, "size": size, "rep": rep,
                                  "bg_target_mpps": bg_mpps if load == "loaded" else 0,
                                  "dut_rx_mpps_during": (e1.get("rx_packets_phy", 0) - e0.get("rx_packets_phy", 0)) / a.secs / 1e6,
                                  "bg_generator": (bgres.get("out") or "")[-300:],
                                  "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
                        with open(a.out, "a") as f:
                            f.write(json.dumps(r) + "\n")
                        print(f"{r['ts']} {system} {load:8} {size:5}B rep{rep}: p50 {r['p50_us']} p99 {r['p99_us']} "
                              f"p99.9 {r['p999_us']} us  dut_rx {r['dut_rx_mpps_during']:.2f} Mpps", flush=True)
                if load == "loaded" and system in ("A", "L"):
                    trex_on(BG, False)
                teardown(system)
    finally:
        subprocess.run("pkill -x sockperf", shell=True)
        trex_on(BG, False)
        rv.sh(f"{rv.B}/liha_both.sh down", check=False)
        rv.ssh(CLIENT, "/root/liha/bench/liha_both.sh down", check=False, timeout=60)


if __name__ == "__main__":
    main()
