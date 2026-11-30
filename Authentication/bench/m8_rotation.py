#!/usr/bin/env python3
"""M8 key rotation under load (run as root on srv4).

srv6 sends LiHA traffic it signs itself (TC egress, real sender: blaster,
1500 B, 16 threads) to srv4 at a fixed rate = 50% of LiHA verify-and-deliver's
M1 maximum at 12 cores, 1500 B. srv4 verifies at XDP (12 cores, as in M1).
Phases of --phase-secs each: no rotation (control), then rotation every 60, 10
and 1 s. A rotation writes a new random 64-byte key for 10.8.9.0/24 with
xdp_bpf_user add-hex on srv4 and on srv6 at the same moment (launched
concurrently; the two updates are not atomic with each other). Each map update
itself is atomic per entry.

Per phase, all counters are read before the sender starts and after it stops:
  wire_sent    srv6 NIC tx_packets_phy (minus the control phase's background)
  delivered    srv4 IP prerouting, GRO-aware (as in M1)
  mac_fail     srv4 rx_xdp_drop (the verifier drops only on a MAC mismatch here)
  missing      wire_sent - delivered - mac_fail
Keys are random per rotation, held in memory, passed to srv6 over SSH stdin and
never written to disk or logs (they do appear briefly in xdp_bpf_user's argv).
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_verify as rv  # noqa: E402

SENDER, SENDER_PS = "srv6", "/root/liha/packet-solutions"
CM = ["-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/liha_m8_%h", "-o", "ControlPersist=900", "-o", "BatchMode=yes"]
SIZE, THREADS = 1500, 16


def ssh_s(cmd, stdin=None, timeout=60):
    return subprocess.run(["ssh", *CM, f"root@{SENDER}.sb9.cosmos-lab.org", cmd], input=stdin,
                          capture_output=True, text=True, timeout=timeout)


def sender_tx():
    out = ssh_s(f"ethtool -S {rv.IF} | awk '$1==\"tx_packets_phy:\"{{print $2}}'").stdout
    return int(out.strip())


def set_key(key_hex):
    """Install key on srv4 and srv6 concurrently; returns (t_dut_done, t_sender_done) offsets."""
    t0 = time.time()
    res = {}

    def remote():
        r = ssh_s(f"read k; {SENDER_PS}/xdp_bpf_user add-hex {rv.NET} $k", stdin=key_hex + "\n")
        res["sender"] = (time.time() - t0, "Added" in r.stdout + r.stderr)
    th = threading.Thread(target=remote)
    th.start()
    r = subprocess.run(f"cd {rv.PS} && ./xdp_bpf_user add-hex {rv.NET} $(cat)", shell=True, input=key_hex,
                       capture_output=True, text=True)
    res["dut"] = (time.time() - t0, "Added" in r.stdout + r.stderr)
    th.join()
    return res


def m1_max():
    vals = sorted(r["delivered_mpps"] for r in map(json.loads, open(f"{rv.ROOT}/results/raw/headline/verify.jsonl"))
                  if r["system"] == "L" and r["cores"] == 12 and r["size"] == SIZE)
    return vals[len(vals) // 2]


def snap():
    e = rv.ethtool_stats()
    return {"tx": sender_tx(), "nft": rv.nft_delivered(), "xdp_drop": e.get("rx_xdp_drop", 0),
            "oob": e.get("rx_out_of_buffer", 0), "disc": e.get("rx_discards_phy", 0), "t": time.time()}


def phase(name, interval, secs, rate_pps):
    s0 = snap()
    per_thread = int(rate_pps / THREADS)
    cpus = ",".join(str(c) for c in range(1, 2 * THREADS, 2))
    g = threading.Thread(target=lambda: res.update(out=ssh_s(
        f"/root/liha/bench/blaster -d 10.8.9.24 -s {SIZE} -t {secs} -c {cpus} -r {per_thread}", timeout=secs + 60).stdout))
    res = {}
    g.start()
    rotations = []
    t_start = time.time()
    if interval:
        nxt = t_start + interval
        while time.time() < t_start + secs - 0.5:
            if time.time() >= nxt:
                rr = set_key(os.urandom(64).hex())
                rotations.append({"t": round(time.time() - t_start, 3), "dut_s": round(rr["dut"][0], 4),
                                  "sender_s": round(rr["sender"][0], 4), "ok": rr["dut"][1] and rr["sender"][1]})
                nxt += interval
            time.sleep(0.01)
    g.join()
    time.sleep(2)
    s1 = snap()
    pk, by = s1["nft"][0] - s0["nft"][0], s1["nft"][1] - s0["nft"][1]
    delivered = round((by - 28 * pk) / (SIZE - 28)) if pk else 0
    wire = s1["tx"] - s0["tx"]
    mac_fail = s1["xdp_drop"] - s0["xdp_drop"]
    try:
        bl = json.loads(res["out"].strip().splitlines()[-1])
    except Exception:
        bl = {"error": res.get("out", "")[-300:]}
    return {"phase": name, "interval_s": interval, "secs": secs, "target_pps": rate_pps,
            "blaster": bl, "wire_sent": wire, "delivered": delivered, "mac_fail": mac_fail,
            "missing": wire - delivered - mac_fail,
            "dut_nic_drops": (s1["oob"] - s0["oob"]) % (1 << 32) + (s1["disc"] - s0["disc"]),
            "achieved_mpps": wire / (s1["t"] - s0["t"]) / 1e6 if wire else 0,
            "rotations": len(rotations), "rotation_detail": rotations,
            "update_gap_s_max": max((abs(r["dut_s"] - r["sender_s"]) for r in rotations), default=None),
            "rotation_failures": sum(1 for r in rotations if not r["ok"])}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--phase-secs", type=int, default=300)
    ap.add_argument("--intervals", nargs="+", type=int, default=[60, 10, 1])
    a = ap.parse_args()
    rate = 0.5 * m1_max() * 1e6
    rv.xdp_detach()
    rv.trex("stop")
    rv.sh(f"{rv.B}/cores.sh set 12")
    rv.xdp_attach()                                  # LiHA verifier, Vault key, use_kfunc 2 (as M1 L)
    k0 = os.urandom(64).hex()
    ssh_s(f"tc qdisc del dev {rv.IF} clsact 2>/dev/null; tc qdisc add dev {rv.IF} clsact && "
          f"tc filter add dev {rv.IF} egress bpf da obj {SENDER_PS}/tc_prog_kern_02.o sec tc_ip_hash && "
          f"{SENDER_PS}/xdp_use_kfunc config_map 2 >/dev/null")
    rr = set_key(k0)
    assert rr["dut"][1] and rr["sender"][1], "initial key install failed"
    try:
        for name, iv in [("control", 0)] + [(f"every_{i}s", i) for i in a.intervals]:
            r = phase(name, iv, a.phase_secs, rate)
            r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(a.out, "a") as f:
                f.write(json.dumps(r) + "\n")
            print(f"{r['ts']} {name}: sent {r['wire_sent']} delivered {r['delivered']} mac_fail {r['mac_fail']} "
                  f"missing {r['missing']} rotations {r['rotations']} achieved {r['achieved_mpps']:.2f} Mpps "
                  f"(target {rate / 1e6:.2f})", flush=True)
    finally:
        ssh_s(f"tc qdisc del dev {rv.IF} clsact 2>/dev/null; true")
        rv.xdp_detach()
        subprocess.run(["ssh", *CM, "-O", "exit", f"root@{SENDER}.sb9.cosmos-lab.org"], capture_output=True)


if __name__ == "__main__":
    main()
