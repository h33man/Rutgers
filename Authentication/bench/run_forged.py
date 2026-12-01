#!/usr/bin/env python3
"""M3 forged-packet drop rate on the DUT (run as root on srv4).

100% invalid traffic from TRex on srv3 + srv6 (same generators, warm-up,
window, repetitions and core sets as M1). Rate = packets the system rejected
per second, taken from each system's own counters where it has them.

  bench/run_forged.py --out results/raw/headline/forged.jsonl \
      --variants Lb Lj Lju Wb Wj Gb Gj Mb Mj --cores 1 12 --sizes 64 1500 8192 --reps 5

Variants (b = valid identifier, bad MAC: full crypto; j = random junk)
  Lb   LiHA, source inside the protected prefix, one MAC bit flipped    -> XDP_DROP (rx_xdp_drop)
  Lj   LiHA, unknown source prefix, default build: passed by design      -> counted at IP prerouting
  Lju  LiHA, unknown source prefix, LIHA_DROP_UNKNOWN build (labelled
       variant, like-for-like with WG/IPsec lookup-miss drops)           -> XDP_DROP (rx_xdp_drop)
  Wb   WireGuard, live receiver index, random ciphertext + tag
  Wj   WireGuard, receiver index not in use
  Gb/Mb IPsec GCM/GMAC, live SPI, random ciphertext + ICV                 -> XfrmInStateProtoError
  Gj/Mj IPsec GCM/GMAC, SPI not installed                                 -> XfrmInNoStates
WireGuard keeps no reject counters. Wj: packets reaching IP prerouting on UDP
51820 (the unknown index is dropped by the lookup in softirq, before any queue).
Wb: WireGuard silently drops packets when its decrypt queue is full (validation
run: only ~35% of arriving packets were decrypted), so the count is the number
of chacha20poly1305 decrypt calls, from an fentry probe (overhead measured and
reported). --kprobe adds the same probe on other variants for validation.
"""
import argparse
import json
import os
import re
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_verify as rv  # noqa: E402

GEN = "/root/liha/bench/trex"
NFT_M3 = ("nft delete table inet liha_m3 2>/dev/null; nft add table inet liha_m3 && "
          "nft add counter inet liha_m3 wgc && nft add counter inet liha_m3 espc && "
          "nft add chain inet liha_m3 pre '{ type filter hook prerouting priority -301; }' && "
          "nft add rule inet liha_m3 pre udp dport 51820 counter name wgc && "
          "nft add rule inet liha_m3 pre meta l4proto esp counter name espc")


def xfrm_stat():
    d = {}
    for line in open("/proc/net/xfrm_stat"):
        k, v = line.split()
        d[k] = int(v)
    return d


def nft_m3(name):
    m = re.search(r"packets (\d+) bytes (\d+)", rv.sh(f"nft list counter inet liha_m3 {name}"))
    return int(m.group(1)), int(m.group(2))


def wg0_stats():
    p = "/sys/class/net/wg0/statistics/"
    if not os.path.exists(p):
        return {}
    return {k: int(open(p + k).read()) for k in ("rx_packets", "rx_dropped", "rx_errors")}


def softnet_drops():
    return sum(int(l.split()[1], 16) for l in open("/proc/net/softnet_stat"))


def wg_indices():
    """DUT-side receiver index for each of the 24 peer flows, read from the peers'
    own data packets (the receiver index is in clear in every data message)."""
    pcap = "/tmp/liha_m3_wg.pcap"
    tcpd = subprocess.Popen(f"timeout 20 tcpdump -i {rv.IF} -nn -U -c 200 -w {pcap} 'udp dst port 51820 and udp[8]=4'",
                            shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    for h, p in rv.PEERS.items():
        rv.ssh(h, " ".join(f"ping -c2 -i0.2 -W1 -I 10.9.{p}.{k} 10.9.0.24 >/dev/null 2>&1 &" for k in range(1, 9)) + " wait",
               check=False, timeout=30)
    tcpd.wait()
    raw = open(pcap, "rb").read()
    os.remove(pcap)
    flows, off = {}, 24
    while off + 16 <= len(raw):
        incl = struct.unpack_from("<I", raw, off + 8)[0]
        pkt = raw[off + 16: off + 16 + incl]
        off += 16 + incl
        ip = pkt[14:]
        ihl = (ip[0] & 15) * 4
        src = ".".join(map(str, ip[12:16]))
        sport = struct.unpack_from("!H", ip, ihl)[0]
        flows[(src, sport)] = ip[ihl + 8 + 4: ihl + 8 + 8].hex()
    if len(flows) != 8 * len(rv.PEERS):
        raise RuntimeError(f"WireGuard: captured receiver indices for {len(flows)} of {8 * len(rv.PEERS)} flows")
    return [f"{s}:{sp}:{i}" for (s, sp), i in sorted(flows.items())]


def esp_flows():
    return [f"10.8.9.{230 + 8 * i + k}:{0x1000 + 32 * p + k:#x}" for i, p in enumerate(rv.PEERS.values()) for k in range(8)]


def wg_junk_flows():
    return [f"10.8.9.2{p}:{51821 + k}:00000000" for p in rv.PEERS.values() for k in range(8)]


def split(flows):
    hosts = list(rv.TREX_HOSTS)
    return {h: ",".join(flows[j::len(hosts)]) for j, h in enumerate(hosts)}


def gen_cmds(v, size, secs, flows=None):
    if v[0] == "L":
        kind = "badmac" if v == "Lb" else "junk"
        return {h: (f"python3 {GEN}/liha_stl.py --kind {kind} --size {size} --rate 100% --duration {secs} "
                    f"--nsrc 64 --src-offset {off} --key-file /root/bench-secrets/liha.key")
                for h, off in rv.TREX_HOSTS.items()}
    proto = "wg" if v[0] == "W" else "esp"
    kind = "badmac" if v[1] == "b" else "junk"
    return {h: f"python3 {GEN}/forged_stl.py --proto {proto} --kind {kind} --size {size} --duration {secs} --flows {f}"
            for h, f in split(flows).items()}


def setup(v):
    if v[0] == "L":
        rv.xdp_attach("xdp_prog_kern_05_dropunk.o" if v == "Lju" else "xdp_prog_kern_05.o")
        rv.trex("start")
    elif v[0] in "GM":
        rv.xdp_detach()
        rv.trex("stop")
        rv.sh(f"{rv.B}/tunnels.sh ipsec {'gcm' if v[0] == 'G' else 'gmac'} up")
        rv.trex("start")
    else:
        rv.xdp_detach()          # W: tunnels are rebuilt per point


def teardown(v):
    if v[0] in "GM":
        rv.sh(f"{rv.B}/tunnels.sh ipsec gcm down", check=False)
    elif v[0] == "W":
        rv.trex("stop")
        rv.sh(f"{rv.B}/tunnels.sh wg down", check=False)


def snap(cpus):
    return {"eth": rv.ethtool_stats(), "nft": rv.nft_delivered(), "wgc": nft_m3("wgc"), "espc": nft_m3("espc"),
            "xs": xfrm_stat(), "wg0": wg0_stats(), "sn": softnet_drops(), "xdp": rv.xdp_prog_stats(),
            "cpu": rv.cpu_times(cpus), "t": time.time()}


def point(v, n, cpus, size, rep, kprobe=False):
    flows, t_hs = None, None
    if v[0] == "W":
        rv.trex("stop")
        hs = rv.wg_fresh_tunnels()
        t_hs = time.time()
        if v == "Wb":
            for attempt in range(3):      # the capture occasionally misses some peers' packets
                try:
                    flows = wg_indices()
                    break
                except RuntimeError as e:
                    print(f"  retry {attempt + 1}: {e}", flush=True)
                    hs = rv.wg_fresh_tunnels()
                    t_hs = time.time()
            else:
                raise RuntimeError("WireGuard: receiver index capture failed 3 times")
        else:
            flows = wg_junk_flows()
        rv.trex("start")
    elif v[0] in "GM":
        flows = esp_flows()
    secs = rv.WARM + rv.WIN + 2
    th, gres = rv.run_gens(gen_cmds(v, size, secs, flows))
    time.sleep(rv.WARM)
    kp = None
    if kprobe or v == "Wb":
        # Wb: WireGuard drops packets silently when its decrypt queue is full, so the
        # only exact reject count is the number of AEAD decrypt calls (fentry, low overhead).
        # Other variants: validation only. The counter is read as a delta over the window.
        fn = "chacha20poly1305_decrypt_sg_inplace" if v[0] == "W" else "crypto_aead_decrypt"
        kp = subprocess.Popen(["bpftrace", "-q", "-e",
                               f"BEGIN {{ printf(\"ready\\n\"); }} kfunc:vmlinux:{fn} {{ @n = count(); }} "
                               f"interval:s:{rv.WIN} {{ exit(); }}"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        kp.stdout.readline()     # attached
    s0 = snap(cpus)
    perf = subprocess.Popen(f"perf stat -a -x, -e cycles,instructions -- sleep {rv.WIN}", shell=True,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    _, perr = perf.communicate()
    s1 = snap(cpus)
    for t in th:
        t.join()
    el = s1["t"] - s0["t"]

    def d(k):
        x = s1["eth"].get(k, 0) - s0["eth"].get(k, 0)
        return x + (1 << 32) if x < 0 else x
    xs = {k: s1["xs"][k] - s0["xs"][k] for k in s1["xs"] if s1["xs"][k] != s0["xs"][k]}
    wgd = {k: s1["wg0"].get(k, 0) - s0["wg0"].get(k, 0) for k in s1["wg0"]}
    if v in ("Lb", "Lju"):
        rejected, how = d("rx_xdp_drop"), "rx_xdp_drop"
    elif v == "Lj":
        rejected, how = s1["nft"][0] - s0["nft"][0], "ip_prerouting_passed"      # options: no GRO merge
    elif v == "Wb":
        rejected, how = None, "fentry_chacha20poly1305_decrypt_calls"            # filled below
    elif v == "Wj":
        # unknown index: dropped by the index lookup in softirq, before any queue
        rejected, how = (s1["wgc"][0] - s0["wgc"][0]) - wgd.get("rx_dropped", 0), "udp51820_prerouting_minus_wg0_rx_dropped"
    elif v[1] == "b":
        rejected, how = xs.get("XfrmInStateProtoError", 0), "XfrmInStateProtoError"
    else:
        rejected, how = xs.get("XfrmInNoStates", 0), "XfrmInNoStates"
    busy = {c: 100.0 * (1 - (s1["cpu"][c][1] - s0["cpu"][c][1]) / max(1, s1["cpu"][c][0] - s0["cpu"][c][0]))
            for c in cpus if c in s0["cpu"] and c in s1["cpu"]}
    perf_v = {}
    for line in perr.splitlines():
        f = line.split(",")
        if len(f) > 2 and f[0].replace(".", "").isdigit():
            perf_v[f[2]] = float(f[0])
    kcalls = None
    if kp:
        out, _ = kp.communicate()
        m = re.search(r"@n:\s*(\d+)", out)
        kcalls = int(m.group(1)) if m else 0
    if v == "Wb":
        rejected = kcalls
    nic_rx = d("rx_packets_phy")
    r = {
        "variant": v, "cores": n, "cpus": cpus, "size": size, "rep": rep, "window_s": round(el, 3),
        "rejected_pkts": rejected, "rejected_mpps": rejected / el / 1e6, "count_source": how,
        "nic_rx_pkts": nic_rx, "nic_rx_mpps": nic_rx / el / 1e6,
        "rx_out_of_buffer": d("rx_out_of_buffer"), "rx_discards_phy": d("rx_discards_phy"),
        "rx_xdp_drop": d("rx_xdp_drop"), "xfrm_stat_delta": xs, "wg0_delta": wgd,
        "nft_udp51820": s1["wgc"][0] - s0["wgc"][0], "nft_esp": s1["espc"][0] - s0["espc"][0],
        "softnet_dropped": s1["sn"] - s0["sn"],
        "cpu_busy_pct": busy, "cpu_busy_mean": sum(busy.values()) / len(busy) if busy else None,
        "perf": perf_v, "cycles_per_rejected_pkt": perf_v.get("cycles", 0) / rejected if rejected else None,
        "queues": {k: d(k) for k in s1["eth"] if re.fullmatch(r"rx\d+_packets", k)}, "generators": gres,
    }
    if s0["xdp"] and s1["xdp"]:
        dt, dc = s1["xdp"][0] - s0["xdp"][0], s1["xdp"][1] - s0["xdp"][1]
        r["xdp_prog"] = {"run_time_ns": dt, "run_cnt": dc, "ns_per_pkt": dt / dc if dc else None}
    if t_hs:
        r["wg_session_age_at_end_s"] = round(time.time() - t_hs, 1)     # must stay < 180 s (REJECT_AFTER_TIME)
        r["wg_handshake"] = hs
    r["decrypt_calls_fentry"] = kcalls
    r["dut_bottleneck"] = bool((r["cpu_busy_mean"] or 0) >= 95 and nic_rx > rejected * 1.01)
    r["gen_error"] = any("error" in g for g in gres.values())
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--variants", nargs="+", default=["Lb", "Lj", "Lju", "Wb", "Wj", "Gb", "Gj", "Mb", "Mj"])
    ap.add_argument("--cores", nargs="+", type=int, default=[1, 12])
    ap.add_argument("--sizes", nargs="+", type=int, default=[64, 1500, 8192])
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--warm", type=int, default=10)
    ap.add_argument("--win", type=int, default=30)
    ap.add_argument("--kprobe", action="store_true", help="validation run: count AEAD decrypt calls (adds overhead)")
    a = ap.parse_args()
    rv.WARM, rv.WIN = a.warm, a.win
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    rv.sh(NFT_M3)
    rv.sh("sysctl -qw kernel.bpf_stats_enabled=1")
    try:
        for v in a.variants:
            for n in a.cores:
                rv.sh(f"{rv.B}/cores.sh set {n}")
                cpus = [int(c) for c in rv.sh(f"{rv.B}/cores.sh list {n}").strip().split(",")]
                setup(v)
                for size in a.sizes:
                    for rep in range(1, a.reps + 1):
                        r = point(v, n, cpus, size, rep, a.kprobe)
                        r["ts"] = time.strftime("%Y-%m-%d %H:%M:%S")
                        with open(a.out, "a") as f:
                            f.write(json.dumps(r) + "\n")
                        print(f"{r['ts']} {v:>3} N={n:<2} {size:>5}B rep{rep}: {r['rejected_mpps']:.3f} Mpps rejected "
                              f"({r['count_source']}) busy {r['cpu_busy_mean'] or 0:.0f}% nic {r['nic_rx_mpps']:.2f} Mpps "
                              f"dut_bottleneck={r['dut_bottleneck']}"
                              f"{' decrypt_calls=' + str(r['decrypt_calls_fentry']) if r['decrypt_calls_fentry'] is not None else ''}"
                              f"{' GEN_ERROR' if r['gen_error'] else ''}", flush=True)
                teardown(v)
    finally:
        rv.xdp_detach()
        rv.sh("nft delete table inet liha_m3", check=False)
        rv.sh("sysctl -qw kernel.bpf_stats_enabled=0", check=False)


if __name__ == "__main__":
    main()
