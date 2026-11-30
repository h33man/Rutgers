#!/usr/bin/env python3
"""M10 state and memory vs number of senders (run as root on srv4).

  bench/m10_state.py --out-dir results/raw/headline/m10 [--parts mem thr_a thr_b]

mem    For N in 1k, 10k, 100k, 1M (3 reps, 1 rep at 1M): configure N senders,
       measure the kernel memory actually used and the setup time, tear down
       and check the memory comes back.
         LiHA  N /32 prefixes, one random key each, in the 2^20-entry build
               (xdp_prog_kern_05_big.o), loaded with bench/lpm_fill (one
               bpf map update per entry, as xdp_bpf_user does). Plus the
               grouped case: 1,000 /22 prefixes covering 1,024,000 hosts.
         WG    N peers (random public keys, one /32 allowed-ip each) on a spare
               interface, loaded with one `wg setconf`.
         IPsec N SA pairs + 2N policies (as M1: rfc4106 GCM, replay-window
               1024), loaded with one `ip -batch`. Stops at the largest N that
               loads within --ipsec-timeout.
       Memory = delta of /proc/meminfo (Slab + Percpu + VmallocUsed, and
       MemAvailable) plus the top /proc/slabinfo cache deltas; for LiHA also
       the map's own figure from bpftool (bytes_memlock).
thr_a  Throughput with N senders configured, N in 0, 1k, 1M, for LiHA
       (verify-and-deliver), WireGuard and IPsec GCM: exactly M1's traffic,
       generators and procedure (rv.point), 1 core, 64 and 1500 B, 5 reps.
       The extra senders get no traffic: only the table size changes.
thr_b  Many active senders, LiHA and IPsec only: 1k and 100k distinct senders,
       one pre-built packet each (pre-signed / pre-encrypted with real
       per-sender keys), replayed by TRex (push_pcap.py) from srv3 + srv6.
       The IPsec SAs here use replay-window 0 (anti-replay off): a replayed pcap
       repeats sequence numbers, which a window would drop before decryption.
       XfrmInStateSeqError is recorded per point and must stay 0.
Keys and SA keys are random, live on tmpfs (/run, mode 600) and are deleted
after use. WireGuard is not in thr_b: each active peer needs a real handshake.
"""
import argparse
import base64
import ipaddress
import json
import os
import random
import re
import struct
import subprocess
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_verify as rv  # noqa: E402
import liha_mac as lm  # noqa: E402

RUN = "/run/liha_m10"
BIG = "xdp_prog_kern_05_big.o"
LPM_FILL = f"{rv.B}/lpm_fill"
DUT_MAC = bytes.fromhex("98039b7f7200")
GEN_DIR = "/root/liha/bench"
rng = random.Random(1234)            # addresses only; keys come from os.urandom


# ---------- memory ----------
def meminfo():
    d = {}
    for line in open("/proc/meminfo"):
        k, v = line.split(":")
        d[k] = int(v.split()[0]) * 1024
    return d


def slabinfo():
    d = {}
    for line in open("/proc/slabinfo"):
        p = line.split()
        if p and not line.startswith(("slabinfo", "#")):
            d[p[0]] = int(p[1]) * int(p[3])          # active_objs * objsize
    return d


def mem_snap(settle=5):
    time.sleep(settle)
    subprocess.run("sync; echo 2 > /proc/sys/vm/drop_caches", shell=True)   # dentries/inodes out of Slab noise
    time.sleep(1)
    return {"mi": meminfo(), "slab": slabinfo()}


def mem_delta(a, b):
    k = ("Slab", "SUnreclaim", "Percpu", "VmallocUsed", "KernelStack", "PageTables", "MemAvailable")
    d = {x: b["mi"].get(x, 0) - a["mi"].get(x, 0) for x in k}
    d["kernel_bytes"] = d["Slab"] + d["Percpu"] + d["VmallocUsed"]
    caches = {n: b["slab"].get(n, 0) - a["slab"].get(n, 0) for n in set(a["slab"]) | set(b["slab"])}
    d["top_slab_caches"] = dict(sorted(((n, v) for n, v in caches.items() if v), key=lambda x: -abs(x[1]))[:8])
    return d


# ---------- LiHA ----------
def ip_u32(s):
    return int(ipaddress.IPv4Address(s))


def addr_pool(n, base, size, exclude=None):
    """n distinct addresses inside base/size (random order, fixed seed)."""
    out, seen = [], set()
    while len(out) < n:
        a = base + rng.randrange(size)
        if a in seen or (exclude and exclude[0] <= a < exclude[1]):
            continue
        seen.add(a)
        out.append(a)
    return out


def liha_entries(path, addrs, plen=32, keys=None):
    with open(path, "wb") as f:
        os.chmod(path, 0o600)
        for i, a in enumerate(addrs):
            k = keys[i] if keys else os.urandom(64)
            f.write(struct.pack("<I", plen) + struct.pack("!I", a) + struct.pack("<I", 24) + k + b"\x01" + bytes(3))


def xdp_map_id():
    pid = re.search(r"prog/xdp id (\d+)", rv.sh(f"ip -d link show {rv.IF}")).group(1)
    p = json.loads(rv.sh(f"bpftool -j prog show id {pid}"))
    for m in p["map_ids"]:
        if json.loads(rv.sh(f"bpftool -j map show id {m}"))["name"] == "src_ip_key_map":
            return m
    raise RuntimeError("src_ip_key_map not found")


def liha_fill(addrs, plen=32, keys=None):
    path = f"{RUN}/entries.bin"
    liha_entries(path, addrs, plen, keys)
    mid = xdp_map_id()
    out = json.loads(rv.sh(f"{LPM_FILL} {mid} {path}"))
    os.remove(path)
    memlock = json.loads(rv.sh(f"bpftool -j map show id {mid}")).get("bytes_memlock")
    return out, memlock


LIHA_POOL_EXCL = (ip_u32("10.8.9.0"), ip_u32("10.8.10.0"))


def liha_mem(n, grouped=False):
    rv.xdp_attach(BIG)
    a = mem_snap()
    if grouped:
        addrs, plen = [ip_u32("10.0.0.0") + i * 1024 for i in range(1000)], 22
    else:
        addrs, plen = addr_pool(n, ip_u32("10.0.0.0"), 1 << 24, LIHA_POOL_EXCL), 32
    t0 = time.time()
    fill, memlock = liha_fill(addrs, plen)
    setup = time.time() - t0
    b = mem_snap()
    rv.xdp_detach()
    c = mem_snap()
    return {"setup_s": setup, "fill": fill, "bytes_memlock": memlock, "delta": mem_delta(a, b), "after_teardown": mem_delta(a, c)}


# ---------- WireGuard ----------
def wg_peers_conf(path, n, with_interface):
    with open(path, "w") as f:
        os.chmod(path, 0o600)
        if with_interface:
            f.write(f"[Interface]\nPrivateKey = {base64.b64encode(os.urandom(32)).decode()}\n")
        base = ip_u32("100.64.0.0")
        for i in range(n):
            f.write(f"[Peer]\nPublicKey = {base64.b64encode(os.urandom(32)).decode()}\n"
                    f"AllowedIPs = {ipaddress.IPv4Address(base + i)}/32\n")


def wg_mem(n):
    rv.sh("ip link del wgm 2>/dev/null; true", check=False)
    path = f"{RUN}/wgm.conf"
    wg_peers_conf(path, n, True)
    a = mem_snap()
    rv.sh("ip link add wgm type wireguard")
    t0 = time.time()
    r = subprocess.run(f"wg setconf wgm {path}", shell=True, capture_output=True, text=True)
    setup = time.time() - t0
    os.remove(path)
    peers = int(rv.sh("wg show wgm peers | wc -l").strip())
    b = mem_snap()
    rv.sh("ip link del wgm")
    c = mem_snap(15)
    return {"setup_s": setup, "peers_configured": peers, "setconf_rc": r.returncode, "setconf_err": r.stderr[-300:],
            "delta": mem_delta(a, b), "after_teardown": mem_delta(a, c)}


# ---------- IPsec ----------
def ipsec_batch(path, n, replay=1024, pairs=True, spi_base=0x00100000):
    with open(path, "w") as f:
        os.chmod(path, 0o600)
        ob, ib = ip_u32("172.16.0.0"), ip_u32("100.64.0.0")
        keys = []
        for i in range(n):
            o, inner = ipaddress.IPv4Address(ob + i), ipaddress.IPv4Address(ib + i)
            k_in = os.urandom(20)
            keys.append(k_in)
            f.write(f"xfrm state add src {o} dst 10.8.9.24 proto esp spi {spi_base + i:#x} "
                    f"reqid {100000 + i} mode tunnel aead rfc4106(gcm(aes)) 0x{k_in.hex()} 128 replay-window {replay}\n")
            f.write(f"xfrm policy add src {inner}/32 dst 10.10.0.24/32 dir in tmpl src {o} dst 10.8.9.24 "
                    f"proto esp reqid {100000 + i} mode tunnel\n")
            if pairs:
                f.write(f"xfrm state add src 10.8.9.24 dst {o} proto esp spi {spi_base + 0x00100000 + i:#x} "
                        f"reqid {300000 + i} mode tunnel aead rfc4106(gcm(aes)) 0x{os.urandom(20).hex()} 128 replay-window {replay}\n")
                f.write(f"xfrm policy add src 10.10.0.24/32 dst {inner}/32 dir out tmpl src 10.8.9.24 dst {o} "
                        f"proto esp reqid {300000 + i} mode tunnel\n")
    return keys


def ipsec_load(n, timeout, replay=1024, pairs=True, spi_base=0x00100000):
    path = f"{RUN}/xfrm.batch"
    keys = ipsec_batch(path, n, replay, pairs, spi_base)
    t0 = time.time()
    try:
        r = subprocess.run(f"ip -batch {path}", shell=True, capture_output=True, text=True, timeout=timeout)
        rc, err = r.returncode, r.stderr[-300:]
    except subprocess.TimeoutExpired:
        rc, err = "timeout", f"ip -batch did not finish within {timeout} s"
    os.remove(path)
    return time.time() - t0, rc, err, keys


def sad_count(ns=""):
    out = rv.sh(f"ip {ns} -s xfrm state count")
    m = re.search(r"SAD count (\d+)", out)
    return int(m.group(1)) if m else None


def ipsec_mem(n, timeout):
    rv.sh("ip xfrm state flush; ip xfrm policy flush")
    a = mem_snap()
    setup, rc, err, _ = ipsec_load(n, timeout)
    states = sad_count()
    b = mem_snap()
    rv.sh("ip xfrm state flush; ip xfrm policy flush")
    c = mem_snap(15)
    return {"setup_s": setup, "rc": rc, "err": err, "states_configured": states,
            "delta": mem_delta(a, b), "after_teardown": mem_delta(a, c)}


# ---------- parts ----------
def part_mem(out, ns, ipsec_timeout):
    ipsec_cap = None
    for system in ("L", "Lg", "W", "G"):
        for n in ([1000] if system == "Lg" else ns):
            if system == "G" and ipsec_cap and n > ipsec_cap:
                write(out, {"part": "mem", "system": "G", "n": n, "skipped": f"previous N={ipsec_cap} hit the setup timeout"})
                continue
            for rep in range(1, (1 if n >= 1_000_000 else 3) + 1):
                try:
                    if system == "L":
                        r = liha_mem(n)
                    elif system == "Lg":
                        r = liha_mem(1000, grouped=True)
                        r["hosts_covered"] = 1000 * 1024
                    elif system == "W":
                        r = wg_mem(n)
                    else:
                        r = ipsec_mem(n, ipsec_timeout)
                        if r["rc"] == "timeout":
                            ipsec_cap = n
                except Exception:
                    r = {"error": traceback.format_exc()[-800:]}
                r.update({"part": "mem", "system": system, "n": n, "rep": rep})
                d = r.get("delta", {})
                if d:
                    r["kernel_bytes_per_sender"] = d["kernel_bytes"] / (r.get("hosts_covered") or n)
                write(out, r)
                if system == "G" and r.get("rc") == "timeout":
                    break


def part_thr_a(out, ns, ipsec_timeout):
    rv.sh(f"{rv.B}/cores.sh set 1")
    cpus = [int(c) for c in rv.sh(f"{rv.B}/cores.sh list 1").strip().split(",")]
    for system in ("L", "W", "G"):
        for n in ns:
            info = {}
            try:
                if system == "L":
                    rv.xdp_attach(BIG)
                    if n:
                        info["fill"], info["bytes_memlock"] = liha_fill(addr_pool(n, ip_u32("10.0.0.0"), 1 << 24, LIHA_POOL_EXCL))
                    rv.trex("start")
                elif system == "W":
                    rv.xdp_detach()
                    rv.trex("stop")
                    if n:
                        path = f"{RUN}/wg_extra.conf"
                        wg_peers_conf(path, n, False)
                        rv.WG_AFTER_UP = lambda: rv.sh(f"wg addconf wg0 {path}")
                else:
                    rv.xdp_detach()
                    rv.trex("stop")
                    rv.sh(f"{rv.B}/tunnels.sh ipsec gcm up")
                    if n:
                        info["setup_s"], info["rc"], info["err"], _ = ipsec_load(n, ipsec_timeout)
                        if info["rc"] != 0:
                            raise RuntimeError(f"IPsec setup failed at N={n}: {info['err']}")
                for size in (64, 1500):
                    for rep in range(1, 6):
                        r = rv.point(system, 1, cpus, size, rep)
                        r.update({"part": "thr_a", "n_configured": n, "setup": info, "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
                        write(out, r, f"{system} N_cfg={n} {size}B rep{rep}: {r['delivered_mpps']:.3f} Mpps "
                                      f"dut_bottleneck={r['dut_bottleneck']}")
            except Exception:
                write(out, {"part": "thr_a", "system": system, "n_configured": n, "error": traceback.format_exc()[-800:]})
            finally:
                if system == "W":
                    rv.WG_AFTER_UP = None
                    rv.sh(f"{rv.B}/tunnels.sh wg down", check=False)
                    if os.path.exists(f"{RUN}/wg_extra.conf"):
                        os.remove(f"{RUN}/wg_extra.conf")
                elif system == "G":
                    rv.sh(f"{rv.B}/tunnels.sh ipsec gcm down", check=False)
                else:
                    rv.xdp_detach()


def pcap_write(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for fr in frames:
            f.write(struct.pack("<IIII", 0, 0, len(fr), len(fr)) + fr)


def ipv4_hdr(proto, src, dst, payload, ident=0):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident & 0xFFFF, 0x4000, 64, proto, 0,
                    struct.pack("!I", src), struct.pack("!I", dst))
    return h[:10] + struct.pack("!H", lm.ip_checksum(h)) + h[12:] + payload


def udp_ip(src, dst, size, i):
    pl = size - 28
    return ipv4_hdr(17, src, dst, struct.pack("!HHHH", 10000 + (i % 50000), 9000, 8 + pl, 0) + bytes(pl), i)


def eth(pkt):
    return DUT_MAC + bytes.fromhex("020000000001") + b"\x08\x00" + pkt


def esp_pkt(spi, key20, outer_src, inner, i):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    pad = (4 - (len(inner) + 2) % 4) % 4
    pt = inner + bytes(range(1, pad + 1)) + bytes([pad, 4])            # next header 4 = IPv4 (tunnel mode)
    iv = os.urandom(8)
    aad = struct.pack("!II", spi, 1)
    ct = AESGCM(key20[:16]).encrypt(key20[16:] + iv, pt, aad)          # rfc4106: nonce = salt || IV
    return ipv4_hdr(50, outer_src, ip_u32("10.8.9.24"), aad + iv + ct, i)


def part_thr_b(out, actives):
    rv.sh(f"{rv.B}/cores.sh set 1")
    cpus = [int(c) for c in rv.sh(f"{rv.B}/cores.sh list 1").strip().split(",")]
    hosts = list(rv.TREX_HOSTS)
    orig_gen = rv.gen_cmds
    for system in ("L", "G"):
        for na in actives:
            try:
                rv.xdp_detach()
                rv.trex("stop")
                if system == "L":
                    srcs = [ip_u32("10.128.0.0") + i for i in range(na)]
                    keys = [os.urandom(64) for _ in range(na)]
                    rv.xdp_attach(BIG)
                    fill, memlock = liha_fill(srcs, 32, keys)
                else:
                    rv.sh("ip xfrm state flush; ip xfrm policy flush; ip addr add 10.10.0.24/32 dev lo 2>/dev/null; true", check=False)
                    _, rc, err, keys = ipsec_load(na, 3600, replay=0, pairs=False, spi_base=0x00400000)
                    if rc != 0:
                        raise RuntimeError(f"IPsec thr_b setup failed: {err}")
                    fill, memlock = {"sa": na}, None
                for size in (64, 1500):
                    frames = []
                    for i in range(na):
                        if system == "L":
                            frames.append(eth(lm.sign_ipv4(udp_ip(srcs[i], ip_u32("10.8.9.24"), size, i), keys[i])))
                        else:
                            inner = udp_ip(ip_u32("100.64.0.0") + i, ip_u32("10.10.0.24"), size, i)
                            frames.append(eth(esp_pkt(0x00400000 + i, keys[i], ip_u32("172.16.0.0") + i, inner, i)))
                    for j, h in enumerate(hosts):                       # each generator replays half the senders
                        local = f"{RUN}/b_{h}.pcap"
                        pcap_write(local, frames[j::len(hosts)])
                        rv.sh(f"scp -q {local} root@{h}.sb9.cosmos-lab.org:{GEN_DIR}/m10_b.pcap")
                        os.remove(local)
                    rv.trex("start")
                    rv.gen_cmds = lambda s, z, secs: {h: f"python3 {GEN_DIR}/trex/push_pcap.py --pcap {GEN_DIR}/m10_b.pcap "
                                                          f"--duration {secs}" for h in hosts}
                    for rep in range(1, 6):
                        x0 = rv.xfrm_stat()
                        r = rv.point(system, 1, cpus, size, rep)
                        x1 = rv.xfrm_stat()
                        r.update({"part": "thr_b", "n_active": na, "fill": fill, "bytes_memlock": memlock,
                                  "xfrm_seq_errors": x1.get("XfrmInStateSeqError", 0) - x0.get("XfrmInStateSeqError", 0),
                                  "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
                        write(out, r, f"{system} active={na} {size}B rep{rep}: {r['delivered_mpps']:.3f} Mpps "
                                      f"dut_bottleneck={r['dut_bottleneck']} seq_err={r['xfrm_seq_errors']}")
                    rv.gen_cmds = orig_gen
                    rv.trex("stop")
            except Exception:
                write(out, {"part": "thr_b", "system": system, "n_active": na, "error": traceback.format_exc()[-800:]})
            finally:
                rv.gen_cmds = orig_gen
                for h in hosts:
                    rv.ssh(h, f"rm -f {GEN_DIR}/m10_b.pcap", check=False, timeout=30)
                rv.xdp_detach()
                rv.sh("ip xfrm state flush; ip xfrm policy flush; ip addr del 10.10.0.24/32 dev lo 2>/dev/null; true", check=False)


def write(path, r, msg=None):
    r.setdefault("ts", time.strftime("%Y-%m-%d %H:%M:%S"))
    with open(path, "a") as f:
        f.write(json.dumps(r) + "\n")
    if msg is None:
        d = r.get("delta", {})
        msg = (f"{r.get('part')} {r.get('system')} N={r.get('n')} rep{r.get('rep')}: "
               + (f"kernel {d.get('kernel_bytes', 0) / 1e6:.1f} MB ({r.get('kernel_bytes_per_sender', 0):.0f} B/sender) "
                  f"setup {r.get('setup_s', 0):.1f} s" if d else (r.get("error") or r.get("skipped") or "")[-300:]))
    print(f"{r['ts']} {msg}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--parts", nargs="+", default=["mem", "thr_a", "thr_b"])
    ap.add_argument("--mem-n", nargs="+", type=int, default=[1000, 10000, 100000, 1000000])
    ap.add_argument("--thr-a-n", nargs="+", type=int, default=[0, 1000, 1000000])
    ap.add_argument("--thr-b-active", nargs="+", type=int, default=[1000, 100000])
    ap.add_argument("--ipsec-timeout", type=int, default=3600)
    a = ap.parse_args()
    os.makedirs(a.out_dir, exist_ok=True)
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    rv.sh("sysctl -qw kernel.bpf_stats_enabled=1")
    try:
        rv.xdp_detach()
        rv.trex("stop")
        rv.sh(f"{rv.B}/tunnels.sh wg down", check=False)
        rv.sh(f"{rv.B}/tunnels.sh ipsec gcm down", check=False)
        if "mem" in a.parts:
            rv.sh(f"{rv.B}/cores.sh set 12")
            part_mem(f"{a.out_dir}/mem.jsonl", a.mem_n, a.ipsec_timeout)
        if "thr_a" in a.parts:
            part_thr_a(f"{a.out_dir}/thr_a.jsonl", a.thr_a_n, a.ipsec_timeout)
        if "thr_b" in a.parts:
            part_thr_b(f"{a.out_dir}/thr_b.jsonl", a.thr_b_active)
    finally:
        rv.WG_AFTER_UP = None
        rv.xdp_detach()
        rv.sh("ip link del wgm 2>/dev/null; true", check=False)
        subprocess.run(f"rm -rf {RUN}", shell=True)
        rv.sh("sysctl -qw kernel.bpf_stats_enabled=0", check=False)


if __name__ == "__main__":
    main()
