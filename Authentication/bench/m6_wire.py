#!/usr/bin/env python3
"""M6 bytes on the wire (run as root on srv4).

For every system and size, srv4 sends 20 UDP packets of the given IP length
(before authentication / tunnel overhead) to srv7 through that system; srv7
captures them with tcpdump -s 0 and the frame lengths are read from the pcap.
Only data packets are captured (ESP, UDP to 9000, or WireGuard type-4 data
messages; no handshakes or keepalives). Overhead = wire IP length - Baseline A's IP length for the same size.

  bench/m6_wire.py --out results/raw/headline/wire.jsonl
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_verify as rv  # noqa: E402
import run_sign as rs  # noqa: E402

CAP_HOST = "srv7"
DST = {"A": "10.8.9.27", "L": "10.8.9.27", "W": "10.9.7.1", "G": "10.10.7.1", "M": "10.10.7.1"}
SIZES = [64, 128, 512, 1024, 1500, 8192]
NPKT = 20


def capture_and_send(dst, size):
    pcap = "/tmp/liha_m6.pcap"
    cap = subprocess.Popen(rv_ssh_cmd(f"rm -f {pcap}; timeout 20 tcpdump -i {rv.IF} -s 0 -U -c {NPKT} -w {pcap} "
                                      f"'src host 10.8.9.24 and (esp or (udp and (dst port 9000 or udp[8] = 4)))'"),
                           shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(NPKT):
        s.sendto(bytes(size - 28), (dst, 9000))
        time.sleep(0.01)
    s.close()
    cap.wait()
    raw = subprocess.run(rv_ssh_cmd(f"cat {pcap}; rm -f {pcap}"), shell=True, capture_output=True).stdout
    lens, off = [], 24
    while off + 16 <= len(raw):
        incl, orig = struct.unpack_from("<II", raw, off + 8)
        frame = raw[off + 16: off + 16 + incl]
        off += 16 + incl
        ip_len = struct.unpack_from("!H", frame, 16)[0]
        lens.append({"frame_len": orig, "ip_len": ip_len, "proto": frame[23]})
    return lens


def rv_ssh_cmd(cmd):
    return f"ssh -o BatchMode=yes root@{CAP_HOST}.sb9.cosmos-lab.org {json.dumps(cmd)}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--systems", nargs="+", default=["A", "L", "W", "G", "M"])
    a = ap.parse_args()
    rv.xdp_detach()
    rv.trex("stop")
    rs.peers_sink(True)
    rv.sh(f"{rv.B}/cores.sh set 12")
    base = {}
    try:
        for system in a.systems:
            if system == "L":
                rs.tc_attach()
            elif system == "W":
                rv.wg_fresh_tunnels()
            elif system in "GM":
                rv.sh(f"{rv.B}/tunnels.sh ipsec {'gcm' if system == 'G' else 'gmac'} up")
            for size in SIZES:
                pk = capture_and_send(DST[system], size)
                ipl = sorted({p["ip_len"] for p in pk})
                r = {"system": system, "size": size, "captured": len(pk), "wire_ip_len": ipl,
                     "frame_len": sorted({p["frame_len"] for p in pk}), "ip_proto": sorted({p["proto"] for p in pk})}
                if system == "A" and len(ipl) == 1:
                    base[size] = ipl[0]
                if len(ipl) == 1 and size in base:
                    r["overhead_vs_A"] = ipl[0] - base[size]
                r["ok"] = len(pk) == NPKT and len(ipl) == 1
                with open(a.out, "a") as f:
                    f.write(json.dumps(r) + "\n")
                print(json.dumps(r), flush=True)
            if system == "L":
                rs.tc_detach()
            elif system == "W":
                rv.sh(f"{rv.B}/tunnels.sh wg down", check=False)
            elif system in "GM":
                rv.sh(f"{rv.B}/tunnels.sh ipsec gcm down", check=False)
    finally:
        rs.tc_detach()
        rs.peers_sink(False)


if __name__ == "__main__":
    main()
