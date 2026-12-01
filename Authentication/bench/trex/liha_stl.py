#!/usr/bin/env python3
"""TRex stateless traffic for the LiHA verify / forged-packet tests.

Builds one fixed packet per source address with the reference MAC
(bench/liha_mac.py) and sends them as continuous streams from port 0.
Run on a generator host with the TRex server already running (t-rex-64 -i).

  liha_stl.py --kind valid  --size 64 --rate 100% --duration 30 --key-file K
  kind: plain   no option (baselines A/B)
        valid   correct LiHA option
        badmac  source inside the protected prefix, one MAC bit flipped
        junk    source outside every protected prefix, random option bytes

Prints one JSON line with TRex's port counters for the run.
The key file holds the 64-byte key as 128 hex characters; it is read here
and never printed.
"""
import argparse
import ipaddress
import json
import os
import random
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.environ.get("TREX_API", "/root/trex/v3.08/automation/trex_control_plane/interactive"))
import liha_mac as lm  # noqa: E402
from trex.stl.api import STLClient, STLStream, STLPktBuilder, STLTXCont  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402  (TRex's bundled scapy)

DUT_MAC = "98:03:9b:7f:72:00"
DUT_IP = "10.8.9.24"


def ipv4_udp(total_len, src, dst, sport, dport, ident):
    payload_len = total_len - 28
    udp = struct.pack("!HHHH", sport, dport, 8 + payload_len, 0) + bytes(payload_len)
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ident, 0x4000, 64, 17, 0,
                    ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    h = h[:10] + struct.pack("!H", lm.ip_checksum(h)) + h[12:]
    return h + udp


def build(kind, size, key, src, i):
    pkt = ipv4_udp(size, src, DUT_IP, 10000 + i, 9000, i & 0xFFFF)
    if kind == "plain":
        return pkt
    if kind == "junk":
        # same shape as a signed packet, random MAC, unknown source
        signed = lm.sign_ipv4(pkt, os.urandom(64))
        return signed
    signed = bytearray(lm.sign_ipv4(pkt, key))
    if kind == "badmac":
        signed[24 + 5] ^= 0x01          # inside the 32-byte MAC
    return bytes(signed)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kind", choices=["plain", "valid", "badmac", "junk"], required=True)
    ap.add_argument("--size", type=int, required=True, help="IP length before authentication")
    ap.add_argument("--rate", default="100%", help="TRex multiplier, e.g. 100%%, 20mpps")
    ap.add_argument("--duration", type=float, default=30)
    ap.add_argument("--nsrc", type=int, default=128)
    ap.add_argument("--src-offset", type=int, default=0, help="first source = 10.8.9.(100+offset)")
    ap.add_argument("--key-file")
    ap.add_argument("--server", default="127.0.0.1")
    a = ap.parse_args()

    key = None
    if a.kind in ("valid", "badmac"):
        key = bytes.fromhex(open(a.key_file).read().strip())
        assert len(key) == 64
    if a.kind == "junk":
        srcs = [f"10.99.{(a.src_offset + i) // 250}.{(a.src_offset + i) % 250 + 1}" for i in range(a.nsrc)]   # no key for 10.99/16
    else:
        srcs = [f"10.8.9.{100 + a.src_offset + i}" for i in range(a.nsrc)]   # inside 10.8.9.0/24
        assert 100 + a.src_offset + a.nsrc <= 254   # equal-flow runs reuse the IPsec outer range .190-.253 (never at the same time)

    eth = bytes.fromhex(DUT_MAC.replace(":", "")) + bytes(6) + b"\x08\x00"   # src MAC filled by TRex
    streams = [STLStream(packet=STLPktBuilder(pkt=Ether(eth + build(a.kind, a.size, key, s, a.src_offset + i))),
                         mode=STLTXCont(percentage=100.0 / len(srcs)))
               for i, s in enumerate(srcs)]

    c = STLClient(server=a.server)
    c.connect()
    try:
        c.reset(ports=[0])
        c.add_streams(streams, ports=[0])
        c.clear_stats()
        c.start(ports=[0], mult=a.rate, duration=a.duration, force=True)
        t0 = time.time()
        c.wait_on_traffic(ports=[0])
        st = c.get_stats()
        p = st[0]
        out = {"kind": a.kind, "size": a.size, "wire_ip_len": len(build(a.kind, a.size, key or bytes(64), srcs[0], 0)),
               "rate": a.rate, "duration": round(time.time() - t0, 2), "nsrc": len(srcs),
               "tx_pkts": p["opackets"], "tx_bytes": p["obytes"],
               "tx_pps": p["opackets"] / a.duration, "tx_errors": p.get("oerrors", 0)}
        print(json.dumps(out))
    finally:
        c.disconnect()


if __name__ == "__main__":
    main()
