#!/usr/bin/env python3
"""TRex stateless traffic for M3: forged WireGuard / IPsec packets at the DUT.

  forged_stl.py --proto esp --kind junk|badmac --size S --flows SRC:SPI[,SRC:SPI...]
  forged_stl.py --proto wg  --kind junk|badmac --size S --flows SRC:SPORT:IDX[,...]

size is the inner IP length (same meaning as in M1/M2); the wire packet is
what the tunnel would carry for that inner packet:
  ESP (tunnel mode, AES-GCM/GMAC, 8-byte IV, 16-byte ICV):
      outer IP 20 + SPI/seq 8 + IV 8 + pad4(size + 2) + ICV 16
  WireGuard data message:
      outer IP 20 + UDP 8 + type/index/counter 16 + pad16(size) + tag 16

  junk   ESP: SPI not installed on the DUT          WG: receiver index not in use
  badmac ESP: live SPI, random ciphertext + ICV     WG: live receiver index, random
         ciphertext + tag. Both reach the full AEAD check and fail it.
ESP uses a fixed sequence number above the replay window's top; because
authentication fails, the window never advances, so every packet passes the
replay check and is authenticated (Linux checks replay before decryption).
WireGuard checks its counter only after decryption.
Prints one JSON line with TRex's port counters.
"""
import argparse
import ipaddress
import json
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
sys.path.insert(0, os.environ.get("TREX_API", "/root/trex/v3.08/automation/trex_control_plane/interactive"))
import liha_mac as lm  # noqa: E402  (ip_checksum)
from trex.stl.api import STLClient, STLStream, STLPktBuilder, STLTXCont  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402

DUT_MAC = "98:03:9b:7f:72:00"
DUT_IP = "10.8.9.24"


def ipv4(proto, src, payload, ident):
    tot = 20 + len(payload)
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, ident, 0x4000, 64, proto, 0,
                    ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(DUT_IP).packed)
    return h[:10] + struct.pack("!H", lm.ip_checksum(h)) + h[12:] + payload


def esp(size, src, spi, i):
    body = (size + 2 + 3) // 4 * 4
    payload = struct.pack("!II", spi, 0x00100000) + os.urandom(8 + body + 16)
    return ipv4(50, src, payload, i)


def wg(size, src, sport, idx, i):
    enc = (size + 15) // 16 * 16 + 16
    msg = struct.pack("<I", 4) + idx + struct.pack("<Q", 1 << 40) + os.urandom(enc)
    udp = struct.pack("!HHHH", sport, 51820, 8 + len(msg), 0) + msg
    return ipv4(17, src, udp, i)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proto", choices=["esp", "wg"], required=True)
    ap.add_argument("--kind", choices=["junk", "badmac"], required=True)
    ap.add_argument("--size", type=int, required=True)
    ap.add_argument("--flows", required=True)
    ap.add_argument("--rate", default="100%")
    ap.add_argument("--duration", type=float, default=30)
    ap.add_argument("--server", default="127.0.0.1")
    a = ap.parse_args()

    pkts = []
    for i, f in enumerate(a.flows.split(",")):
        p = f.split(":")
        if a.proto == "esp":
            spi = int(p[1], 0) if a.kind == "badmac" else 0x7E000000 + i      # never installed
            pkts.append(esp(a.size, p[0], spi, i))
        else:
            idx = bytes.fromhex(p[2]) if a.kind == "badmac" else os.urandom(4)
            pkts.append(wg(a.size, p[0], int(p[1]), idx, i))

    eth = bytes.fromhex(DUT_MAC.replace(":", "")) + bytes(6) + b"\x08\x00"
    streams = [STLStream(packet=STLPktBuilder(pkt=Ether(eth + pk)), mode=STLTXCont(percentage=100.0 / len(pkts)))
               for pk in pkts]
    c = STLClient(server=a.server)
    c.connect()
    try:
        c.reset(ports=[0])
        c.add_streams(streams, ports=[0])
        c.clear_stats()
        c.start(ports=[0], mult=a.rate, duration=a.duration, force=True)
        t0 = time.time()
        c.wait_on_traffic(ports=[0])
        p = c.get_stats()[0]
        print(json.dumps({"proto": a.proto, "kind": a.kind, "size": a.size, "wire_ip_len": len(pkts[0]),
                          "flows": len(pkts), "duration": round(time.time() - t0, 2),
                          "tx_pkts": p["opackets"], "tx_bytes": p["obytes"],
                          "tx_pps": p["opackets"] / a.duration, "tx_errors": p.get("oerrors", 0)}))
    finally:
        c.disconnect()


if __name__ == "__main__":
    main()
