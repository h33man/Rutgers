#!/usr/bin/env python3
"""Replay a pre-built pcap from TRex port 0 in a loop (M10 many-active-senders).

  push_pcap.py --pcap /root/liha/bench/m10_x.pcap --duration 42 [--ipg-usec 0.25]

The pcap holds one packet per active sender (pre-signed LiHA, or pre-encrypted
ESP). TRex reads it on the server side and loops it until --duration.
Prints one JSON line with TRex's port counters.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.environ.get("TREX_API", "/root/trex/v3.08/automation/trex_control_plane/interactive"))
from trex.stl.api import STLClient  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--duration", type=float, required=True)
    ap.add_argument("--ipg-usec", type=float, default=0.25)
    ap.add_argument("--server", default="127.0.0.1")
    a = ap.parse_args()
    c = STLClient(server=a.server)
    c.connect()
    try:
        c.reset(ports=[0])
        c.clear_stats()
        t0 = time.time()
        c.push_remote(a.pcap, ports=[0], ipg_usec=a.ipg_usec, count=10 ** 9, duration=a.duration, force=True)
        c.wait_on_traffic(ports=[0])
        p = c.get_stats()[0]
        print(json.dumps({"pcap": os.path.basename(a.pcap), "duration": round(time.time() - t0, 2),
                          "tx_pkts": p["opackets"], "tx_bytes": p["obytes"],
                          "tx_pps": p["opackets"] / a.duration, "tx_errors": p.get("oerrors", 0)}))
    finally:
        c.disconnect()


if __name__ == "__main__":
    main()
