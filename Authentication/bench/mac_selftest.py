#!/usr/bin/env python3
"""Check the TC signer and XDP verifier against bench/liha_mac.py.

Runs the real BPF programs with BPF_PROG_TEST_RUN (via mac_selftest) for
each SHA-256 mode and several packet sizes. Exits non-zero on any mismatch.

Usage: sudo bench/mac_selftest.py [modes...]   (default: 0 1 2)
Needs sha256_crypto.ko and sha256_kfunc.ko (and chacha20_kfunc.ko) loaded.
"""
import os
import struct
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import liha_mac as lm  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OBJ_DIR = os.path.join(HERE, "..", "packet-solutions")
KEY = bytes(range(64))          # matches mac_selftest.c
TC_ACT_OK, XDP_DROP, XDP_PASS = 0, 1, 2
ETH = bytes.fromhex("98039b7f7200" "98039b7f71a0" "0800")


def ipv4_udp(total_len, src="10.8.9.23", dst="10.8.9.24", ttl=64, tos=0, ident=0x1234):
    payload_len = total_len - 28
    udp = struct.pack("!HHHH", 40000, 9000, 8 + payload_len, 0) + bytes(i & 0xFF for i in range(payload_len))
    s = bytes(int(x) for x in src.split("."))
    d = bytes(int(x) for x in dst.split("."))
    h = struct.pack("!BBHHHBBH4s4s", 0x45, tos, total_len, ident, 0x4000, ttl, 17, 0, s, d)
    h = h[:10] + struct.pack("!H", lm.ip_checksum(h)) + h[12:]
    return h + udp


def set_field(ip_pkt, off, val):
    """Change one byte of the base header and fix the header checksum."""
    ihl = (ip_pkt[0] & 0x0F) * 4
    h = bytearray(ip_pkt[:ihl])
    h[off] = val
    h[10:12] = b"\x00\x00"
    h[10:12] = struct.pack("!H", lm.ip_checksum(bytes(h)))
    return bytes(h) + ip_pkt[ihl:]


def run(mode, cases):
    exe = os.path.join(HERE, "mac_selftest")
    inp = "".join(f"{w} {(ETH + p).hex()}\n" for w, p in cases)
    r = subprocess.run([exe, OBJ_DIR, str(mode)], input=inp, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"mac_selftest failed (mode {mode}): {r.stderr.strip()}")
    out = []
    for line in r.stdout.splitlines():
        w, ret, *rest = line.split()
        if not ret.startswith("ret="):
            sys.exit(f"test run error: {line}")
        out.append((int(ret[4:]), bytes.fromhex(rest[0])[14:] if rest else b""))
    return out


def main():
    modes = [int(m) for m in sys.argv[1:]] or [0, 1, 2]
    failures = 0

    def check(name, ok, detail=""):
        nonlocal failures
        print(f"  {'PASS' if ok else 'FAIL'}  {name}{'  ' + detail if detail and not ok else ''}")
        failures += not ok

    for mode in modes:
        print(f"mode use_kfunc={mode}")
        sizes = [64, 128, 512, 1024, 1500, 8192]
        orig = {n: ipv4_udp(n) for n in sizes}
        signed = run(mode, [("tc", orig[n]) for n in sizes])
        for n, (ret, pkt) in zip(sizes, signed):
            exp = lm.sign_ipv4(orig[n], KEY)
            check(f"sign {n}B: TC output equals reference", ret == TC_ACT_OK and pkt == exp,
                  f"ret={ret} got_mac={pkt[24:56].hex()} want={exp[24:56].hex()}")

        tos_pkt = ipv4_udp(512, tos=0xb9)
        (ret, pkt), = run(mode, [("tc", tos_pkt)])
        check("sign with DSCP/ECN set: TC output equals reference",
              ret == TC_ACT_OK and pkt == lm.sign_ipv4(tos_pkt, KEY), f"ret={ret}")

        s1500 = lm.sign_ipv4(orig[1500], KEY)
        bad_mac = bytearray(s1500); bad_mac[30] ^= 1
        outside = ipv4_udp(512, src="192.168.1.1")
        cases = [("xdp", lm.sign_ipv4(orig[n], KEY)) for n in sizes] + [
            ("xdp", set_field(s1500, 8, 63)),       # TTL decremented by a router
            ("xdp", set_field(s1500, 1, 0x03)),     # ECN set to CE by a router
            ("xdp", set_field(s1500, 1, 0xb8)),     # DSCP rewritten (EF)
            ("xdp", bytes(bad_mac)),
            ("xdp", set_field(s1500, 15, 99)),      # source changed, still inside 10/8
            ("tc", outside),
            ("xdp", outside),
        ]
        res = run(mode, cases)
        for n, (ret, pkt) in zip(sizes, res[:len(sizes)]):
            check(f"verify {n}B: XDP_PASS and option stripped back to original",
                  ret == XDP_PASS and pkt[:10] == orig[n][:10] and pkt[12:] == orig[n][12:] and
                  lm.ip_checksum(pkt[:20]) == 0, f"ret={ret} len={len(pkt)} want={len(orig[n])}")
        r = res[len(sizes):]
        check("TTL changed in transit: still accepted", r[0][0] == XDP_PASS, f"ret={r[0][0]}")
        check("ECN changed in transit: still accepted", r[1][0] == XDP_PASS, f"ret={r[1][0]}")
        check("DSCP changed in transit: still accepted", r[2][0] == XDP_PASS, f"ret={r[2][0]}")
        check("flipped MAC bit: dropped", r[3][0] == XDP_DROP, f"ret={r[3][0]}")
        check("forged source in prefix: dropped", r[4][0] == XDP_DROP, f"ret={r[4][0]}")
        check("source without key: TC leaves packet unchanged", r[5] == (TC_ACT_OK, outside), f"ret={r[5][0]}")
        check("source without key: XDP passes it", r[6][0] == XDP_PASS, f"ret={r[6][0]}")

    print("ALL PASS" if not failures else f"{failures} FAILURE(S)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
