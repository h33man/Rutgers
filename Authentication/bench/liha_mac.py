"""Reference implementation of the LiHA MAC (must match packet-solutions/sha256.h).

MAC = SHA-256( hdr[20] || key[64] )

hdr is the 20-byte IPv4 header as it was before the option was added
(ihl = 5, tot_len without options) with the fields routers change zeroed:
TTL and header checksum, plus the TOS byte when clear_tos is True
(LIHA_CLEAR_TOS in the BPF code).

The option carried in the packet is 36 bytes:
  type 27 | length 36 | 0x12 0x34 | 32-byte MAC
"""
import hashlib
import struct

IP_OPT_HASH_ID = 27
IP_OPT_HASH_LEN = 36
MARKER = b"\x12\x34"


def mac_input(ip_hdr: bytes, options_len: int = 0, clear_tos: bool = False) -> bytes:
    h = bytearray(ip_hdr[:20])
    h[0] = (h[0] & 0xF0) | 5                              # ihl = 5
    tot = struct.unpack("!H", h[2:4])[0] - options_len
    h[2:4] = struct.pack("!H", tot)                       # length without options
    h[8] = 0                                              # TTL
    h[10:12] = b"\x00\x00"                                # header checksum
    if clear_tos:
        h[1] = 0                                          # DSCP/ECN
    return bytes(h)


def compute_mac(ip_hdr: bytes, key: bytes, options_len: int = 0, clear_tos: bool = False) -> bytes:
    assert len(key) == 64
    return hashlib.sha256(mac_input(ip_hdr, options_len, clear_tos) + key).digest()


def hash_option(mac: bytes) -> bytes:
    return bytes([IP_OPT_HASH_ID, IP_OPT_HASH_LEN]) + MARKER + mac


def ip_checksum(hdr: bytes) -> int:
    if len(hdr) % 2:
        hdr += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(hdr) // 2), hdr))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def sign_ipv4(ip_pkt: bytes, key: bytes, clear_tos: bool = False) -> bytes:
    """Return the IPv4 packet with the LiHA option inserted right after the
    20-byte base header, as the TC program produces it. Input must have no options."""
    assert (ip_pkt[0] & 0x0F) == 5, "input must not carry IP options"
    mac = compute_mac(ip_pkt[:20], key, 0, clear_tos)
    h = bytearray(ip_pkt[:20])
    h[0] = (h[0] & 0xF0) | ((20 + IP_OPT_HASH_LEN) // 4)
    h[2:4] = struct.pack("!H", len(ip_pkt) + IP_OPT_HASH_LEN)
    h[10:12] = b"\x00\x00"
    hdr = bytes(h) + hash_option(mac)
    hdr = hdr[:10] + struct.pack("!H", ip_checksum(hdr)) + hdr[12:]
    return hdr + ip_pkt[20:]
