"""Synthetic frame builders (pure struct, no network access)."""
import socket
import struct

from nexus.core.models import ACK, RawFrame


def _ip_checksum(h: bytes) -> int:
    total = sum(struct.unpack(f"!{len(h) // 2}H", h))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ether(payload: bytes, etype: int) -> bytes:
    return bytes(6) + b"\x02\0\0\0\0\x01" + struct.pack("!H", etype) + payload


def ip(src: str, dst: str, proto: int, seg: bytes) -> bytes:
    if ":" in src:
        head = struct.pack("!IHBB", 6 << 28, len(seg), proto, 64)
        head += socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
        return ether(head + seg, 0x86DD)
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, proto, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    head = head[:10] + struct.pack("!H", _ip_checksum(head)) + head[12:]
    return ether(head + seg, 0x0800)


def tcp(src="10.0.0.1", dst="10.0.0.2", sport=40000, dport=80, flags=ACK, seq=0, ack=0,
        payload=b"", ts=1000.0) -> RawFrame:
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 8192, 0, 0) + payload
    return RawFrame(ts, ip(src, dst, 6, seg))


def udp(src="10.0.0.1", dst="10.0.0.2", sport=40000, dport=53, payload=b"", ts=1000.0) -> RawFrame:
    seg = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    return RawFrame(ts, ip(src, dst, 17, seg))


def dns_message(name: str, response=False, rcode=0, qtype=1) -> bytes:
    flags = (0x8000 if response else 0x0100) | rcode
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", 7, flags, 1, 0, 0, 0) + q + struct.pack("!HH", qtype, 1)


def client_hello(sni: str) -> bytes:
    name = sni.encode()
    entry = b"\0" + struct.pack("!H", len(name)) + name
    body = struct.pack("!H", len(entry)) + entry
    ext = struct.pack("!HH", 0, len(body)) + body
    hello = (struct.pack("!H", 0x0303) + bytes(32) + b"\0" + struct.pack("!HH", 2, 0x1301)
             + b"\x01\0" + struct.pack("!H", len(ext)) + ext)
    hs = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
