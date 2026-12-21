"""IPv4 and IPv6 parsing with length validation."""
import socket
import struct

from nexus.core.models import Packet

_V6_EXT = {0, 43, 60}  # hop-by-hop, routing, destination options


def checksum_ok(header: bytes) -> bool:
    total = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


def parse_ipv4(data: bytes, pkt: Packet) -> tuple[int, bytes] | None:
    if len(data) < 20:
        pkt.errors.append("truncated ipv4 header")
        return None
    ver_ihl, _, total, _, frag, ttl, proto, _, src, dst = struct.unpack_from("!BBHHHBBH4s4s", data)
    ihl = (ver_ihl & 0x0F) * 4
    if ver_ihl >> 4 != 4 or ihl < 20 or ihl > len(data):
        pkt.errors.append("invalid ipv4 header length or version")
        return None
    pkt.ip_version, pkt.ttl = 4, ttl
    pkt.src_ip = socket.inet_ntop(socket.AF_INET, src)
    pkt.dst_ip = socket.inet_ntop(socket.AF_INET, dst)
    # Checksums are frequently zero/wrong on capture hosts using NIC offload,
    # so a mismatch is recorded but does not stop parsing.
    if data[10:12] != b"\0\0" and not checksum_ok(data[:ihl]):
        pkt.errors.append("bad ipv4 checksum")
    if total == 0:  # TCP segmentation offload
        total = len(data)
    if total < ihl:
        pkt.errors.append("invalid ipv4 total length")
        return None
    if total > len(data):
        pkt.errors.append("truncated ipv4 payload")
    if frag & 0x3FFF:
        pkt.fragment = True
        if frag & 0x1FFF:  # no transport header in later fragments
            pkt.proto = "FRAGMENT"
            return None
    return proto, data[ihl:total]


def parse_ipv6(data: bytes, pkt: Packet) -> tuple[int, bytes] | None:
    if len(data) < 40 or data[0] >> 4 != 6:
        pkt.errors.append("truncated or invalid ipv6 header")
        return None
    _, plen, nxt, hop, src, dst = struct.unpack_from("!IHBB16s16s", data)
    pkt.ip_version, pkt.ttl = 6, hop
    pkt.src_ip = socket.inet_ntop(socket.AF_INET6, src)
    pkt.dst_ip = socket.inet_ntop(socket.AF_INET6, dst)
    if plen > len(data) - 40:
        pkt.errors.append("truncated ipv6 payload")
    body = data[40:40 + plen] if plen else data[40:]
    for _ in range(8):  # bounded extension header walk
        if nxt in _V6_EXT and len(body) >= 8:
            size = (body[1] + 1) * 8
        elif nxt == 51 and len(body) >= 8:  # AH
            size = (body[1] + 2) * 4
        elif nxt == 44 and len(body) >= 8:  # fragment
            pkt.fragment = True
            if struct.unpack_from("!H", body, 2)[0] & 0xFFF8:
                pkt.proto = "FRAGMENT"
                return None
            size = 8
        else:
            break
        if size > len(body):
            pkt.errors.append("truncated ipv6 extension header")
            return None
        nxt, body = body[0], body[size:]
    return nxt, body
