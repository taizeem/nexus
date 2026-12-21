"""TCP, UDP and ICMP parsing."""
import struct

from nexus.core.models import Packet


def parse_tcp(data: bytes, pkt: Packet) -> None:
    pkt.proto = "TCP"
    if len(data) < 20:
        pkt.errors.append("truncated tcp header")
        return
    pkt.src_port, pkt.dst_port, pkt.seq, pkt.ack, off, flags, pkt.window = \
        struct.unpack_from("!HHIIBBH", data)
    pkt.flags = flags
    header = (off >> 4) * 4
    if header < 20 or header > len(data):
        pkt.errors.append("invalid tcp data offset")
        return
    pkt.payload = data[header:]


def parse_udp(data: bytes, pkt: Packet) -> None:
    pkt.proto = "UDP"
    if len(data) < 8:
        pkt.errors.append("truncated udp header")
        return
    pkt.src_port, pkt.dst_port, length, _ = struct.unpack_from("!HHHH", data)
    if length < 8 or length > len(data):
        pkt.errors.append("invalid udp length")
        length = len(data)
    pkt.payload = data[8:length]


def parse_icmp(data: bytes, pkt: Packet, v6: bool) -> None:
    pkt.proto = "ICMPv6" if v6 else "ICMP"
    if len(data) < 4:
        pkt.errors.append("truncated icmp header")
        return
    pkt.icmp_type, pkt.icmp_code = data[0], data[1]
