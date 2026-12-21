"""Link layer: Ethernet II, VLAN, Linux cooked, loopback and raw IP."""
import struct

from nexus.core.models import Packet

ETH_IPV4, ETH_ARP, ETH_IPV6 = 0x0800, 0x0806, 0x86DD
VLAN_TYPES = {0x8100, 0x88A8}


def mac(b: bytes) -> str:
    return b.hex(":")


def parse_link(data: bytes, linktype: int, pkt: Packet) -> tuple[int, bytes]:
    """Return (ethertype, network payload). Ethertype 0 means unsupported."""
    if linktype == 1:  # Ethernet
        if len(data) < 14:
            pkt.errors.append("truncated ethernet header")
            return 0, b""
        dst, src, etype = struct.unpack_from("!6s6sH", data)
        pkt.dst_mac, pkt.src_mac = mac(dst), mac(src)
        offset = 14
        while etype in VLAN_TYPES:
            if len(data) < offset + 4:
                pkt.errors.append("truncated vlan tag")
                return 0, b""
            etype = struct.unpack_from("!H", data, offset + 2)[0]
            offset += 4
        if etype < 0x0600:  # 802.3 length field, not Ethernet II
            return 0, b""
        return etype, data[offset:]
    if linktype == 113 and len(data) >= 16:  # Linux SLL
        return struct.unpack_from("!H", data, 14)[0], data[16:]
    if linktype == 276 and len(data) >= 20:  # Linux SLL2
        return struct.unpack_from("!H", data)[0], data[20:]
    if linktype in (0, 108) and len(data) >= 4:  # BSD loopback
        data = data[4:]
        linktype = 101
    if linktype in (12, 101, 228, 229) and data:  # raw IP
        return {4: ETH_IPV4, 6: ETH_IPV6}.get(data[0] >> 4, 0), data
    pkt.errors.append(f"unsupported or truncated link type {linktype}")
    return 0, b""
