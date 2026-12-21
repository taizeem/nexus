"""Frame decoder: the single entry point of the protocol engine."""
from nexus.core.models import Packet, RawFrame

from .dns import parse_dns
from .http import parse_http
from .link import ETH_ARP, ETH_IPV4, ETH_IPV6, parse_link
from .network import parse_ipv4, parse_ipv6
from .tls import parse_tls
from .transport import parse_icmp, parse_tcp, parse_udp

DNS_PORTS = {53, 5353}


def decode(frame: RawFrame) -> Packet:
    """Decode a frame. Never raises; problems are listed in ``Packet.errors``."""
    pkt = Packet(ts=frame.ts, length=frame.wire_len or len(frame.data))
    try:
        etype, body = parse_link(frame.data, frame.linktype, pkt)
        if etype == ETH_ARP:
            pkt.proto = "ARP"
        if etype not in (ETH_IPV4, ETH_IPV6):
            return pkt
        result = (parse_ipv4 if etype == ETH_IPV4 else parse_ipv6)(body, pkt)
        if result is None:
            return pkt
        proto, segment = result
        if proto == 6:
            parse_tcp(segment, pkt)
        elif proto == 17:
            parse_udp(segment, pkt)
        elif proto in (1, 58):
            parse_icmp(segment, pkt, proto == 58)
        else:
            pkt.proto = f"IP-{proto}"
        _decode_app(pkt)
    except Exception as exc:  # isolate parser defects from the pipeline
        pkt.errors.append(f"decoder error: {type(exc).__name__}: {exc}")
    return pkt


def _decode_app(pkt: Packet) -> None:
    data = pkt.payload
    if not data:
        return
    if DNS_PORTS & {pkt.src_port, pkt.dst_port}:
        try:
            body = data[2:] if pkt.proto == "TCP" else data
            pkt.app, pkt.app_proto = parse_dns(body), "DNS"
        except ValueError as exc:
            pkt.errors.append(f"malformed dns: {exc}")
    elif pkt.proto == "TCP":
        if meta := parse_http(data):
            pkt.app, pkt.app_proto = meta, "HTTP"
        elif meta := parse_tls(data):
            pkt.app, pkt.app_proto = meta, "TLS"
