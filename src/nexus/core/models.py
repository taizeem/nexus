"""Shared data models passed between modules."""
from __future__ import annotations

from dataclasses import dataclass, field

FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = (1 << i for i in range(8))
_FLAG_NAMES = ((SYN, "SYN"), (ACK, "ACK"), (FIN, "FIN"), (RST, "RST"),
               (PSH, "PSH"), (URG, "URG"), (ECE, "ECE"), (CWR, "CWR"))


def flag_names(flags: int) -> str:
    return "|".join(n for bit, n in _FLAG_NAMES if flags & bit) or "NONE"


@dataclass(slots=True)
class RawFrame:
    ts: float
    data: bytes
    linktype: int = 1
    wire_len: int = 0


@dataclass(slots=True)
class Packet:
    ts: float
    length: int
    src_mac: str = ""
    dst_mac: str = ""
    ip_version: int = 0
    src_ip: str = ""
    dst_ip: str = ""
    proto: str = "OTHER"
    ttl: int = 0
    src_port: int = 0
    dst_port: int = 0
    flags: int = 0
    seq: int = 0
    ack: int = 0
    window: int = 0
    icmp_type: int = -1
    icmp_code: int = -1
    payload: bytes = b""
    fragment: bool = False
    app_proto: str = ""
    app: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    def flow_key(self) -> tuple:
        """Direction-independent five-tuple."""
        a, b = (self.src_ip, self.src_port), (self.dst_ip, self.dst_port)
        return (self.proto, a, b) if a <= b else (self.proto, b, a)


@dataclass(slots=True)
class Alert:
    ts: float
    rule: str
    severity: str
    confidence: str
    source: str
    target: str
    description: str
    evidence: dict = field(default_factory=dict)
