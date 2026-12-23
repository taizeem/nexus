"""Flow aggregation and traffic statistics."""
from __future__ import annotations

from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass

from nexus.config.settings import TrackingConfig
from nexus.core.models import ACK, SYN, Packet

_TALKER_LIMIT = 20000


@dataclass(slots=True)
class Flow:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    first_seen: float
    last_seen: float
    packets_out: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    bytes_in: int = 0

    @property
    def packets(self) -> int:
        return self.packets_out + self.packets_in

    @property
    def bytes(self) -> int:
        return self.bytes_out + self.bytes_in

    def as_row(self) -> dict:
        direction = "bidirectional" if self.packets_in else "outbound"
        return {**asdict(self), "packets": self.packets, "bytes": self.bytes,
                "duration": self.last_seen - self.first_seen, "direction": direction}


class FlowAnalyzer:
    def __init__(self, config: TrackingConfig):
        self.config = config
        self.flows: OrderedDict[tuple, Flow] = OrderedDict()
        self.protocols: Counter[str] = Counter()
        self.protocol_bytes: Counter[str] = Counter()
        self.sources: Counter[str] = Counter()
        self.destinations: Counter[str] = Counter()
        self.buckets: deque[list] = deque(maxlen=60)  # [second, bytes, packets]
        self.total_packets = self.total_bytes = 0

    def update(self, pkt: Packet) -> list[Flow]:
        """Account for a packet; return flows evicted to stay within bounds."""
        label = pkt.app_proto or pkt.proto
        self.total_packets += 1
        self.total_bytes += pkt.length
        self.protocols[label] += 1
        self.protocol_bytes[label] += pkt.length
        second = int(pkt.ts)
        if not self.buckets or second > self.buckets[-1][0]:
            self.buckets.append([second, 0, 0])
        self.buckets[-1][1] += pkt.length
        self.buckets[-1][2] += 1
        if not pkt.src_ip:
            return []
        self.sources[pkt.src_ip] += pkt.length
        self.destinations[pkt.dst_ip] += pkt.length
        for counter in (self.sources, self.destinations):
            if len(counter) > _TALKER_LIMIT:
                kept = counter.most_common(_TALKER_LIMIT // 2)
                counter.clear()
                counter.update(dict(kept))

        key, evicted = pkt.flow_key(), []
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= self.config.max_flows:
                evicted.append(self.flows.popitem(last=False)[1])
            src, dst = (pkt.src_ip, pkt.src_port), (pkt.dst_ip, pkt.dst_port)
            if pkt.proto == "TCP" and pkt.flags & (SYN | ACK) == SYN | ACK:
                src, dst = dst, src
            flow = self.flows[key] = Flow(*src, *dst, pkt.proto, pkt.ts, pkt.ts)
        else:
            self.flows.move_to_end(key)
        flow.last_seen = max(flow.last_seen, pkt.ts)
        if (pkt.src_ip, pkt.src_port) == (flow.src_ip, flow.src_port):
            flow.packets_out += 1
            flow.bytes_out += pkt.length
        else:
            flow.packets_in += 1
            flow.bytes_in += pkt.length
        return evicted

    def expire(self, now: float) -> list[Flow]:
        cfg = self.config
        stale = [k for k, f in self.flows.items() if now - f.last_seen >=
                 (cfg.idle_timeout if f.protocol == "TCP" else cfg.udp_flow_timeout)]
        return [self.flows.pop(k) for k in stale]

    def top_flows(self, n: int = 10) -> list[Flow]:
        return sorted(self.flows.values(), key=lambda f: f.bytes, reverse=True)[:n]

    def bandwidth(self, window: int = 10) -> tuple[float, float]:
        """(bytes/s, packets/s) over the last ``window`` seconds of packet time."""
        if not self.buckets:
            return 0.0, 0.0
        newest = self.buckets[-1][0]
        recent = [x for x in self.buckets if x[0] > newest - window]
        span = max(1, newest - recent[0][0] + 1)
        return sum(x[1] for x in recent) / span, sum(x[2] for x in recent) / span

    def summary(self) -> dict:
        return {"packets": self.total_packets, "bytes": self.total_bytes,
                "protocols": dict(self.protocols),
                "top_sources": self.sources.most_common(10),
                "top_destinations": self.destinations.most_common(10)}
