"""Built-in heuristic rules. Each requires repeated evidence before alerting."""
from __future__ import annotations

import math
from collections import Counter

from nexus.core.models import ACK, FIN, PSH, RST, SYN, URG, Packet

from .base import Rule


def _syn_only(pkt: Packet) -> bool:
    return pkt.proto == "TCP" and pkt.flags & (SYN | ACK) == SYN


class PortScan(Rule):
    name = "port_scan"
    defaults = {"ports": 20, "hosts": 20}

    def __init__(self, options=None):
        super().__init__(options)
        self.vertical, self.horizontal = self.distinct(), self.distinct()

    def on_packet(self, pkt):
        if not _syn_only(pkt):
            return []
        out = []
        ports = self.vertical.add((pkt.src_ip, pkt.dst_ip), pkt.ts, pkt.dst_port)
        if len(ports) >= self.opt["ports"] and not self.cooling(pkt.ts, pkt.src_ip, pkt.dst_ip):
            out.append(self.alert(pkt.ts, pkt.src_ip, pkt.dst_ip,
                                  f"Possible port scan: {len(ports)} distinct ports probed",
                                  distinct_ports=len(ports), sample=sorted(ports)[:20]))
        target = f"port {pkt.dst_port}"
        hosts = self.horizontal.add((pkt.src_ip, pkt.dst_port), pkt.ts, pkt.dst_ip)
        if len(hosts) >= self.opt["hosts"] and not self.cooling(pkt.ts, pkt.src_ip, target):
            out.append(self.alert(pkt.ts, pkt.src_ip, target,
                                  f"Possible host sweep: {len(hosts)} hosts probed",
                                  distinct_hosts=len(hosts)))
        return out


class SynFlood(Rule):
    name = "syn_flood"
    defaults = {"window": 10, "syns": 100, "max_completion_ratio": 0.2}

    def __init__(self, options=None):
        super().__init__(options)
        self.syns, self.completed = self.window(), self.window()

    def on_event(self, event):
        if event.kind == "established":
            self.completed.add(event.conn.server, event.ts)
        return []

    def on_packet(self, pkt):
        if not _syn_only(pkt):
            return []
        target = (pkt.dst_ip, pkt.dst_port)
        events = self.syns.add(target, pkt.ts, pkt.src_ip)
        name = f"{pkt.dst_ip}:{pkt.dst_port}"
        if len(events) < self.opt["syns"] or self.cooling(pkt.ts, "multiple", name):
            return []
        done = sum(1 for ts, _ in self.completed.data.get(target, ()) if ts >= pkt.ts - self.opt["window"])
        ratio = done / len(events)
        if ratio > self.opt["max_completion_ratio"]:
            return []
        sources = len({v for _, v in events})
        return [self.alert(pkt.ts, "multiple", name,
                           "SYN flood indicator: many handshakes left incomplete", "high",
                           syns=len(events), completion_ratio=round(ratio, 3), sources=sources)]


class ConnectionFailures(Rule):
    name = "connection_failures"
    defaults = {"failures": 15}

    def __init__(self, options=None):
        super().__init__(options)
        self.failed = self.window()

    def on_event(self, event):
        if event.kind != "failed":
            return []
        src = event.conn.client[0]
        events = self.failed.add(src, event.ts, event.conn.server)
        if len(events) < self.opt["failures"]:
            return []
        return [self.alert(event.ts, src, "multiple", "Repeated connection failures", "low",
                           failures=len(events), targets=len({v for _, v in events}))]


class ConnectionRate(Rule):
    name = "connection_rate"
    defaults = {"connections": 300}

    def __init__(self, options=None):
        super().__init__(options)
        self.opened = self.window()

    def on_packet(self, pkt):
        if not _syn_only(pkt):
            return []
        events = self.opened.add(pkt.src_ip, pkt.ts)
        if len(events) < self.opt["connections"]:
            return []
        return [self.alert(pkt.ts, pkt.src_ip, "multiple", "Abnormally high connection rate",
                           "low", "low", connections=len(events))]


class AbnormalFlags(Rule):
    name = "abnormal_flags"
    defaults = {"count": 5}

    def __init__(self, options=None):
        super().__init__(options)
        self.seen = self.window()

    def on_packet(self, pkt):
        if pkt.proto != "TCP" or not pkt.src_port or any("tcp" in e for e in pkt.errors):
            return []
        f = pkt.flags & 0x3F
        kind = ("null" if f == 0 else "syn+fin" if f & SYN and f & FIN else
                "syn+rst" if f & SYN and f & RST else "xmas" if f == FIN | PSH | URG else None)
        if not kind:
            return []
        events = self.seen.add(pkt.src_ip, pkt.ts, kind)
        if len(events) < self.opt["count"]:
            return []
        return [self.alert(pkt.ts, pkt.src_ip, pkt.dst_ip, "Repeated invalid TCP flag combinations",
                           kinds=dict(Counter(v for _, v in events)))]


class TrafficSpike(Rule):
    name = "traffic_spike"
    defaults = {"factor": 5.0, "warmup": 30, "min_bytes_per_second": 1_000_000, "alpha": 0.1}

    def __init__(self, options=None):
        super().__init__(options)
        self.second, self.bytes, self.baseline, self.samples = None, 0, 0.0, 0

    def on_packet(self, pkt):
        second, out = int(pkt.ts), []
        if self.second is None:
            self.second = second
        elif second > self.second:
            o = self.opt
            if (self.samples >= o["warmup"] and self.bytes >= o["min_bytes_per_second"]
                    and self.bytes > o["factor"] * self.baseline):
                out.append(self.alert(self.second, "network", "network", "Unusual traffic spike",
                                      "low", "low", bytes_per_second=self.bytes,
                                      baseline=round(self.baseline)))
            values = [self.bytes] + [0] * min(second - self.second - 1, 60)  # include quiet gaps
            for value in values:
                self.baseline = value if not self.samples else (
                    o["alpha"] * value + (1 - o["alpha"]) * self.baseline)
                self.samples += 1
            self.second, self.bytes = second, 0
        self.bytes += pkt.length
        return out


def entropy(text: str) -> float:
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values()) if n else 0.0


class DnsAnomaly(Rule):
    name = "dns_anomaly"
    defaults = {"label_length": 40, "entropy": 3.8, "unique_names": 10, "nxdomain": 30}

    def __init__(self, options=None):
        super().__init__(options)
        self.odd, self.nx = self.distinct(), self.window()

    def on_packet(self, pkt):
        if pkt.app_proto != "DNS" or not pkt.app["questions"]:
            return []
        name = pkt.app["questions"][0]["name"]
        if pkt.app["response"]:
            if pkt.app["rcode"] != 3:
                return []
            events = self.nx.add(pkt.dst_ip, pkt.ts, name)
            if len(events) < self.opt["nxdomain"]:
                return []
            return [self.alert(pkt.ts, pkt.dst_ip, pkt.src_ip, "Many NXDOMAIN responses",
                               "low", "low", count=len(events))]
        labels = name.split(".")
        longest = max(labels, key=len)
        if not (len(longest) >= self.opt["label_length"]
                or (len(longest) >= 20 and entropy(longest) >= self.opt["entropy"])):
            return []
        base = ".".join(labels[-2:])  # approximation: no public suffix list
        unique = len(self.odd.add((pkt.src_ip, base), pkt.ts, name))
        if unique < self.opt["unique_names"]:
            return []
        return [self.alert(pkt.ts, pkt.src_ip, base,
                           "Suspicious DNS pattern: many long or random-looking names",
                           unique_names=unique, example=name[:120])]


RULES = {r.name: r for r in (PortScan, SynFlood, ConnectionFailures, ConnectionRate,
                             AbnormalFlags, TrafficSpike, DnsAnomaly)}
