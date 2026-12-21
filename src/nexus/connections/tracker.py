"""Bidirectional TCP connection state tracking."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from enum import StrEnum

from nexus.config.settings import TrackingConfig
from nexus.core.models import ACK, FIN, RST, SYN, Packet, flag_names


class State(StrEnum):
    SYN_SENT = "SYN_SENT"
    SYN_RECEIVED = "SYN_RECEIVED"
    ESTABLISHED = "ESTABLISHED"
    MIDSTREAM = "MIDSTREAM"
    FIN_WAIT = "FIN_WAIT"
    CLOSED = "CLOSED"
    RESET = "RESET"
    TIMED_OUT = "TIMED_OUT"


def seq_diff(a: int, b: int) -> int:
    """Signed distance a-b in 32-bit serial number space."""
    return ((a - b + 0x80000000) & 0xFFFFFFFF) - 0x80000000


@dataclass(slots=True)
class Direction:
    packets: int = 0
    bytes: int = 0
    next_seq: int | None = None
    last_ack: int = 0
    flags_seen: int = 0
    retransmissions: int = 0
    fin: bool = False


@dataclass(slots=True)
class Connection:
    client: tuple[str, int]
    server: tuple[str, int]
    state: State
    first_seen: float
    last_seen: float
    up: Direction = field(default_factory=Direction)
    down: Direction = field(default_factory=Direction)
    established: bool = False
    reason: str = ""

    @property
    def duration(self) -> float:
        return self.last_seen - self.first_seen

    def as_row(self) -> dict:
        return {"src_ip": self.client[0], "src_port": self.client[1],
                "dst_ip": self.server[0], "dst_port": self.server[1],
                "state": str(self.state), "established": int(self.established),
                "first_seen": self.first_seen, "last_seen": self.last_seen,
                "packets": self.up.packets + self.down.packets,
                "bytes": self.up.bytes + self.down.bytes,
                "flags": flag_names(self.up.flags_seen | self.down.flags_seen),
                "retransmissions": self.up.retransmissions + self.down.retransmissions,
                "client_next_seq": self.up.next_seq, "server_next_seq": self.down.next_seq,
                "client_ack": self.up.last_ack, "server_ack": self.down.last_ack,
                "reason": self.reason}


@dataclass(slots=True)
class ConnEvent:
    kind: str  # "failed" | "established" | "ended"
    conn: Connection
    ts: float


class ConnectionTracker:
    def __init__(self, config: TrackingConfig):
        self.config = config
        self.active: OrderedDict[tuple, Connection] = OrderedDict()
        self.total = 0
        self.evicted = 0

    def update(self, pkt: Packet) -> list[ConnEvent]:
        if pkt.proto != "TCP" or not pkt.src_port:
            return []
        key, events = pkt.flow_key(), []
        conn = self.active.get(key)
        fresh_syn = pkt.flags & (SYN | ACK) == SYN
        if conn and fresh_syn and conn.state in (State.CLOSED, State.RESET):
            events.append(self._end(key, "port reuse", pkt.ts))
            conn = None
        if conn is None:
            conn = self._create(key, pkt, events)
        else:
            self.active.move_to_end(key)

        from_client = (pkt.src_ip, pkt.src_port) == conn.client
        side = conn.up if from_client else conn.down
        side.packets += 1
        side.bytes += pkt.length
        side.flags_seen |= pkt.flags
        if pkt.flags & ACK:
            side.last_ack = pkt.ack
        self._track_sequence(side, pkt)
        conn.last_seen = max(conn.last_seen, pkt.ts)
        self._transition(conn, pkt, from_client, events)
        return events

    def _create(self, key, pkt: Packet, events: list) -> Connection:
        if len(self.active) >= self.config.max_connections:
            oldest = next(iter(self.active))
            events.append(self._end(oldest, "evicted", pkt.ts))
            self.evicted += 1
        src, dst = (pkt.src_ip, pkt.src_port), (pkt.dst_ip, pkt.dst_port)
        if pkt.flags & (SYN | ACK) == SYN:
            state = State.SYN_SENT
        elif pkt.flags & SYN:  # SYN-ACK seen first: sender is the server
            state, src, dst = State.SYN_RECEIVED, dst, src
        else:
            state = State.MIDSTREAM
        conn = self.active[key] = Connection(src, dst, state, pkt.ts, pkt.ts)
        self.total += 1
        return conn

    @staticmethod
    def _track_sequence(side: Direction, pkt: Packet) -> None:
        length = len(pkt.payload) + bool(pkt.flags & SYN) + bool(pkt.flags & FIN)
        if not length:
            return
        end = (pkt.seq + length) & 0xFFFFFFFF
        if side.next_seq is None or seq_diff(end, side.next_seq) > 0:
            side.next_seq = end
        else:  # indicator only: may also be heavy reordering
            side.retransmissions += 1

    @staticmethod
    def _transition(conn: Connection, pkt: Packet, from_client: bool, events: list) -> None:
        if conn.state in (State.CLOSED, State.RESET):
            return
        flags = pkt.flags
        if flags & RST:
            if not conn.established and conn.state in (State.SYN_SENT, State.SYN_RECEIVED):
                conn.reason = "refused" if not from_client else "aborted"
                events.append(ConnEvent("failed", conn, pkt.ts))
            conn.state = State.RESET
        elif conn.state == State.SYN_SENT and flags & (SYN | ACK) == SYN | ACK and not from_client:
            conn.state = State.SYN_RECEIVED
        elif conn.state == State.SYN_RECEIVED and from_client and flags & ACK and not flags & SYN:
            conn.state, conn.established = State.ESTABLISHED, True
            events.append(ConnEvent("established", conn, pkt.ts))
        if flags & FIN and conn.state != State.RESET:
            (conn.up if from_client else conn.down).fin = True
            conn.state = State.CLOSED if conn.up.fin and conn.down.fin else State.FIN_WAIT

    def _end(self, key, reason: str, ts: float) -> ConnEvent:
        conn = self.active.pop(key)
        conn.reason = conn.reason or reason
        return ConnEvent("ended", conn, ts)

    def expire(self, now: float) -> list[ConnEvent]:
        cfg, events = self.config, []
        for key, conn in list(self.active.items()):
            idle = now - conn.last_seen
            handshake = conn.state in (State.SYN_SENT, State.SYN_RECEIVED)
            limit = (cfg.syn_timeout if handshake
                     else cfg.closed_timeout if conn.state in (State.CLOSED, State.RESET)
                     else cfg.idle_timeout)
            if idle < limit:
                continue
            if handshake:
                conn.state, conn.reason = State.TIMED_OUT, "handshake timeout"
                events.append(ConnEvent("failed", conn, now))
            events.append(self._end(key, "expired", now))
        return events

    def drain(self, now: float) -> list[ConnEvent]:
        return [self._end(key, "capture ended", now) for key in list(self.active)]
