"""Memory-bounded TCP stream reassembly (one stream per direction)."""
from __future__ import annotations

from collections import OrderedDict

from nexus.config.settings import ReassemblyConfig
from nexus.connections.tracker import seq_diff
from nexus.core.models import RST, SYN, Packet

_MAX_PENDING_SEGMENTS = 1024


class Stream:
    """Buffer of contiguous bytes plus a bounded set of out-of-order segments."""

    def __init__(self, isn: int, max_bytes: int, max_pending: int):
        self.next_seq = isn
        self.max_bytes, self.max_pending = max_bytes, max_pending
        self.buffer = bytearray()
        self.pending: dict[int, bytes] = {}
        self.pending_bytes = 0
        self.delivered = self.duplicates = self.gaps = self.missing_bytes = 0
        self.trimmed = False
        self.inspected = False
        self.last_seen = 0.0

    @property
    def size(self) -> int:
        return len(self.buffer) + self.pending_bytes

    @property
    def has_missing_data(self) -> bool:
        return bool(self.gaps or self.pending)

    def add(self, seq: int, data: bytes) -> None:
        offset = seq_diff(seq, self.next_seq)
        if offset + len(data) <= 0:
            self.duplicates += 1
            return
        if offset < 0:  # partial overlap: first copy wins
            data, seq = data[-offset:], self.next_seq
        if seq != self.next_seq:
            old = self.pending.get(seq)
            if old is not None and len(old) >= len(data):
                self.duplicates += 1
                return
            self.pending_bytes += len(data) - len(old or b"")
            self.pending[seq] = data
        else:
            self._append(data)
            self._drain()
        while self.pending and (self.pending_bytes > self.max_pending
                                or len(self.pending) > _MAX_PENDING_SEGMENTS):
            self._skip_gap()

    def _append(self, data: bytes) -> None:
        self.buffer += data
        self.delivered += len(data)
        self.next_seq = (self.next_seq + len(data)) & 0xFFFFFFFF
        if len(self.buffer) > self.max_bytes:
            del self.buffer[:len(self.buffer) - self.max_bytes]
            self.trimmed = True

    def _lowest(self) -> int:
        return min(self.pending, key=lambda s: seq_diff(s, self.next_seq))

    def _drain(self) -> None:
        while self.pending:
            seq = self._lowest()
            offset = seq_diff(seq, self.next_seq)
            if offset > 0:
                return
            data = self.pending.pop(seq)
            self.pending_bytes -= len(data)
            if offset + len(data) > 0:
                self._append(data[-offset:])
            else:
                self.duplicates += 1

    def _skip_gap(self) -> None:
        seq = self._lowest()
        self.gaps += 1
        self.missing_bytes += seq_diff(seq, self.next_seq)
        self.next_seq = seq
        self._drain()


class Reassembler:
    def __init__(self, config: ReassemblyConfig):
        self.config = config
        self.streams: OrderedDict[tuple, Stream] = OrderedDict()
        self.total_bytes = 0
        self.evicted = 0

    def feed(self, pkt: Packet) -> Stream | None:
        if not self.config.enabled or pkt.proto != "TCP" or pkt.fragment:
            return None
        key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        if pkt.flags & RST:
            self._remove(key)
            return None
        stream = self.streams.get(key)
        start = (pkt.seq + 1) & 0xFFFFFFFF if pkt.flags & SYN else pkt.seq
        if stream is None or (pkt.flags & SYN and stream.delivered):
            if not (pkt.payload or pkt.flags & SYN):
                return None
            self._remove(key)
            stream = self.streams[key] = Stream(start, self.config.max_stream_bytes,
                                                self.config.max_pending_bytes)
        self.streams.move_to_end(key)
        stream.last_seen = pkt.ts
        if pkt.payload:
            before = stream.size
            stream.add(start, pkt.payload)
            self.total_bytes += stream.size - before
        while self.total_bytes > self.config.max_total_bytes and len(self.streams) > 1:
            self._remove(next(iter(self.streams)))
            self.evicted += 1
        return stream

    def _remove(self, key: tuple) -> None:
        if stream := self.streams.pop(key, None):
            self.total_bytes -= stream.size

    def expire(self, now: float) -> int:
        stale = [k for k, s in self.streams.items() if now - s.last_seen >= self.config.idle_timeout]
        for key in stale:
            self._remove(key)
        return len(stale)
