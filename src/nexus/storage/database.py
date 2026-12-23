"""SQLite storage with batched writes. Payloads are never stored."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from nexus.core.models import Alert, Packet

TABLES = {
    "packets": ("ts", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "app_protocol",
                "length", "flags", "info"),
    "flows": ("src_ip", "src_port", "dst_ip", "dst_port", "protocol", "first_seen", "last_seen",
              "packets_out", "bytes_out", "packets_in", "bytes_in", "packets", "bytes",
              "duration", "direction"),
    "connections": ("src_ip", "src_port", "dst_ip", "dst_port", "state", "established",
                    "first_seen", "last_seen", "packets", "bytes", "flags", "retransmissions",
                    "client_next_seq", "server_next_seq", "client_ack", "server_ack", "reason"),
    "alerts": ("ts", "rule", "severity", "confidence", "source", "target", "description", "evidence"),
    "stats": ("ts", "packets", "bytes", "dropped", "active_connections", "active_flows", "protocols"),
}
_INDEXES = {"packets": ("ts", "src_ip", "dst_ip"), "flows": ("last_seen", "bytes"),
            "connections": ("last_seen",), "alerts": ("ts", "rule"), "stats": ("ts",)}


class Database:
    def __init__(self, path: str, batch_size: int = 500):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.batch_size = batch_size
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        for table, cols in TABLES.items():
            self.conn.execute(f"CREATE TABLE IF NOT EXISTS {table} "
                              f"(id INTEGER PRIMARY KEY, stored_at REAL NOT NULL, {', '.join(cols)})")
            for col in ("stored_at", *_INDEXES[table]):
                self.conn.execute(f"CREATE INDEX IF NOT EXISTS ix_{table}_{col} ON {table}({col})")
        self.conn.commit()
        self._buffers: dict[str, list] = {t: [] for t in TABLES}
        self.pending = 0

    def add(self, table: str, row: dict) -> None:
        self._buffers[table].append((time.time(), *(row.get(c) for c in TABLES[table])))
        self.pending += 1

    def add_packet(self, p: Packet) -> None:
        info = json.dumps(p.app) if p.app else None
        self.add("packets", {"ts": p.ts, "src_ip": p.src_ip, "src_port": p.src_port,
                             "dst_ip": p.dst_ip, "dst_port": p.dst_port, "protocol": p.proto,
                             "app_protocol": p.app_proto, "length": p.length,
                             "flags": p.flags, "info": info})

    def add_alert(self, a: Alert) -> None:
        self.add("alerts", {"ts": a.ts, "rule": a.rule, "severity": a.severity,
                            "confidence": a.confidence, "source": a.source, "target": a.target,
                            "description": a.description, "evidence": json.dumps(a.evidence)})

    def take(self) -> dict:
        """Detach buffered rows (call from the producer thread)."""
        batch, self._buffers = self._buffers, {t: [] for t in TABLES}
        self.pending = 0
        return batch

    def write(self, batch: dict) -> None:
        with self._lock, self.conn:
            for table, rows in batch.items():
                if rows:
                    cols = ("stored_at", *TABLES[table])
                    self.conn.executemany(
                        f"INSERT INTO {table} ({', '.join(cols)}) "
                        f"VALUES ({', '.join('?' * len(cols))})", rows)

    def flush(self) -> None:
        self.write(self.take())

    def rows(self, table: str, limit: int | None = None) -> list[dict]:
        if table not in TABLES:
            raise ValueError(f"unknown table: {table}")
        with self._lock:
            cur = self.conn.execute(f"SELECT {', '.join(TABLES[table])} FROM {table} ORDER BY id DESC "
                                    "LIMIT ?", (-1 if limit is None else limit,))
            return [dict(r) for r in cur][::-1]

    def cleanup(self, retention_days: float, max_packet_rows: int, now: float | None = None) -> int:
        """Apply age retention (by ingest time) and the packet row cap."""
        cutoff = (now or time.time()) - retention_days * 86400
        with self._lock, self.conn:
            removed = sum(self.conn.execute(f"DELETE FROM {t} WHERE stored_at < ?", (cutoff,)).rowcount
                          for t in TABLES)
            removed += self.conn.execute(
                "DELETE FROM packets WHERE id <= (SELECT id FROM packets ORDER BY id DESC "
                "LIMIT 1 OFFSET ?)", (max_packet_rows,)).rowcount
        return removed

    def close(self) -> None:
        self.flush()
        self.conn.close()
