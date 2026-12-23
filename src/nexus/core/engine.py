"""Asynchronous pipeline: source -> decode -> ordered analysis -> storage.

Analysis runs on one consumer so packet order and shared state stay consistent.
Optional worker processes parallelise decoding; results are consumed in
submission order. Every hand-off is bounded, so a slow stage stalls the reader
(offline) or causes counted drops at the capture queue (live).
"""
from __future__ import annotations

import asyncio
import logging
import multiprocessing
import queue
import time
from collections import Counter, deque
from concurrent.futures import ProcessPoolExecutor
from itertools import islice

from nexus.config.settings import Settings
from nexus.connections.tracker import ConnectionTracker
from nexus.core.models import Alert, Packet, RawFrame
from nexus.detection.engine import DetectionEngine
from nexus.exporters.pcap import PcapWriter
from nexus.flows.analyzer import FlowAnalyzer
from nexus.protocols.decoder import decode
from nexus.protocols.http import parse_http
from nexus.protocols.tls import parse_tls
from nexus.reassembly.stream import Reassembler
from nexus.storage.database import Database

log = logging.getLogger("nexus.engine")
_STATS_INTERVAL = 10
_CLEANUP_INTERVAL = 3600


def decode_batch(frames: list[RawFrame]) -> list[Packet]:
    return [decode(f) for f in frames]


class Engine:
    def __init__(self, settings: Settings, source, db: Database | None = None,
                 pcap: PcapWriter | None = None):
        self.settings, self.source, self.db, self.pcap = settings, source, db, pcap
        self.tracker = ConnectionTracker(settings.tracking)
        self.reassembler = Reassembler(settings.reassembly)
        self.flows = FlowAnalyzer(settings.tracking)
        self.detection = DetectionEngine(settings.detection)
        self.alerts: deque[Alert] = deque(maxlen=500)
        self.alert_count = self.processed = self.malformed = 0
        self.errors: Counter[str] = Counter()
        self.now = 0.0
        self._last_tick = self._last_stats = 0.0
        self._last_cleanup = 0.0
        self._stop = asyncio.Event()

    def stop(self) -> None:
        self._stop.set()

    # -- per-packet analysis ----------------------------------------------
    def _guard(self, module: str, fn, *args, default=()):
        try:
            return fn(*args)
        except Exception:
            self.errors[module] += 1
            if self.errors[module] <= 5:
                log.exception("%s failed", module)
            return default

    def process(self, pkt: Packet) -> None:
        self.processed += 1
        self.malformed += bool(pkt.errors)
        self.now = max(self.now, pkt.ts)
        stream = self._guard("reassembly", self.reassembler.feed, pkt, default=None)
        if stream is not None:
            self._guard("reassembly", self._inspect_stream, stream, pkt)
        for event in self._guard("connections", self.tracker.update, pkt):
            self._handle_event(event)
        for flow in self._guard("flows", self.flows.update, pkt):
            self._save("flows", flow.as_row())
        self._raise(self._guard("detection", self.detection.on_packet, pkt))
        if self.db and self.settings.storage.store_packets:
            self._guard("storage", self.db.add_packet, pkt)

    @staticmethod
    def _inspect_stream(stream, pkt: Packet) -> None:
        """Recover HTTP/TLS metadata that spans several segments."""
        if stream.inspected:
            return
        if pkt.app_proto:
            stream.inspected = True
            return
        if stream.trimmed or stream.gaps or not stream.buffer:
            return
        head = bytes(stream.buffer[:16384])
        for name, parser in (("HTTP", parse_http), ("TLS", parse_tls)):
            if name == "HTTP" and b"\r\n\r\n" not in head:
                continue
            if meta := parser(head):
                pkt.app, pkt.app_proto, stream.inspected = meta, name, True
                return
        stream.inspected = len(head) >= 16384

    def _handle_event(self, event) -> None:
        if event.kind == "ended":
            self._save("connections", event.conn.as_row())
        self._raise(self._guard("detection", self.detection.on_event, event))

    def _raise(self, alerts) -> None:
        for alert in alerts:
            self.alerts.append(alert)
            self.alert_count += 1
            log.warning("alert", extra={"ctx": {"rule": alert.rule, "source": alert.source,
                                                "target": alert.target}})
            if self.db:
                self.db.add_alert(alert)

    def _save(self, table: str, row: dict) -> None:
        if self.db:
            self.db.add(table, row)

    # -- periodic work ------------------------------------------------------
    def tick(self, now: float) -> None:
        if now - self._last_tick < self.settings.pipeline.tick_interval:
            return
        self._last_tick = now
        for event in self._guard("connections", self.tracker.expire, now):
            self._handle_event(event)
        for flow in self._guard("flows", self.flows.expire, now):
            self._save("flows", flow.as_row())
        self._guard("reassembly", self.reassembler.expire, now)
        self._guard("detection", self.detection.expire, now)
        if now - self._last_stats >= _STATS_INTERVAL:
            self._last_stats = now
            self._save_stats(now)

    def _save_stats(self, now: float) -> None:
        self._save("stats", {"ts": now, "packets": self.flows.total_packets,
                             "bytes": self.flows.total_bytes, "dropped": self.source.stats.dropped,
                             "active_connections": len(self.tracker.active),
                             "active_flows": len(self.flows.flows),
                             "protocols": str(dict(self.flows.protocols))})

    async def _flush(self, force: bool = False) -> None:
        if not self.db or not self.db.pending or (not force and self.db.pending < self.db.batch_size):
            return
        try:
            await asyncio.to_thread(self.db.write, self.db.take())
        except Exception:
            self.errors["storage"] += 1
            log.exception("database write failed; batch discarded")

    async def _maintain(self) -> None:
        if self.db and time.monotonic() - self._last_cleanup >= _CLEANUP_INTERVAL:
            self._last_cleanup = time.monotonic()
            cfg = self.settings.storage
            try:
                await asyncio.to_thread(self.db.cleanup, cfg.retention_days, cfg.max_packet_rows)
            except Exception:
                self.errors["storage"] += 1
                log.exception("cleanup failed")

    # -- pipeline -----------------------------------------------------------
    async def _batches(self):
        size = self.settings.pipeline.batch_size
        if not self.source.live:
            iterator = iter(self.source)
            try:
                while not self._stop.is_set():
                    if not (batch := await asyncio.to_thread(lambda: list(islice(iterator, size)))):
                        return
                    yield batch
            finally:
                if close := getattr(iterator, "close", None):
                    close()
            return
        idle_since = time.monotonic()
        while True:
            batch = []
            while len(batch) < size:
                try:
                    batch.append(self.source.queue.get_nowait())
                except queue.Empty:
                    break
            if batch:
                yield batch
                idle_since = time.monotonic()
            if self._stop.is_set() or not self.source.alive:
                if self.source.queue.empty() or self._stop.is_set():
                    return
            if not batch:
                if time.monotonic() - idle_since >= self.settings.pipeline.tick_interval:
                    yield []
                    idle_since = time.monotonic()
                await asyncio.sleep(0.02)

    async def _read(self, out: asyncio.Queue, pool) -> None:
        loop = asyncio.get_running_loop()
        try:
            async for frames in self._batches():
                result = None
                if pool and frames:
                    try:
                        result = loop.run_in_executor(pool, decode_batch, frames)
                    except RuntimeError:  # pool already broken
                        self.errors["workers"] += 1
                if result is None:
                    result = decode_batch(frames)
                await out.put((frames, result))
        finally:
            await out.put(None)

    async def _decoded(self, frames: list[RawFrame], result) -> list[Packet]:
        if not isinstance(result, asyncio.Future):
            return result
        try:
            return await result
        except Exception:
            self.errors["workers"] += 1
            log.warning("decoder worker failed; decoding batch inline", exc_info=True)
            return decode_batch(frames)

    async def run(self) -> None:
        cfg = self.settings.pipeline
        out: asyncio.Queue = asyncio.Queue(maxsize=max(1, cfg.queue_size // cfg.batch_size))
        pool = None
        if cfg.workers:
            pool = ProcessPoolExecutor(cfg.workers, mp_context=multiprocessing.get_context("spawn"))
        if self.source.live:
            self.source.start()
        reader = asyncio.create_task(self._read(out, pool))
        try:
            while (item := await out.get()) is not None:
                frames, result = item
                packets = await self._decoded(frames, result)
                for pkt in packets:
                    self.process(pkt)
                    self.tick(pkt.ts)
                if not frames:
                    self.now = max(self.now, time.time())
                    self.tick(self.now)
                elif self.pcap:
                    await asyncio.to_thread(self._write_pcap, frames)
                await self._flush(force=not frames)
                await self._maintain()
                await asyncio.sleep(0)
            await reader  # surface capture errors
        finally:
            reader.cancel()
            if self.source.live:
                self.source.stop()
            if pool:
                pool.shutdown(cancel_futures=True)
            await self._finish()

    def _write_pcap(self, frames: list[RawFrame]) -> None:
        for frame in frames:
            self._guard("pcap", self.pcap.write, frame)

    async def _finish(self) -> None:
        for event in self.tracker.drain(self.now):
            self._handle_event(event)
        if self.processed:
            self._save_stats(self.now)
        for flow in self.flows.flows.values():
            self._save("flows", flow.as_row())
        await self._flush(force=True)
        if self.pcap:
            self.pcap.close()
        log.info("run finished", extra={"ctx": self.status()})

    def status(self) -> dict:
        s = self.source.stats
        return {"captured": s.received, "dropped": s.dropped, "capture_errors": s.errors,
                "processed": self.processed, "malformed": self.malformed,
                "alerts": self.alert_count, "module_errors": dict(self.errors)}
