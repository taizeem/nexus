"""Live and offline packet sources."""
from __future__ import annotations

import logging
import queue
import select
import socket
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass

from scapy.all import conf
from scapy.utils import RawPcapReader, tcpdump

from nexus.core.models import RawFrame

log = logging.getLogger("nexus.capture")


class CaptureError(RuntimeError):
    pass


@dataclass
class CaptureStats:
    received: int = 0
    dropped: int = 0
    bytes: int = 0
    errors: int = 0


def list_interfaces() -> list[str]:
    return [name for _, name in socket.if_nameindex()]


class PcapSource:
    """Iterate a pcap/pcapng file, optionally filtered with a BPF expression."""

    live = False

    def __init__(self, path: str, bpf_filter: str | None = None):
        self.path, self.bpf_filter = path, bpf_filter
        self.stats = CaptureStats()

    def __iter__(self) -> Iterator[RawFrame]:
        proc = None
        try:
            if self.bpf_filter:  # requires the tcpdump binary
                proc = tcpdump(self.path, args=["-w", "-", self.bpf_filter], getproc=True, quiet=True)
                reader = RawPcapReader(proc.stdout)
            else:
                reader = RawPcapReader(self.path)
        except Exception as exc:
            raise CaptureError(f"cannot read {self.path}: {exc}") from exc
        try:
            for data, meta in reader:
                if hasattr(meta, "sec"):
                    ts = meta.sec + meta.usec / (1e9 if getattr(reader, "nano", False) else 1e6)
                    linktype = reader.linktype
                else:  # pcapng
                    ts = ((meta.tshigh << 32) | meta.tslow) / meta.tsresol
                    linktype = meta.linktype
                self.stats.received += 1
                self.stats.bytes += meta.wirelen
                yield RawFrame(ts, data, linktype, meta.wirelen)
        finally:
            reader.close()
            if proc:
                proc.wait()


class LiveSource:
    """Capture on a thread into a bounded queue; drop (and count) when full."""

    live = True

    def __init__(self, interface: str | None, bpf_filter: str | None = None,
                 queue_size: int = 10000, promiscuous: bool = True):
        self.interface = interface or str(conf.iface)
        self.bpf_filter, self.promiscuous = bpf_filter, promiscuous
        self.queue: queue.Queue[RawFrame] = queue.Queue(maxsize=queue_size)
        self.stats = CaptureStats()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._sock = None
        self.error: str | None = None

    def start(self) -> None:
        if self.interface not in list_interfaces():
            raise CaptureError(f"unknown interface: {self.interface}")
        try:
            self._sock = conf.L2listen(iface=self.interface, filter=self.bpf_filter,
                                       promisc=self.promiscuous)
        except PermissionError as exc:
            raise CaptureError("permission denied: run as root or grant CAP_NET_RAW") from exc
        except Exception as exc:
            raise CaptureError(f"cannot open {self.interface}: {exc}") from exc
        self._thread = threading.Thread(target=self._run, name="nexus-capture", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        failures = 0
        while not self._stop.is_set():
            try:
                if not select.select([self._sock], [], [], 0.2)[0]:
                    continue
                cls, data, ts = self._sock.recv_raw(65535)
                if not data:
                    continue
                self.stats.received += 1
                self.stats.bytes += len(data)
                frame = RawFrame(float(ts or time.time()), data,
                                 conf.l2types.layer2num.get(cls, 1), len(data))
                try:
                    self.queue.put_nowait(frame)
                except queue.Full:
                    self.stats.dropped += 1
                failures = 0
            except Exception as exc:
                self.stats.errors += 1
                failures += 1
                log.warning("capture read failed: %s", exc)
                if failures >= 20:
                    self.error = f"capture aborted: {exc}"
                    break

    @property
    def alive(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            self._sock.close()
