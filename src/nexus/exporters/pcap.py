"""Minimal classic pcap writer (microsecond timestamps)."""
import os
import struct
from pathlib import Path

from nexus.core.models import RawFrame


class PcapWriter:
    """The link type is taken from the first frame; other link types are skipped."""

    def __init__(self, path: str):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        self.file = os.fdopen(fd, "wb")
        self.linktype: int | None = None
        self.written = self.skipped = 0

    def _header(self, linktype: int) -> None:
        self.linktype = linktype
        self.file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, linktype))

    def write(self, frame: RawFrame) -> None:
        if self.linktype is None:
            self._header(frame.linktype)
        if frame.linktype != self.linktype:
            self.skipped += 1
            return
        sec, usec = divmod(round(frame.ts * 1_000_000), 1_000_000)
        length = len(frame.data)
        self.file.write(struct.pack("<IIII", sec, usec, length, frame.wire_len or length))
        self.file.write(frame.data)
        self.written += 1

    def close(self) -> None:
        if self.linktype is None:
            self._header(1)
        self.file.close()
