"""Throughput benchmarks on synthetic traffic: python benchmarks/bench.py [packets]."""
import asyncio
import logging
import sys
import tempfile
import time
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parents[1] / d) for d in ("src", "tests")]

import builders as b  # noqa: E402
from nexus.capture.sources import PcapSource  # noqa: E402
from nexus.config.settings import Settings  # noqa: E402
from nexus.core.engine import Engine  # noqa: E402
from nexus.core.models import SYN  # noqa: E402
from nexus.exporters.pcap import PcapWriter  # noqa: E402
from nexus.protocols.decoder import decode  # noqa: E402
from nexus.storage.database import Database  # noqa: E402


def report(name, count, seconds):
    print(f"{name:<28}{count / seconds:>10,.0f} pkt/s")


def main(n=20000):
    logging.getLogger("nexus").setLevel(logging.ERROR)
    mixed = [b.tcp(sport=1024 + i % 500, seq=i * 100, payload=b"x" * 100, ts=1000 + i / 5000)
             for i in range(n)]
    flood = [b.tcp(sport=1024 + i % 60000, flags=SYN, ts=1000 + i / 5000) for i in range(n)]
    start = time.perf_counter()
    for frame in mixed:
        decode(frame)
    report("decode", n, time.perf_counter() - start)
    with tempfile.TemporaryDirectory() as tmp:
        for label, frames in (("mixed", mixed), ("syn flood", flood)):
            path = f"{tmp}/{label[:3]}.pcap"
            writer = PcapWriter(path)
            for frame in frames:
                writer.write(frame)
            writer.close()
            for workers in (0, 2):
                settings = Settings()
                settings.pipeline.workers = workers
                db = Database(f"{tmp}/{label[:3]}{workers}.db")
                start = time.perf_counter()
                asyncio.run(Engine(settings, PcapSource(path), db).run())
                report(f"{label}, workers={workers}", n, time.perf_counter() - start)
                db.close()


if __name__ == "__main__":
    main(*(int(a) for a in sys.argv[1:2]))
