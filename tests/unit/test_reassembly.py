import builders as b
from nexus.config.settings import ReassemblyConfig
from nexus.core.models import SYN
from nexus.protocols.decoder import decode
from nexus.reassembly.stream import Reassembler, Stream


def test_out_of_order_duplicate_overlap():
    s = Stream(100, 1000, 1000)
    s.add(105, b"world")
    assert s.has_missing_data and not s.buffer
    s.add(100, b"hello")
    s.add(100, b"hello")
    s.add(108, b"ld!")
    assert bytes(s.buffer) == b"helloworld!" and s.duplicates == 1


def test_wraparound():
    s = Stream(0xFFFFFFFE, 100, 100)
    s.add(2, b"cd")
    s.add(0xFFFFFFFE, b"abXY")
    assert bytes(s.buffer) == b"abXYcd"


def test_gap_is_skipped_under_pressure():
    s = Stream(0, 100, 4)
    s.add(10, b"abcdef")
    assert s.gaps == 1 and s.missing_bytes == 10 and bytes(s.buffer) == b"abcdef"


def test_global_limit_and_expiry():
    r = Reassembler(ReassemblyConfig(max_total_bytes=15, idle_timeout=5))
    for port in (1, 2):
        r.feed(decode(b.tcp(sport=port, flags=SYN, seq=0, ts=0)))
        r.feed(decode(b.tcp(sport=port, seq=1, payload=b"x" * 10, ts=0)))
    assert r.evicted == 1 and r.total_bytes == 10
    assert r.expire(10) == 1 and r.total_bytes == 0
