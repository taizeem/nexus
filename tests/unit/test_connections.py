import builders as b
from nexus.config.settings import TrackingConfig
from nexus.connections.tracker import ConnectionTracker, State, seq_diff
from nexus.core.models import ACK, FIN, RST, SYN
from nexus.protocols.decoder import decode

C = dict(src="10.0.0.1", dst="10.0.0.2", sport=40000, dport=80)
S = dict(src="10.0.0.2", dst="10.0.0.1", sport=80, dport=40000)


def feed(t, *frames):
    return [e for f in frames for e in t.update(decode(f))]


def handshake():
    return (b.tcp(**C, flags=SYN, seq=100), b.tcp(**S, flags=SYN | ACK, seq=500, ack=101),
            b.tcp(**C, flags=ACK, seq=101, ack=501))


def test_lifecycle_and_retransmission():
    t = ConnectionTracker(TrackingConfig())
    data = b.tcp(**C, seq=101, payload=b"hello", ts=1001)
    events = feed(t, *handshake(), data, data)
    conn = next(iter(t.active.values()))
    assert conn.state == State.ESTABLISHED and events[0].kind == "established"
    assert conn.up.retransmissions == 1 and conn.up.next_seq == 106
    feed(t, b.tcp(**C, flags=FIN | ACK, seq=106), b.tcp(**S, flags=FIN | ACK, seq=501, ts=1002))
    assert conn.state == State.CLOSED and conn.duration == 2


def test_refused_and_timeout():
    t = ConnectionTracker(TrackingConfig())
    events = feed(t, b.tcp(**C, flags=SYN), b.tcp(**S, flags=RST | ACK))
    assert events[0].kind == "failed" and events[0].conn.reason == "refused"
    t = ConnectionTracker(TrackingConfig(syn_timeout=5))
    feed(t, b.tcp(**C, flags=SYN, ts=0))
    assert [e.kind for e in t.expire(10)] == ["failed", "ended"] and not t.active


def test_synack_first_and_eviction():
    t = ConnectionTracker(TrackingConfig(max_connections=1))
    feed(t, b.tcp(**S, flags=SYN | ACK))
    assert next(iter(t.active.values())).client == ("10.0.0.1", 40000)
    feed(t, b.tcp(sport=1, flags=SYN))
    assert len(t.active) == 1 and t.evicted == 1


def test_serial_wraparound():
    assert seq_diff(5, 0xFFFFFFFF) == 6 and seq_diff(0xFFFFFFFF, 5) == -6
