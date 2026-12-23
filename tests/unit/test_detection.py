import builders as b
from nexus.config.settings import DetectionConfig, TrackingConfig
from nexus.connections.tracker import ConnectionTracker
from nexus.core.models import ACK, RST, SYN
from nexus.detection.engine import DetectionEngine
from nexus.protocols.decoder import decode


def run(frames, **rules):
    engine = DetectionEngine(DetectionConfig(rules=rules))
    tracker, alerts = ConnectionTracker(TrackingConfig()), []
    for frame in frames:
        pkt = decode(frame)
        for event in tracker.update(pkt):
            alerts += engine.on_event(event)
        alerts += engine.on_packet(pkt)
    return [a.rule for a in alerts]


def test_port_scan_alerts_once_and_below_threshold_is_quiet():
    scan = [b.tcp(dport=p, flags=SYN, ts=1000 + p / 100) for p in range(1, 60)]
    assert run(scan).count("port_scan") == 1
    assert run(scan[:5]) == []


def test_syn_flood():
    frames = [b.tcp(sport=2000 + i, flags=SYN) for i in range(30)]
    assert "syn_flood" in run(frames, syn_flood={"syns": 20})


def test_completed_handshakes_are_not_a_flood():
    frames = []
    for i in range(30):
        port = 2000 + i
        frames += [b.tcp(sport=port, flags=SYN, seq=1),
                   b.tcp("10.0.0.2", "10.0.0.1", 80, port, SYN | ACK, seq=9, ack=2),
                   b.tcp(sport=port, flags=ACK, seq=2, ack=10)]
    assert "syn_flood" not in run(frames, syn_flood={"syns": 20})


def test_connection_failures_and_flags():
    frames = []
    for i in range(16):
        frames += [b.tcp(sport=3000 + i, flags=SYN),
                   b.tcp("10.0.0.2", "10.0.0.1", 80, 3000 + i, RST | ACK)]
    assert "connection_failures" in run(frames)
    assert "abnormal_flags" in run([b.tcp(flags=0, seq=i) for i in range(6)])


def test_dns_and_spike():
    names = [b.udp(payload=b.dns_message(f"{i:02d}{'abcdefghij' * 4}.tunnel.test")) for i in range(12)]
    assert "dns_anomaly" in run(names)
    frames = [b.udp(dport=9, payload=b"x" * 10, ts=t) for t in range(10)]
    frames += [b.udp(dport=9, payload=b"x" * 1400, ts=10) for _ in range(10)]
    frames += [b.udp(dport=9, ts=11)]
    assert "traffic_spike" in run(frames, traffic_spike={"warmup": 5, "min_bytes_per_second": 1000})


def test_unknown_option_rejected_and_failing_rule_isolated():
    import pytest
    with pytest.raises(ValueError):
        DetectionEngine(DetectionConfig(rules={"port_scan": {"prots": 1}}))
    engine = DetectionEngine(DetectionConfig())
    engine.rules[0].on_packet = lambda pkt: 1 / 0
    engine.on_packet(decode(b.tcp()))
    assert engine.errors == 1
