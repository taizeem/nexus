import builders as b
from nexus.config.settings import TrackingConfig
from nexus.flows.analyzer import FlowAnalyzer
from nexus.protocols.decoder import decode


def test_bidirectional_aggregation_and_expiry():
    a = FlowAnalyzer(TrackingConfig(udp_flow_timeout=5))
    a.update(decode(b.udp(ts=10)))
    a.update(decode(b.udp("10.0.0.2", "10.0.0.1", 53, 40000, ts=12)))
    (flow,) = a.flows.values()
    row = flow.as_row()
    assert (row["packets"], row["duration"], row["direction"]) == (2, 2, "bidirectional")
    assert a.summary()["top_sources"][0][0] in ("10.0.0.1", "10.0.0.2")
    assert len(a.expire(20)) == 1 and not a.flows
