import random

import builders as b
from nexus.core.models import SYN, RawFrame
from nexus.protocols.decoder import decode
from nexus.protocols.dns import parse_dns


def test_tcp_ipv4():
    p = decode(b.tcp(flags=SYN, seq=5))
    assert (p.src_ip, p.dst_port, p.proto, p.flags, p.seq) == ("10.0.0.1", 80, "TCP", SYN, 5)
    assert not p.errors


def test_ipv6_udp_dns():
    p = decode(b.udp("2001:db8::1", "2001:db8::2", payload=b.dns_message("Example.test")))
    assert p.ip_version == 6 and p.app_proto == "DNS"
    assert p.app["questions"][0] == {"name": "example.test", "type": "A"}


def test_http_strips_query():
    p = decode(b.tcp(payload=b"GET /a?token=x HTTP/1.1\r\nHost: h.test\r\n\r\n"))
    assert p.app == {"kind": "request", "method": "GET", "path": "/a", "host": "h.test"}


def test_tls_sni():
    p = decode(b.tcp(dport=443, payload=b.client_hello("secure.test")))
    assert p.app["sni"] == "secure.test" and p.app["version"] == "TLS1.2"


def test_truncation_never_raises():
    frame = b.tcp(payload=b.client_hello("x.test"))
    for n in range(len(frame.data)):
        p = decode(RawFrame(1.0, frame.data[:n]))
        assert not any(e.startswith("decoder error") for e in p.errors)


def test_fuzz_never_raises():
    rng = random.Random(7)
    base = b.udp(payload=b.dns_message("a.b.test")).data
    for _ in range(3000):
        data = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        p = decode(RawFrame(1.0, bytes(data)))
        assert not any(e.startswith("decoder error") for e in p.errors), p.errors


def test_dns_pointer_loop_rejected():
    msg = bytes([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]) + b"\xc0\x0c\0\1\0\1"
    try:
        parse_dns(msg)
    except ValueError:
        return
    raise AssertionError("loop accepted")
