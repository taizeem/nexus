"""Generate a synthetic capture: normal HTTP/DNS/TLS traffic plus a port scan."""
import sys
from pathlib import Path

sys.path[:0] = [str(Path(__file__).parents[1] / d) for d in ("src", "tests")]

import builders as b  # noqa: E402
from nexus.core.models import ACK, FIN, PSH, RST, SYN  # noqa: E402
from nexus.exporters.pcap import PcapWriter  # noqa: E402


def frames():
    c = dict(src="10.0.0.5", dst="10.0.0.80", sport=51000, dport=80)
    s = dict(src="10.0.0.80", dst="10.0.0.5", sport=80, dport=51000)
    request = b"GET /index HTTP/1.1\r\nHost: demo.test\r\n\r\n"
    yield b.udp("10.0.0.5", "10.0.0.53", payload=b.dns_message("demo.test"), ts=1000.0)
    yield b.tcp(**c, flags=SYN, seq=100, ts=1000.1)
    yield b.tcp(**s, flags=SYN | ACK, seq=900, ack=101, ts=1000.2)
    yield b.tcp(**c, flags=ACK, seq=101, ack=901, ts=1000.3)
    yield b.tcp(**c, flags=PSH | ACK, seq=111, ack=901, payload=request[10:], ts=1000.4)
    yield b.tcp(**c, flags=PSH | ACK, seq=101, ack=901, payload=request[:10], ts=1000.5)
    yield b.tcp(**c, flags=FIN | ACK, seq=101 + len(request), ack=901, ts=1000.6)
    yield b.tcp(**s, flags=FIN | ACK, seq=901, ack=102 + len(request), ts=1000.7)
    yield b.tcp("2001:db8::5", "2001:db8::80", 52000, 443, payload=b.client_hello("v6.demo.test"), ts=1001)
    for port in range(1, 41):
        t = 1002 + port / 100
        yield b.tcp("10.0.0.66", "10.0.0.80", 45000, port, SYN, seq=1, ts=t)
        yield b.tcp("10.0.0.80", "10.0.0.66", port, 45000, RST | ACK, ack=2, ts=t + 0.001)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "demo.pcap"
    writer = PcapWriter(out)
    for frame in frames():
        writer.write(frame)
    writer.close()
    print(f"wrote {writer.written} packets to {out}")
