"""Interactive Rich terminal dashboard."""
from __future__ import annotations

import asyncio
import sys
from datetime import datetime

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

try:
    import termios
    import tty
except ImportError:  # pragma: no cover - non-POSIX
    termios = tty = None

VIEWS = {"1": "overview", "2": "connections", "3": "flows", "4": "alerts"}


def clean(value) -> Text:
    """Network-controlled text: no markup, no terminal control sequences."""
    return Text("".join(c if c.isprintable() else "?" for c in str(value))[:120])


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def table(title: str, columns: tuple, rows) -> Table:
    t = Table(title=title, expand=True)
    for column in columns:
        t.add_column(column, overflow="fold")
    for row in rows:
        t.add_row(*(clean(v) for v in row))
    return t


def render(engine, view: str, paused: bool = False, limit: int = 15) -> Group:
    status = engine.status()
    bps, pps = engine.flows.bandwidth()
    head = Panel(Text(
        f"captured {status['captured']}  processed {status['processed']}  "
        f"dropped {status['dropped']}  malformed {status['malformed']}  "
        f"errors {sum(status['module_errors'].values())}\n"
        f"{human(bps)}/s  {pps:.0f} pkt/s  connections {len(engine.tracker.active)}  "
        f"flows {len(engine.flows.flows)}  alerts {status['alerts']}"),
        title=f"NEXUS - {view}{' (paused)' if paused else ''}",
        subtitle="1 overview  2 connections  3 flows  4 alerts  p pause  q quit")

    def alerts(n):
        return table("Security alerts / detection history",
                     ("Time", "Severity", "Confidence", "Rule", "Source", "Target", "Description"),
                     [(datetime.fromtimestamp(a.ts).strftime("%H:%M:%S"), a.severity, a.confidence,
                       a.rule, a.source, a.target, a.description)
                      for a in list(engine.alerts)[::-1][:n]])

    if view == "connections":
        conns = list(engine.tracker.active.values())[::-1][:limit * 2]
        body = [table("Active TCP connections",
                      ("Client", "Server", "State", "Packets", "Bytes", "Retrans", "Seconds"),
                      [(f"{c.client[0]}:{c.client[1]}", f"{c.server[0]}:{c.server[1]}", c.state,
                        c.up.packets + c.down.packets, human(c.up.bytes + c.down.bytes),
                        c.up.retransmissions + c.down.retransmissions, f"{c.duration:.1f}")
                       for c in conns])]
    elif view == "flows":
        body = [table("Top flows", ("Source", "Destination", "Proto", "Packets", "Bytes", "Seconds"),
                      [(f"{f.src_ip}:{f.src_port}", f"{f.dst_ip}:{f.dst_port}", f.protocol,
                        f.packets, human(f.bytes), f"{f.last_seen - f.first_seen:.1f}")
                       for f in engine.flows.top_flows(limit * 2)])]
    elif view == "alerts":
        body = [alerts(limit * 2)]
    else:
        total = max(1, engine.flows.total_packets)
        body = [
            table("Protocols", ("Protocol", "Packets", "Share", "Bytes"),
                  [(k, v, f"{v / total:.1%}", human(engine.flows.protocol_bytes[k]))
                   for k, v in engine.flows.protocols.most_common(8)]),
            table("Top sources", ("Address", "Bytes"),
                  [(k, human(v)) for k, v in engine.flows.sources.most_common(5)]),
            table("Top destinations", ("Address", "Bytes"),
                  [(k, human(v)) for k, v in engine.flows.destinations.most_common(5)]),
            alerts(5),
        ]
    return Group(head, *body)


class Dashboard:
    def __init__(self, engine, console: Console | None = None):
        self.engine, self.console = engine, console or Console()
        self.view, self.paused = "overview", False

    def _key(self) -> None:
        key = sys.stdin.read(1)
        if key == "q":
            self.engine.stop()
        elif key == "p":
            self.paused = not self.paused
        else:
            self.view = VIEWS.get(key, self.view)

    async def run(self, work: asyncio.Task, refresh: float = 0.5) -> None:
        loop, saved = asyncio.get_running_loop(), None
        if termios and sys.stdin.isatty():
            saved = termios.tcgetattr(sys.stdin)
            tty.setcbreak(sys.stdin.fileno())
            loop.add_reader(sys.stdin.fileno(), self._key)
        try:
            with Live(console=self.console, auto_refresh=False, screen=self.console.is_terminal) as live:
                while not work.done():
                    live.update(render(self.engine, self.view, self.paused), refresh=not self.paused)
                    await asyncio.wait({work}, timeout=refresh)
        finally:
            if saved:
                loop.remove_reader(sys.stdin.fileno())
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, saved)
