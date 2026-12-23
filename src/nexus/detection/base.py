"""Rule interface and bounded sliding-window state."""
from __future__ import annotations

from collections import OrderedDict, deque

from nexus.connections.tracker import ConnEvent
from nexus.core.models import Alert, Packet


class SlidingWindow:
    """Per-key (timestamp, value) events with bounded keys and entries."""

    def __init__(self, seconds: float, max_keys: int = 10000, max_events: int = 4096):
        self.seconds, self.max_keys, self.max_events = seconds, max_keys, max_events
        self.data: OrderedDict = OrderedDict()

    def add(self, key, ts: float, value=None) -> deque:
        events = self.data.get(key)
        if events is None:
            if len(self.data) >= self.max_keys:
                self.data.popitem(last=False)
            events = self.data[key] = deque(maxlen=self.max_events)
        else:
            self.data.move_to_end(key)
        events.append((ts, value))
        while events and events[0][0] < ts - self.seconds:
            events.popleft()
        return events

    def expire(self, now: float) -> None:
        for key in [k for k, v in self.data.items() if not v or v[-1][0] < now - self.seconds]:
            del self.data[key]


class DistinctWindow(SlidingWindow):
    """Per-key distinct values seen within the window, updated in O(1) amortised."""

    def add(self, key, ts: float, value=None) -> OrderedDict:
        seen = self.data.get(key)
        if seen is None:
            if len(self.data) >= self.max_keys:
                self.data.popitem(last=False)
            seen = self.data[key] = OrderedDict()
        else:
            self.data.move_to_end(key)
        seen[value] = ts
        seen.move_to_end(value)
        while seen and (next(iter(seen.values())) < ts - self.seconds or len(seen) > self.max_events):
            seen.popitem(last=False)
        return seen

    def expire(self, now: float) -> None:
        for key in [k for k, v in self.data.items()
                    if not v or v[next(reversed(v))] < now - self.seconds]:
            del self.data[key]


class Rule:
    name = "rule"
    defaults: dict = {}

    def __init__(self, options: dict | None = None):
        options = dict(options or {})
        options.pop("enabled", None)
        base = {"window": 60, "cooldown": 60, **self.defaults}
        if unknown := set(options) - set(base):
            raise ValueError(f"unknown option(s) for rule {self.name}: {sorted(unknown)}")
        self.opt = {**base, **options}
        self.windows: list[SlidingWindow] = []
        self.fired: OrderedDict[tuple, float] = OrderedDict()

    def cooling(self, ts: float, source: str, target: str) -> bool:
        """True while an identical alert is suppressed; check before costly work."""
        return ts - self.fired.get((source, target), float("-inf")) < self.opt["cooldown"]

    def mark(self, alert: Alert) -> None:
        self.fired[(alert.source, alert.target)] = alert.ts
        self.fired.move_to_end((alert.source, alert.target))
        if len(self.fired) > 10000:
            self.fired.popitem(last=False)

    def window(self) -> SlidingWindow:
        w = SlidingWindow(self.opt["window"])
        self.windows.append(w)
        return w

    def distinct(self) -> DistinctWindow:
        w = DistinctWindow(self.opt["window"])
        self.windows.append(w)
        return w

    def on_packet(self, pkt: Packet) -> list[Alert]:
        return []

    def on_event(self, event: ConnEvent) -> list[Alert]:
        return []

    def expire(self, now: float) -> None:
        for w in self.windows:
            w.expire(now)

    def alert(self, ts, source, target, description, severity="medium",
              confidence="medium", **evidence) -> Alert:
        return Alert(ts, self.name, severity, confidence, source, target, description, evidence)
