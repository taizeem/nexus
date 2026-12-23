"""Runs rules with error isolation and alert de-duplication."""
from __future__ import annotations

import logging

from nexus.config.settings import DetectionConfig
from nexus.core.models import Alert

from .base import Rule
from .rules import RULES

log = logging.getLogger("nexus.detection")


class DetectionEngine:
    def __init__(self, config: DetectionConfig, extra_rules: list[Rule] | None = None):
        if unknown := set(config.rules) - set(RULES):
            raise ValueError(f"unknown detection rule(s): {sorted(unknown)}")
        self.rules: list[Rule] = []
        if config.enabled:
            for name, cls in RULES.items():
                options = config.rules.get(name) or {}
                if options.get("enabled", True):
                    self.rules.append(cls(options))
            self.rules.extend(extra_rules or [])
        self.errors = 0

    def _run(self, method: str, arg) -> list[Alert]:
        out = []
        for rule in self.rules:
            try:
                for alert in getattr(rule, method)(arg):
                    if rule.cooling(alert.ts, alert.source, alert.target):
                        continue
                    rule.mark(alert)
                    out.append(alert)
            except Exception:
                self.errors += 1
                log.exception("rule %s failed", rule.name)
        return out

    def on_packet(self, pkt):
        return self._run("on_packet", pkt)

    def on_event(self, event):
        return self._run("on_event", event)

    def expire(self, now: float) -> None:
        for rule in self.rules:
            rule.expire(now)
