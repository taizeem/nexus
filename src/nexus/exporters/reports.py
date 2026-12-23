"""JSON/CSV export, traffic summaries and alert reports."""
from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from nexus.storage.database import TABLES, Database


def _safe(value):
    """Neutralise spreadsheet formula injection from network-controlled strings."""
    if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + value
    return value


def export_json(db: Database, path: str, tables: list[str]) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps({t: db.rows(t) for t in tables}, indent=2))


def export_csv(db: Database, path: str, table: str) -> None:
    rows = db.rows(table)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=TABLES[table])
        writer.writeheader()
        writer.writerows({k: _safe(v) for k, v in row.items()} for row in rows)


def _time(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def alert_report(db: Database) -> str:
    alerts = db.rows("alerts")
    lines = ["NEXUS security alert report", "",
             "Alerts are heuristic indicators and require analyst review.", "",
             f"Total: {len(alerts)}"]
    lines += [f"  {sev}: {n}" for sev, n in Counter(a["severity"] for a in alerts).most_common()]
    lines.append("")
    for a in alerts:
        lines.append(f"{_time(a['ts'])} [{a['severity']}/{a['confidence']} confidence] {a['rule']}: "
                     f"{a['source']} -> {a['target']}: {a['description']} {a['evidence']}")
    return "\n".join(lines) + "\n"


def traffic_summary(db: Database) -> str:
    flows = db.rows("flows")
    protocols: Counter = Counter()
    sources: Counter = Counter()
    for f in flows:
        protocols[f["protocol"]] += f["bytes"]
        sources[f["src_ip"]] += f["bytes"]
    lines = ["NEXUS traffic summary (from stored flows)", "",
             f"Flows: {len(flows)}", f"Packets: {sum(f['packets'] for f in flows)}",
             f"Bytes: {sum(f['bytes'] for f in flows)}", "", "Bytes by protocol:"]
    lines += [f"  {k}: {v}" for k, v in protocols.most_common()]
    lines += ["", "Top flow initiators by bytes:"]
    lines += [f"  {k}: {v}" for k, v in sources.most_common(10)]
    return "\n".join(lines) + "\n"
