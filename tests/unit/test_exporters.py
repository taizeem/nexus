import csv
import json

import builders as b
from nexus.capture.sources import PcapSource
from nexus.core.models import Alert
from nexus.exporters.pcap import PcapWriter
from nexus.exporters.reports import alert_report, export_csv, export_json
from nexus.storage.database import Database


def test_pcap_roundtrip(tmp_path):
    frame = b.tcp(ts=1700000000.25, payload=b"abc")
    writer = PcapWriter(str(tmp_path / "a.pcap"))
    writer.write(frame)
    writer.close()
    (read,) = list(PcapSource(str(tmp_path / "a.pcap")))
    assert read.data == frame.data and read.ts == frame.ts and read.linktype == 1


def test_json_csv_report(tmp_path):
    db = Database(":memory:")
    db.add_alert(Alert(1.0, "r", "low", "low", "=cmd", "t", "d"))
    db.flush()
    export_json(db, str(tmp_path / "a.json"), ["alerts"])
    export_csv(db, str(tmp_path / "a.csv"), "alerts")
    assert json.loads((tmp_path / "a.json").read_text())["alerts"][0]["source"] == "=cmd"
    with open(tmp_path / "a.csv") as fh:
        assert next(csv.DictReader(fh))["source"] == "'=cmd"
    assert "Total: 1" in alert_report(db)
