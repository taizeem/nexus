import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "scripts"))

from make_demo_pcap import frames  # noqa: E402
from nexus.capture.sources import CaptureError, PcapSource  # noqa: E402
from nexus.cli.main import main  # noqa: E402
from nexus.config.settings import Settings  # noqa: E402
from nexus.core.engine import Engine  # noqa: E402
from nexus.dashboard.ui import VIEWS, render  # noqa: E402
from nexus.exporters.pcap import PcapWriter  # noqa: E402
from nexus.storage.database import Database  # noqa: E402


@pytest.fixture
def capture(tmp_path):
    writer = PcapWriter(str(tmp_path / "demo.pcap"))
    for frame in frames():
        writer.write(frame)
    writer.close()
    return str(tmp_path / "demo.pcap")


@pytest.mark.parametrize("workers", [0, 2])
def test_end_to_end(capture, workers):
    settings = Settings()
    settings.pipeline.workers, settings.pipeline.batch_size = workers, 7
    db = Database(":memory:", batch_size=10)
    engine = Engine(settings, PcapSource(capture), db)
    asyncio.run(engine.run())
    assert engine.processed == 89 and not engine.errors
    assert {a.rule for a in engine.alerts} >= {"port_scan", "connection_failures"}
    rows = db.rows("packets")
    assert any("demo.test" in (r["info"] or "") and r["app_protocol"] == "HTTP" for r in rows)
    assert any("v6.demo.test" in (r["info"] or "") for r in rows)
    assert len(db.rows("connections")) == 42 and len(db.rows("flows")) == 43
    for view in VIEWS.values():
        render(engine, view)


def test_cli(capture, tmp_path, capsys):
    db, out = str(tmp_path / "n.db"), tmp_path / "alerts.txt"
    assert main(["analyze", capture, "--db", db, "--write-pcap", str(tmp_path / "copy.pcap")]) == 0
    assert main(["export", "alerts", "--db", db, "-o", str(out)]) == 0
    assert "port_scan" in out.read_text()
    assert main(["pcap-export", capture, "-o", str(tmp_path / "f.pcap"), "--port", "53"]) == 0
    assert "1 packets written" in capsys.readouterr().out
    assert main(["export", "csv", "--db", db, "-o", str(out)]) == 2


def test_missing_file_is_a_capture_error():
    with pytest.raises(CaptureError):
        list(PcapSource("/nonexistent.pcap"))


def test_broken_worker_falls_back_to_inline_decoding(capture):
    async def scenario():
        engine = Engine(Settings(), PcapSource(capture))
        failed = asyncio.get_running_loop().create_future()
        failed.set_exception(RuntimeError("worker died"))
        packets = await engine._decoded(list(PcapSource(capture))[:3], failed)
        return packets, engine.errors["workers"]

    packets, errors = asyncio.run(scenario())
    assert len(packets) == 3 and errors == 1


def test_report_exports_create_missing_directories(capture, tmp_path):
    db = str(tmp_path / "n.db")
    assert main(["analyze", capture, "--db", db]) == 0
    for kind in ("alerts", "summary"):
        out = tmp_path / "new" / "dir" / f"{kind}.txt"
        assert main(["export", kind, "--db", db, "-o", str(out)]) == 0 and out.read_text()
