from pathlib import Path

import pytest

from nexus.config.settings import load_settings
from nexus.detection.engine import DetectionEngine


def test_shipped_config_is_valid():
    settings = load_settings(Path(__file__).parents[2] / "configs/default.yaml")
    assert len(DetectionEngine(settings.detection).rules) == 7


def test_unknown_key_rejected(tmp_path):
    (tmp_path / "c.yaml").write_text("capture:\n  interfce: eth0\n")
    with pytest.raises(ValueError):
        load_settings(tmp_path / "c.yaml")
