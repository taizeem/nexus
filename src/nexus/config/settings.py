"""Typed configuration loaded from YAML. Unknown keys are rejected."""
from __future__ import annotations

from dataclasses import dataclass, field, fields, is_dataclass
from pathlib import Path

import yaml


@dataclass
class CaptureConfig:
    interface: str | None = None
    bpf_filter: str | None = None
    queue_size: int = 10000
    promiscuous: bool = True


@dataclass
class PipelineConfig:
    workers: int = 0  # decoder processes; 0 decodes inline
    batch_size: int = 200
    queue_size: int = 2000
    tick_interval: float = 1.0


@dataclass
class TrackingConfig:
    max_connections: int = 50000
    syn_timeout: float = 30
    idle_timeout: float = 300
    closed_timeout: float = 10
    udp_flow_timeout: float = 60
    max_flows: int = 100000


@dataclass
class ReassemblyConfig:
    enabled: bool = True
    max_stream_bytes: int = 262144
    max_pending_bytes: int = 131072
    max_total_bytes: int = 67108864
    idle_timeout: float = 120


@dataclass
class StorageConfig:
    path: str = "data/nexus.db"
    batch_size: int = 500
    store_packets: bool = True
    retention_days: float = 7
    max_packet_rows: int = 1_000_000


@dataclass
class DetectionConfig:
    enabled: bool = True
    rules: dict = field(default_factory=dict)


@dataclass
class LoggingConfig:
    level: str = "INFO"
    file: str | None = None


@dataclass
class Settings:
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    pipeline: PipelineConfig = field(default_factory=PipelineConfig)
    tracking: TrackingConfig = field(default_factory=TrackingConfig)
    reassembly: ReassemblyConfig = field(default_factory=ReassemblyConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)


def _merge(obj, data: dict, path: str) -> None:
    if not isinstance(data, dict):
        raise ValueError(f"config section '{path}' must be a mapping")
    known = {f.name for f in fields(obj)}
    for key, value in data.items():
        if key not in known:
            raise ValueError(f"unknown config key: {path}{key}")
        current = getattr(obj, key)
        if is_dataclass(current):
            _merge(current, value or {}, f"{path}{key}.")
        else:
            setattr(obj, key, value)


def load_settings(path: str | Path | None = None) -> Settings:
    settings = Settings()
    if path:
        _merge(settings, yaml.safe_load(Path(path).read_text()) or {}, "")
    if settings.pipeline.workers < 0 or min(settings.pipeline.queue_size, settings.pipeline.batch_size) < 1:
        raise ValueError("pipeline.workers must be >= 0; queue_size and batch_size >= 1")
    return settings
