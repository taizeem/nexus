"""Command line interface."""
from __future__ import annotations

import argparse
import asyncio
import cProfile
import signal
import sys
from pathlib import Path

from rich.console import Console

from nexus.capture.sources import CaptureError, LiveSource, PcapSource, list_interfaces
from nexus.config.settings import load_settings
from nexus.core.engine import Engine
from nexus.dashboard.ui import Dashboard, render
from nexus.exporters import reports
from nexus.exporters.pcap import PcapWriter
from nexus.protocols.decoder import decode
from nexus.storage.database import TABLES, Database
from nexus.utils.logging import setup_logging


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config", help="YAML configuration file")
    common.add_argument("--db", help="SQLite path (overrides config)")
    parser = argparse.ArgumentParser(prog="nexus", description="Network analysis and IDS")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("interfaces", help="list network interfaces")
    for name, text in (("capture", "live capture"), ("analyze", "analyze a pcap file")):
        p = sub.add_parser(name, help=text, parents=[common])
        if name == "capture":
            p.add_argument("-i", "--interface")
            p.add_argument("--duration", type=float, help="stop after N seconds")
            p.add_argument("--no-dashboard", action="store_true")
        else:
            p.add_argument("file")
            p.add_argument("--dashboard", action="store_true")
        p.add_argument("-f", "--filter", help="BPF capture filter")
        p.add_argument("--write-pcap", help="also save processed frames (contains payloads)")
        p.add_argument("--workers", type=int, help="decoder processes")
        p.add_argument("--profile", help="write cProfile data to this file")
    e = sub.add_parser("export", help="export stored data", parents=[common])
    e.add_argument("format", choices=["json", "csv", "summary", "alerts"])
    e.add_argument("-o", "--output", required=True)
    e.add_argument("--table", choices=list(TABLES), help="required for csv")
    x = sub.add_parser("pcap-export", help="filter a capture file into a new pcap")
    x.add_argument("file")
    x.add_argument("-o", "--output", required=True)
    x.add_argument("--host")
    x.add_argument("--port", type=int)
    sub.add_parser("cleanup", help="apply retention policy", parents=[common])
    return parser


async def _run_engine(args, settings, source, db) -> Engine:
    pcap = PcapWriter(args.write_pcap) if args.write_pcap else None
    engine = Engine(settings, source, db, pcap)
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, engine.stop)
        except NotImplementedError:  # pragma: no cover
            pass
    if getattr(args, "duration", None):
        loop.call_later(args.duration, engine.stop)
    work = asyncio.create_task(engine.run())
    live = args.command == "capture"
    if (live and not args.no_dashboard) or (not live and args.dashboard):
        await Dashboard(engine).run(work)
    await work
    return engine


def _monitor(args, settings) -> int:
    if args.workers is not None:
        settings.pipeline.workers = max(0, args.workers)
    if args.command == "capture":
        cfg = settings.capture
        source = LiveSource(args.interface or cfg.interface, args.filter or cfg.bpf_filter,
                            cfg.queue_size, cfg.promiscuous)
    else:
        source = PcapSource(args.file, args.filter)
    db = Database(settings.storage.path, settings.storage.batch_size)
    profiler = cProfile.Profile() if args.profile else None
    if profiler:
        profiler.enable()
    try:
        engine = asyncio.run(_run_engine(args, settings, source, db))
    finally:
        if profiler:
            profiler.disable()
            profiler.dump_stats(args.profile)
        db.close()
    console = Console()
    console.print(render(engine, "overview"))
    console.print(str(engine.status()), markup=False)
    error = getattr(source, "error", None)
    if error:
        console.print(error, markup=False)
    return 1 if error else 0


def _pcap_export(args) -> int:
    writer = PcapWriter(args.output)
    try:
        for frame in PcapSource(args.file):
            p = decode(frame)
            if args.host and args.host not in (p.src_ip, p.dst_ip):
                continue
            if args.port is not None and args.port not in (p.src_port, p.dst_port):
                continue
            writer.write(frame)
    finally:
        writer.close()
    print(f"{writer.written} packets written")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "interfaces":
            print("\n".join(list_interfaces()))
            return 0
        if args.command == "pcap-export":
            return _pcap_export(args)
        settings = load_settings(args.config)
        if args.db:
            settings.storage.path = args.db
        setup_logging(settings.logging.level, settings.logging.file)
        if args.command in ("capture", "analyze"):
            return _monitor(args, settings)
        if args.command == "export" and args.format == "csv" and not args.table:
            raise ValueError("csv export requires --table")
        db = Database(settings.storage.path)
        try:
            if args.command == "cleanup":
                cfg = settings.storage
                print(f"removed {db.cleanup(cfg.retention_days, cfg.max_packet_rows)} rows")
            elif args.format == "json":
                reports.export_json(db, args.output, [args.table] if args.table else list(TABLES))
            elif args.format == "csv":
                reports.export_csv(db, args.output, args.table)
            else:
                fn = reports.alert_report if args.format == "alerts" else reports.traffic_summary
                Path(args.output).parent.mkdir(parents=True, exist_ok=True)
                Path(args.output).write_text(fn(db))
        finally:
            db.close()
        return 0
    except (CaptureError, ValueError, OSError) as exc:
        print(f"nexus: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
