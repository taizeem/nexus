# NEXUS

**Network Exploration, eXamination & Understanding System**

NEXUS is a lightweight network traffic analyzer and rule-based intrusion detection tool written in Python. It captures live traffic or reads capture files, decodes protocols, tracks TCP connections, reassembles streams, aggregates flows, raises heuristic security alerts, stores results in SQLite and exports them.

> Use NEXUS only on networks you own or are authorised to monitor. Captures can contain sensitive data.

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Command reference](#command-reference)
- [Dashboard](#dashboard)
- [Configuration](#configuration)
- [Detection rules](#detection-rules)
- [Stored data and privacy](#stored-data-and-privacy)
- [Exports](#exports)
- [How it works](#how-it-works)
- [Project layout](#project-layout)
- [Testing and benchmarks](#testing-and-benchmarks)
- [Docker](#docker)
- [Extending NEXUS](#extending-nexus)
- [Limitations](#limitations)
- [Troubleshooting](#troubleshooting)

## Features

| Area | What it does |
|---|---|
| Capture | Live capture with interface selection, BPF filters, drop and error counters; offline pcap and pcapng reading |
| Protocols | Ethernet II (with VLAN tags), Linux cooked captures, raw IP, IPv4, IPv6 (extension headers), TCP, UDP, ICMP, ICMPv6, DNS, HTTP metadata, TLS handshake metadata |
| TCP tracking | Five-tuple connections, flags, states, durations, sequence and acknowledgment numbers, retransmission indicators, handshake timeouts, expiry |
| Reassembly | Out-of-order and duplicate segments, overlap handling, gap detection, per-stream and global memory limits, idle expiry |
| Flows | Per-conversation packet and byte counts, direction, first and last seen, top talkers, protocol distribution, bandwidth |
| Detection | Seven configurable heuristic rules (port scans, SYN floods, connection failures and more) |
| Storage | SQLite with indexes, batched writes, retention by age and row count |
| Dashboard | Interactive Rich terminal interface with four views |
| Exports | JSON, CSV, PCAP, traffic summary and alert report |
| Engineering | Asyncio pipeline, bounded queues, backpressure, graceful shutdown, structured JSON logging, YAML configuration, error isolation between modules, profiling and benchmarks |

## Requirements

- Python 3.12 or newer
- [uv](https://docs.astral.sh/uv/) for dependency management
- Linux for live capture (this is the tested platform). Offline analysis works wherever Python and Scapy do.
- libpcap and tcpdump if you use BPF filters (`-f`)
- Root, or the `CAP_NET_RAW` capability, for live capture
- Docker (optional)

Runtime dependencies: `scapy`, `rich`, `pyyaml`. Everything else is the standard library. Development dependency: `pytest`.

## Installation

```bash
git clone https://github.com/taizeem/nexus
cd nexus
uv sync
uv run nexus --help
```

If the `nexus` command is not found, use `uv run python -m nexus` instead.

## Quick start

Generate a synthetic capture (DNS, HTTP with out-of-order segments, TLS over IPv6, and a port scan), analyze it and read the alerts:

```bash
uv run python scripts/make_demo_pcap.py demo.pcap
uv run nexus analyze demo.pcap --db data/demo.db
uv run nexus export alerts --db data/demo.db -o exports/alerts.txt
cat exports/alerts.txt
```

Expected: 89 packets processed and 2 alerts, `connection_failures` and `port_scan`, both for `10.0.0.66`. The timestamps show 1970 because the synthetic packets use small timestamp values.

Live capture (Linux, needs privileges):

```bash
uv run nexus interfaces
sudo "$(pwd)/.venv/bin/nexus" capture -i eth0 -c configs/default.yaml
```

Press `q` in the dashboard or `Ctrl+C` to stop. NEXUS finishes writing before it exits.

## Command reference

```text
nexus interfaces
nexus capture [options]
nexus analyze FILE [options]
nexus export {json,csv,summary,alerts} -o OUTPUT [--table TABLE] [-c CONFIG] [--db DB]
nexus pcap-export FILE -o OUTPUT [--host HOST] [--port PORT]
nexus cleanup [-c CONFIG] [--db DB]
```

### `capture` and `analyze`

| Option | Applies to | Meaning |
|---|---|---|
| `-c`, `--config FILE` | both | YAML configuration file |
| `--db PATH` | both | SQLite path, overrides `storage.path` |
| `-f`, `--filter EXPR` | both | BPF filter, for example `"tcp port 443"` |
| `--write-pcap PATH` | both | Also save the processed frames. The file **contains payloads**. |
| `--workers N` | both | Decoder processes, overrides `pipeline.workers` |
| `--profile PATH` | both | Write cProfile data to PATH |
| `-i`, `--interface NAME` | capture | Interface to capture on |
| `--duration SECONDS` | capture | Stop automatically after this time |
| `--no-dashboard` | capture | Run without the terminal dashboard |
| `--dashboard` | analyze | Show the dashboard while analyzing |

Read profile data with:

```bash
uv run python -c "import pstats; pstats.Stats('data/nexus.prof').sort_stats('tottime').print_stats(10)"
```

### `export`

| Format | Output | Notes |
|---|---|---|
| `json` | All tables, or one with `--table` | Pretty-printed |
| `csv` | One table | `--table` is required |
| `summary` | Text traffic summary built from stored flows | |
| `alerts` | Text alert report | Alerts are labelled as indicators needing review |

Tables: `packets`, `flows`, `connections`, `alerts`, `stats`. Output folders are created if missing.

### `pcap-export`

Filters an existing capture file into a new one by host and/or port, without needing a database:

```bash
uv run nexus pcap-export demo.pcap --host 10.0.0.66 -o exports/scanner.pcap
```

### `cleanup`

Applies the retention policy from the configuration to the database.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Live capture aborted with an error |
| 2 | Invalid usage, configuration or file |

## Dashboard

Shown by `capture` (unless `--no-dashboard`) and by `analyze --dashboard`.

| Key | Action |
|---|---|
| `1` | Overview: protocol distribution, top sources, top destinations, latest alerts |
| `2` | Active TCP connections with state, packets, bytes, retransmissions and age |
| `3` | Top flows by bytes |
| `4` | Security alert and detection history |
| `p` | Pause or resume updates |
| `q` | Quit gracefully |

The header always shows captured, processed, dropped and malformed packet counts, module errors, bandwidth, packet rate and active connections and flows. Text that comes from the network is sanitised before display.

## Configuration

Settings come from YAML (`-c configs/default.yaml`). Missing keys use the defaults below, and **unknown keys are rejected** with an error naming them.

| Key | Default | Meaning |
|---|---|---|
| `capture.interface` | system default | Interface for live capture |
| `capture.bpf_filter` | none | BPF filter |
| `capture.queue_size` | 10000 | Packets buffered between the capture thread and the pipeline. Overflow is dropped and counted. |
| `capture.promiscuous` | true | Promiscuous mode |
| `pipeline.workers` | 0 | Decoder processes. 0 decodes inline. |
| `pipeline.batch_size` | 200 | Packets per batch |
| `pipeline.queue_size` | 2000 | Packets in flight between decoding and analysis |
| `pipeline.tick_interval` | 1.0 | Seconds between expiry sweeps |
| `tracking.max_connections` | 50000 | Oldest connection is evicted beyond this |
| `tracking.max_flows` | 100000 | Oldest flow is evicted beyond this |
| `tracking.syn_timeout` | 30 | Seconds before an unanswered handshake times out |
| `tracking.idle_timeout` | 300 | Idle seconds before an established connection expires |
| `tracking.closed_timeout` | 10 | Seconds a closed or reset connection is kept |
| `tracking.udp_flow_timeout` | 60 | Idle seconds before a non-TCP flow expires |
| `reassembly.enabled` | true | Turn stream reassembly on or off |
| `reassembly.max_stream_bytes` | 262144 | Bytes kept per stream direction |
| `reassembly.max_pending_bytes` | 131072 | Out-of-order bytes held before a gap is skipped |
| `reassembly.max_total_bytes` | 67108864 | Memory limit across all streams |
| `reassembly.idle_timeout` | 120 | Idle seconds before a stream is dropped |
| `storage.path` | `data/nexus.db` | SQLite file |
| `storage.batch_size` | 500 | Rows buffered before a write |
| `storage.store_packets` | true | Store per-packet metadata |
| `storage.retention_days` | 7 | Age limit, measured from when a row was stored |
| `storage.max_packet_rows` | 1000000 | Cap on stored packet rows |
| `detection.enabled` | true | Turn detection on or off |
| `detection.rules` | see below | Per-rule options |
| `logging.level` | INFO | Log level |
| `logging.file` | none | Log file. Without one, logs go to stderr as JSON lines. |

## Detection rules

All rules are heuristics. A single weak indicator is never reported as proof of malicious activity, and each alert carries a severity, a confidence level and its evidence. Alert wording uses terms such as "possible" and "indicator".

| Rule | Looks for | Defaults | Severity / confidence |
|---|---|---|---|
| `port_scan` | One source sending SYN-only packets to many ports of a host, or to one port on many hosts | `ports: 20`, `hosts: 20`, `window: 60` | medium / medium |
| `syn_flood` | Many SYNs to one destination with few completed handshakes | `syns: 100`, `max_completion_ratio: 0.2`, `window: 10` | high / medium |
| `connection_failures` | One source with many refused, reset or timed-out handshakes | `failures: 15`, `window: 60` | low / medium |
| `connection_rate` | One source opening an unusually high number of connections | `connections: 300`, `window: 60` | low / low |
| `abnormal_flags` | Repeated NULL, XMAS, SYN+FIN or SYN+RST packets | `count: 5`, `window: 60` | medium / medium |
| `traffic_spike` | Bytes per second far above a moving baseline | `factor: 5.0`, `warmup: 30`, `min_bytes_per_second: 1000000`, `alpha: 0.1` | low / low |
| `dns_anomaly` | Many long or random-looking query names under one domain, or many NXDOMAIN responses | `label_length: 40`, `entropy: 3.8`, `unique_names: 10`, `nxdomain: 30` | medium / medium (NXDOMAIN: low / low) |

Every rule also accepts:

- `enabled` (default true)
- `window`: seconds of history
- `cooldown` (default 60): seconds during which an identical alert is suppressed

Tuning example:

```yaml
detection:
  rules:
    port_scan: {ports: 50, cooldown: 300}
    traffic_spike: {enabled: false}
```

Unknown rule names and unknown options are rejected at startup. A rule that raises an error is logged and counted, and the other rules keep running.

## Stored data and privacy

SQLite tables (each also has `id` and `stored_at`):

| Table | Main columns |
|---|---|
| `packets` | ts, src/dst ip and port, protocol, app_protocol, length, flags, info (JSON metadata) |
| `flows` | endpoints, protocol, first/last seen, packets and bytes in each direction, totals, duration, direction |
| `connections` | endpoints, final state, established, timings, packets, bytes, flags, retransmissions, sequence and ack numbers, end reason |
| `alerts` | ts, rule, severity, confidence, source, target, description, evidence (JSON) |
| `stats` | periodic packet, byte, drop, connection and flow counts |

Connections and flows are written when they end, expire or the run stops, not while they are still active.

What is and is not kept:

- Packet payloads are **never** stored in the database.
- HTTP: method, path without the query string, status, and the `Host`, `User-Agent`, `Content-Type`, `Content-Length` and `Server` headers. No bodies, cookies or credentials.
- TLS: version, cipher information, SNI and ALPN. Nothing is decrypted.
- DNS: query names and types.
- Hostnames, DNS names and SNI can still be sensitive. Protect the database accordingly.
- `--write-pcap` files contain full frames. Treat them as sensitive. They are created readable by the owner only.

Retention is applied hourly during a run and by `nexus cleanup`. It is based on when a row was stored, so analyzing an old capture file does not delete its own results.

You can query the database directly:

```bash
sqlite3 data/demo.db "SELECT rule, source, target, description FROM alerts"
```

CSV exports prefix values that start with `=`, `+`, `-` or `@` with an apostrophe, so network-controlled text cannot become a spreadsheet formula.

## Exports

| Export | Command |
|---|---|
| JSON | `nexus export json --db data/demo.db -o exports/all.json` |
| CSV | `nexus export csv --db data/demo.db --table flows -o exports/flows.csv` |
| Traffic summary | `nexus export summary --db data/demo.db -o exports/summary.txt` |
| Alert report | `nexus export alerts --db data/demo.db -o exports/alerts.txt` |
| PCAP | `nexus analyze FILE --write-pcap out.pcap` or `nexus pcap-export FILE -o out.pcap --host H` |

## How it works

```text
capture thread -> bounded queue -> reader -> decode (inline or worker processes)
    -> bounded ordered queue -> analysis -> SQLite writer thread
                                   |-> dashboard (same event loop)
```

- **Ordering.** One analysis consumer keeps TCP state and detection windows in packet order. Worker processes only decode, and their results are consumed in submission order.
- **Backpressure.** When analysis or storage is slow, offline reading pauses. Live capture drops packets at the capture queue and reports the count.
- **Blocking work.** File reads, database writes and PCAP writes run in threads, so the event loop is not blocked.
- **Time.** Expiry and detection use packet timestamps, so replaying a capture file behaves the same as the original traffic. In live mode an idle wall-clock tick keeps expiry running when no packets arrive.
- **Error isolation.** Each analysis module and each detection rule is guarded. A failure is logged and counted, and processing continues. A failed decoder process makes the engine decode that batch inline.
- **Memory bounds.** Connections, flows, streams, per-stream bytes, rule state, talker counters and alert history all have limits.
- **Shutdown.** `Ctrl+C`, `SIGTERM` or `q` stop reading, drain the queues, close open connections, flush the database, close the PCAP file and restore the terminal.
- **Parsing.** Ethernet, IP, TCP, UDP, ICMP, DNS, HTTP and TLS are parsed with `struct`. Scapy is used for capture and for reading capture files. Parsers never raise on bad input and instead record problems on the packet.

## Project layout

```text
src/nexus/
  capture/      live and offline packet sources
  protocols/    link, network, transport, DNS, HTTP and TLS decoders
  connections/  TCP connection tracking
  reassembly/   TCP stream reassembly
  flows/        flow aggregation and statistics
  detection/    rule base classes, built-in rules, engine
  storage/      SQLite storage
  exporters/    PCAP writer, JSON and CSV, reports
  dashboard/    Rich terminal interface
  core/         data models and the async pipeline
  config/       typed YAML settings
  utils/        structured logging
  cli/          command line interface
tests/          unit/ and integration/ tests plus synthetic packet builders
configs/        default.yaml
scripts/        synthetic capture generator
benchmarks/     throughput benchmarks
```

## Testing and benchmarks

```bash
uv run pytest
```

The suite covers protocol parsing, malformed and truncated packets (including randomised corruption), connection tracking, reassembly, flows, detection, storage, exports, configuration, the full pipeline with and without worker processes, and the CLI. All traffic is synthetic and no network access is needed.

```bash
uv run python benchmarks/bench.py          # 20,000 packets per scenario
uv run python benchmarks/bench.py 5000     # a smaller run
```

Typical results on a single CPU core (your hardware will differ, and full-pipeline numbers vary by roughly 30%):

| Scenario | Packets per second |
|---|---|
| Decoding only | about 300,000 |
| Full pipeline, mixed TCP traffic | about 30,000 to 50,000 |
| Full pipeline, SYN flood | about 14,000 to 19,000 |
| Full pipeline, `workers=2` | slower on one core |

Worker processes help only when spare CPU cores are available, because moving packets between processes has a cost. Measure on your hardware before changing `pipeline.workers`. NEXUS is not designed to keep up with a saturated high-speed link.

## Docker

```bash
docker build -t nexus .
docker run --rm -v "$PWD":/work -w /work nexus analyze demo.pcap --db /work/data/demo.db
docker compose up --build
```

- The image installs libpcap and tcpdump, so BPF filters work.
- The compose service uses host networking and only the `NET_RAW` and `NET_ADMIN` capabilities. It runs a live capture with `configs/default.yaml` and stores data in `./data`.
- Host networking sees real interfaces on Linux only. On Docker Desktop for macOS or Windows, use `analyze` on capture files.
- If Docker reports "permission denied" on `docker.sock`, run it with `sudo` or add your user to the `docker` group.

## Extending NEXUS

**Add a detection rule.** Subclass `Rule`, then add the class to the tuple that builds `RULES` in `src/nexus/detection/rules.py`:

```python
from nexus.detection.base import Rule


class LargeUdp(Rule):
    name = "large_udp"
    defaults = {"bytes": 1400, "count": 50}

    def __init__(self, options=None):
        super().__init__(options)
        self.seen = self.window()

    def on_packet(self, pkt):
        if pkt.proto != "UDP" or pkt.length < self.opt["bytes"]:
            return []
        events = self.seen.add(pkt.src_ip, pkt.ts)
        if len(events) < self.opt["count"]:
            return []
        return [self.alert(pkt.ts, pkt.src_ip, pkt.dst_ip,
                           "Many large UDP packets", count=len(events))]
```

It then accepts `window`, `cooldown`, `enabled` and its own options in the YAML file. Use `self.cooling(...)` before expensive work, and keep state in bounded windows.

**Add a protocol.** Write a parser in `protocols/` that returns a metadata dict, and call it from `_decode_app` in `protocols/decoder.py`.

**Add a capture source.** Offline sources provide `live = False`, `stats` and iteration over `RawFrame` objects. Live sources provide `live = True`, `stats`, `start()`, `stop()`, `alive` and a bounded `queue`.

**Add an export.** Add a function in `exporters/` and a choice in the `export` command in `cli/main.py`.

## Limitations

- Live capture has only been tested on Linux.
- IP fragments are not reassembled, and TCP and UDP checksums are not verified.
- HTTP and TLS metadata is read from the start of each stream direction. Later requests on the same connection are not parsed.
- HTTP/2, QUIC and encrypted application data are not inspected.
- Retransmission counts are indicators. Heavy packet reordering can also trigger them.
- Detection is heuristic and threshold-based. Expect false positives on scanners, load balancers and busy DNS resolvers, and tune the thresholds.
- On Linux loopback, each packet can be seen twice, which inflates counters and retransmission indicators.
- Domain grouping in the DNS rule uses the last two labels and no public suffix list.

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| `permission denied: run as root or grant CAP_NET_RAW` | Live capture needs privileges. Use `sudo "$(pwd)/.venv/bin/nexus" capture ...` |
| `unknown interface` | Run `nexus interfaces` and use one of those names |
| BPF filter errors | Install libpcap (live) or tcpdump (offline), or use the Docker image |
| `nexus: command not found` | Run `uv sync` first, or use `uv run python -m nexus` |
| Dashboard shows 0 connections after `analyze` | The run has finished and open connections were closed and saved |
| Alert times show 1970 | The demo capture uses synthetic timestamps |
| Counters look doubled on `lo` | Loopback shows each packet twice, see Limitations |
| `permission denied` on `docker.sock` | Use `sudo docker ...` or join the `docker` group |
| Files created by Docker are owned by root | `sudo chown -R "$USER": data` |

## Responsible use

NEXUS inspects network traffic. Run it only where you have permission, keep databases and capture files private, and follow the privacy and monitoring laws that apply to you.
