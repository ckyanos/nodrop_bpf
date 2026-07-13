#!/usr/bin/env python3
"""Prometheus exporter for NoDrop BPF status.

This exporter intentionally uses only Python stdlib and reads the existing
userspace control surface. It does not modify the NoDrop BPF active path.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable


DEFAULT_ADDR = "0.0.0.0"
DEFAULT_PORT = 9108
DEFAULT_STATUS_CMD = "nodrop_bpf status --json"
DEFAULT_STATS_FILE = "/tmp/nodrop_bpf/nodrop_bpf_stats.env"

GAUGES = {
    "enabled": "nodrop_bpf_enabled",
    "nodrop_bpf_gate": "nodrop_bpf_gate",
    "collector_alive": "nodrop_bpf_collector_alive",
    "invariant_violation": "nodrop_bpf_invariant_violation",
    "active_threads": "nodrop_bpf_active_threads",
    "threadlet_active_threads": "nodrop_bpf_threadlet_active_threads",
    "kfunc_ready": "nodrop_bpf_kfunc_ready",
    "threadlet_ready": "nodrop_bpf_threadlet_ready",
    "runtime_state": "nodrop_bpf_runtime_state",
    "last_error_code": "nodrop_bpf_last_error_code",
    "lua_status_available": "nodrop_bpf_lua_status_available",
    "lua_ready": "nodrop_bpf_lua_ready",
}

COUNTERS = {
    "seen": "nodrop_bpf_seen_total",
    "emitted": "nodrop_bpf_emitted_total",
    "dropped": "nodrop_bpf_dropped_total",
    "dropped_ring_full": "nodrop_bpf_dropped_ring_full_total",
    "dropped_not_ready": "nodrop_bpf_dropped_not_ready_total",
    "skipped": "nodrop_bpf_skipped_total",
    "filtered": "nodrop_bpf_filtered_total",
    "attach_ok": "nodrop_bpf_attach_ok_total",
    "attach_fail": "nodrop_bpf_attach_fail_total",
    "flush_event_exit": "nodrop_bpf_flush_event_exit_total",
    "flush_process_exit": "nodrop_bpf_flush_process_exit_total",
    "flush_stop": "nodrop_bpf_flush_stop_total",
    "flush_watermark": "nodrop_bpf_flush_watermark_total",
    "ebpf_seen": "nodrop_bpf_ebpf_seen_total",
    "ebpf_emitted": "nodrop_bpf_ebpf_emitted_total",
    "ebpf_dropped": "nodrop_bpf_ebpf_dropped_total",
    "threadlet_seen": "nodrop_bpf_threadlet_seen_total",
    "threadlet_emitted": "nodrop_bpf_threadlet_emitted_total",
    "threadlet_dropped": "nodrop_bpf_threadlet_dropped_total",
    "lua_loads_ok": "nodrop_bpf_lua_loads_ok_total",
    "lua_load_errors": "nodrop_bpf_lua_load_errors_total",
    "lua_init_errors": "nodrop_bpf_lua_init_errors_total",
    "lua_events_seen": "nodrop_bpf_lua_events_seen_total",
    "lua_events_processed": "nodrop_bpf_lua_events_processed_total",
    "lua_runtime_errors": "nodrop_bpf_lua_runtime_errors_total",
    "lua_unknown_fields": "nodrop_bpf_lua_unknown_fields_total",
    "lua_results_emitted": "nodrop_bpf_lua_results_emitted_total",
    "lua_result_errors": "nodrop_bpf_lua_result_errors_total",
}

STATS_COUNTERS = {
    "skip_tail_call_miss": "nodrop_bpf_skip_tail_call_miss_total",
    "skip_filler_internal": "nodrop_bpf_skip_filler_internal_total",
    "drop_build_fail": "nodrop_bpf_drop_build_fail_total",
    "drop_submit_enospc": "nodrop_bpf_drop_submit_enospc_total",
    "drop_submit_not_ready": "nodrop_bpf_drop_submit_not_ready_total",
    "drop_output_full": "nodrop_bpf_drop_output_full_total",
}


def _float_value(value: object) -> float:
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return 0.0
    return 0.0


def read_stats_env(path: str) -> dict[str, str]:
    stats_path = Path(path)
    if not stats_path.exists():
        return {}
    out: dict[str, str] = {}
    for line in stats_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        out[key.strip()] = value.strip()
    return out


def run_status_command(cmd: str, timeout: float) -> tuple[dict[str, object], str]:
    proc = subprocess.run(
        shlex.split(cmd),
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return json.loads(proc.stdout), ""


class Collector:
    def __init__(
        self,
        status_cmd: str,
        stats_file: str,
        timeout: float,
        status_reader: Callable[[str, float], tuple[dict[str, object], str]] = run_status_command,
    ) -> None:
        self.status_cmd = status_cmd
        self.stats_file = stats_file
        self.timeout = timeout
        self.status_reader = status_reader

    def collect(self) -> str:
        status: dict[str, object] = {}
        error = ""
        up = 1.0
        try:
            status, error = self.status_reader(self.status_cmd, self.timeout)
        except Exception as exc:  # exporter must keep serving even if nodrop_bpf is down
            up = 0.0
            error = type(exc).__name__

        stats = read_stats_env(self.stats_file)
        lines: list[str] = [
            "# HELP nodrop_bpf_up 1 when nodrop_bpf status command succeeds.",
            "# TYPE nodrop_bpf_up gauge",
            f"nodrop_bpf_up {up:g}",
            "# HELP nodrop_bpf_scrape_timestamp_seconds Unix timestamp of this scrape.",
            "# TYPE nodrop_bpf_scrape_timestamp_seconds gauge",
            f"nodrop_bpf_scrape_timestamp_seconds {time.time():.0f}",
            "# HELP nodrop_bpf_status_error Status command error flag.",
            "# TYPE nodrop_bpf_status_error gauge",
            f'nodrop_bpf_status_error{{error="{_escape_label(error)}"}} {0 if up else 1}',
        ]

        for source, metric in GAUGES.items():
            lines.extend(_metric(metric, "gauge", source, _float_value(status.get(source, 0))))
        for source, metric in COUNTERS.items():
            lines.extend(_metric(metric, "counter", source, _float_value(status.get(source, 0))))
        for source, metric in STATS_COUNTERS.items():
            lines.extend(_metric(metric, "counter", source, _float_value(stats.get(source, 0))))
        return "\n".join(lines) + "\n"


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _metric(name: str, metric_type: str, source: str, value: float) -> list[str]:
    return [
        f"# HELP {name} NoDrop BPF {source}.",
        f"# TYPE {name} {metric_type}",
        f"{name} {value:g}",
    ]


class MetricsHandler(BaseHTTPRequestHandler):
    collector: Collector

    def do_GET(self) -> None:  # noqa: N802
        if self.path not in ("/metrics", "/"):
            self.send_error(404)
            return
        body = self.collector.collect().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NoDrop BPF Prometheus exporter")
    parser.add_argument("--addr", default=os.getenv("NODROP_BPF_EXPORTER_ADDR", DEFAULT_ADDR))
    parser.add_argument("--port", type=int, default=int(os.getenv("NODROP_BPF_EXPORTER_PORT", DEFAULT_PORT)))
    parser.add_argument("--status-cmd", default=os.getenv("NODROP_BPF_STATUS_CMD", DEFAULT_STATUS_CMD))
    parser.add_argument("--stats-file", default=os.getenv("NODROP_BPF_STATS_FILE", DEFAULT_STATS_FILE))
    parser.add_argument("--timeout-sec", type=float, default=float(os.getenv("NODROP_BPF_EXPORTER_TIMEOUT_SEC", "2")))
    parser.add_argument("--once", action="store_true", help="print one metrics scrape and exit")
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()
    collector = Collector(args.status_cmd, args.stats_file, args.timeout_sec)
    if args.once:
        print(collector.collect(), end="")
        return 0
    MetricsHandler.collector = collector
    server = ThreadingHTTPServer((args.addr, args.port), MetricsHandler)
    print(f"nodrop_bpf_exporter listening on {args.addr}:{args.port}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
