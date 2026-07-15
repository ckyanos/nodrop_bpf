#!/usr/bin/env python3
"""Verify live showcase safety and progress from state files."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import re
import sys
from typing import Any


ZERO_STATUS_KEYS = (
    "dropped",
    "ebpf_dropped",
    "threadlet_dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "invariant_violation",
    "lua_load_errors",
    "lua_init_errors",
    "lua_runtime_errors",
    "lua_unknown_fields",
    "lua_result_errors",
)

CONSERVATION_PAIRS = (
    ("seen", "emitted"),
    ("ebpf_seen", "ebpf_emitted"),
    ("threadlet_seen", "threadlet_emitted"),
    ("lua_events_seen", "lua_events_processed"),
)

GLOBAL_RECENT_HIGH_RATE_METRIC = "nodrop_analysis_scope_recent_high_rate"
WINDOW_NS = 1_000_000_000


def _integer(mapping: dict[str, Any], key: str) -> int:
    value = mapping.get(key)
    if isinstance(value, bool):
        raise AssertionError(f"{key} is not an integer: {value!r}")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.isdigit():
        parsed = int(value)
    else:
        raise AssertionError(f"{key} is not an integer: {value!r}")
    if parsed < 0:
        raise AssertionError(f"{key} is negative: {parsed}")
    return parsed


def _object(mapping: dict[str, Any], key: str) -> dict[str, Any]:
    value = mapping.get(key)
    if not isinstance(value, dict):
        raise AssertionError(f"{key} is not an object: {value!r}")
    return value


def _positive_number(mapping: dict[str, Any], key: str) -> float:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AssertionError(f"{key} is not a number: {value!r}")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0:
        raise AssertionError(f"{key} is not positive and finite: {value!r}")
    return parsed


def _has_global_recent_high_rate(metrics: str) -> bool:
    pattern = re.compile(
        rf"^{re.escape(GLOBAL_RECENT_HIGH_RATE_METRIC)}\{{([^}}]*)\}}\s+([^\s]+)(?:\s+\d+)?$"
    )
    for line in metrics.splitlines():
        match = pattern.match(line.strip())
        if match is None:
            continue
        labels, raw_value = match.groups()
        if re.search(r'(?:^|,)scope="global"(?:,|$)', labels) is None:
            continue
        try:
            value = float(raw_value)
        except ValueError:
            continue
        if math.isfinite(value) and value == 1.0:
            return True
    return False


def _has_new_global_high_rate(snapshot: dict[str, Any], minimum_window: int) -> bool:
    config = _object(snapshot, "config")
    summary = _object(snapshot, "summary")
    global_view = _object(snapshot, "global")
    windows = global_view.get("windows")
    if not isinstance(windows, list):
        raise AssertionError(f"global.windows is not an array: {windows!r}")
    latest_window = _integer(summary, "window_start_ns")
    high_rate_threshold = _integer(config, "high_rate_threshold")
    active_window_grace_sec = _positive_number(config, "active_window_grace_sec")
    recent_window_count = max(1, math.ceil(active_window_grace_sec))
    recent_cutoff = max(0, latest_window - (recent_window_count - 1) * WINDOW_NS)
    required_start = max(minimum_window, recent_cutoff)
    for window in windows:
        if not isinstance(window, dict):
            raise AssertionError(f"global window is not an object: {window!r}")
        if (
            _integer(window, "window_start_ns") >= required_start
            and window.get("high_rate") is True
            and _positive_number(window, "rate_per_sec") >= high_rate_threshold
        ):
            return True
    return False


def verify_live_state(
    state_dir: Path,
    min_exit_flush: int,
    min_results_emitted: int,
    min_valid_records: int,
    min_window_start_ns: int,
) -> dict[str, int]:
    """Verify a single file-backed live snapshot and its progress thresholds."""

    status = json.loads((state_dir / "status.json").read_text(encoding="utf-8"))
    health = json.loads((state_dir / "health.json").read_text(encoding="utf-8"))
    snapshot = json.loads((state_dir / "snapshot.json").read_text(encoding="utf-8"))
    metrics = (state_dir / "analysis.metrics").read_text(encoding="utf-8")

    if not isinstance(status, dict):
        raise AssertionError("status.json is not an object")
    if not isinstance(health, dict):
        raise AssertionError("health.json is not an object")
    if not isinstance(snapshot, dict):
        raise AssertionError("snapshot.json is not an object")

    for key in ZERO_STATUS_KEYS:
        value = _integer(status, key)
        if value != 0:
            raise AssertionError(f"live safety check failed: {key}={value}")

    for seen_key, emitted_key in CONSERVATION_PAIRS:
        seen = _integer(status, seen_key)
        emitted = _integer(status, emitted_key)
        if seen != emitted:
            raise AssertionError(
                f"live layer conservation failed: {seen_key}={seen} "
                f"{emitted_key}={emitted}"
            )

    health_status = health.get("status")
    snapshot_status = snapshot.get("status")
    if health_status != "healthy" or snapshot_status != "healthy":
        raise AssertionError(
            "live analysis is not healthy: "
            f"health={health_status} snapshot={snapshot_status}"
        )

    source = _object(snapshot, "source")
    summary = _object(snapshot, "summary")
    if summary.get("window_fresh") is not True:
        raise AssertionError("live analysis window is stale")
    progress = {
        "flush_event_exit": _integer(status, "flush_event_exit"),
        "lua_results_emitted": _integer(status, "lua_results_emitted"),
        "valid_records": _integer(source, "valid_records"),
        "window_start_ns": _integer(summary, "window_start_ns"),
    }
    minimums = {
        "flush_event_exit": min_exit_flush,
        "lua_results_emitted": min_results_emitted,
        "valid_records": min_valid_records,
        "window_start_ns": min_window_start_ns,
    }
    for key, minimum in minimums.items():
        if minimum < 0:
            raise AssertionError(f"minimum {key} is negative: {minimum}")
        if progress[key] < minimum:
            raise AssertionError(
                f"live {key} did not reach required minimum {minimum}: {progress[key]}"
            )
    if not _has_global_recent_high_rate(metrics):
        raise AssertionError("live global recent high-rate metric is missing or inactive")
    if not _has_new_global_high_rate(snapshot, min_window_start_ns):
        raise AssertionError(
            "display produced no high-rate global window at or after "
            f"{min_window_start_ns}"
        )
    return progress


def _nonnegative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not an integer: {value}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError(f"must be non-negative: {value}")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--min-exit-flush", type=_nonnegative_int, required=True)
    parser.add_argument("--min-results-emitted", type=_nonnegative_int, required=True)
    parser.add_argument("--min-valid-records", type=_nonnegative_int, required=True)
    parser.add_argument("--min-window-start-ns", type=_nonnegative_int, required=True)
    args = parser.parse_args()

    try:
        progress = verify_live_state(
            args.state_dir,
            args.min_exit_flush,
            args.min_results_emitted,
            args.min_valid_records,
            args.min_window_start_ns,
        )
    except (AssertionError, OSError, UnicodeError, json.JSONDecodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1

    print(
        "OK: live showcase advanced "
        f"flush={progress['flush_event_exit']} "
        f"results={progress['lua_results_emitted']} "
        f"records={progress['valid_records']} "
        f"window={progress['window_start_ns']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
