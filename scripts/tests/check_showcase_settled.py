#!/usr/bin/env python3
"""Verify exact stopped-state conservation for the analysis showcase."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
from typing import Any


WINDOW_NS = 1_000_000_000
RESULT_SCHEMA = "nodrop.lua.result/v2"
RESULT_TYPE = "syscall_window"

CAPTURE_KEYS = (
    "seen",
    "emitted",
    "ebpf_seen",
    "ebpf_emitted",
    "threadlet_seen",
    "threadlet_emitted",
    "lua_events_seen",
    "lua_events_processed",
)
ZERO_STATUS_KEYS = (
    "dropped",
    "ebpf_dropped",
    "threadlet_dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "skipped",
    "filtered",
    "attach_fail",
    "last_error_code",
    "invariant_violation",
    "lua_load_errors",
    "lua_init_errors",
    "lua_runtime_errors",
    "lua_unknown_fields",
    "lua_result_errors",
)
ZERO_SOURCE_KEYS = (
    "ignored_records",
    "invalid_records",
    "duplicate_records",
    "partial_lines",
    "legacy_v1_records",
    "stale_generation_records",
    "thread_limit_records",
    "process_limit_records",
    "syscall_limit_records",
    "fact_limit_records",
)
CAPTURE_STATUS_METRICS = {
    "nodrop_bpf_seen_total": "seen",
    "nodrop_bpf_emitted_total": "emitted",
    "nodrop_bpf_dropped_total": "dropped",
    "nodrop_bpf_skipped_total": "skipped",
    "nodrop_bpf_filtered_total": "filtered",
    "nodrop_bpf_attach_fail_total": "attach_fail",
    "nodrop_bpf_invariant_violation": "invariant_violation",
    "nodrop_bpf_ebpf_seen_total": "ebpf_seen",
    "nodrop_bpf_ebpf_emitted_total": "ebpf_emitted",
    "nodrop_bpf_ebpf_dropped_total": "ebpf_dropped",
    "nodrop_bpf_threadlet_seen_total": "threadlet_seen",
    "nodrop_bpf_threadlet_emitted_total": "threadlet_emitted",
    "nodrop_bpf_threadlet_dropped_total": "threadlet_dropped",
    "nodrop_bpf_lua_events_seen_total": "lua_events_seen",
    "nodrop_bpf_lua_events_processed_total": "lua_events_processed",
    "nodrop_bpf_lua_results_emitted_total": "lua_results_emitted",
}
ZERO_CAPTURE_METRICS = (
    "nodrop_bpf_dropped_total",
    "nodrop_bpf_dropped_ring_full_total",
    "nodrop_bpf_dropped_not_ready_total",
    "nodrop_bpf_skipped_total",
    "nodrop_bpf_filtered_total",
    "nodrop_bpf_attach_fail_total",
    "nodrop_bpf_ebpf_dropped_total",
    "nodrop_bpf_threadlet_dropped_total",
    "nodrop_bpf_invariant_violation",
    "nodrop_bpf_lua_load_errors_total",
    "nodrop_bpf_lua_init_errors_total",
    "nodrop_bpf_lua_runtime_errors_total",
    "nodrop_bpf_lua_unknown_fields_total",
    "nodrop_bpf_lua_result_errors_total",
    "nodrop_bpf_skip_tail_call_miss_total",
    "nodrop_bpf_skip_filler_internal_total",
    "nodrop_bpf_drop_build_fail_total",
    "nodrop_bpf_drop_submit_enospc_total",
    "nodrop_bpf_drop_submit_not_ready_total",
    "nodrop_bpf_drop_output_full_total",
)


def _integer(mapping: dict[str, Any], key: str, *, minimum: int = 0) -> int:
    value = mapping.get(key)
    if isinstance(value, bool):
        raise AssertionError(f"{key} is not an integer: {value!r}")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.isdigit():
        parsed = int(value)
    else:
        raise AssertionError(f"{key} is not an integer: {value!r}")
    if parsed < minimum:
        raise AssertionError(f"{key} is below {minimum}: {parsed}")
    return parsed


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _prometheus_scalars(text: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or "{" in line:
            continue
        parts = line.split()
        if len(parts) != 2 or not parts[0].startswith("nodrop_bpf_"):
            continue
        try:
            number = float(parts[1])
        except ValueError as exc:
            raise AssertionError(f"invalid Prometheus value for {parts[0]}: {parts[1]}") from exc
        if not math.isfinite(number) or not number.is_integer() or number < 0:
            raise AssertionError(f"non-integer Prometheus value for {parts[0]}: {parts[1]}")
        values[parts[0]] = int(number)
    return values


def _write_manifest(path: Path, rows: list[dict[str, Any]]) -> None:
    columns = ("file", "bytes", "lines", "sha256", "events", "result_events", "errors")
    output = ["\t".join(columns)]
    for row in rows:
        output.append("\t".join(str(row.get(column, "")) for column in columns))
    path.write_text("\n".join(output) + "\n", encoding="utf-8")


def _read_raw_files(input_dir: Path, manifest_path: Path) -> tuple[list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    total_lines = 0
    for path in sorted(input_dir.glob("*.buf")):
        data = path.read_bytes()
        lines = data.count(b"\n")
        rows.append(
            {
                "file": path.name,
                "bytes": len(data),
                "lines": lines,
                "sha256": _sha256(data),
            }
        )
        total_lines += lines
    _write_manifest(manifest_path, rows)
    return rows, total_lines


def _read_analysis_files(
    input_dir: Path,
    generation: str,
    oldest_window_ns: int,
    manifest_path: Path,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    rows: list[dict[str, Any]] = []
    totals = {
        "records": 0,
        "events": 0,
        "result_events": 0,
        "errors": 0,
        "retained_records": 0,
        "retained_events": 0,
        "retained_result_events": 0,
        "retained_errors": 0,
        "expired_records": 0,
    }
    for path in sorted(input_dir.glob("*.analysis.jsonl")):
        data = path.read_bytes()
        file_totals = {"events": 0, "result_events": 0, "errors": 0}
        line_count = 0
        for line_number, raw_line in enumerate(data.splitlines(), start=1):
            if not raw_line:
                continue
            line_count += 1
            try:
                record = json.loads(raw_line)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise AssertionError(f"invalid JSONL at {path.name}:{line_number}: {exc}") from exc
            if not isinstance(record, dict):
                raise AssertionError(f"analysis record is not an object at {path.name}:{line_number}")
            if record.get("schema") != RESULT_SCHEMA or record.get("type") != RESULT_TYPE:
                raise AssertionError(
                    f"unexpected analysis contract at {path.name}:{line_number}: "
                    f"schema={record.get('schema')} type={record.get('type')}"
                )
            if str(record.get("capture_generation")) != generation:
                raise AssertionError(
                    f"analysis generation mismatch at {path.name}:{line_number}: "
                    f"expected={generation} got={record.get('capture_generation')}"
                )
            fields = record.get("fields")
            if not isinstance(fields, dict):
                raise AssertionError(f"analysis fields are missing at {path.name}:{line_number}")
            window_start_ns = _integer(fields, "window_start_ns")
            window_end_ns = _integer(fields, "window_end_ns")
            events = _integer(fields, "events", minimum=1)
            result_events = _integer(fields, "result_events")
            errors = _integer(fields, "errors")
            if window_end_ns != window_start_ns + WINDOW_NS:
                raise AssertionError(f"invalid one-second window at {path.name}:{line_number}")
            if errors > result_events or result_events > events:
                raise AssertionError(
                    f"invalid event/result/error counts at {path.name}:{line_number}: "
                    f"events={events} result_events={result_events} errors={errors}"
                )
            totals["records"] += 1
            totals["events"] += events
            totals["result_events"] += result_events
            totals["errors"] += errors
            file_totals["events"] += events
            file_totals["result_events"] += result_events
            file_totals["errors"] += errors
            if window_start_ns < oldest_window_ns:
                totals["expired_records"] += 1
            else:
                totals["retained_records"] += 1
                totals["retained_events"] += events
                totals["retained_result_events"] += result_events
                totals["retained_errors"] += errors
        rows.append(
            {
                "file": path.name,
                "bytes": len(data),
                "lines": line_count,
                "sha256": _sha256(data),
                **file_totals,
            }
        )
    _write_manifest(manifest_path, rows)
    return rows, totals


def verify_settled_state(
    state_dir: Path,
    input_dir: Path,
    min_exit_flush: int,
    fingerprint_path: Path,
    raw_manifest_path: Path,
    analysis_manifest_path: Path,
) -> dict[str, Any]:
    status = json.loads((state_dir / "status.json").read_text(encoding="utf-8"))
    health = json.loads((state_dir / "health.json").read_text(encoding="utf-8"))
    snapshot = json.loads((state_dir / "snapshot.json").read_text(encoding="utf-8"))
    capture_metrics = _prometheus_scalars(
        (state_dir / "capture.metrics").read_text(encoding="utf-8")
    )

    raw_rows, raw_lines = _read_raw_files(input_dir, raw_manifest_path)

    generation = snapshot.get("capture_generation")
    if generation is None:
        raise AssertionError("settled snapshot has no capture generation")
    generation = str(generation)
    if health.get("status") != "healthy" or snapshot.get("status") != "healthy":
        raise AssertionError(
            f"settled analysis is not healthy: health={health.get('status')} "
            f"snapshot={snapshot.get('status')} reasons={snapshot.get('reasons')}"
        )
    if str(health.get("capture_generation")) != generation:
        raise AssertionError(
            f"health/snapshot generation mismatch: "
            f"health={health.get('capture_generation')} snapshot={generation}"
        )
    summary = snapshot.get("summary")
    config = snapshot.get("config")
    source = snapshot.get("source")
    global_view = snapshot.get("global")
    if not all(isinstance(value, dict) for value in (summary, config, source, global_view)):
        raise AssertionError("settled snapshot is missing summary/config/source/global objects")
    assert isinstance(summary, dict)
    assert isinstance(config, dict)
    assert isinstance(source, dict)
    assert isinstance(global_view, dict)
    latest_window_ns = _integer(summary, "window_start_ns")
    retention_windows = _integer(config, "retention_windows", minimum=1)
    oldest_window_ns = latest_window_ns - (retention_windows - 1) * WINDOW_NS
    analysis_rows, analysis = _read_analysis_files(
        input_dir,
        generation,
        oldest_window_ns,
        analysis_manifest_path,
    )

    capture = {key: _integer(status, key) for key in CAPTURE_KEYS}
    if min(capture.values()) <= 0 or len(set(capture.values())) != 1:
        raise AssertionError(f"settled capture layers do not conserve exactly: {capture}")
    captured_events = capture["seen"]
    for key in ZERO_STATUS_KEYS:
        if _integer(status, key) != 0:
            raise AssertionError(f"settled status {key} is not zero: {status.get(key)}")
    for metric in ZERO_CAPTURE_METRICS:
        if capture_metrics.get(metric) != 0:
            raise AssertionError(
                f"settled capture metric {metric} is not zero: {capture_metrics.get(metric)}"
            )
    for metric, status_key in CAPTURE_STATUS_METRICS.items():
        expected = _integer(status, status_key)
        actual = capture_metrics.get(metric)
        if actual != expected:
            raise AssertionError(
                f"status/exporter mismatch for {metric}: status {status_key}={expected} "
                f"metric={actual}"
            )
    if _integer(status, "active_threads") != 0:
        raise AssertionError(f"settled active_threads is not zero: {status.get('active_threads')}")
    if _integer(status, "threadlet_active_threads") != 0:
        raise AssertionError(
            f"settled threadlet_active_threads is not zero: {status.get('threadlet_active_threads')}"
        )
    if _integer(status, "flush_event_exit") < min_exit_flush:
        raise AssertionError(
            f"settled flush_event_exit is below {min_exit_flush}: {status.get('flush_event_exit')}"
        )
    if not raw_rows or raw_lines != captured_events:
        raise AssertionError(
            f"raw .buf -> capture conservation failed: files={len(raw_rows)} "
            f"lines={raw_lines} captured={captured_events}"
        )
    if not analysis_rows or analysis["events"] != captured_events:
        raise AssertionError(
            f"Lua -> JSONL event conservation failed: files={len(analysis_rows)} "
            f"jsonl_events={analysis['events']} lua={capture['lua_events_seen']}"
        )
    results_emitted = _integer(status, "lua_results_emitted", minimum=1)
    if analysis["records"] != results_emitted:
        raise AssertionError(
            f"Lua result -> JSONL line conservation failed: "
            f"results={results_emitted} lines={analysis['records']}"
        )

    for key in ZERO_SOURCE_KEYS:
        if _integer(source, key) != 0:
            raise AssertionError(f"settled analysis source {key} is not zero: {source.get(key)}")
    expected_source = {
        "files": len(analysis_rows),
        "valid_records": analysis["records"],
        "retained_window_records": analysis["retained_records"],
        "retention_expired_records": analysis["expired_records"],
    }
    for key, expected in expected_source.items():
        actual = _integer(source, key)
        if actual != expected:
            raise AssertionError(
                f"JSONL -> analysis source conservation failed for {key}: "
                f"expected={expected} actual={actual}"
            )
    expected_global = {
        "events": analysis["retained_events"],
        "result_events": analysis["retained_result_events"],
        "errors": analysis["retained_errors"],
    }
    for key, expected in expected_global.items():
        actual = _integer(global_view, key)
        if actual != expected:
            raise AssertionError(
                f"retained JSONL -> global aggregation conservation failed for {key}: "
                f"expected={expected} actual={actual}"
            )

    stable_snapshot = json.loads(json.dumps(snapshot))
    stable_snapshot.pop("generated_at_ns", None)
    stable_summary = stable_snapshot.get("summary", {})
    if isinstance(stable_summary, dict):
        stable_summary.pop("window_source_age_seconds", None)
        stable_summary.pop("window_fresh", None)
    fingerprint = {
        "status": status,
        "capture_metrics": {
            key: capture_metrics[key]
            for key in sorted(set(CAPTURE_STATUS_METRICS) | set(ZERO_CAPTURE_METRICS))
        },
        "health": health,
        "snapshot": stable_snapshot,
        "raw": {"files": raw_rows, "lines": raw_lines},
        "analysis": {"files": analysis_rows, "totals": analysis},
    }
    fingerprint_path.write_text(
        json.dumps(fingerprint, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return fingerprint


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--min-exit-flush", type=int, required=True)
    parser.add_argument("--fingerprint", type=Path, required=True)
    parser.add_argument("--raw-manifest", type=Path, required=True)
    parser.add_argument("--analysis-manifest", type=Path, required=True)
    args = parser.parse_args()
    fingerprint = verify_settled_state(
        args.state_dir,
        args.input_dir,
        args.min_exit_flush,
        args.fingerprint,
        args.raw_manifest,
        args.analysis_manifest,
    )
    status = fingerprint["status"]
    analysis = fingerprint["analysis"]["totals"]
    print(
        "OK: settled capture conserved "
        f"events={status['seen']} jsonl_records={analysis['records']} "
        f"flush_event_exit={status['flush_event_exit']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
