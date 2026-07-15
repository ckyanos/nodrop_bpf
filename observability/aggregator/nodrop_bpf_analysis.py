#!/usr/bin/env python3
"""Read-only NoDrop BPF Lua analysis aggregation sidecar.

The sidecar tails bounded per-thread JSONL files and builds thread, process,
and global views without participating in the capture path.  It intentionally
uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import signal
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterable


DEFAULT_ADDR = "0.0.0.0"
DEFAULT_PORT = 9109
DEFAULT_INPUT_DIR = "/tmp/nodrop"
DEFAULT_SNAPSHOT = "/tmp/nodrop_bpf/analysis.snapshot.json"
DEFAULT_POLL_SEC = 1.0
DEFAULT_RETENTION_WINDOWS = 300
DEFAULT_HIGH_RATE_THRESHOLD = 1000
DEFAULT_MAX_THREADS = 1024
DEFAULT_MAX_PROCESSES = 256
DEFAULT_MAX_SYSCALLS = 512
DEFAULT_MAX_FACTS = 50_000
DEFAULT_PROM_PROCESSES = 20
DEFAULT_ACTIVE_WINDOW_GRACE_SEC = 5.0
RESULT_LINE_MAX = 4096
WINDOW_NS = 1_000_000_000
SNAPSHOT_SCHEMA = "nodrop.analysis.snapshot/v1"
RESULT_V1 = "nodrop.lua.result/v1"
RESULT_V2 = "nodrop.lua.result/v2"

_RESULT_FILE_RE = re.compile(r"^(?P<tid>[0-9]+)-(?P<start>[0-9]+)\.analysis\.jsonl$")


@dataclass(frozen=True)
class WindowFact:
    schema: str
    policy: str
    capture_generation: int | None
    tgid: int | None
    process_start_ticks: int | None
    tid: int
    thread_start_us: int | None
    timestamp_ns: int
    window_start_ns: int
    window_end_ns: int
    syscall: str
    events: int
    result_events: int
    errors: int
    source: str


@dataclass
class FileCursor:
    path: Path
    inode: int
    mtime_ns: int
    offset: int = 0
    partial: bytes = b""
    discarding_oversized: bool = False
    facts: list[WindowFact] = field(default_factory=list)
    valid_records: int = 0
    ignored_records: int = 0
    invalid_records: int = 0
    legacy_v1_records: int = 0
    duplicate_records: int = 0
    stale_generation_records: int = 0
    retention_expired_records: int = 0
    thread_limit_records: int = 0
    process_limit_records: int = 0
    syscall_limit_records: int = 0
    fact_limit_records: int = 0

    def reset(self, inode: int, mtime_ns: int) -> None:
        self.inode = inode
        self.mtime_ns = mtime_ns
        self.offset = 0
        self.partial = b""
        self.discarding_oversized = False
        self.facts.clear()
        self.valid_records = 0
        self.ignored_records = 0
        self.invalid_records = 0
        self.legacy_v1_records = 0
        self.duplicate_records = 0
        self.stale_generation_records = 0
        self.retention_expired_records = 0
        self.thread_limit_records = 0
        self.process_limit_records = 0
        self.syscall_limit_records = 0
        self.fact_limit_records = 0


@dataclass
class RuntimeCounters:
    records_seen: int = 0
    records_valid: int = 0
    records_ignored: int = 0
    records_invalid: int = 0
    records_duplicate: int = 0
    records_retention_expired: int = 0
    records_thread_limited: int = 0
    records_process_limited: int = 0
    records_syscall_limited: int = 0
    records_fact_limited: int = 0
    read_errors: int = 0
    truncations: int = 0
    replacements: int = 0
    files_removed: int = 0
    snapshots_written: int = 0
    snapshot_errors: int = 0


def _integer(value: object, name: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.isdigit():
        number = int(value)
    else:
        raise ValueError(f"{name} must be an integer")
    if number < minimum:
        raise ValueError(f"{name} must be >= {minimum}")
    return number


def _string(value: object, name: str, *, max_len: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > max_len:
        raise ValueError(f"{name} must be a non-empty bounded string")
    return value


def _filename_identity(path: Path) -> tuple[int | None, int | None]:
    match = _RESULT_FILE_RE.match(path.name)
    if not match:
        return None, None
    return int(match.group("tid")), int(match.group("start"))


def parse_result_line(raw: bytes, source: Path) -> tuple[str, WindowFact | None]:
    """Return (valid|ignored, fact); raise ValueError for malformed input."""

    if len(raw) + 1 > RESULT_LINE_MAX:
        raise ValueError("result line exceeds 4096-byte contract")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid JSON result line") from exc
    if not isinstance(value, dict):
        raise ValueError("result line must be a JSON object")

    schema = value.get("schema")
    if schema not in (RESULT_V1, RESULT_V2):
        raise ValueError("unsupported result schema")
    policy = _string(value.get("policy"), "policy")
    result_type = _string(value.get("type"), "type", max_len=64)
    timestamp_ns = _integer(value.get("timestamp_ns"), "timestamp_ns")
    tid = _integer(value.get("tid"), "tid", minimum=1)
    fields = value.get("fields")
    if not isinstance(fields, dict) or len(fields) > 32:
        raise ValueError("fields must be an object with at most 32 entries")
    for key, field_value in fields.items():
        if (
            not isinstance(key, str)
            or not key
            or len(key.encode("utf-8")) > 64
        ):
            raise ValueError("field keys must be non-empty strings up to 64 bytes")
        if isinstance(field_value, bool):
            continue
        if isinstance(field_value, (int, str)):
            continue
        if isinstance(field_value, float) and math.isfinite(field_value):
            continue
        raise ValueError("field values must be finite flat scalar values")

    file_tid, file_start_us = _filename_identity(source)
    if file_tid is not None and file_tid != tid:
        raise ValueError("filename TID does not match result TID")

    capture_generation: int | None = None
    tgid: int | None = None
    process_start_ticks: int | None = None
    thread_start_us: int | None = file_start_us
    if schema == RESULT_V2:
        capture_generation = _integer(value.get("capture_generation"), "capture_generation", minimum=1)
        tgid = _integer(value.get("tgid"), "tgid", minimum=1)
        process_start_ticks = _integer(value.get("process_start_ticks"), "process_start_ticks")
        thread_start_us = _integer(
            value.get("thread_start_us"), "thread_start_us", minimum=1
        )
        if file_start_us is not None and file_start_us != thread_start_us:
            raise ValueError("filename thread instance does not match result metadata")

    if result_type != "syscall_window":
        return ("ignored_v1" if schema == RESULT_V1 else "ignored"), None

    syscall = _string(fields.get("syscall"), "fields.syscall", max_len=128)
    window_start_ns = _integer(fields.get("window_start_ns"), "fields.window_start_ns")
    window_end_ns = _integer(fields.get("window_end_ns"), "fields.window_end_ns")
    events = _integer(fields.get("events"), "fields.events", minimum=1)
    result_events = _integer(fields.get("result_events"), "fields.result_events")
    errors = _integer(fields.get("errors"), "fields.errors")
    if window_end_ns - window_start_ns != WINDOW_NS:
        raise ValueError("syscall_window must cover exactly one second")
    if errors > result_events:
        raise ValueError("errors cannot exceed result_events")
    if result_events > events:
        raise ValueError("result_events cannot exceed events")

    return "valid", WindowFact(
        schema=schema,
        policy=policy,
        capture_generation=capture_generation,
        tgid=tgid,
        process_start_ticks=process_start_ticks,
        tid=tid,
        thread_start_us=thread_start_us,
        timestamp_ns=timestamp_ns,
        window_start_ns=window_start_ns,
        window_end_ns=window_end_ns,
        syscall=syscall,
        events=events,
        result_events=result_events,
        errors=errors,
        source=str(source),
    )


class AnalysisAggregator:
    def __init__(
        self,
        input_dir: str,
        snapshot_path: str,
        *,
        retention_windows: int = DEFAULT_RETENTION_WINDOWS,
        high_rate_threshold: int = DEFAULT_HIGH_RATE_THRESHOLD,
        max_threads: int = DEFAULT_MAX_THREADS,
        max_processes: int = DEFAULT_MAX_PROCESSES,
        max_syscalls: int = DEFAULT_MAX_SYSCALLS,
        max_facts: int = DEFAULT_MAX_FACTS,
        prometheus_processes: int = DEFAULT_PROM_PROCESSES,
        active_window_grace_sec: float = DEFAULT_ACTIVE_WINDOW_GRACE_SEC,
    ) -> None:
        self.input_dir = Path(input_dir)
        self.snapshot_path = Path(snapshot_path)
        self.retention_windows = max(1, retention_windows)
        self.high_rate_threshold = max(1, high_rate_threshold)
        self.max_threads = max(1, max_threads)
        self.max_processes = max(1, max_processes)
        self.max_syscalls = max(1, max_syscalls)
        self.max_facts = max(1, max_facts)
        self.prometheus_processes = max(0, prometheus_processes)
        self.active_window_grace_sec = max(0.1, active_window_grace_sec)
        self.cursors: dict[str, FileCursor] = {}
        self.counters = RuntimeCounters()
        self._current_read_errors: dict[str, str] = {}
        self._lock = threading.RLock()
        self._snapshot = self._empty_snapshot()

    def _empty_snapshot(self) -> dict[str, object]:
        return {
            "schema": SNAPSHOT_SCHEMA,
            "generated_at_ns": str(time.time_ns()),
            "status": "healthy",
            "reasons": [],
            "capture_generation": None,
            "generation_available": False,
            "process_aggregation_available": False,
            "config": {
                "retention_windows": self.retention_windows,
                "high_rate_threshold": self.high_rate_threshold,
                "max_threads": self.max_threads,
                "max_processes": self.max_processes,
                "max_syscalls": self.max_syscalls,
                "max_facts": self.max_facts,
                "prometheus_processes": self.prometheus_processes,
                "active_window_grace_sec": self.active_window_grace_sec,
            },
            "source": {
                "input_dir": str(self.input_dir),
                "files": 0,
                "valid_records": 0,
                "retained_window_records": 0,
                "ignored_records": 0,
                "invalid_records": 0,
                "duplicate_records": 0,
                "partial_lines": 0,
                "legacy_v1_records": 0,
                "stale_generation_records": 0,
                "retention_expired_records": 0,
                "thread_limit_records": 0,
                "process_limit_records": 0,
                "syscall_limit_records": 0,
                "fact_limit_records": 0,
            },
            "summary": {
                "threads": 0,
                "processes": 0,
                "syscalls": 0,
                "window_start_ns": None,
                "window_end_ns": None,
                "window_source_age_seconds": None,
                "window_fresh": False,
            },
            "global": _empty_dimension({"scope": "global"}),
            "processes": [],
            "threads": [],
        }

    def poll_once(self, *, write_snapshot: bool = True) -> dict[str, object]:
        with self._lock:
            self._scan_files()
            snapshot = self._build_snapshot()
            self._snapshot = snapshot
            if write_snapshot:
                try:
                    self._write_snapshot(snapshot)
                    self.counters.snapshots_written += 1
                except OSError as exc:
                    self.counters.snapshot_errors += 1
                    snapshot = json.loads(json.dumps(snapshot))
                    reasons = list(snapshot["reasons"])
                    reasons.append(f"snapshot_write_error:{type(exc).__name__}")
                    snapshot["reasons"] = sorted(set(reasons))
                    snapshot["status"] = "degraded"
                    self._snapshot = snapshot
            return json.loads(json.dumps(self._snapshot))

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return json.loads(json.dumps(self._snapshot))

    def metrics(self) -> str:
        with self._lock:
            return render_metrics(self._snapshot, self.counters, self.prometheus_processes)

    def _scan_files(self) -> None:
        try:
            paths = sorted(self.input_dir.glob("*.analysis.jsonl")) if self.input_dir.is_dir() else []
            self._current_read_errors.pop("input_dir", None)
        except OSError as exc:
            paths = []
            self.counters.read_errors += 1
            self._current_read_errors["input_dir"] = type(exc).__name__

        stats: dict[str, tuple[Path, os.stat_result]] = {}
        for path in paths:
            key = str(path)
            try:
                stat = path.stat()
                if path.is_file():
                    stats[key] = (path, stat)
            except OSError as exc:
                self.counters.read_errors += 1
                self._current_read_errors[key] = type(exc).__name__

        removed = sorted(set(self.cursors) - set(stats))
        replaced = [
            key for key, (_path, stat) in stats.items()
            if key in self.cursors and self.cursors[key].inode != stat.st_ino
        ]
        truncated = [
            key for key, (_path, stat) in stats.items()
            if key in self.cursors and self.cursors[key].inode == stat.st_ino and stat.st_size < self.cursors[key].offset
        ]
        rebuild = bool(removed or replaced or truncated)
        self.counters.files_removed += len(removed)
        self.counters.replacements += len(replaced)
        self.counters.truncations += len(truncated)

        if rebuild:
            # Previously rejected facts may become admissible when a file is
            # removed or replaced, so replay every surviving file from zero.
            self.cursors = {
                key: FileCursor(
                    path=path,
                    inode=stat.st_ino,
                    mtime_ns=stat.st_mtime_ns,
                )
                for key, (path, stat) in stats.items()
            }
            self._current_read_errors = {
                key: value for key, value in self._current_read_errors.items()
                if key == "input_dir" or key in stats
            }
        else:
            for key, (path, stat) in stats.items():
                if key not in self.cursors:
                    self.cursors[key] = FileCursor(
                        path=path,
                        inode=stat.st_ino,
                        mtime_ns=stat.st_mtime_ns,
                    )
                else:
                    self.cursors[key].mtime_ns = stat.st_mtime_ns

        for key in sorted(self.cursors):
            cursor = self.cursors[key]
            try:
                self._read_new_bytes(cursor)
                self._current_read_errors.pop(key, None)
            except OSError as exc:
                self.counters.read_errors += 1
                self._current_read_errors[key] = type(exc).__name__
        self._compact_facts()

    def _read_new_bytes(self, cursor: FileCursor) -> None:
        with cursor.path.open("rb") as stream:
            stream.seek(cursor.offset)
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                cursor.offset += len(chunk)
                self._feed(cursor, chunk)

    def _feed(self, cursor: FileCursor, chunk: bytes) -> None:
        data = chunk
        if cursor.discarding_oversized:
            marker = data.find(b"\n")
            if marker < 0:
                return
            cursor.discarding_oversized = False
            data = data[marker + 1 :]
        data = cursor.partial + data
        cursor.partial = b""
        while True:
            marker = data.find(b"\n")
            if marker < 0:
                break
            line = data[:marker]
            data = data[marker + 1 :]
            self._process_line(cursor, line)
        if len(data) > RESULT_LINE_MAX:
            self.counters.records_seen += 1
            self._note_invalid(cursor)
            cursor.discarding_oversized = True
        else:
            cursor.partial = data

    def _process_line(self, cursor: FileCursor, line: bytes) -> None:
        if not line:
            return
        self.counters.records_seen += 1
        try:
            disposition, fact = parse_result_line(line, cursor.path)
        except ValueError:
            self._note_invalid(cursor)
            return
        if disposition.startswith("ignored"):
            cursor.ignored_records += 1
            if disposition == "ignored_v1":
                cursor.legacy_v1_records += 1
            self.counters.records_ignored += 1
            return
        assert fact is not None
        if fact.schema == RESULT_V1:
            cursor.legacy_v1_records += 1
        cursor.facts.append(fact)
        cursor.valid_records += 1
        self.counters.records_valid += 1

    def _note_invalid(self, cursor: FileCursor) -> None:
        cursor.invalid_records += 1
        self.counters.records_invalid += 1

    def _compact_facts(self) -> None:
        """Bound retained facts and reject ambiguous duplicate dimensions."""

        ordered: list[tuple[FileCursor, WindowFact]] = []
        for key in sorted(self.cursors):
            cursor = self.cursors[key]
            ordered.extend((cursor, fact) for fact in cursor.facts)
            cursor.facts = []
        if not ordered:
            return

        current_generation = _current_capture_generation(
            fact for _cursor, fact in ordered
        )
        selected = [
            (cursor, fact)
            for cursor, fact in ordered
            if (fact.schema == RESULT_V1 if current_generation is None else fact.capture_generation == current_generation)
        ]
        latest_window = max((fact.window_start_ns for _cursor, fact in selected), default=None)
        oldest_window = (
            latest_window - (self.retention_windows - 1) * WINDOW_NS
            if latest_window is not None else None
        )

        seen_facts: set[tuple[object, ...]] = set()
        seen_threads: set[tuple[object, ...]] = set()
        seen_processes: set[tuple[object, ...]] = set()
        seen_syscalls: set[str] = set()
        selected_ids = {id(fact) for _cursor, fact in selected}
        for cursor, fact in ordered:
            if id(fact) not in selected_ids:
                cursor.stale_generation_records += 1
                continue
            if oldest_window is not None and fact.window_start_ns < oldest_window:
                cursor.retention_expired_records += 1
                self.counters.records_retention_expired += 1
                continue

            thread_key = _thread_key(fact)
            process_key = _process_key(fact)
            fact_key = thread_key + (fact.window_start_ns, fact.syscall)
            if fact_key in seen_facts:
                cursor.duplicate_records += 1
                self.counters.records_duplicate += 1
                continue

            violations: list[str] = []
            if thread_key not in seen_threads and len(seen_threads) >= self.max_threads:
                violations.append("thread")
            if process_key is not None and process_key not in seen_processes and len(seen_processes) >= self.max_processes:
                violations.append("process")
            if fact.syscall not in seen_syscalls and len(seen_syscalls) >= self.max_syscalls:
                violations.append("syscall")
            if violations:
                if "thread" in violations:
                    cursor.thread_limit_records += 1
                    self.counters.records_thread_limited += 1
                if "process" in violations:
                    cursor.process_limit_records += 1
                    self.counters.records_process_limited += 1
                if "syscall" in violations:
                    cursor.syscall_limit_records += 1
                    self.counters.records_syscall_limited += 1
                continue
            if len(seen_facts) >= self.max_facts:
                cursor.fact_limit_records += 1
                self.counters.records_fact_limited += 1
                continue

            seen_facts.add(fact_key)
            seen_threads.add(thread_key)
            if process_key is not None:
                seen_processes.add(process_key)
            seen_syscalls.add(fact.syscall)
            cursor.facts.append(fact)

    def _build_snapshot(self) -> dict[str, object]:
        facts = [fact for cursor in self.cursors.values() for fact in cursor.facts]
        current_generation = _current_capture_generation(facts)
        legacy_count = sum(cursor.legacy_v1_records for cursor in self.cursors.values())
        stale_count = sum(cursor.stale_generation_records for cursor in self.cursors.values())

        if current_generation is None:
            selected = [fact for fact in facts if fact.schema == RESULT_V1]
        else:
            selected = [fact for fact in facts if fact.capture_generation == current_generation]

        expired_count = sum(cursor.retention_expired_records for cursor in self.cursors.values())
        latest_window = max((fact.window_start_ns for fact in selected), default=None)
        retained = selected
        selected_sources = {fact.source for fact in retained}
        latest_source_mtime_ns = max(
            (
                cursor.mtime_ns
                for key, cursor in self.cursors.items()
                if key in selected_sources
            ),
            default=None,
        )
        source_age_seconds = (
            None
            if latest_source_mtime_ns is None
            else max(0.0, (time.time_ns() - latest_source_mtime_ns) / 1_000_000_000.0)
        )
        window_fresh = (
            source_age_seconds is not None
            and source_age_seconds <= self.active_window_grace_sec
        )

        missing_process_identity = any(
            fact.schema == RESULT_V2 and fact.process_start_ticks == 0
            for fact in retained
        )
        process_available = current_generation is not None and not missing_process_identity
        thread_groups: dict[tuple[object, ...], list[WindowFact]] = {}
        process_groups: dict[tuple[object, ...], list[WindowFact]] = {}
        syscalls: set[str] = set()
        for fact in retained:
            syscalls.add(fact.syscall)
            if fact.schema == RESULT_V2:
                thread_key = (
                    fact.capture_generation,
                    fact.tgid,
                    fact.process_start_ticks,
                    fact.tid,
                    fact.thread_start_us,
                )
                process_key = (fact.capture_generation, fact.tgid, fact.process_start_ticks)
                process_groups.setdefault(process_key, []).append(fact)
            else:
                thread_key = (None, fact.source, fact.tid, fact.thread_start_us)
            thread_groups.setdefault(thread_key, []).append(fact)

        global_dimension = _aggregate_dimension(
            retained,
            {"scope": "global", "capture_generation": _optional_string(current_generation)},
            self.high_rate_threshold,
        )
        processes = []
        for key, group in process_groups.items():
            generation, tgid, start_ticks = key
            processes.append(_aggregate_dimension(
                group,
                {
                    "scope": "process",
                    "capture_generation": str(generation),
                    "tgid": tgid,
                    "process_start_ticks": str(start_ticks),
                    "process": f"{tgid}:{start_ticks}" if start_ticks else f"{tgid}:unknown",
                    "process_identity_reliable": bool(start_ticks),
                },
                self.high_rate_threshold,
            ))
        processes.sort(key=_dimension_sort_key)

        threads = []
        for key, group in thread_groups.items():
            first = group[0]
            identity: dict[str, object] = {
                "scope": "thread",
                "capture_generation": _optional_string(first.capture_generation),
                "tid": first.tid,
                "thread_start_us": _optional_string(first.thread_start_us),
                "legacy_v1": first.schema == RESULT_V1,
            }
            if first.schema == RESULT_V2:
                identity.update({
                    "tgid": first.tgid,
                    "process_start_ticks": str(first.process_start_ticks),
                    "process": f"{first.tgid}:{first.process_start_ticks}" if first.process_start_ticks else f"{first.tgid}:unknown",
                    "process_identity_reliable": bool(first.process_start_ticks),
                })
            threads.append(_aggregate_dimension(group, identity, self.high_rate_threshold))
        threads.sort(key=_dimension_sort_key)

        reasons: list[str] = []
        invalid_records = sum(cursor.invalid_records for cursor in self.cursors.values())
        duplicate_records = sum(cursor.duplicate_records for cursor in self.cursors.values())
        thread_limit_records = sum(cursor.thread_limit_records for cursor in self.cursors.values())
        process_limit_records = sum(cursor.process_limit_records for cursor in self.cursors.values())
        syscall_limit_records = sum(cursor.syscall_limit_records for cursor in self.cursors.values())
        fact_limit_records = sum(cursor.fact_limit_records for cursor in self.cursors.values())
        partial_lines = sum(bool(cursor.partial) or cursor.discarding_oversized for cursor in self.cursors.values())
        if invalid_records:
            reasons.append("invalid_result_lines")
        if duplicate_records:
            reasons.append("duplicate_window_facts")
        if self._current_read_errors:
            reasons.append("input_read_error")
        if legacy_count and current_generation is None:
            reasons.append("legacy_v1_without_generation")
        if missing_process_identity:
            reasons.append("process_identity_unavailable")
        if thread_limit_records:
            reasons.append("thread_limit_exceeded")
        if process_limit_records:
            reasons.append("process_limit_exceeded")
        if syscall_limit_records:
            reasons.append("syscall_limit_exceeded")
        if fact_limit_records:
            reasons.append("fact_limit_exceeded")

        snapshot = self._empty_snapshot()
        snapshot.update({
            "generated_at_ns": str(time.time_ns()),
            "status": "degraded" if reasons else "healthy",
            "reasons": reasons,
            "capture_generation": _optional_string(current_generation),
            "generation_available": current_generation is not None,
            "process_aggregation_available": process_available,
            "source": {
                "input_dir": str(self.input_dir),
                "files": len(self.cursors),
                "valid_records": sum(cursor.valid_records for cursor in self.cursors.values()),
                "retained_window_records": len(retained),
                "ignored_records": sum(cursor.ignored_records for cursor in self.cursors.values()),
                "invalid_records": invalid_records,
                "duplicate_records": duplicate_records,
                "partial_lines": partial_lines,
                "legacy_v1_records": legacy_count,
                "stale_generation_records": stale_count,
                "retention_expired_records": expired_count,
                "thread_limit_records": thread_limit_records,
                "process_limit_records": process_limit_records,
                "syscall_limit_records": syscall_limit_records,
                "fact_limit_records": fact_limit_records,
            },
            "summary": {
                "threads": len(threads),
                "processes": len(processes),
                "syscalls": len(syscalls),
                "window_start_ns": _optional_string(latest_window),
                "window_end_ns": _optional_string(latest_window + WINDOW_NS if latest_window is not None else None),
                "window_source_age_seconds": source_age_seconds,
                "window_fresh": window_fresh,
            },
            "global": global_dimension,
            "processes": processes,
            "threads": threads,
        })
        return snapshot

    def _write_snapshot(self, snapshot: dict[str, object]) -> None:
        self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.snapshot_path.with_name(f".{self.snapshot_path.name}.{os.getpid()}.tmp")
        try:
            with temp.open("w", encoding="utf-8") as stream:
                json.dump(snapshot, stream, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, self.snapshot_path)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass


def _thread_key(fact: WindowFact) -> tuple[object, ...]:
    if fact.schema == RESULT_V2:
        return (
            fact.capture_generation,
            fact.tgid,
            fact.process_start_ticks,
            fact.tid,
            fact.thread_start_us,
        )
    return (None, fact.source, fact.tid, fact.thread_start_us)


def _process_key(fact: WindowFact) -> tuple[object, ...] | None:
    if fact.schema != RESULT_V2:
        return None
    return (fact.capture_generation, fact.tgid, fact.process_start_ticks)


def _current_capture_generation(facts: Iterable[WindowFact]) -> int | None:
    """Select the generation belonging to the newest monitor instance.

    Capture generation is monotonic only for one loaded module instance.  A
    module reload restarts it, so choosing the numerically largest generation
    can resurrect stale files.  v2's wall-clock thread instance timestamp is
    the cross-reload ordering key; timestamp/source make the choice stable for
    synthetic or tied inputs.
    """

    newest = max(
        (fact for fact in facts if fact.capture_generation is not None),
        key=lambda fact: (
            fact.thread_start_us or 0,
            fact.timestamp_ns,
            fact.source,
        ),
        default=None,
    )
    return None if newest is None else newest.capture_generation


def _optional_string(value: int | None) -> str | None:
    return None if value is None else str(value)


def _empty_dimension(identity: dict[str, object]) -> dict[str, object]:
    return {
        "identity": identity,
        "events": 0,
        "result_events": 0,
        "errors": 0,
        "error_rate": None,
        "high_rate": False,
        "top_syscalls": [],
        "windows": [],
    }


def _aggregate_dimension(
    facts: Iterable[WindowFact],
    identity: dict[str, object],
    high_rate_threshold: int,
) -> dict[str, object]:
    by_window: dict[int, dict[str, list[int]]] = {}
    for fact in facts:
        window = by_window.setdefault(fact.window_start_ns, {})
        values = window.setdefault(fact.syscall, [0, 0, 0, fact.window_end_ns])
        values[0] += fact.events
        values[1] += fact.result_events
        values[2] += fact.errors
        values[3] = max(values[3], fact.window_end_ns)

    total_by_syscall: dict[str, list[int]] = {}
    windows: list[dict[str, object]] = []
    total_events = 0
    total_results = 0
    total_errors = 0
    any_high_rate = False
    for start_ns in sorted(by_window):
        syscall_rows: list[dict[str, object]] = []
        window_events = 0
        window_results = 0
        window_errors = 0
        end_ns = start_ns + WINDOW_NS
        for syscall in sorted(by_window[start_ns]):
            events, result_events, errors, fact_end_ns = by_window[start_ns][syscall]
            end_ns = max(end_ns, fact_end_ns)
            rate = events * WINDOW_NS / max(1, fact_end_ns - start_ns)
            high_rate = rate >= high_rate_threshold
            syscall_rows.append({
                "syscall": syscall,
                "events": events,
                "result_events": result_events,
                "errors": errors,
                "error_rate": _error_rate(errors, result_events),
                "rate_per_sec": rate,
                "high_rate": high_rate,
            })
            totals = total_by_syscall.setdefault(syscall, [0, 0, 0])
            totals[0] += events
            totals[1] += result_events
            totals[2] += errors
            window_events += events
            window_results += result_events
            window_errors += errors
        window_rate = window_events * WINDOW_NS / max(1, end_ns - start_ns)
        window_high_rate = window_rate >= high_rate_threshold
        total_events += window_events
        total_results += window_results
        total_errors += window_errors
        any_high_rate = any_high_rate or window_high_rate
        windows.append({
            "window_start_ns": str(start_ns),
            "window_end_ns": str(end_ns),
            "events": window_events,
            "result_events": window_results,
            "errors": window_errors,
            "error_rate": _error_rate(window_errors, window_results),
            "rate_per_sec": window_rate,
            "high_rate": window_high_rate,
            "syscalls": syscall_rows,
        })

    top_syscalls = [
        {
            "syscall": syscall,
            "events": values[0],
            "result_events": values[1],
            "errors": values[2],
            "error_rate": _error_rate(values[2], values[1]),
        }
        for syscall, values in total_by_syscall.items()
    ]
    top_syscalls.sort(key=lambda row: (-int(row["events"]), str(row["syscall"])))
    return {
        "identity": identity,
        "events": total_events,
        "result_events": total_results,
        "errors": total_errors,
        "error_rate": _error_rate(total_errors, total_results),
        "high_rate": any_high_rate,
        "top_syscalls": top_syscalls[:10],
        "windows": windows,
    }


def _error_rate(errors: int, result_events: int) -> float | None:
    return None if result_events == 0 else errors / result_events


def _dimension_sort_key(dimension: dict[str, object]) -> tuple[object, ...]:
    identity = dimension["identity"]
    assert isinstance(identity, dict)
    return (
        -int(dimension["events"]),
        int(identity.get("tgid", identity.get("tid", 0)) or 0),
        str(identity.get("process_start_ticks", identity.get("thread_start_us", ""))),
    )


def _escape_label(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _metric_header(name: str, kind: str, help_text: str) -> list[str]:
    return [f"# HELP {name} {help_text}", f"# TYPE {name} {kind}"]


def _sample(name: str, value: float | int, labels: dict[str, object] | None = None) -> str:
    suffix = ""
    if labels:
        values = ",".join(f'{key}="{_escape_label(labels[key])}"' for key in sorted(labels))
        suffix = "{" + values + "}"
    if isinstance(value, float) and math.isnan(value):
        rendered = "NaN"
    else:
        rendered = f"{value:g}"
    return f"{name}{suffix} {rendered}"


def render_metrics(
    snapshot: dict[str, object],
    counters: RuntimeCounters,
    prometheus_processes: int,
) -> str:
    source = snapshot["source"]
    summary = snapshot["summary"]
    config = snapshot["config"]
    assert isinstance(source, dict) and isinstance(summary, dict) and isinstance(config, dict)
    max_syscalls = int(config["max_syscalls"])
    status = snapshot["status"]
    lines: list[str] = []
    gauges = {
        "nodrop_analysis_up": (1, "Analysis sidecar is serving a snapshot."),
        "nodrop_analysis_degraded": (1 if status == "degraded" else 0, "Analysis snapshot is degraded."),
        "nodrop_analysis_generation_available": (1 if snapshot["generation_available"] else 0, "Capture generation metadata is available."),
        "nodrop_analysis_process_aggregation_available": (1 if snapshot["process_aggregation_available"] else 0, "Reliable process aggregation is available."),
        "nodrop_analysis_capture_generation": (int(snapshot["capture_generation"] or 0), "Current capture generation."),
        "nodrop_analysis_high_rate_threshold": (int(config["high_rate_threshold"]), "Configured one-second high-rate threshold."),
        "nodrop_analysis_retention_windows": (int(config["retention_windows"]), "Configured one-second retention window count."),
        "nodrop_analysis_input_files": (int(source["files"]), "Open analysis input files."),
        "nodrop_analysis_valid_records": (int(source["valid_records"]), "Valid window records parsed from current source files."),
        "nodrop_analysis_retained_window_records": (int(source["retained_window_records"]), "Window facts retained after bounds and deduplication."),
        "nodrop_analysis_ignored_records": (int(source["ignored_records"]), "Valid non-window records ignored by aggregation."),
        "nodrop_analysis_invalid_records": (int(source["invalid_records"]), "Invalid source records currently present."),
        "nodrop_analysis_duplicate_records": (int(source["duplicate_records"]), "Duplicate thread/window/syscall facts currently present."),
        "nodrop_analysis_partial_lines": (int(source["partial_lines"]), "Incomplete source lines awaiting completion."),
        "nodrop_analysis_thread_limit_records": (int(source["thread_limit_records"]), "Facts rejected by the thread identity bound."),
        "nodrop_analysis_process_limit_records": (int(source["process_limit_records"]), "Facts rejected by the process identity bound."),
        "nodrop_analysis_syscall_limit_records": (int(source["syscall_limit_records"]), "Facts rejected by the syscall identity bound."),
        "nodrop_analysis_fact_limit_records": (int(source["fact_limit_records"]), "Facts rejected by the retained window-fact bound."),
        "nodrop_analysis_threads": (int(summary["threads"]), "Thread views in the snapshot."),
        "nodrop_analysis_processes": (int(summary["processes"]), "Process views in the snapshot."),
        "nodrop_analysis_syscalls": (int(summary["syscalls"]), "Distinct syscalls in the snapshot."),
        "nodrop_analysis_latest_window_fresh": (1 if summary["window_fresh"] else 0, "Latest source window is fresh enough for live metrics."),
        "nodrop_analysis_latest_window_age_seconds": (float(summary["window_source_age_seconds"] or 0.0), "Age of the latest source file update."),
    }
    for name, (value, help_text) in gauges.items():
        lines.extend(_metric_header(name, "gauge", help_text))
        lines.append(_sample(name, value))

    total_counters = {
        "nodrop_analysis_records_seen_total": counters.records_seen,
        "nodrop_analysis_records_valid_total": counters.records_valid,
        "nodrop_analysis_records_ignored_total": counters.records_ignored,
        "nodrop_analysis_records_invalid_total": counters.records_invalid,
        "nodrop_analysis_records_duplicate_total": counters.records_duplicate,
        "nodrop_analysis_records_retention_expired_total": counters.records_retention_expired,
        "nodrop_analysis_records_thread_limited_total": counters.records_thread_limited,
        "nodrop_analysis_records_process_limited_total": counters.records_process_limited,
        "nodrop_analysis_records_syscall_limited_total": counters.records_syscall_limited,
        "nodrop_analysis_records_fact_limited_total": counters.records_fact_limited,
        "nodrop_analysis_read_errors_total": counters.read_errors,
        "nodrop_analysis_truncations_total": counters.truncations,
        "nodrop_analysis_replacements_total": counters.replacements,
        "nodrop_analysis_files_removed_total": counters.files_removed,
        "nodrop_analysis_snapshots_written_total": counters.snapshots_written,
        "nodrop_analysis_snapshot_errors_total": counters.snapshot_errors,
    }
    for name, value in total_counters.items():
        lines.extend(_metric_header(name, "counter", name.replace("_", " ") + "."))
        lines.append(_sample(name, value))

    metric_names = {
        "events": "nodrop_analysis_window_events",
        "result_events": "nodrop_analysis_window_result_events",
        "errors": "nodrop_analysis_window_errors",
        "error_rate": "nodrop_analysis_window_error_rate",
        "rate_per_sec": "nodrop_analysis_window_events_per_second",
        "high_rate": "nodrop_analysis_window_high_rate",
    }
    for field_name, metric_name in metric_names.items():
        lines.extend(_metric_header(metric_name, "gauge", f"Latest one-second analysis window {field_name}."))

    scope_metric_names = {
        "events": "nodrop_analysis_scope_window_events",
        "result_events": "nodrop_analysis_scope_window_result_events",
        "errors": "nodrop_analysis_scope_window_errors",
        "error_rate": "nodrop_analysis_scope_window_error_rate",
        "rate_per_sec": "nodrop_analysis_scope_window_events_per_second",
        "high_rate": "nodrop_analysis_scope_window_high_rate",
    }
    for field_name, metric_name in scope_metric_names.items():
        lines.extend(
            _metric_header(
                metric_name,
                "gauge",
                f"Latest one-second aggregate scope {field_name}.",
            )
        )
    recent_high_rate_metric = "nodrop_analysis_scope_recent_high_rate"
    lines.extend(
        _metric_header(
            recent_high_rate_metric,
            "gauge",
            "Whether any recent event-time scope window within the source freshness grace was high rate.",
        )
    )

    global_dimension = snapshot["global"]
    assert isinstance(global_dimension, dict)
    processes = snapshot["processes"]
    assert isinstance(processes, list)
    current_window = summary.get("window_start_ns")
    if not summary.get("window_fresh"):
        return "\n".join(lines) + "\n"
    assert current_window is not None
    recent_window_count = max(1, math.ceil(float(config["active_window_grace_sec"])))
    recent_window_start_ns = (
        int(current_window) - (recent_window_count - 1) * WINDOW_NS
    )
    recent_processes = [
        process
        for process in processes
        if any(
            recent_window_start_ns <= int(window["window_start_ns"]) <= int(current_window)
            for window in process.get("windows", [])
        )
    ]
    recent_processes.sort(key=lambda process: (
        -sum(
            int(window["events"])
            for window in process["windows"]
            if recent_window_start_ns <= int(window["window_start_ns"]) <= int(current_window)
        ),
        int(process["identity"].get("tgid", 0)),
        str(process["identity"].get("process_start_ticks", "")),
    ))
    selected_processes = recent_processes[:prometheus_processes]
    latest_dimensions = [global_dimension]
    latest_dimensions.extend(
        process
        for process in selected_processes
        if process.get("windows")
        and process["windows"][-1].get("window_start_ns") == current_window
    )
    recent_dimensions = [global_dimension, *selected_processes]

    for dimension in latest_dimensions:
        windows = dimension.get("windows", [])
        if not windows:
            continue
        latest = windows[-1]
        identity = dimension["identity"]
        assert isinstance(latest, dict) and isinstance(identity, dict)
        base_labels = {"scope": identity["scope"]}
        if identity["scope"] == "process":
            base_labels.update({
                "process": identity["process"],
                "tgid": identity["tgid"],
                "process_start_ticks": identity["process_start_ticks"],
            })
        for field_name, metric_name in scope_metric_names.items():
            value = latest[field_name]
            if field_name == "error_rate" and value is None:
                value = math.nan
            if field_name == "high_rate":
                value = 1 if value else 0
            lines.append(_sample(metric_name, value, base_labels))
        rows = latest.get("syscalls", [])
        assert isinstance(rows, list)
        bounded_rows = sorted(rows, key=lambda row: (-int(row["events"]), str(row["syscall"])))[:max_syscalls]
        for row in bounded_rows:
            labels = dict(base_labels)
            labels["syscall"] = row["syscall"]
            for field_name, metric_name in metric_names.items():
                value = row[field_name]
                if field_name == "error_rate" and value is None:
                    value = math.nan
                if field_name == "high_rate":
                    value = 1 if value else 0
                lines.append(_sample(metric_name, value, labels))

    for dimension in recent_dimensions:
        windows = dimension.get("windows", [])
        if not windows:
            continue
        identity = dimension["identity"]
        assert isinstance(identity, dict)
        base_labels = {"scope": identity["scope"]}
        if identity["scope"] == "process":
            base_labels.update({
                "process": identity["process"],
                "tgid": identity["tgid"],
                "process_start_ticks": identity["process_start_ticks"],
            })
        recent_high_rate = any(
            bool(window.get("high_rate"))
            and recent_window_start_ns <= int(window["window_start_ns"]) <= int(current_window)
            for window in windows
        )
        lines.append(
            _sample(
                recent_high_rate_metric,
                1 if recent_high_rate else 0,
                base_labels,
            )
        )
    return "\n".join(lines) + "\n"


class AnalysisHandler(BaseHTTPRequestHandler):
    aggregator: AnalysisAggregator

    def do_GET(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/healthz":
            snapshot = self.aggregator.snapshot()
            body = json.dumps({
                "status": snapshot["status"],
                "reasons": snapshot["reasons"],
                "capture_generation": snapshot["capture_generation"],
            }, separators=(",", ":"), sort_keys=True).encode("utf-8")
            # Degraded input is analysis evidence, not a sidecar liveness failure.
            self._send(200, "application/json", body)
            return
        if path == "/api/v1/snapshot":
            body = (json.dumps(self.aggregator.snapshot(), separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
            self._send(200, "application/json", body)
            return
        if path in ("/metrics", "/"):
            self._send(200, "text/plain; version=0.0.4; charset=utf-8", self.aggregator.metrics().encode("utf-8"))
            return
        self.send_error(404)

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        return


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NoDrop BPF Lua analysis aggregation sidecar")
    parser.add_argument("--addr", default=os.getenv("NODROP_ANALYSIS_ADDR", DEFAULT_ADDR))
    parser.add_argument("--port", type=int, default=int(os.getenv("NODROP_ANALYSIS_PORT", DEFAULT_PORT)))
    parser.add_argument("--input-dir", default=os.getenv("NODROP_ANALYSIS_INPUT_DIR", DEFAULT_INPUT_DIR))
    parser.add_argument("--snapshot", default=os.getenv("NODROP_ANALYSIS_SNAPSHOT", DEFAULT_SNAPSHOT))
    parser.add_argument("--poll-sec", type=float, default=float(os.getenv("NODROP_ANALYSIS_POLL_SEC", DEFAULT_POLL_SEC)))
    parser.add_argument("--retention-windows", type=int, default=int(os.getenv("NODROP_ANALYSIS_RETENTION_WINDOWS", DEFAULT_RETENTION_WINDOWS)))
    parser.add_argument("--high-rate-threshold", type=int, default=int(os.getenv("NODROP_ANALYSIS_HIGH_RATE_THRESHOLD", DEFAULT_HIGH_RATE_THRESHOLD)))
    parser.add_argument("--max-threads", type=int, default=int(os.getenv("NODROP_ANALYSIS_MAX_THREADS", DEFAULT_MAX_THREADS)))
    parser.add_argument("--max-processes", type=int, default=int(os.getenv("NODROP_ANALYSIS_MAX_PROCESSES", DEFAULT_MAX_PROCESSES)))
    parser.add_argument("--max-syscalls", type=int, default=int(os.getenv("NODROP_ANALYSIS_MAX_SYSCALLS", DEFAULT_MAX_SYSCALLS)))
    parser.add_argument("--max-facts", type=int, default=int(os.getenv("NODROP_ANALYSIS_MAX_FACTS", DEFAULT_MAX_FACTS)))
    parser.add_argument("--prometheus-processes", type=int, default=int(os.getenv("NODROP_ANALYSIS_PROMETHEUS_PROCESSES", DEFAULT_PROM_PROCESSES)))
    parser.add_argument("--active-window-grace-sec", type=float, default=float(os.getenv("NODROP_ANALYSIS_ACTIVE_WINDOW_GRACE_SEC", DEFAULT_ACTIVE_WINDOW_GRACE_SEC)))
    parser.add_argument("--once", action="store_true", help="scan once, write and print the JSON snapshot, then exit")
    return parser


def main() -> int:
    args = build_arg_parser().parse_args()
    aggregator = AnalysisAggregator(
        args.input_dir,
        args.snapshot,
        retention_windows=args.retention_windows,
        high_rate_threshold=args.high_rate_threshold,
        max_threads=args.max_threads,
        max_processes=args.max_processes,
        max_syscalls=args.max_syscalls,
        max_facts=args.max_facts,
        prometheus_processes=args.prometheus_processes,
        active_window_grace_sec=args.active_window_grace_sec,
    )
    snapshot = aggregator.poll_once()
    if args.once:
        print(json.dumps(snapshot, ensure_ascii=False, indent=2, sort_keys=True))
        return 0

    stop = threading.Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stop.set()

    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)

    def poller() -> None:
        while not stop.wait(max(0.05, args.poll_sec)):
            aggregator.poll_once()

    thread = threading.Thread(target=poller, name="nodrop-analysis-poller", daemon=True)
    thread.start()
    AnalysisHandler.aggregator = aggregator
    server = ThreadingHTTPServer((args.addr, args.port), AnalysisHandler)
    server.timeout = 0.5
    print(f"nodrop_bpf_analysis listening on {args.addr}:{args.port}", flush=True)
    try:
        while not stop.is_set():
            server.handle_request()
    finally:
        server.server_close()
        stop.set()
        thread.join(timeout=max(1.0, args.poll_sec * 2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
