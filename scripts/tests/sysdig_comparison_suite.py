#!/usr/bin/env python3
"""Guest-side global NoDrop versus Sysdig comparison suite.

The capture matrix is intentionally separate from the Lua overhead suite.  It
compares only genuinely global capture modes and preserves every attempted row,
including warm-up and failed rows.  Each successful native capture is removed
only after complete per-case durability, parse, invariant, and cleanup checks;
the first failed formal capture is retained for diagnosis and stops the suite.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import grp
import hashlib
import http.client
import ipaddress
import json
import math
import os
import platform
import pwd
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from lua_overhead_suite import (
    BAD_DMESG,
    CGROUP_METRIC_COLUMNS,
    CaseCgroups,
    FINAL_STATS_KEYS,
    GuestNoiseControl,
    NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
    NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
    NOISE_RESTORE_MODE_LIVE,
    balanced_mode_orders,
    cgroup_v2_probe,
    cleanup_cgroup_root,
    coefficient_of_variation,
    parse_key_values,
    parse_dirty_writeback_kib,
    percentile,
    resolve_source_metadata,
    run_command,
    sha256_file,
    write_json_atomic,
    write_text,
    write_tsv,
)


SCHEMA = "nodrop.benchmark.sysdig-comparison/v1"
ARTIFACT_SCHEMA = "nodrop.benchmark.sysdig-artifact-manifest/v1"
PROVISION_SCHEMA = "nodrop.benchmark.sysdig-provision/v2"
BUILD_DEPENDENCY_MATERIALIZATION_SCHEMA = (
    "nodrop.benchmark.nodrop-build-dependency-materialization/v1"
)
ZERO_SHA256 = "0" * 64
EGRESS_ISOLATION_SCHEMA = "nodrop.benchmark.guest-egress-isolation/v1"
EGRESS_ISOLATION_VERIFICATION_SCHEMA = (
    "nodrop.benchmark.guest-egress-isolation-verification/v1"
)
SUITE = "sysdig-comparison"
MODES = ("baseline", "nodrop-global", "sysdig-kmod", "sysdig-modern-bpf")
WORKLOADS = (
    "io_pwrite_6s",
    "nginx_wrk_6s",
    "redis_get_300k",
    "redis_set_300k",
    "common_event_oracle",
)
COMPARABILITY = "system-global"
SYSDIG_VERSION = "0.41.4"
SYSDIG_SOURCE_COMMIT = "7f09646f010f257f3854bc7a6cfbf432c85897d3"
SYSDIG_QUIESCE_SERVICE_UNITS = (
    "rsyslog.service",
    "systemd-timesyncd.service",
)
SYSDIG_DRIVER_OVERRIDE_ENV = ("DEBUG", "SYSDIG_BPF_PROBE")
EGRESS_TABLE_FAMILY = "inet"
EGRESS_TABLE_NAME = "nodrop_bench_offline"
EGRESS_OUTPUT_CHAIN = "output"
EGRESS_OUTPUT_PRIORITY = -150
EGRESS_BLOCK_COUNTERS = {
    "ipv4": "blocked_ipv4",
    "ipv6": "blocked_ipv6",
}
EGRESS_RULE_COMMENTS = {
    "loopback": "allow-loopback",
    "ssh_ipv4": "allow-ssh-peer-ipv4",
    "ssh_ipv6": "allow-ssh-peer-ipv6",
    "reject_ipv4": "reject-other-ipv4",
    "reject_ipv6": "reject-other-ipv6",
}
EGRESS_IPV4_PROBE = "198.51.100.1"
EGRESS_IPV6_PROBE = "ff02::1"
EGRESS_PROBE_PORT = 9
NGINX_DOCUMENT_PROOF_SCHEMA = "nodrop.benchmark.nginx-document-root/v1"
NGINX_DIRECTORY_MODE = 0o755
NGINX_DOCUMENT_MODE = 0o644
SYSDIG_ORACLE_PRINT_FORMAT = (
    "*%thread.tid\\t%evt.type\\t%evt.rawarg.fd\\t%evt.arg.size\\t"
    "%evt.arg.pos\\t%evt.buffer"
)
SYSDIG_OFFLINE_TRUNCATION_RE = re.compile(
    r"expecting\s+[0-9]+\s+bytes,\s*read\s+[0-9]+.*?"
    r"Is the file truncated\?",
    re.IGNORECASE | re.DOTALL,
)
SNAPLEN = 80
FORMAL_ORACLE_THREADS = 4
FORMAL_ORACLE_EVENTS_PER_THREAD = 10000
SMOKE_ORACLE_THREADS = 2
SMOKE_ORACLE_EVENTS_PER_THREAD = 100
THROUGHPUT_CV_LIMIT = 0.05
LATENCY_P99_CV_LIMIT = 0.10
FILESYSTEM_QUIET_MAX_KIB = 1024
FILESYSTEM_QUIET_SAMPLES = 8
FILESYSTEM_QUIET_TIMEOUT_SEC = 180.0
FILESYSTEM_QUIET_POLL_INTERVAL_SEC = 0.25
CASE_FILESYSTEM_QUIET_SAMPLES = 2
CASE_FILESYSTEM_QUIET_TIMEOUT_SEC = 30.0
GIB = 1024 * 1024 * 1024
FORMAL_CASE_CAPTURE_GIB = 8
FORMAL_CASE_AUXILIARY_GIB = 1
FORMAL_CLEANUP_RESERVE_GIB = 5
FORMAL_PREFLIGHT_FREE_GIB = (
    FORMAL_CASE_CAPTURE_GIB
    + FORMAL_CASE_AUXILIARY_GIB
    + FORMAL_CLEANUP_RESERVE_GIB
)
FORMAL_ACTIVE_FREE_GIB = FORMAL_CASE_CAPTURE_GIB + FORMAL_CASE_AUXILIARY_GIB
CLEANUP_RESERVE_NAME = ".cleanup-reserve"
RAW_DELETE_PENDING = "delete-pending-after-case-verification"
RAW_REMOVED = "removed-after-case-verification"
RAW_RETAINED_FAILURE = "retained-for-failure"
RAW_RETAINED_REQUEST = "retained-for-request"
NATIVE_RAW_ROLES = ("nodrop-raw", "sysdig-scap")
NODROP_UID_ALL = 2**32 - 1
NODROP_STOP_PENDING = 75
NODROP_STOP_MAX_ATTEMPTS = 3
NODROP_PASSIVE_DRAIN_TIMEOUT_SEC = 3.0
NODROP_PASSIVE_DRAIN_POLL_INTERVAL_SEC = 0.1
NODROP_STOP_QUEUE_PROOF_TIMEOUT_SEC = 12.0
NODROP_STOP_QUEUE_PROOF_POLL_INTERVAL_SEC = 0.02
NODROP_STOP_IOCTL = (ord("n") << 8) | 5
NODROP_STOP_RETRY_RE = re.compile(
    r"^nodrop-bpf-teardown phase=stop-recording retry error=(?P<error>-?[0-9]+)"
)
NODROP_SYS_EXIT_DETACHED_MARKER = "nodrop-bpf-drain=sys-exit-detached"
NODROP_STOP_PENDING_MARKER = "nodrop-bpf-drain=stop-pending"
NODROP_KERNEL_STOP_COMPLETE_MARKER = "nodrop-bpf-drain=kernel-stop-complete"
NODROP_STOP_WAIT_STABLE_FIELDS = (
    "pid",
    "start_ticks",
    "exe_dev",
    "exe_ino",
    "syscall_nr",
    "control_fd",
    "request",
    "control_path",
    "proof",
)
NODROP_ARMED_MAP_NAME = "nodrop_bpf_arme"
NODROP_ARMED_MAP_SIGNATURE = {
    "type": "hash",
    "name": NODROP_ARMED_MAP_NAME,
    "flags": 0,
    "bytes_key": 4,
    "bytes_value": 1,
    "max_entries": 16384,
}
JOURNALD_COMM = "systemd-journal"
JOURNALD_EXE = "/usr/lib/systemd/systemd-journald"
JOURNALD_CGROUP = "0::/system.slice/systemd-journald.service"
JOURNALD_NATIVE_SOCKET = Path("/run/systemd/journal/socket")
REDIS_COMM = "redis-server"
# ``/proc/net/unix`` exposes the stream listener as a row with the
# SO_ACCEPTCON bit in the Flags column.  Accepted stream sockets can retain
# the bound pathname, but have no SO_ACCEPTCON bit and a connected state.  Do
# not confuse those rows with a second listener.
UNIX_STREAM_SOCKET_TYPE = "0001"
UNIX_ACCEPTCON_FLAG = 0x00010000
UNIX_LISTENER_STATE = "01"
X86_64_EPOLL_SYSCALLS = {
    232: "epoll_wait",
    281: "epoll_pwait",
    441: "epoll_pwait2",
}
JOURNALD_STABLE_FIELDS = (
    "tid",
    "tgid",
    "start_ticks",
    "comm",
    "exe_dev",
    "exe_ino",
    "cgroup",
    "syscall_nr",
    "epoll_fd",
    "journal_target_fd",
    "journal_socket_inode",
)
ARMED_TASK_DIAGNOSTIC_IDENTITY_FIELDS = (
    "tid",
    "start_ticks",
    "comm",
    "exe",
    "exe_dev",
    "exe_ino",
)
CGROUP_BUSINESS_DELTA_FIELDS = (
    "cpu_usec",
    "user_usec",
    "system_usec",
    "io_rbytes",
    "io_wbytes",
    "io_rios",
    "io_wios",
)
SYSDIG_EXTRA_EXIT_MAP_SIGNATURE = {
    "type": "prog_array",
    "name": "syscall_exit_ex",
    "flags": 0,
    "bytes_key": 4,
    "bytes_value": 4,
    "max_entries": 13,
    "owner_prog_type": "tracing",
    "owner_jited": True,
    "frozen": 0,
}
SYSDIG_EXTRA_EXIT_PROGRAMS = (
    "t1_execve_x",
    "t1_execveat_x",
    "t1_clone_x",
    "t1_clone3_x",
    "t1_fork_x",
    "t1_vfork_x",
    "t2_clone_x",
    "t2_clone3_x",
    "t2_fork_x",
    "t2_vfork_x",
    "t1_open_by_handle_at_x",
    "t2_execve_x",
    "t2_execveat_x",
)
COMPLETION_SCHEMA = "nodrop.collector.completion/v1"
COMPLETION_NUMERIC_FIELDS = (
    "ebpf_seen",
    "ebpf_emitted",
    "ebpf_dropped",
    "ebpf_skipped",
    "ebpf_filtered",
    "ebpf_attach_fail",
    "threadlet_seen",
    "threadlet_emitted",
    "threadlet_dropped",
    "threadlet_skipped",
    "threadlet_filtered",
    "threadlet_flush_stop",
    "threadlet_active_threads",
    "threadlet_invariant_violation",
    "enabled",
    "runtime_state",
    "nodrop_bpf_gate",
    "active_threads",
)

RAW_COLUMNS = [
    "run_ts",
    "phase",
    "suite",
    "workload",
    "mode",
    "run_idx",
    "attempt",
    "order_position",
    "status",
    "conclusion",
    "error",
    "comparability",
    "throughput_metric",
    "throughput_value",
    "latency_method",
    "latency_p50_us",
    "latency_p95_us",
    "latency_p99_us",
    "capture_seen",
    "capture_success",
    "capture_drops",
    "capture_success_ratio",
    "ebpf_seen",
    "ebpf_emitted",
    "ebpf_dropped",
    "threadlet_seen",
    "threadlet_emitted",
    "threadlet_dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "drop_build_fail",
    "drop_submit_enospc",
    "drop_submit_not_ready",
    "drop_output_full",
    "skipped",
    "skip_tail_call_miss",
    "skip_filler_internal",
    "filtered",
    "attach_fail",
    "invariant_violation",
    "capture_bytes",
    "capture_events",
    "oracle_expected",
    "oracle_observed",
    "oracle_matched",
    "oracle_duplicates",
    "oracle_missing",
    "oracle_unexpected",
    "oracle_success_ratio",
    *CGROUP_METRIC_COLUMNS,
    "cgroup_status",
    "filesystem_settle_status",
    "filesystem_settle_evidence",
    "dmesg_bad_count",
    "cleanup_status",
    "module_loaded_after",
    "case_dir",
]

SUMMARY_METRICS = (
    "throughput_value",
    "latency_p50_us",
    "latency_p95_us",
    "latency_p99_us",
    "capture_bytes",
    "capture_success_ratio",
    "capture_drops",
    "oracle_success_ratio",
    "workload_cpu_usec",
    "workload_memory_peak_bytes",
    "workload_io_rbytes",
    "workload_io_wbytes",
    "collector_cpu_usec",
    "collector_memory_peak_bytes",
    "collector_io_rbytes",
    "collector_io_wbytes",
)

SUMMARY_COLUMNS = [
    "suite",
    "workload",
    "mode",
    "comparability",
    "throughput_metric",
    "runs_requested",
    "attempts",
    "runs_ok",
    "runs_failed",
    "conclusion",
]
for _metric in SUMMARY_METRICS:
    SUMMARY_COLUMNS.extend(
        (
            f"{_metric}_p50",
            f"{_metric}_p95",
            f"{_metric}_p99",
            f"{_metric}_cv",
        )
    )

COMPARISON_COLUMNS = [
    "comparison",
    "workload",
    "mode",
    "reference_mode",
    "metric",
    "reference_value",
    "current_value",
    "delta",
    "delta_ratio",
    "completeness_value",
    "self_reported_drops",
    "conclusion",
    "notes",
]

VIOLATION_COLUMNS = [
    "rule",
    "phase",
    "workload",
    "mode",
    "run_idx",
    "attempt",
    "evidence",
    "case_dir",
]

ORACLE_COLUMNS = [
    "phase",
    "mode",
    "run_idx",
    "attempt",
    "status",
    "error",
    "expected",
    "observed",
    "matched",
    "duplicates",
    "missing",
    "unexpected",
    "success_ratio",
    "self_reported_drops",
    "capture_sha256",
    "canonical_sha256",
    "case_dir",
]

ORACLE_MARKER_RE = re.compile(
    r"NODROP_ORACLE_[0-9a-fA-F]{8}_[0-9a-fA-F]{8}_[0-9a-fA-F]{4}_"
    r"[0-9a-fA-F]{8}___"
)
NODROP_PWRITE_RE = re.compile(
    r"^\d+\s+(?P<tid>\d+)\s+\(\d+\):\s+pwrite\("
    r"fd=(?P<fd>-?\d+),\s*size=(?P<size>\d+),\s*"
    r"pos=(?P<offset>\d+),\s*res=(?P<res>-?\d+),\s*data=(?P<data>.*)\)\s*$"
)


@dataclass(frozen=True)
class WorkloadResult:
    throughput_metric: str
    throughput_value: float
    latency_method: str = ""
    latency_p50_us: Optional[float] = None
    latency_p95_us: Optional[float] = None
    latency_p99_us: Optional[float] = None
    business_cgroup_metrics: Optional[Mapping[str, int]] = None


@dataclass(frozen=True)
class RedisService:
    process: subprocess.Popen
    socket_path: Path
    ready_proof: Mapping[str, object]


@dataclass(frozen=True)
class CollectorLogBaseline:
    data: bytes
    lines: Tuple[str, ...]
    device: int
    inode: int
    sys_exit_detached_line: int


class NoDropDrainPending(RuntimeError):
    """A lossless NoDrop stop still owns an unmatched syscall marker."""


class BpfCleanupError(RuntimeError):
    """A case-owned BPF object could not be authenticated or released."""


def _number(text: object) -> Optional[float]:
    if text in (None, ""):
        return None
    try:
        value = float(text)
    except (TypeError, ValueError):
        return None
    return value if math.isfinite(value) else None


def exact_bpf_fields(entry: Mapping[str, object], expected: Mapping[str, object]) -> bool:
    return all(entry.get(key) == value for key, value in expected.items())


def bpf_entry_pids(entry: Mapping[str, object]) -> Optional[set[int]]:
    raw = entry.get("pids")
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise BpfCleanupError("BPF pids field is not a list")
    values: set[int] = set()
    for item in raw:
        if isinstance(item, int):
            values.add(item)
        elif isinstance(item, dict) and isinstance(item.get("pid"), int):
            values.add(int(item["pid"]))
        else:
            raise BpfCleanupError("BPF pids field contains an invalid entry")
    return values


def bpftool_hex_bytes(value: object, *, label: str) -> bytes:
    if not isinstance(value, list) or len(value) != 4:
        raise BpfCleanupError(f"{label} must be a four-byte bpftool hex array")
    parsed = bytearray()
    for item in value:
        if not isinstance(item, str) or re.fullmatch(r"0x[0-9a-fA-F]{2}", item) is None:
            raise BpfCleanupError(f"{label} contains an invalid bpftool hex byte")
        parsed.append(int(item, 16))
    return bytes(parsed)


def parse_prog_array_dump(values: object) -> Dict[int, Dict[str, object]]:
    if not isinstance(values, list):
        raise BpfCleanupError("prog-array dump is not a list")
    parsed: Dict[int, Dict[str, object]] = {}
    for item in values:
        if not isinstance(item, dict):
            raise BpfCleanupError("prog-array dump contains a non-object entry")
        key_bytes = bpftool_hex_bytes(item.get("key"), label="prog-array key")
        value_bytes = bpftool_hex_bytes(item.get("value"), label="prog-array value")
        key = int.from_bytes(key_bytes, "little")
        program_id = int.from_bytes(value_bytes, "little")
        if key in parsed:
            raise BpfCleanupError(f"prog-array dump contains duplicate key {key}")
        parsed[key] = {
            "key": key,
            "key_hex": [f"{byte:02x}" for byte in key_bytes],
            "value_hex": [f"{byte:02x}" for byte in value_bytes],
            "program_id": program_id,
        }
    return parsed


def parse_armed_tid_dump(values: object) -> List[int]:
    if not isinstance(values, list):
        raise NoDropDrainPending("armed-map dump is not a list")
    tids: List[int] = []
    for item in values:
        if not isinstance(item, dict):
            raise NoDropDrainPending("armed-map dump contains a non-object entry")
        try:
            key_bytes = bpftool_hex_bytes(item.get("key"), label="armed-map key")
        except BpfCleanupError as exc:
            raise NoDropDrainPending(str(exc)) from exc
        raw_value = item.get("value")
        if (
            not isinstance(raw_value, list)
            or raw_value != ["0x01"]
        ):
            raise NoDropDrainPending("armed-map value is not the exact armed marker")
        tid = int.from_bytes(key_bytes, "little")
        if tid <= 0 or tid in tids:
            raise NoDropDrainPending("armed-map contains an invalid or duplicate TID")
        tids.append(tid)
    return sorted(tids)


def _pinned_paths(entry: Mapping[str, object]) -> Tuple[str, ...]:
    raw = entry.get("pinned", [])
    if raw in (None, ""):
        return ()
    if isinstance(raw, str):
        return (raw,)
    if not isinstance(raw, list) or not all(isinstance(value, str) for value in raw):
        raise BpfCleanupError("BPF pinned field has an invalid shape")
    return tuple(sorted(raw))


def _signature_text(value: Mapping[str, object]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def bpf_program_signature(entry: Mapping[str, object]) -> str:
    return _signature_text(
        {
            "type": str(entry.get("type", "")),
            "name": str(entry.get("name", "")),
            "tag": str(entry.get("tag", "")),
            "gpl_compatible": bool(entry.get("gpl_compatible", False)),
            "jited": bool(entry.get("jited", False)),
        }
    )


def bpf_map_signature(entry: Mapping[str, object]) -> str:
    return _signature_text(
        {
            "type": str(entry.get("type", "")),
            "name": str(entry.get("name", "")),
            "flags": int(entry.get("flags", 0)),
            "bytes_key": int(entry.get("bytes_key", 0)),
            "bytes_value": int(entry.get("bytes_value", 0)),
            "max_entries": int(entry.get("max_entries", 0)),
            "bytes_memlock": int(entry.get("bytes_memlock", 0)),
            "owner_prog_type": str(entry.get("owner_prog_type", "")),
            "owner_jited": bool(entry.get("owner_jited", False)),
            "frozen": int(entry.get("frozen", 0)),
            "pinned": list(_pinned_paths(entry)),
        }
    )


def bpf_link_signature(
    entry: Mapping[str, object], programs: Mapping[int, Mapping[str, object]]
) -> str:
    normalized = {
        str(key): value
        for key, value in entry.items()
        if key not in {"id", "prog_id"}
    }
    program_id = entry.get("prog_id")
    if isinstance(program_id, int) and program_id in programs:
        normalized["program"] = json.loads(
            bpf_program_signature(programs[program_id])
        )
    else:
        normalized["program"] = {"missing_prog_id": program_id}
    return _signature_text(normalized)


def _known_system_program(entry: Mapping[str, object]) -> bool:
    kind = str(entry.get("type", ""))
    name = str(entry.get("name", ""))
    return (kind == "cgroup_device" and name == "sd_devices") or (
        kind == "cgroup_skb" and name in {"sd_fw_ingress", "sd_fw_egress"}
    )


def _counter_delta(before: Counter[str], after: Counter[str]) -> Dict[str, object]:
    removed = sorted((before - after).items())
    added = sorted((after - before).items())
    return {
        "removed": [{"signature": signature, "count": count} for signature, count in removed],
        "added": [{"signature": signature, "count": count} for signature, count in added],
    }


def compare_bpf_inventories(
    before: Mapping[str, Sequence[Mapping[str, object]]],
    after: Mapping[str, Sequence[Mapping[str, object]]],
) -> Dict[str, object]:
    before_programs = {
        int(entry["id"]): entry
        for entry in before.get("prog", [])
        if isinstance(entry.get("id"), int)
    }
    after_programs = {
        int(entry["id"]): entry
        for entry in after.get("prog", [])
        if isinstance(entry.get("id"), int)
    }
    strict_before_programs = Counter(
        bpf_program_signature(entry)
        for entry in before.get("prog", [])
        if not _known_system_program(entry)
    )
    strict_after_programs = Counter(
        bpf_program_signature(entry)
        for entry in after.get("prog", [])
        if not _known_system_program(entry)
    )
    system_before = Counter(
        bpf_program_signature(entry)
        for entry in before.get("prog", [])
        if _known_system_program(entry)
    )
    system_after = Counter(
        bpf_program_signature(entry)
        for entry in after.get("prog", [])
        if _known_system_program(entry)
    )
    before_maps = Counter(bpf_map_signature(entry) for entry in before.get("map", []))
    after_maps = Counter(bpf_map_signature(entry) for entry in after.get("map", []))
    before_links = Counter(
        bpf_link_signature(entry, before_programs) for entry in before.get("link", [])
    )
    after_links = Counter(
        bpf_link_signature(entry, after_programs) for entry in after.get("link", [])
    )
    differences: Dict[str, object] = {}
    for label, old, new in (
        ("programs", strict_before_programs, strict_after_programs),
        ("maps", before_maps, after_maps),
        ("links", before_links, after_links),
    ):
        if old != new:
            differences[label] = _counter_delta(old, new)
    evidence: Dict[str, object] = {
        "schema": "nodrop.benchmark.bpf-restoration/v1",
        "status": "restored" if not differences else "changed",
        "differences": differences,
        "known_system_program_churn": _counter_delta(system_before, system_after),
    }
    return evidence


def _duration_us(text: str) -> float:
    match = re.fullmatch(r"\s*([0-9]+(?:\.[0-9]+)?)\s*(ns|us|ms|s)\s*", text)
    if not match:
        raise ValueError(f"invalid latency value: {text!r}")
    value = float(match.group(1))
    scale = {"ns": 0.001, "us": 1.0, "ms": 1000.0, "s": 1_000_000.0}
    return value * scale[match.group(2)]


def _wrk_optional_error_line(
    text: str, marker: str, pattern: str, label: str
) -> Optional[re.Match[str]]:
    lines = [line.strip() for line in text.splitlines() if marker in line]
    if len(lines) > 1:
        raise RuntimeError(f"wrk output contains duplicate {label} lines")
    if not lines:
        return None
    match = re.fullmatch(pattern, lines[0])
    if match is None:
        raise RuntimeError(f"wrk output contains malformed {label} evidence")
    return match


def parse_wrk_output(text: str) -> WorkloadResult:
    status_errors = _wrk_optional_error_line(
        text,
        "Non-2xx or 3xx responses",
        r"Non-2xx or 3xx responses:\s*([0-9]+)",
        "non-2xx/3xx response",
    )
    if status_errors is not None and int(status_errors.group(1)) != 0:
        raise RuntimeError(
            "wrk reported non-2xx/3xx responses: " + status_errors.group(1)
        )
    socket_errors = _wrk_optional_error_line(
        text,
        "Socket errors",
        (
            r"Socket errors:\s*connect\s+([0-9]+),\s*read\s+([0-9]+),\s*"
            r"write\s+([0-9]+),\s*timeout\s+([0-9]+)"
        ),
        "socket error",
    )
    if socket_errors is not None:
        counts = tuple(int(socket_errors.group(index)) for index in range(1, 5))
        if any(counts):
            raise RuntimeError(
                "wrk reported socket errors: "
                f"connect={counts[0]},read={counts[1]},"
                f"write={counts[2]},timeout={counts[3]}"
            )
    rate = re.search(r"Requests/sec:\s*([0-9]+(?:\.[0-9]+)?)", text)
    if not rate:
        raise RuntimeError("wrk output is missing Requests/sec")
    exact = {
        int(match.group(1)): float(match.group(2))
        for match in re.finditer(
            r"^nodrop_latency_p(50|95|99)_us=([0-9]+(?:\.[0-9]+)?)$",
            text,
            re.MULTILINE,
        )
    }
    if set(exact) == {50, 95, 99}:
        return WorkloadResult(
            throughput_metric="requests_per_sec",
            throughput_value=float(rate.group(1)),
            latency_method="wrk-histogram-lua",
            latency_p50_us=exact[50],
            latency_p95_us=exact[95],
            latency_p99_us=exact[99],
        )
    percentiles: Dict[int, float] = {}
    for match in re.finditer(
        r"^\s*(50|75|90|95|99)%\s+([0-9]+(?:\.[0-9]+)?(?:ns|us|ms|s))\s*$",
        text,
        re.MULTILINE,
    ):
        percentiles[int(match.group(1))] = _duration_us(match.group(2))
    missing = [value for value in (50, 90, 99) if value not in percentiles]
    if missing:
        raise RuntimeError(f"wrk --latency output is missing percentiles: {missing}")
    if 95 in percentiles:
        p95 = percentiles[95]
        method = "wrk-latency-distribution"
    else:
        # Upstream wrk reports 90 and 99 but not 95.  Preserve that fact rather
        # than labelling either endpoint as an exact P95.
        p95 = percentiles[90] + (percentiles[99] - percentiles[90]) * (5.0 / 9.0)
        method = "wrk-linear-interpolation-p90-p99"
    return WorkloadResult(
        throughput_metric="requests_per_sec",
        throughput_value=float(rate.group(1)),
        latency_method=method,
        latency_p50_us=percentiles[50],
        latency_p95_us=p95,
        latency_p99_us=percentiles[99],
    )


def parse_redis_output(text: str, expected_operation: str) -> WorkloadResult:
    expected = expected_operation.upper()
    title = re.search(r"^======\s+([^=]+?)\s+======$", text, re.MULTILINE)
    if not title or title.group(1).strip().upper() != expected:
        raise RuntimeError(f"redis output is missing the {expected} report")
    rate = re.search(
        r"^([0-9]+(?:\.[0-9]+)?) requests per second$", text, re.MULTILINE
    )
    if not rate:
        raise RuntimeError("redis output is missing requests per second")
    buckets = [
        (float(match.group(1)), float(match.group(2)) * 1000.0)
        for match in re.finditer(
            r"^([0-9]+(?:\.[0-9]+)?)% <= ([0-9]+(?:\.[0-9]+)?) milliseconds$",
            text,
            re.MULTILINE,
        )
    ]
    if not buckets:
        raise RuntimeError("redis output is missing cumulative latency buckets")

    def nearest_rank(target: float) -> float:
        for cumulative, latency_us in buckets:
            if cumulative >= target:
                return latency_us
        raise RuntimeError(f"redis latency distribution does not reach P{target:g}")

    return WorkloadResult(
        throughput_metric="requests_per_sec",
        throughput_value=float(rate.group(1)),
        latency_method="redis-benchmark-cumulative-histogram",
        latency_p50_us=nearest_rank(50.0),
        latency_p95_us=nearest_rank(95.0),
        latency_p99_us=nearest_rank(99.0),
    )


def _redis_unix_listener_identity(
    unix_table: str, redis_socket: Path
) -> Dict[str, object]:
    """Return the unique accepting stream listener for ``redis_socket``.

    Linux keeps the bound pathname on accepted AF_UNIX stream sockets.  Those
    connected rows are legitimate siblings of the listening row, so pathname
    uniqueness is not an ownership proof.  The SO_ACCEPTCON flag identifies
    the listener; its stream type and unconnected listener state are then
    checked exactly.
    """

    accepting: List[Dict[str, object]] = []
    socket_path = str(redis_socket)
    for line in unix_table.splitlines()[1:]:
        columns = line.split(maxsplit=7)
        if len(columns) != 8 or columns[7] != socket_path:
            continue
        try:
            flags = int(columns[3], 16)
            inode = int(columns[6], 10)
        except ValueError as exc:
            raise RuntimeError(
                "Redis case-owned socket table row is malformed"
            ) from exc
        if flags & UNIX_ACCEPTCON_FLAG:
            if inode <= 0:
                raise RuntimeError(
                    "Redis case-owned unix socket listener inode is invalid"
                )
            accepting.append(
                {
                    "socket_inode": inode,
                    "socket_flags": columns[3],
                    "socket_type": columns[4],
                    "socket_state": columns[5],
                }
            )

    if not accepting:
        raise RuntimeError(
            "Redis case-owned stream listener is missing from the unix socket table"
        )
    if len(accepting) != 1:
        raise RuntimeError(
            "Redis case-owned unix socket has multiple listener identities"
        )
    listener = accepting[0]
    if (
        listener["socket_type"] != UNIX_STREAM_SOCKET_TYPE
        or listener["socket_state"] != UNIX_LISTENER_STATE
    ):
        raise RuntimeError(
            "Redis case-owned unix socket listener type or state is invalid"
        )
    listener["socket_listener"] = True
    return listener


def parse_sysdig_stats(text: str) -> Dict[str, Optional[int]]:
    """Return Sysdig's native counters without inventing conservation semantics."""
    driver = re.search(r"Driver Events:\s*([0-9]+)", text, re.IGNORECASE)
    captured = re.search(
        r"(?:Captured Events|Events captured):\s*([0-9]+)", text, re.IGNORECASE
    )
    dropped = re.search(
        r"(?:Driver Drops|Events dropped):\s*([0-9]+)", text, re.IGNORECASE
    )
    missing = []
    if not captured:
        missing.append("captured events")
    if not dropped:
        missing.append("dropped events")
    if missing:
        raise RuntimeError(
            "Sysdig output is missing required statistics: " + ", ".join(missing)
        )
    assert captured is not None and dropped is not None
    return {
        "driver_events": int(driver.group(1)) if driver else None,
        "captured_events": int(captured.group(1)),
        "driver_drops": int(dropped.group(1)),
    }


def sysdig_capture_row_fields(
    stats: Mapping[str, Optional[int]],
) -> Dict[str, object]:
    """Map native Sysdig counters into the stable TSV columns.

    The legacy column names are retained for v1 table compatibility only.
    Driver Events, Captured Events, and Driver Drops have distinct native
    meanings and are not treated as a conservation equation.  Completeness is
    established exclusively by the common-event oracle.
    """
    return {
        "capture_seen": (
            "" if stats.get("driver_events") is None else stats["driver_events"]
        ),
        "capture_success": stats["captured_events"],
        "capture_drops": stats["driver_drops"],
        "capture_success_ratio": "",
    }


def parse_completion_receipt(path: Path, expected_run_id: str) -> Dict[str, object]:
    """Parse the control-plane verified final NoDrop conservation receipt."""
    if re.fullmatch(r"[0-9a-f]{32}", expected_run_id) is None:
        raise RuntimeError("invalid NoDrop completion run ID")
    expected_path = Path(
        f"/tmp/nodrop_bpf/collector-{expected_run_id}.completion.env"
    )
    try:
        resolved = path.resolve(strict=True)
        metadata = path.lstat()
    except OSError as exc:
        raise RuntimeError(f"NoDrop completion receipt is unavailable: {exc}") from exc
    if resolved != expected_path or path.is_symlink() or not path.is_file():
        raise RuntimeError("NoDrop completion receipt path is not owned by the run")
    if metadata.st_size <= 0 or metadata.st_size > 16384:
        raise RuntimeError("NoDrop completion receipt size is invalid")
    values = parse_key_values(path.read_text(encoding="utf-8", errors="strict"))
    if values.get("schema") != COMPLETION_SCHEMA:
        raise RuntimeError("NoDrop completion receipt schema is invalid")
    if values.get("run_id") != expected_run_id or values.get("status") != "success":
        raise RuntimeError("NoDrop completion receipt identity or status is invalid")
    missing = [key for key in COMPLETION_NUMERIC_FIELDS if key not in values]
    invalid = [
        key
        for key in COMPLETION_NUMERIC_FIELDS
        if key in values and not values[key].isdigit()
    ]
    if missing or invalid:
        raise RuntimeError(
            "NoDrop completion receipt counters are incomplete: "
            f"missing={','.join(missing)} invalid={','.join(invalid)}"
        )
    result: Dict[str, object] = {
        "schema": values["schema"],
        "run_id": values["run_id"],
        "status": values["status"],
    }
    result.update({key: int(values[key]) for key in COMPLETION_NUMERIC_FIELDS})
    return result


def sysdig_capture_command(sysdig_bin: Path, mode: str, capture_path: Path) -> List[str]:
    command = [str(sysdig_bin)]
    if mode == "sysdig-modern-bpf":
        command.append("--modern-bpf")
    elif mode != "sysdig-kmod":
        raise ValueError(f"unsupported Sysdig mode: {mode}")
    command.extend(("-v", "-s", str(SNAPLEN), "-w", str(capture_path)))
    return command


def sysdig_capture_environment(
    source: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Return an environment that cannot override the selected Sysdig driver."""
    env = dict(os.environ if source is None else source)
    for name in SYSDIG_DRIVER_OVERRIDE_ENV:
        env.pop(name, None)
    return env


def _canonical_json_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
    ).hexdigest()


def _parse_ssh_connection(value: str) -> Dict[str, object]:
    fields = value.split()
    if len(fields) != 4:
        raise RuntimeError("SSH_CONNECTION must contain exactly four fields")
    peer_text, peer_port_text, local_text, server_port_text = fields
    try:
        peer = ipaddress.ip_address(peer_text)
        local = ipaddress.ip_address(local_text)
        peer_port = int(peer_port_text)
        server_port = int(server_port_text)
    except ValueError as exc:
        raise RuntimeError(f"invalid SSH_CONNECTION identity: {exc}") from exc
    if peer.version != local.version:
        raise RuntimeError("SSH_CONNECTION peer and local address families differ")
    if not (1 <= peer_port <= 65535 and 1 <= server_port <= 65535):
        raise RuntimeError("SSH_CONNECTION ports are outside 1..65535")
    return {
        "peer_address": peer.compressed,
        "peer_family": f"ipv{peer.version}",
        "install_client_port": peer_port,
        "local_address": local.compressed,
        "server_port": server_port,
    }


def _run_nft(
    arguments: Sequence[str], *, input_text: Optional[str] = None
) -> subprocess.CompletedProcess[str]:
    environment = dict(os.environ)
    environment["LC_ALL"] = "C"
    return subprocess.run(
        ["nft", *arguments],
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        check=False,
        timeout=20,
    )


def _nft_json(arguments: Sequence[str]) -> Dict[str, object]:
    result = _run_nft(["--json", *arguments])
    if result.returncode != 0:
        raise RuntimeError(
            "nft query failed: " + (result.stderr or result.stdout).strip()
        )
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"nft returned invalid JSON: {exc}") from exc
    if not isinstance(value, dict) or not isinstance(value.get("nftables"), list):
        raise RuntimeError("nft JSON document is malformed")
    return value


def _nft_stateless_ruleset() -> Dict[str, object]:
    document = copy.deepcopy(
        _nft_json(
            [
                "--stateless",
                "list",
                "table",
                EGRESS_TABLE_FAMILY,
                EGRESS_TABLE_NAME,
            ]
        )
    )
    for entry in document["nftables"]:
        if not isinstance(entry, dict):
            continue
        counter = entry.get("counter")
        if isinstance(counter, dict):
            counter.pop("bytes", None)
            counter.pop("packets", None)
    return document


def _nft_counter_packets(name: str) -> int:
    value = _nft_json(
        [
            "list",
            "counter",
            EGRESS_TABLE_FAMILY,
            EGRESS_TABLE_NAME,
            name,
        ]
    )
    counters = [
        entry.get("counter")
        for entry in value["nftables"]
        if isinstance(entry, dict) and isinstance(entry.get("counter"), dict)
    ]
    if len(counters) != 1 or counters[0].get("name") != name:
        raise RuntimeError(f"nft counter identity is ambiguous: {name}")
    packets = counters[0].get("packets")
    if not isinstance(packets, int) or packets < 0:
        raise RuntimeError(f"nft counter packet count is invalid: {name}")
    return packets


def _nft_ruleset_objects(
    document: Mapping[str, object], kind: str
) -> List[Dict[str, object]]:
    entries = document.get("nftables")
    if not isinstance(entries, list):
        raise RuntimeError("nft ruleset lacks the nftables array")
    result: List[Dict[str, object]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise RuntimeError("nft ruleset contains a non-object entry")
        value = entry.get(kind)
        if isinstance(value, dict):
            result.append(value)
    return result


def _validate_nft_ruleset(
    document: Mapping[str, object], evidence: Mapping[str, object]
) -> None:
    entries = document.get("nftables")
    if not isinstance(entries, list):
        raise RuntimeError("nft ruleset lacks the nftables array")
    allowed_kinds = {"metainfo", "table", "chain", "counter", "rule"}
    for entry in entries:
        if not isinstance(entry, dict) or len(entry) != 1:
            raise RuntimeError("nft ruleset entry is not a single typed object")
        if next(iter(entry)) not in allowed_kinds:
            raise RuntimeError("nft isolation table contains an unexpected object")

    table_contract = evidence.get("table")
    ssh_contract = evidence.get("ssh")
    if not isinstance(table_contract, dict) or not isinstance(ssh_contract, dict):
        raise RuntimeError("egress isolation evidence lacks table or SSH identity")
    owner = str(evidence.get("owner_run_id", ""))
    table_comment = f"owner={owner};schema={EGRESS_ISOLATION_SCHEMA}"
    tables = _nft_ruleset_objects(document, "table")
    if len(tables) != 1 or any(
        table.get("family") != EGRESS_TABLE_FAMILY
        or table.get("name") != EGRESS_TABLE_NAME
        or table.get("comment") != table_comment
        for table in tables
    ):
        raise RuntimeError("nft isolation table identity differs")

    chains = _nft_ruleset_objects(document, "chain")
    if len(chains) != 1:
        raise RuntimeError("nft isolation table must contain one chain")
    chain = chains[0]
    try:
        priority = int(chain.get("prio"))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("nft isolation priority is malformed") from exc
    if (
        chain.get("family") != EGRESS_TABLE_FAMILY
        or chain.get("table") != EGRESS_TABLE_NAME
        or chain.get("name") != EGRESS_OUTPUT_CHAIN
        or chain.get("type") != "filter"
        or chain.get("hook") != "output"
        or priority != EGRESS_OUTPUT_PRIORITY
        or chain.get("policy") != "drop"
        or chain.get("comment") != "NoDrop formal benchmark fail-closed egress"
    ):
        raise RuntimeError("nft isolation output chain differs")

    counters = _nft_ruleset_objects(document, "counter")
    counter_by_name = {str(item.get("name", "")): item for item in counters}
    if set(counter_by_name) != set(EGRESS_BLOCK_COUNTERS.values()):
        raise RuntimeError("nft isolation blocked-counter inventory differs")
    for family, name in EGRESS_BLOCK_COUNTERS.items():
        counter = counter_by_name[name]
        if (
            counter.get("family") != EGRESS_TABLE_FAMILY
            or counter.get("table") != EGRESS_TABLE_NAME
            or counter.get("comment") != f"blocked {family} egress"
        ):
            raise RuntimeError(f"nft isolation counter differs: {name}")

    rules = _nft_ruleset_objects(document, "rule")
    peer_family = str(ssh_contract.get("peer_family", ""))
    ssh_comment = EGRESS_RULE_COMMENTS.get(f"ssh_{peer_family}")
    expected_comments = {
        EGRESS_RULE_COMMENTS["loopback"],
        EGRESS_RULE_COMMENTS["reject_ipv4"],
        EGRESS_RULE_COMMENTS["reject_ipv6"],
        ssh_comment,
    }
    if None in expected_comments:
        raise RuntimeError("nft isolation SSH family is unsupported")
    rule_by_comment = {str(item.get("comment", "")): item for item in rules}
    if len(rules) != len(expected_comments) or set(rule_by_comment) != expected_comments:
        raise RuntimeError("nft isolation rule inventory differs")
    for rule in rules:
        if (
            rule.get("family") != EGRESS_TABLE_FAMILY
            or rule.get("table") != EGRESS_TABLE_NAME
            or rule.get("chain") != EGRESS_OUTPUT_CHAIN
            or not isinstance(rule.get("expr"), list)
        ):
            raise RuntimeError("nft isolation rule placement is malformed")

    def expression_text(comment: str) -> str:
        return json.dumps(
            rule_by_comment[comment].get("expr"),
            sort_keys=True,
            separators=(",", ":"),
        )

    loopback = expression_text(EGRESS_RULE_COMMENTS["loopback"])
    if not all(token in loopback for token in ('"oifname"', '"lo"', '"accept"')):
        raise RuntimeError("nft loopback allow rule differs")
    ssh_rule = expression_text(str(ssh_comment))
    for token in (
        json.dumps(ssh_contract.get("peer_address")),
        json.dumps(ssh_contract.get("local_address")),
        str(ssh_contract.get("server_port")),
        '"established"',
        '"related"',
        '"accept"',
    ):
        if token not in ssh_rule:
            raise RuntimeError("nft authenticated SSH allow rule differs")
    for family in ("ipv4", "ipv6"):
        reject = expression_text(EGRESS_RULE_COMMENTS[f"reject_{family}"])
        if not all(
            token in reject
            for token in (
                json.dumps(family),
                json.dumps(EGRESS_BLOCK_COUNTERS[family]),
                '"reject"',
            )
        ) or '"accept"' in reject:
            raise RuntimeError(f"nft {family} reject rule differs")


def guest_egress_nft_script(owner_run_id: str, ssh: Mapping[str, object]) -> str:
    if re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}", owner_run_id) is None:
        raise RuntimeError("egress isolation owner run ID is invalid")
    family = str(ssh.get("peer_family", ""))
    if family not in ("ipv4", "ipv6"):
        raise RuntimeError("egress isolation supports only IPv4 or IPv6 SSH")
    address_keyword = "ip" if family == "ipv4" else "ip6"
    table_comment = f"owner={owner_run_id};schema={EGRESS_ISOLATION_SCHEMA}"
    ssh_comment = EGRESS_RULE_COMMENTS[f"ssh_{family}"]
    return "\n".join(
        (
            f'add table {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {{ comment "{table_comment}"; }}',
            f'add counter {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_BLOCK_COUNTERS["ipv4"]} {{ comment "blocked ipv4 egress"; }}',
            f'add counter {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_BLOCK_COUNTERS["ipv6"]} {{ comment "blocked ipv6 egress"; }}',
            f'add chain {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_OUTPUT_CHAIN} {{ type filter hook output priority {EGRESS_OUTPUT_PRIORITY}; policy drop; comment "NoDrop formal benchmark fail-closed egress"; }}',
            f'add rule {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_OUTPUT_CHAIN} oifname "lo" counter accept comment "{EGRESS_RULE_COMMENTS["loopback"]}"',
            f'add rule {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_OUTPUT_CHAIN} meta nfproto {family} {address_keyword} saddr {ssh["local_address"]} {address_keyword} daddr {ssh["peer_address"]} tcp sport {ssh["server_port"]} ct state established,related counter accept comment "{ssh_comment}"',
            f'add rule {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_OUTPUT_CHAIN} meta nfproto ipv4 counter name {EGRESS_BLOCK_COUNTERS["ipv4"]} reject with icmp type admin-prohibited comment "{EGRESS_RULE_COMMENTS["reject_ipv4"]}"',
            f'add rule {EGRESS_TABLE_FAMILY} {EGRESS_TABLE_NAME} {EGRESS_OUTPUT_CHAIN} meta nfproto ipv6 counter name {EGRESS_BLOCK_COUNTERS["ipv6"]} reject with icmpv6 type admin-prohibited comment "{EGRESS_RULE_COMMENTS["reject_ipv6"]}"',
            "",
        )
    )


def _probe_interface_index(local_address: str) -> int:
    result = subprocess.run(
        ["ip", "--json", "address", "show"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=20,
    )
    if result.returncode != 0:
        raise RuntimeError("cannot inspect Guest interfaces for IPv6 probe")
    try:
        interfaces = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("ip address returned invalid JSON") from exc
    for interface in interfaces if isinstance(interfaces, list) else ():
        if not isinstance(interface, dict):
            continue
        for address in interface.get("addr_info", ()):
            if isinstance(address, dict) and address.get("local") == local_address:
                index = interface.get("ifindex")
                if isinstance(index, int) and index > 0:
                    return index
    raise RuntimeError("cannot bind the IPv6 blocked probe to the SSH interface")


def _blocked_probe(
    family: str, owner_run_id: str, ssh: Mapping[str, object]
) -> Dict[str, object]:
    counter_name = EGRESS_BLOCK_COUNTERS[family]
    before = _nft_counter_packets(counter_name)
    send_result = "send-returned"
    interface_index = 0
    sock_family = socket.AF_INET if family == "ipv4" else socket.AF_INET6
    destination = EGRESS_IPV4_PROBE if family == "ipv4" else EGRESS_IPV6_PROBE
    sock = socket.socket(sock_family, socket.SOCK_DGRAM)
    try:
        if family == "ipv4":
            target: object = (destination, EGRESS_PROBE_PORT)
        else:
            interface_index = _probe_interface_index(str(ssh["local_address"]))
            target = (destination, EGRESS_PROBE_PORT, 0, interface_index)
        try:
            sock.sendto(
                ("nodrop-offline-probe:" + owner_run_id).encode("ascii"), target
            )
        except OSError as exc:
            send_result = f"socket-error-{exc.errno or 0}"
    finally:
        sock.close()
    after = before
    for _ in range(20):
        after = _nft_counter_packets(counter_name)
        if after > before:
            break
        time.sleep(0.01)
    if after <= before:
        raise RuntimeError(f"{family} blocked probe did not increment its nft counter")
    return {
        "status": "blocked-counter-confirmed",
        "destination": destination,
        "port": EGRESS_PROBE_PORT,
        "interface_index": interface_index,
        "counter": counter_name,
        "before_packets": before,
        "after_packets": after,
        "delta_packets": after - before,
        "send_result": send_result,
    }


def _validate_guest_marker(path: Path, owner_run_id: str) -> Dict[str, object]:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0:
        raise RuntimeError("Guest marker must be a root-owned regular file")
    if stat.S_IMODE(metadata.st_mode) != 0o644:
        raise RuntimeError("Guest marker permissions must be 0644")
    expected = f"nodrop-bpf-lab:{owner_run_id}\n"
    if path.read_text(encoding="utf-8") != expected:
        raise RuntimeError("Guest marker does not authenticate this run ID")
    return {
        "path": str(path),
        "sha256": sha256_file(path),
        "uid": metadata.st_uid,
        "mode": "0644",
    }


def install_guest_egress_isolation(
    evidence_path: Path,
    *,
    owner_run_id: str,
    vm_name: str,
    snapshot_name: str,
    guest_marker: Path,
    ssh_connection: str,
) -> Dict[str, object]:
    if os.geteuid() != 0:
        raise RuntimeError("Guest egress isolation installation requires root")
    if vm_name != "nodrop-compare-68" or snapshot_name != "clean":
        raise RuntimeError("Guest egress isolation is restricted to the formal comparison VM")
    if os.path.lexists(evidence_path):
        raise RuntimeError("Guest egress isolation evidence path already exists")
    marker = _validate_guest_marker(guest_marker, owner_run_id)
    ssh = _parse_ssh_connection(ssh_connection)
    version = _run_nft(["--version"])
    if version.returncode != 0:
        raise RuntimeError("formal Guest is missing a working nft command")
    existing = _run_nft(
        ["list", "table", EGRESS_TABLE_FAMILY, EGRESS_TABLE_NAME]
    )
    if existing.returncode == 0:
        raise RuntimeError("refusing pre-existing nft egress-isolation ownership")
    missing_text = (existing.stderr or existing.stdout).lower()
    if "no such file" not in missing_text:
        raise RuntimeError("cannot prove the nft egress-isolation table is absent")
    transaction = _run_nft(
        ["--file", "-"],
        input_text=guest_egress_nft_script(owner_run_id, ssh),
    )
    if transaction.returncode != 0:
        raise RuntimeError(
            "cannot install nft egress isolation: "
            + (transaction.stderr or transaction.stdout).strip()
        )
    ruleset = _nft_stateless_ruleset()
    provisional: Dict[str, object] = {
        "owner_run_id": owner_run_id,
        "table": {},
        "ssh": ssh,
    }
    _validate_nft_ruleset(ruleset, provisional)
    probes = {
        family: _blocked_probe(family, owner_run_id, ssh)
        for family in ("ipv4", "ipv6")
    }
    ruleset = _nft_stateless_ruleset()
    ruleset_sha256 = _canonical_json_sha256(ruleset)
    evidence: Dict[str, object] = {
        "schema": EGRESS_ISOLATION_SCHEMA,
        "status": "active",
        "required": True,
        "owner_run_id": owner_run_id,
        "vm": vm_name,
        "snapshot": snapshot_name,
        "installed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "nft_version": version.stdout.strip(),
        "guest_marker": marker,
        "table": {
            "family": EGRESS_TABLE_FAMILY,
            "name": EGRESS_TABLE_NAME,
            "chain": EGRESS_OUTPUT_CHAIN,
            "hook": "output",
            "priority": EGRESS_OUTPUT_PRIORITY,
            "policy": "drop",
            "owner_comment": (
                f"owner={owner_run_id};schema={EGRESS_ISOLATION_SCHEMA}"
            ),
            "blocked_counters": dict(EGRESS_BLOCK_COUNTERS),
        },
        "ssh": ssh,
        "contract": {
            "allowed": ["loopback", "authenticated-ssh-peer-established"],
            "established_scope": "exact-ssh-peer-only",
            "rejected": ["all-other-ipv4", "all-other-ipv6"],
            "probe": "per-family-named-counter-delta/v1",
            "restore": "host-clean-snapshot",
            "removal": "clean-snapshot-revert-only",
        },
        "ruleset": {
            "stateless_sha256": ruleset_sha256,
            "stateless": ruleset,
        },
        "blocked_probes": probes,
    }
    _validate_nft_ruleset(ruleset, evidence)
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(evidence_path, evidence)
    os.chmod(evidence_path, 0o644)
    return evidence


def guest_egress_fingerprint_identity(
    evidence: Mapping[str, object]
) -> Dict[str, object]:
    if evidence.get("required") is False:
        expected = {
            "schema": EGRESS_ISOLATION_SCHEMA,
            "status": "not-required-smoke",
            "required": False,
            "reason": "functional smoke permits live Guest networking",
            "restore": "live",
        }
        if dict(evidence) != expected:
            raise RuntimeError("smoke egress-isolation evidence differs")
        return dict(expected)
    validate_guest_egress_isolation_evidence(evidence)
    ssh = evidence["ssh"]
    table = evidence["table"]
    contract = evidence["contract"]
    identity = {
        "schema": EGRESS_ISOLATION_SCHEMA,
        "required": True,
        "status": "active",
        "nft_version": evidence["nft_version"],
        "table": {
            key: table[key]
            for key in ("family", "name", "chain", "hook", "priority", "policy")
        },
        "ssh_management": {
            key: ssh[key]
            for key in (
                "peer_address",
                "peer_family",
                "local_address",
                "server_port",
            )
        },
        "contract": contract,
    }
    identity["contract_sha256"] = _canonical_json_sha256(identity)
    return identity


def validate_guest_egress_isolation_evidence(
    evidence: Mapping[str, object],
    *,
    expected_run_id: Optional[str] = None,
    expected_vm: Optional[str] = None,
    expected_snapshot: Optional[str] = None,
) -> Dict[str, object]:
    expected_fields = {
        "schema",
        "status",
        "required",
        "owner_run_id",
        "vm",
        "snapshot",
        "installed_at",
        "nft_version",
        "guest_marker",
        "table",
        "ssh",
        "contract",
        "ruleset",
        "blocked_probes",
    }
    if set(evidence) != expected_fields:
        raise RuntimeError("Guest egress-isolation evidence field set differs")
    owner = str(evidence.get("owner_run_id", ""))
    if (
        evidence.get("schema") != EGRESS_ISOLATION_SCHEMA
        or evidence.get("status") != "active"
        or evidence.get("required") is not True
        or re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}", owner) is None
        or not str(evidence.get("nft_version", "")).startswith("nftables v")
    ):
        raise RuntimeError("Guest egress-isolation identity is invalid")
    if expected_run_id is not None and owner != expected_run_id:
        raise RuntimeError("Guest egress-isolation owner differs from the run")
    if expected_vm is not None and evidence.get("vm") != expected_vm:
        raise RuntimeError("Guest egress-isolation VM differs")
    if expected_snapshot is not None and evidence.get("snapshot") != expected_snapshot:
        raise RuntimeError("Guest egress-isolation snapshot differs")
    try:
        dt.datetime.fromisoformat(str(evidence.get("installed_at", "")))
    except ValueError as exc:
        raise RuntimeError("Guest egress-isolation timestamp is invalid") from exc
    marker = evidence.get("guest_marker")
    if (
        not isinstance(marker, dict)
        or set(marker) != {"path", "sha256", "uid", "mode"}
        or marker.get("path") != "/run/nodrop-bpf-lab-guest"
        or re.fullmatch(r"[0-9a-f]{64}", str(marker.get("sha256", ""))) is None
        or marker.get("uid") != 0
        or marker.get("mode") != "0644"
    ):
        raise RuntimeError("Guest egress-isolation marker evidence is invalid")
    table = evidence.get("table")
    expected_table = {
        "family": EGRESS_TABLE_FAMILY,
        "name": EGRESS_TABLE_NAME,
        "chain": EGRESS_OUTPUT_CHAIN,
        "hook": "output",
        "priority": EGRESS_OUTPUT_PRIORITY,
        "policy": "drop",
        "owner_comment": f"owner={owner};schema={EGRESS_ISOLATION_SCHEMA}",
        "blocked_counters": dict(EGRESS_BLOCK_COUNTERS),
    }
    if table != expected_table:
        raise RuntimeError("Guest egress-isolation table contract differs")
    ssh = evidence.get("ssh")
    if not isinstance(ssh, dict) or set(ssh) != {
        "peer_address",
        "peer_family",
        "install_client_port",
        "local_address",
        "server_port",
    }:
        raise RuntimeError("Guest egress-isolation SSH evidence is malformed")
    parsed = _parse_ssh_connection(
        f'{ssh.get("peer_address")} {ssh.get("install_client_port")} '
        f'{ssh.get("local_address")} {ssh.get("server_port")}'
    )
    if parsed != ssh:
        raise RuntimeError("Guest egress-isolation SSH identity is stale")
    expected_contract = {
        "allowed": ["loopback", "authenticated-ssh-peer-established"],
        "established_scope": "exact-ssh-peer-only",
        "rejected": ["all-other-ipv4", "all-other-ipv6"],
        "probe": "per-family-named-counter-delta/v1",
        "restore": "host-clean-snapshot",
        "removal": "clean-snapshot-revert-only",
    }
    if evidence.get("contract") != expected_contract:
        raise RuntimeError("Guest egress-isolation allow/reject contract differs")
    ruleset = evidence.get("ruleset")
    if not isinstance(ruleset, dict) or set(ruleset) != {
        "stateless_sha256",
        "stateless",
    }:
        raise RuntimeError("Guest egress-isolation ruleset evidence is malformed")
    document = ruleset.get("stateless")
    if (
        not isinstance(document, dict)
        or ruleset.get("stateless_sha256") != _canonical_json_sha256(document)
    ):
        raise RuntimeError("Guest egress-isolation ruleset digest is stale")
    _validate_nft_ruleset(document, evidence)
    probes = evidence.get("blocked_probes")
    if not isinstance(probes, dict) or set(probes) != {"ipv4", "ipv6"}:
        raise RuntimeError("Guest egress-isolation blocked probes are incomplete")
    for family, destination in (
        ("ipv4", EGRESS_IPV4_PROBE),
        ("ipv6", EGRESS_IPV6_PROBE),
    ):
        probe = probes.get(family)
        if not isinstance(probe, dict) or set(probe) != {
            "status",
            "destination",
            "port",
            "interface_index",
            "counter",
            "before_packets",
            "after_packets",
            "delta_packets",
            "send_result",
        }:
            raise RuntimeError(f"Guest {family} blocked probe is malformed")
        before = probe.get("before_packets")
        after = probe.get("after_packets")
        delta = probe.get("delta_packets")
        if (
            probe.get("status") != "blocked-counter-confirmed"
            or probe.get("destination") != destination
            or probe.get("port") != EGRESS_PROBE_PORT
            or probe.get("counter") != EGRESS_BLOCK_COUNTERS[family]
            or not isinstance(before, int)
            or not isinstance(after, int)
            or not isinstance(delta, int)
            or before < 0
            or after <= before
            or delta != after - before
            or not isinstance(probe.get("interface_index"), int)
            or (family == "ipv6" and probe.get("interface_index", 0) <= 0)
            or (family == "ipv4" and probe.get("interface_index") != 0)
            or not str(probe.get("send_result", ""))
        ):
            raise RuntimeError(f"Guest {family} blocked probe did not prove rejection")
    return dict(evidence)


def verify_guest_egress_isolation(
    evidence_path: Path,
    *,
    expected_run_id: str,
    expected_vm: str,
    expected_snapshot: str,
    ssh_connection: str,
) -> Dict[str, object]:
    if os.geteuid() != 0:
        raise RuntimeError("Guest egress isolation verification requires root")
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    validate_guest_egress_isolation_evidence(
        evidence,
        expected_run_id=expected_run_id,
        expected_vm=expected_vm,
        expected_snapshot=expected_snapshot,
    )
    current_ssh = _parse_ssh_connection(ssh_connection)
    installed_ssh = evidence["ssh"]
    for field in ("peer_address", "peer_family", "local_address", "server_port"):
        if current_ssh[field] != installed_ssh[field]:
            raise RuntimeError("live SSH management peer differs from isolation evidence")
    live_ruleset = _nft_stateless_ruleset()
    _validate_nft_ruleset(live_ruleset, evidence)
    live_sha256 = _canonical_json_sha256(live_ruleset)
    if live_sha256 != evidence["ruleset"]["stateless_sha256"]:
        raise RuntimeError("live nft egress-isolation ruleset changed")
    counters = {
        family: _nft_counter_packets(name)
        for family, name in EGRESS_BLOCK_COUNTERS.items()
    }
    for family, packets in counters.items():
        if packets < evidence["blocked_probes"][family]["after_packets"]:
            raise RuntimeError(f"live nft {family} counter regressed")
    return {
        "schema": EGRESS_ISOLATION_VERIFICATION_SCHEMA,
        "status": "active",
        "verified_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "owner_run_id": expected_run_id,
        "vm": expected_vm,
        "snapshot": expected_snapshot,
        "evidence_sha256": sha256_file(evidence_path),
        "ruleset_stateless_sha256": live_sha256,
        "ssh_management": {
            key: current_ssh[key]
            for key in (
                "peer_address",
                "peer_family",
                "local_address",
                "server_port",
            )
        },
        "blocked_counter_packets": counters,
    }


def validate_guest_egress_isolation_verification(
    verification: Mapping[str, object],
    evidence: Mapping[str, object],
    *,
    expected_run_id: str,
    expected_vm: str,
    expected_snapshot: str,
    evidence_sha256: str,
) -> Dict[str, object]:
    validate_guest_egress_isolation_evidence(
        evidence,
        expected_run_id=expected_run_id,
        expected_vm=expected_vm,
        expected_snapshot=expected_snapshot,
    )
    expected_fields = {
        "schema",
        "status",
        "verified_at",
        "owner_run_id",
        "vm",
        "snapshot",
        "evidence_sha256",
        "ruleset_stateless_sha256",
        "ssh_management",
        "blocked_counter_packets",
    }
    if set(verification) != expected_fields:
        raise RuntimeError("Guest egress-isolation verification field set differs")
    try:
        dt.datetime.fromisoformat(str(verification.get("verified_at", "")))
    except ValueError as exc:
        raise RuntimeError(
            "Guest egress-isolation verification timestamp is invalid"
        ) from exc
    if (
        verification.get("schema") != EGRESS_ISOLATION_VERIFICATION_SCHEMA
        or verification.get("status") != "active"
        or verification.get("owner_run_id") != expected_run_id
        or verification.get("vm") != expected_vm
        or verification.get("snapshot") != expected_snapshot
        or verification.get("evidence_sha256") != evidence_sha256
        or verification.get("ruleset_stateless_sha256")
        != evidence["ruleset"]["stateless_sha256"]
    ):
        raise RuntimeError("Guest egress-isolation verification identity differs")
    expected_ssh = {
        key: evidence["ssh"][key]
        for key in (
            "peer_address",
            "peer_family",
            "local_address",
            "server_port",
        )
    }
    if verification.get("ssh_management") != expected_ssh:
        raise RuntimeError("Guest egress-isolation verification SSH peer differs")
    counters = verification.get("blocked_counter_packets")
    if not isinstance(counters, dict) or set(counters) != {"ipv4", "ipv6"}:
        raise RuntimeError("Guest egress-isolation verification counters differ")
    for family in ("ipv4", "ipv6"):
        packets = counters.get(family)
        if (
            not isinstance(packets, int)
            or packets < evidence["blocked_probes"][family]["after_packets"]
        ):
            raise RuntimeError(
                f"Guest egress-isolation verification {family} counter regressed"
            )
    return dict(verification)


def sysdig_offline_parse_failure(
    returncode: int, stdout: str, stderr: str
) -> Optional[str]:
    """Return a failure reason, including Sysdig's rc=0 truncation diagnostic."""
    output = (stderr or stdout).strip()
    if returncode != 0:
        return output or f"Sysdig exited with rc={returncode}"
    combined = stdout + "\n" + stderr
    match = SYSDIG_OFFLINE_TRUNCATION_RE.search(combined)
    if match:
        return match.group(0).strip()
    return None


def run_sysdig_full_parse(
    sysdig_bin: Path, capture: Path, timeout: float = 300.0
) -> Dict[str, object]:
    """Read a capture to EOF while streaming one discarded newline per event."""
    command = [str(sysdig_bin), "-r", str(capture), "-p", "*"]
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=sysdig_capture_environment(),
    )
    stdout_digest = hashlib.sha256()
    stdout_bytes = 0
    event_count = 0
    non_newline_bytes = 0
    stderr_chunks: List[bytes] = []
    reader_errors: List[BaseException] = []

    def consume_stdout() -> None:
        nonlocal stdout_bytes, event_count, non_newline_bytes
        try:
            assert proc.stdout is not None
            while True:
                block = proc.stdout.read(1024 * 1024)
                if not block:
                    return
                newlines = block.count(b"\n")
                stdout_digest.update(block)
                stdout_bytes += len(block)
                event_count += newlines
                non_newline_bytes += len(block) - newlines
        except BaseException as exc:
            reader_errors.append(exc)

    def consume_stderr() -> None:
        try:
            assert proc.stderr is not None
            while True:
                block = proc.stderr.read(64 * 1024)
                if not block:
                    return
                stderr_chunks.append(block)
        except BaseException as exc:
            reader_errors.append(exc)

    readers = (
        threading.Thread(target=consume_stdout, name="sysdig-full-parse-stdout"),
        threading.Thread(target=consume_stderr, name="sysdig-full-parse-stderr"),
    )
    for reader in readers:
        reader.start()
    timed_out = False
    try:
        returncode = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        proc.kill()
        returncode = proc.wait(timeout=10)
    for reader in readers:
        reader.join(timeout=10)
    if any(reader.is_alive() for reader in readers):
        raise RuntimeError("Sysdig full-parse output readers did not terminate")
    if proc.stdout is not None:
        proc.stdout.close()
    if proc.stderr is not None:
        proc.stderr.close()
    if reader_errors:
        raise RuntimeError(f"Sysdig full-parse output read failed: {reader_errors[0]}")
    stderr = b"".join(stderr_chunks).decode("utf-8", errors="replace")
    if timed_out:
        raise RuntimeError(
            f"Sysdig full-parse timed out after {timeout:g}s: {stderr.strip()}"
        )
    if non_newline_bytes != 0:
        raise RuntimeError(
            "Sysdig full-parse sentinel output contained non-newline bytes"
        )
    return {
        "command": command,
        "returncode": returncode,
        "event_count": event_count,
        "stdout_bytes": stdout_bytes,
        "stdout_sha256": stdout_digest.hexdigest(),
        "stderr": stderr,
        "stderr_sha256": hashlib.sha256(stderr.encode()).hexdigest(),
    }


def fsync_directory(path: Path) -> None:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
    )
    descriptor: Optional[int] = None
    try:
        descriptor = os.open(path, flags)
        os.fsync(descriptor)
    finally:
        if descriptor is not None:
            os.close(descriptor)


def fsync_capture_and_parent(path: Path) -> Dict[str, str]:
    """Durably settle one native capture and its directory before inventory."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    descriptor: Optional[int] = None
    try:
        descriptor = os.open(path, flags)
        os.fsync(descriptor)
    except OSError as exc:
        raise RuntimeError(
            f"native capture fsync failed for {path.name}: {exc}"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
    try:
        fsync_directory(path.parent)
    except OSError as exc:
        raise RuntimeError(
            f"native capture parent directory fsync failed for {path.name}: {exc}"
        ) from exc
    return {"path": path.name, "capture": "fsync-ok", "parent": "fsync-ok"}


def provision_fingerprint_identity(
    provision: Mapping[str, object], manifest_sha256: str
) -> Dict[str, object]:
    """Return the immutable provision identity included in the environment fingerprint."""

    def artifact_digest(section: str) -> str:
        value = provision.get(section)
        if not isinstance(value, Mapping):
            raise RuntimeError(f"Sysdig provision is missing {section}")
        digest = str(value.get("sha256", ""))
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise RuntimeError(f"Sysdig provision {section} SHA256 is invalid")
        return digest

    def digest_map(section: str) -> Dict[str, str]:
        values = provision.get(section)
        if not isinstance(values, Mapping) or not values:
            raise RuntimeError(f"Sysdig provision is missing {section}")
        result: Dict[str, str] = {}
        for label, value in sorted(values.items()):
            if not isinstance(value, Mapping):
                raise RuntimeError(
                    f"Sysdig provision {section}.{label} is invalid"
                )
            digest = str(value.get("sha256", ""))
            if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise RuntimeError(
                    f"Sysdig provision {section}.{label} SHA256 is invalid"
                )
            result[str(label)] = digest
        return result

    if re.fullmatch(r"[0-9a-f]{64}", manifest_sha256) is None:
        raise RuntimeError("Sysdig provision manifest SHA256 is invalid")
    dependencies = provision.get("dependencies")
    if not isinstance(dependencies, Mapping) or not dependencies:
        raise RuntimeError("Sysdig provision dependency identity is missing")
    kmod = provision.get("kmod")
    if not isinstance(kmod, Mapping):
        raise RuntimeError("Sysdig provision is missing kmod")
    kmod_metadata: Dict[str, str] = {}
    for field in ("version", "api_version", "schema_version"):
        value = str(kmod.get(field, ""))
        if not value:
            raise RuntimeError(f"Sysdig provision kmod {field} is missing")
        kmod_metadata[field] = value
    source_dependencies = provision.get("source_dependencies")
    if not isinstance(source_dependencies, Mapping) or not source_dependencies:
        raise RuntimeError("Sysdig provision source dependency identity is missing")
    source_dependency_identity: Dict[str, Dict[str, str]] = {}
    base_source_fields = {
        "repository",
        "version",
        "archive_url",
        "archive_sha256",
    }
    for label, dependency in sorted(source_dependencies.items()):
        expected_source_fields = set(base_source_fields)
        if label == "driver":
            expected_source_fields.update(
                {
                    "compatibility_patch_path",
                    "compatibility_patch_sha256",
                    "compatibility_patch_upstream_commit",
                    "compatibility_patch_target",
                    "compatibility_patch_preimage_sha256",
                    "compatibility_patch_result_sha256",
                }
            )
        if not isinstance(dependency, Mapping) or set(dependency) != expected_source_fields:
            raise RuntimeError(
                f"Sysdig provision source dependency {label} is invalid"
            )
        normalized = {
            str(field): str(value) for field, value in sorted(dependency.items())
        }
        if any(not normalized[field] for field in expected_source_fields):
            raise RuntimeError(
                f"Sysdig provision source dependency {label} is incomplete"
            )
        if re.fullmatch(r"[0-9a-f]{64}", normalized["archive_sha256"]) is None:
            raise RuntimeError(
                f"Sysdig provision source dependency {label} SHA256 is invalid"
            )
        for field in (
            "compatibility_patch_sha256",
            "compatibility_patch_preimage_sha256",
            "compatibility_patch_result_sha256",
        ):
            if field in normalized and re.fullmatch(
                r"[0-9a-f]{64}", normalized[field]
            ) is None:
                raise RuntimeError(
                    f"Sysdig provision source dependency {label} {field} is invalid"
                )
        if "compatibility_patch_upstream_commit" in normalized and re.fullmatch(
            r"[0-9a-f]{40}", normalized["compatibility_patch_upstream_commit"]
        ) is None:
            raise RuntimeError(
                f"Sysdig provision source dependency {label} patch commit is invalid"
            )
        source_dependency_identity[str(label)] = normalized
    build_inputs = provision.get("nodrop_build_inputs")
    if not isinstance(build_inputs, Mapping) or set(build_inputs) != {
        "schema",
        "architecture",
        "archives",
        "recipes",
    }:
        raise RuntimeError("Sysdig provision NoDrop build inputs are invalid")
    build_archives = build_inputs.get("archives")
    build_recipes = build_inputs.get("recipes")
    if (
        not isinstance(build_archives, Mapping)
        or set(build_archives) != {"musl", "lua"}
        or not isinstance(build_recipes, Mapping)
        or set(build_recipes) != {"getmusl", "getlua", "materializer"}
    ):
        raise RuntimeError("Sysdig provision NoDrop build input set is incomplete")
    build_input_identity: Dict[str, object] = {
        "schema": str(build_inputs.get("schema", "")),
        "architecture": str(build_inputs.get("architecture", "")),
        "archives": {},
        "recipes": {},
    }
    for label, archive in sorted(build_archives.items()):
        if not isinstance(archive, Mapping) or set(archive) != {
            "path",
            "version",
            "url",
            "sha256",
            "bytes",
        }:
            raise RuntimeError(f"Sysdig provision build archive {label} is invalid")
        digest = str(archive.get("sha256", ""))
        size = archive.get("bytes")
        if (
            re.fullmatch(r"[0-9a-f]{64}", digest) is None
            or isinstance(size, bool)
            or not isinstance(size, int)
            or size <= 0
        ):
            raise RuntimeError(
                f"Sysdig provision build archive {label} identity is invalid"
            )
        build_input_identity["archives"][str(label)] = {
            str(field): value for field, value in sorted(archive.items())
        }
    for label, recipe in sorted(build_recipes.items()):
        if not isinstance(recipe, Mapping) or set(recipe) != {"path", "sha256"}:
            raise RuntimeError(f"Sysdig provision build recipe {label} is invalid")
        if re.fullmatch(r"[0-9a-f]{64}", str(recipe.get("sha256", ""))) is None:
            raise RuntimeError(
                f"Sysdig provision build recipe {label} identity is invalid"
            )
        build_input_identity["recipes"][str(label)] = {
            str(field): str(value) for field, value in sorted(recipe.items())
        }
    return {
        "manifest_sha256": manifest_sha256,
        "schema": str(provision.get("schema", "")),
        "version": str(provision.get("version", "")),
        "source_commit": str(provision.get("source_commit", "")),
        "kernel_release": str(provision.get("kernel_release", "")),
        "modern_bpf_enabled": provision.get("modern_bpf_enabled") is True,
        "binary_sha256": artifact_digest("binary"),
        "kmod_sha256": artifact_digest("kmod"),
        "kmod_version": kmod_metadata["version"],
        "kmod_api_version": kmod_metadata["api_version"],
        "kmod_schema_version": kmod_metadata["schema_version"],
        "source_dependencies": source_dependency_identity,
        "nodrop_build_inputs": build_input_identity,
        "input_archive_sha256": digest_map("inputs"),
        "workload_sha256": digest_map("workloads"),
        "dependencies": {
            str(label): str(value) for label, value in sorted(dependencies.items())
        },
    }


def build_dependency_fingerprint_identity(
    evidence: Mapping[str, object],
) -> Dict[str, object]:
    """Return stable build-output identity without per-run attestation fields."""
    expected_fields = {
        "schema",
        "status",
        "run_id",
        "evidence_class",
        "source_snapshot_sha256",
        "provision_manifest_sha256",
        "architecture",
        "install_layout",
        "inputs",
        "recipes",
        "outputs",
    }
    if set(evidence) != expected_fields:
        raise RuntimeError(
            "build-dependency materialization evidence has unexpected fields"
        )
    return {
        "schema": evidence["schema"],
        "evidence_class": evidence["evidence_class"],
        "architecture": evidence["architecture"],
        "install_layout": evidence["install_layout"],
        "inputs": evidence["inputs"],
        "recipes": evidence["recipes"],
        "outputs": evidence["outputs"],
    }


def oracle_key(record: Mapping[str, object]) -> Tuple[int, str, int, int, int, str]:
    """Return the canonical key; TGID is deliberately not included."""
    return (
        int(record["tid"]),
        str(record["syscall"]),
        int(record["fd"]),
        int(record["size"]),
        int(record["offset"]),
        str(record["marker"]),
    )


def read_expected_oracle(path: Path) -> List[Dict[str, object]]:
    records: List[Dict[str, object]] = []
    with path.open("r", encoding="utf-8") as stream:
        for line_number, raw in enumerate(stream, start=1):
            if not raw.endswith("\n"):
                raise RuntimeError(f"expected oracle line {line_number} is partial")
            try:
                value = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise RuntimeError(f"invalid expected oracle JSON line {line_number}: {exc}") from exc
            if not isinstance(value, dict):
                raise RuntimeError(f"expected oracle line {line_number} is not an object")
            required = ("tgid", "tid", "syscall", "fd", "size", "offset", "marker")
            missing = [key for key in required if key not in value]
            if missing:
                raise RuntimeError(
                    f"expected oracle line {line_number} is missing {','.join(missing)}"
                )
            if value["syscall"] != "pwrite" or not ORACLE_MARKER_RE.fullmatch(
                str(value["marker"])
            ):
                raise RuntimeError(f"invalid expected oracle record at line {line_number}")
            records.append(value)
    keys = [oracle_key(record) for record in records]
    if len(keys) != len(set(keys)):
        raise RuntimeError("expected oracle contains duplicate canonical keys")
    return records


def parse_nodrop_oracle_lines(paths: Iterable[Path]) -> List[Dict[str, object]]:
    records: List[Dict[str, object]] = []
    for path in paths:
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            for raw in stream:
                match = NODROP_PWRITE_RE.match(raw.rstrip("\n"))
                if not match or int(match.group("res")) < 0:
                    continue
                marker_match = ORACLE_MARKER_RE.search(match.group("data"))
                if not marker_match:
                    continue
                records.append(
                    {
                        "tid": int(match.group("tid")),
                        "syscall": "pwrite",
                        "fd": int(match.group("fd")),
                        "size": int(match.group("size")),
                        "offset": int(match.group("offset")),
                        "marker": marker_match.group(0),
                    }
                )
    return records


def parse_sysdig_oracle_lines(text: str) -> List[Dict[str, object]]:
    records: List[Dict[str, object]] = []
    for line_number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip():
            continue
        fields = raw.split("\t", 5)
        if len(fields) != 6:
            raise RuntimeError(f"invalid Sysdig canonical line {line_number}: {raw!r}")
        tid, syscall_name, fd, size, offset, data = fields
        marker = ORACLE_MARKER_RE.search(data)
        if not marker:
            continue
        try:
            records.append(
                {
                    "tid": int(tid),
                    "syscall": "pwrite" if syscall_name == "pwrite64" else syscall_name,
                    "fd": int(fd),
                    "size": int(size),
                    "offset": int(offset),
                    "marker": marker.group(0),
                }
            )
        except ValueError as exc:
            raise RuntimeError(f"invalid Sysdig oracle number at line {line_number}") from exc
    return records


def compare_oracle(
    expected: Sequence[Mapping[str, object]],
    observed: Sequence[Mapping[str, object]],
) -> Dict[str, object]:
    expected_counter = Counter(oracle_key(record) for record in expected)
    observed_counter = Counter(oracle_key(record) for record in observed)
    matched = sum(
        min(count, observed_counter.get(key, 0))
        for key, count in expected_counter.items()
    )
    duplicates = sum(
        max(0, count - expected_counter[key])
        for key, count in observed_counter.items()
        if key in expected_counter
    )
    missing = sum(max(0, count - observed_counter.get(key, 0)) for key, count in expected_counter.items())
    unexpected = sum(
        count for key, count in observed_counter.items() if key not in expected_counter
    )
    total = sum(expected_counter.values())
    return {
        "expected": total,
        "observed": sum(observed_counter.values()),
        "matched": matched,
        "duplicates": duplicates,
        "missing": missing,
        "unexpected": unexpected,
        "success_ratio": (matched / total) if total else 0.0,
    }


def canonical_oracle_jsonl(path: Path, records: Sequence[Mapping[str, object]]) -> str:
    ordered = sorted(records, key=oracle_key)
    with path.open("w", encoding="utf-8") as stream:
        for record in ordered:
            canonical = {
                "tid": int(record["tid"]),
                "syscall": str(record["syscall"]),
                "fd": int(record["fd"]),
                "size": int(record["size"]),
                "offset": int(record["offset"]),
                "marker": str(record["marker"]),
            }
            stream.write(json.dumps(canonical, sort_keys=True, separators=(",", ":")))
            stream.write("\n")
    return sha256_file(path)


def _summary_values(rows: Sequence[Mapping[str, object]], metric: str) -> List[float]:
    values: List[float] = []
    for row in rows:
        if row.get("phase") != "measured" or row.get("status") != "ok":
            continue
        value = _number(row.get(metric))
        if value is not None:
            values.append(value)
    return values


def build_summary(
    rows: Sequence[Mapping[str, object]], repeats: int, smoke: bool
) -> List[Dict[str, object]]:
    grouped: Dict[Tuple[str, str], List[Mapping[str, object]]] = {}
    for row in rows:
        if row.get("phase") != "measured":
            continue
        grouped.setdefault((str(row["workload"]), str(row["mode"])), []).append(row)

    preliminary: List[Dict[str, object]] = []
    workload_inconclusive: set[str] = set()
    for (workload, mode), group in sorted(grouped.items()):
        ok = [row for row in group if row.get("status") == "ok"]
        throughput = _summary_values(group, "throughput_value")
        latency_p99 = _summary_values(group, "latency_p99_us")
        failed = len(group) - len(ok)
        conclusion = "smoke" if smoke else "conclusive"
        if failed or len(ok) != repeats:
            conclusion = "failed"
        elif coefficient_of_variation(throughput) > THROUGHPUT_CV_LIMIT:
            conclusion = "inconclusive"
        elif latency_p99 and coefficient_of_variation(latency_p99) > LATENCY_P99_CV_LIMIT:
            conclusion = "inconclusive"
        if conclusion == "inconclusive":
            workload_inconclusive.add(workload)

        record: Dict[str, object] = {
            "suite": SUITE,
            "workload": workload,
            "mode": mode,
            "comparability": COMPARABILITY,
            "throughput_metric": str(group[0].get("throughput_metric", "")),
            "runs_requested": repeats,
            "attempts": len(group),
            "runs_ok": len(ok),
            "runs_failed": failed,
            "conclusion": conclusion,
        }
        for metric in SUMMARY_METRICS:
            values = _summary_values(group, metric)
            for quantile, label in ((0.50, "p50"), (0.95, "p95"), (0.99, "p99")):
                record[f"{metric}_{label}"] = (
                    "" if not values else f"{percentile(values, quantile):.6f}"
                )
            record[f"{metric}_cv"] = (
                "" if not values else f"{coefficient_of_variation(values):.6f}"
            )
        preliminary.append(record)

    if not smoke:
        for record in preliminary:
            if record["workload"] in workload_inconclusive and record["conclusion"] == "conclusive":
                record["conclusion"] = "inconclusive"
    return preliminary


def build_comparisons(summary: Sequence[Mapping[str, object]]) -> List[Dict[str, object]]:
    by_key = {(str(row["workload"]), str(row["mode"])): row for row in summary}
    comparisons: List[Dict[str, object]] = []
    for workload in sorted({key[0] for key in by_key}):
        baseline = by_key.get((workload, "baseline"))
        if baseline is None:
            continue
        for mode in MODES[1:]:
            current = by_key.get((workload, mode))
            if current is None:
                continue
            for metric in ("throughput_value_p50", "latency_p99_us_p50"):
                base = _number(baseline.get(metric))
                value = _number(current.get(metric))
                if value is None or base is None:
                    continue
                delta = value - base
                oracle = _number(current.get("oracle_success_ratio_p50"))
                drops = _number(current.get("capture_drops_p50"))
                conclusion = "failed" if "failed" in (baseline.get("conclusion"), current.get("conclusion")) else (
                    "inconclusive" if "inconclusive" in (baseline.get("conclusion"), current.get("conclusion")) else str(current.get("conclusion", ""))
                )
                comparisons.append(
                    {
                        "comparison": "versus-baseline",
                        "workload": workload,
                        "mode": mode,
                        "reference_mode": "baseline",
                        "metric": metric.removesuffix("_p50"),
                        "reference_value": f"{base:.6f}",
                        "current_value": f"{value:.6f}",
                        "delta": f"{delta:.6f}",
                        "delta_ratio": "" if base == 0 else f"{delta / base:.6f}",
                        "completeness_value": "" if oracle is None else f"{oracle:.6f}",
                        "self_reported_drops": "" if drops is None else f"{drops:.6f}",
                        "conclusion": conclusion,
                        "notes": "native capture formats differ; bytes are not encoding-efficiency evidence",
                    }
                )
        nodrop = by_key.get((workload, "nodrop-global"))
        if nodrop is None:
            continue
        for mode in ("sysdig-kmod", "sysdig-modern-bpf"):
            current = by_key.get((workload, mode))
            if current is None:
                continue
            for metric in ("throughput_value_p50", "latency_p99_us_p50"):
                reference = _number(nodrop.get(metric))
                value = _number(current.get(metric))
                if reference is None or value is None:
                    continue
                delta = value - reference
                conclusion = (
                    "failed"
                    if "failed" in (nodrop.get("conclusion"), current.get("conclusion"))
                    else (
                        "inconclusive"
                        if "inconclusive"
                        in (nodrop.get("conclusion"), current.get("conclusion"))
                        else str(current.get("conclusion", ""))
                    )
                )
                completeness = _number(current.get("oracle_success_ratio_p50"))
                drops = _number(current.get("capture_drops_p50"))
                reference_drops = _number(nodrop.get("capture_drops_p50"))
                comparisons.append(
                    {
                        "comparison": "sysdig-versus-nodrop",
                        "workload": workload,
                        "mode": mode,
                        "reference_mode": "nodrop-global",
                        "metric": metric.removesuffix("_p50"),
                        "reference_value": f"{reference:.6f}",
                        "current_value": f"{value:.6f}",
                        "delta": f"{delta:.6f}",
                        "delta_ratio": (
                            "" if reference == 0 else f"{delta / reference:.6f}"
                        ),
                        "completeness_value": (
                            "" if completeness is None else f"{completeness:.6f}"
                        ),
                        "self_reported_drops": (
                            "" if drops is None else f"{drops:.6f}"
                        ),
                        "conclusion": conclusion,
                        "notes": (
                            "NoDrop reference drops="
                            + ("N/A" if reference_drops is None else f"{reference_drops:.6f}")
                            + "; native capture formats differ"
                        ),
                    }
                )
    return comparisons


class SysdigComparisonSuite:
    def __init__(self, args):
        self.args = args
        self.repo = Path(args.repo_root).resolve()
        self.out_dir = Path(args.out_dir).resolve()
        self.build_dir = Path(args.build_dir).resolve()
        self.nodrop_bin = Path(args.nodrop_ebpf_bin).resolve()
        self.nodrop_ctl = Path(args.nodrop_bpf_ctl).resolve()
        self.nodrop_ko = Path(args.nodrop_bpf_ko).resolve()
        self.pwrite_bench = Path(args.pwrite_bench_bin).resolve()
        self.oracle_bin = Path(args.common_event_oracle_bin).resolve()
        self.nginx_bin = Path(args.nginx_bin).resolve()
        self.nginx_html = Path(args.nginx_html).resolve()
        self.nginx_document_sha256 = ""
        self.nginx_document_bytes = 0
        self.nginx_worker: Dict[str, object] = {}
        self.wrk_bin = Path(args.wrk_bin).resolve()
        self.wrk_latency_script = self.repo / "scripts/tests/wrk_latency.lua"
        self.redis_server = Path(args.redis_server).resolve()
        self.redis_benchmark = Path(args.redis_benchmark).resolve()
        self.sysdig_bin = Path(args.sysdig_bin).resolve()
        self.sysdig_kmod_ko = Path(args.sysdig_kmod_ko).resolve()
        self.sysdig_artifact_manifest = Path(args.sysdig_artifact_manifest).resolve()
        self.monitor_dir = Path(args.nodrop_monitor_dir).resolve()
        self.rows: List[Dict[str, object]] = []
        self.oracle_rows: List[Dict[str, object]] = []
        self.artifacts: List[Dict[str, object]] = []
        self.raw_removals: List[Dict[str, object]] = []
        self.manifest: Dict[str, object] = {}
        self.cleanup_reserve_path = self.out_dir / CLEANUP_RESERVE_NAME
        self.cleanup_reserve_active = False
        self.cleanup_reserve_events: List[Dict[str, object]] = []
        self.raw_cleanup_status = RAW_DELETE_PENDING
        self.egress_isolation: Dict[str, object] = {}
        self.egress_isolation_identity: Dict[str, object] = {}
        self.noise = GuestNoiseControl(
            self.out_dir / "guest-noise-control.json",
            required=True,
            restore_mode=args.noise_restore_mode,
            quiesce_service_units=SYSDIG_QUIESCE_SERVICE_UNITS,
            deferred_vm_name=args.performance_vm_name,
            deferred_snapshot_name="clean",
        )
        self._initial_monitor_files: set[Path] = set()
        self._previous_signal_handlers: Dict[int, object] = {}
        self.initial_bpf_inventory: Dict[str, List[Dict[str, object]]] = {}
        self.suite_fatal_reason = ""
        self.oracle_threads = args.oracle_threads or (
            SMOKE_ORACLE_THREADS if args.smoke else FORMAL_ORACLE_THREADS
        )
        self.oracle_events_per_thread = args.oracle_events_per_thread or (
            SMOKE_ORACLE_EVENTS_PER_THREAD
            if args.smoke
            else FORMAL_ORACLE_EVENTS_PER_THREAD
        )

        self.modes = self._selected(args.modes, MODES, "mode")
        self.workloads = self._selected(args.workloads, WORKLOADS, "workload")
        order_repeats = max(1, args.repeats)
        self.orders = {
            workload: balanced_mode_orders(
                self.modes, order_repeats, args.seed, salt=f"sysdig:{workload}"
            )
            for workload in self.workloads
        }

    @staticmethod
    def _selected(value: str, allowed: Sequence[str], label: str) -> List[str]:
        selected = [item.strip().split(":", 1)[-1] for item in (value or "").split(",") if item.strip()]
        if not selected:
            return list(allowed)
        unknown = [item for item in selected if item not in allowed]
        if unknown:
            raise RuntimeError(f"invalid {label}(s): {','.join(unknown)}")
        return list(dict.fromkeys(selected))

    def _validate_contract(self) -> None:
        if self.args.repeats < 1:
            raise RuntimeError("--repeats must be positive")
        if float(self.args.min_free_gb) < 0:
            raise RuntimeError("--min-free-gb must be non-negative")
        if self.args.case_retries != 0:
            raise RuntimeError("sysdig-comparison requires --case-retries=0")
        if self.args.smoke:
            if (
                self.oracle_threads != SMOKE_ORACLE_THREADS
                or self.oracle_events_per_thread != SMOKE_ORACLE_EVENTS_PER_THREAD
            ):
                raise RuntimeError("comparison smoke requires oracle 2x100")
            if self.args.noise_restore_mode != NOISE_RESTORE_MODE_LIVE:
                raise RuntimeError("smoke requires live Guest noise restoration")
            return
        if self.args.repeats < 10:
            raise RuntimeError("formal sysdig-comparison requires --repeats >= 10")
        if tuple(sorted(self.modes)) != tuple(sorted(MODES)):
            raise RuntimeError("formal sysdig-comparison requires all four modes")
        if tuple(sorted(self.workloads)) != tuple(sorted(WORKLOADS)):
            raise RuntimeError("formal sysdig-comparison requires the complete workload matrix")
        if self.args.performance_vm_name != "nodrop-compare-68":
            raise RuntimeError("formal Sysdig evidence requires nodrop-compare-68")
        if self.args.noise_restore_mode != NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT:
            raise RuntimeError("formal Sysdig evidence requires Host clean-snapshot restoration")
        if self.args.retain_raw_captures:
            raise RuntimeError("formal Sysdig evidence forbids --retain-raw-captures")
        if (
            self.oracle_threads != FORMAL_ORACLE_THREADS
            or self.oracle_events_per_thread != FORMAL_ORACLE_EVENTS_PER_THREAD
        ):
            raise RuntimeError("formal comparison requires oracle 4x10000")

    def _validate_guest_environment(self) -> None:
        if os.geteuid() != 0:
            raise RuntimeError("Guest comparison suite must run as root")
        if not os.environ.get("NODROP_BPF_GUEST_MARKER"):
            raise RuntimeError(
                "sysdig-comparison requires NODROP_BPF_GUEST_MARKER and must run in a disposable Guest"
            )
        self.noise.validate_deferred_contract()
        if self.args.smoke:
            return
        vm_name = (
            self.args.vm_name
            or os.environ.get("NODROP_BPF_VM_NAME")
            or os.environ.get("VM")
            or ""
        )
        if vm_name != self.args.performance_vm_name:
            raise RuntimeError(
                f"formal comparison requires VM {self.args.performance_vm_name}, saw {vm_name or 'unknown'}"
            )
        allowed_cpus = os.sched_getaffinity(0)
        if len(allowed_cpus) < self.args.min_performance_cpus:
            raise RuntimeError(
                f"formal comparison requires at least {self.args.min_performance_cpus} allowed vCPUs"
            )
        meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
        match = re.search(r"^MemTotal:\s*(\d+)\s+kB", meminfo, re.MULTILINE)
        mem_total_kib = int(match.group(1)) if match else 0
        required_kib = int(self.args.min_performance_memory_gib * 1024 * 1024)
        if mem_total_kib < required_kib:
            raise RuntimeError(
                f"formal comparison requires at least {self.args.min_performance_memory_gib:g} GiB memory"
            )
        if not self.args.host_environment:
            raise RuntimeError("formal comparison requires --host-environment evidence")

    def _prepare_guest_egress_isolation(self) -> None:
        destination = self.out_dir / "guest-egress-isolation.json"
        if self.args.smoke:
            if os.environ.get("NODROP_BPF_EGRESS_ISOLATION_EVIDENCE"):
                raise RuntimeError(
                    "comparison smoke must not claim formal egress isolation"
                )
            evidence: Dict[str, object] = {
                "schema": EGRESS_ISOLATION_SCHEMA,
                "status": "not-required-smoke",
                "required": False,
                "reason": "functional smoke permits live Guest networking",
                "restore": "live",
            }
            write_json_atomic(destination, evidence)
        else:
            source_text = os.environ.get(
                "NODROP_BPF_EGRESS_ISOLATION_EVIDENCE", ""
            )
            if not source_text:
                raise RuntimeError(
                    "formal comparison requires Guest egress-isolation evidence"
                )
            source = Path(source_text)
            metadata = source.lstat()
            if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
                raise RuntimeError(
                    "formal Guest egress-isolation evidence is not a plain file"
                )
            try:
                evidence = json.loads(source.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    f"cannot read formal Guest egress-isolation evidence: {exc}"
                ) from exc
            run_id = os.environ.get("NODROP_BPF_RUN_ID", "")
            validate_guest_egress_isolation_evidence(
                evidence,
                expected_run_id=run_id,
                expected_vm=self.args.performance_vm_name,
                expected_snapshot="clean",
            )
            shutil.copy2(source, destination, follow_symlinks=False)
            if source.read_bytes() != destination.read_bytes():
                raise RuntimeError(
                    "Guest egress-isolation evidence changed while copying"
                )
        self.egress_isolation = evidence
        self.egress_isolation_identity = guest_egress_fingerprint_identity(
            evidence
        )
        self._record_artifact(destination, "guest-egress-isolation")

    def _prepare_build_dependency_materialization(
        self,
        *,
        provision_manifest_sha256: str,
        source_snapshot_sha256: str,
    ) -> Dict[str, object]:
        source_text = os.environ.get("NODROP_BPF_BUILD_DEPENDENCY_EVIDENCE", "")
        if not source_text:
            raise RuntimeError(
                "Sysdig comparison requires build-dependency materialization evidence"
            )
        source = Path(source_text)
        try:
            metadata = source.lstat()
        except OSError as exc:
            raise RuntimeError(
                f"cannot inspect build-dependency materialization evidence: {exc}"
            ) from exc
        if not stat.S_ISREG(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise RuntimeError(
                "build-dependency materialization evidence is not a plain file"
            )
        run_id = os.environ.get("NODROP_BPF_RUN_ID", "")
        if re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}", run_id) is None:
            raise RuntimeError("build-dependency materialization run ID is invalid")
        evidence_class = "smoke" if self.args.smoke else "formal"
        expected_source_sha256 = (
            ZERO_SHA256 if self.args.smoke else source_snapshot_sha256
        )
        materializer = self.repo / "scripts/lab/install-nodrop-build-deps.py"
        command = [
            self.args.python_executable,
            materializer,
            "verify-install",
            "--bundle",
            self.sysdig_artifact_manifest.parent,
            "--manifest",
            self.sysdig_artifact_manifest,
            "--root",
            self.repo,
            "--evidence",
            source,
            "--run-id",
            run_id,
            "--source-snapshot-sha256",
            expected_source_sha256,
            "--provision-manifest-sha256",
            provision_manifest_sha256,
            "--evidence-class",
            evidence_class,
        ]
        verification = run_command(command, timeout=1800)
        if verification.returncode != 0:
            raise RuntimeError(
                "build-dependency materialization verification failed: "
                + (verification.stderr or verification.stdout).strip()
            )
        destination = self.out_dir / "build-dependency-materialization.json"
        shutil.copy2(source, destination, follow_symlinks=False)
        if source.read_bytes() != destination.read_bytes():
            raise RuntimeError(
                "build-dependency materialization evidence changed while copying"
            )
        try:
            evidence = json.loads(destination.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"cannot read copied build-dependency materialization evidence: {exc}"
            ) from exc
        if (
            not isinstance(evidence, dict)
            or evidence.get("schema") != BUILD_DEPENDENCY_MATERIALIZATION_SCHEMA
            or evidence.get("status") != "installed"
            or evidence.get("run_id") != run_id
            or evidence.get("evidence_class") != evidence_class
            or evidence.get("source_snapshot_sha256") != expected_source_sha256
            or evidence.get("provision_manifest_sha256")
            != provision_manifest_sha256
        ):
            raise RuntimeError(
                "build-dependency materialization evidence identity is stale"
            )
        self._record_artifact(
            destination, "build-dependency-materialization"
        )
        return evidence

    def _verify_provision(self) -> Dict[str, object]:
        try:
            provision = json.loads(self.sysdig_artifact_manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(f"cannot read Sysdig artifact manifest: {exc}") from exc
        if provision.get("schema") != PROVISION_SCHEMA:
            raise RuntimeError("invalid Sysdig provision schema")
        if provision.get("version") != SYSDIG_VERSION:
            raise RuntimeError(f"Sysdig version must be {SYSDIG_VERSION}")
        if str(provision.get("source_commit", "")).lower() != SYSDIG_SOURCE_COMMIT:
            raise RuntimeError("Sysdig source commit does not match the pinned release")
        if provision.get("modern_bpf_enabled") is not True:
            raise RuntimeError(
                "Sysdig provision must attest modern_bpf_enabled=true"
            )
        for label, actual in (("binary", self.sysdig_bin), ("kmod", self.sysdig_kmod_ko)):
            entry = provision.get(label)
            if not isinstance(entry, dict):
                raise RuntimeError(f"Sysdig provision is missing {label}")
            expected_sha = str(entry.get("sha256", ""))
            if not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
                raise RuntimeError(f"Sysdig provision {label} SHA256 is invalid")
            if sha256_file(actual) != expected_sha:
                raise RuntimeError(f"Sysdig {label} SHA256 mismatch")
        workload_manifest = provision.get("workloads")
        workload_paths = {
            "nginx": self.nginx_bin,
            "nginx_html": self.nginx_html / "test.html",
            "wrk": self.wrk_bin,
            "redis_server": self.redis_server,
            "redis_benchmark": self.redis_benchmark,
        }
        if not isinstance(workload_manifest, dict) or set(
            workload_manifest
        ) != set(workload_paths):
            raise RuntimeError("Sysdig provision workload artifact set is incomplete")
        for label, actual in workload_paths.items():
            entry = workload_manifest.get(label)
            if not isinstance(entry, dict):
                raise RuntimeError(f"Sysdig provision workload {label} is missing")
            expected_sha = str(entry.get("sha256", ""))
            if (
                re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None
                or sha256_file(actual) != expected_sha
            ):
                raise RuntimeError(
                    f"Sysdig provision workload {label} SHA256 mismatch"
                )
        version = run_command([self.sysdig_bin, "--version"], timeout=20)
        if version.returncode != 0 or SYSDIG_VERSION not in (version.stdout + version.stderr):
            raise RuntimeError(f"Sysdig binary does not report version {SYSDIG_VERSION}")
        expected_vermagic = str(provision["kmod"].get("vermagic", ""))
        actual_vermagic = run_command(
            ["modinfo", "-F", "vermagic", self.sysdig_kmod_ko], timeout=20
        )
        if (
            actual_vermagic.returncode != 0
            or not expected_vermagic
            or actual_vermagic.stdout.strip() != expected_vermagic
        ):
            raise RuntimeError("Sysdig kmod vermagic does not match provision evidence")
        return provision

    def _bpftool_json(self, arguments: Sequence[object], *, timeout: float = 20) -> object:
        command = ["bpftool", "-j", "-f", *(str(value) for value in arguments)]
        try:
            proc = run_command(command, timeout=timeout)
        except FileNotFoundError as exc:
            raise BpfCleanupError("bpftool is unavailable") from exc
        if proc.returncode != 0:
            raise BpfCleanupError(
                f"bpftool {' '.join(str(value) for value in arguments)} failed: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
        try:
            return json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise BpfCleanupError("bpftool returned invalid JSON") from exc

    def _bpf_inventory(self) -> Dict[str, List[Dict[str, object]]]:
        inventory: Dict[str, List[Dict[str, object]]] = {}
        for kind in ("prog", "map", "link"):
            values = self._bpftool_json([kind, "show"])
            if not isinstance(values, list) or not all(
                isinstance(value, dict) for value in values
            ):
                raise BpfCleanupError(f"bpftool {kind} inventory has invalid shape")
            inventory[kind] = sorted(
                (dict(value) for value in values),
                key=lambda value: int(value.get("id", -1)),
            )
        return inventory

    def _bpftool_object_or_none(
        self, kind: str, object_id: int
    ) -> Optional[Dict[str, object]]:
        command = ["bpftool", "-j", "-f", kind, "show", "id", str(object_id)]
        proc = run_command(command, timeout=20)
        if proc.returncode != 0:
            diagnostic = (proc.stderr or proc.stdout).lower()
            if any(
                marker in diagnostic
                for marker in ("no such file", "not found", "enoent")
            ):
                return None
            raise BpfCleanupError(
                f"bpftool {kind} show id {object_id} failed: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
        try:
            value = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise BpfCleanupError(
                f"bpftool {kind} show id {object_id} returned invalid JSON"
            ) from exc
        if isinstance(value, list):
            if len(value) != 1 or not isinstance(value[0], dict):
                raise BpfCleanupError(
                    f"bpftool {kind} show id {object_id} returned an invalid object list"
                )
            value = value[0]
        if not isinstance(value, dict):
            raise BpfCleanupError(
                f"bpftool {kind} show id {object_id} returned an invalid object"
            )
        return dict(value)

    def _bpftool_map_dump_or_none(
        self, map_id: int
    ) -> Optional[Dict[int, Dict[str, object]]]:
        command = ["bpftool", "-j", "map", "dump", "id", str(map_id)]
        proc = run_command(command, timeout=20)
        if proc.returncode != 0:
            diagnostic = (proc.stderr or proc.stdout).lower()
            if any(
                marker in diagnostic
                for marker in ("no such file", "not found", "enoent")
            ):
                return None
            raise BpfCleanupError(
                f"bpftool map dump id {map_id} failed: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
        try:
            value = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise BpfCleanupError(
                f"bpftool map dump id {map_id} returned invalid JSON"
            ) from exc
        return parse_prog_array_dump(value)

    @staticmethod
    def _process_bpf_map_ids(pid: int) -> set[int]:
        before = SysdigComparisonSuite._process_start_ticks(pid)
        if before is None:
            raise BpfCleanupError(f"BPF owner process {pid} is not alive")
        map_ids: set[int] = set()
        fdinfo_root = Path(f"/proc/{pid}/fdinfo")
        try:
            entries = list(fdinfo_root.iterdir())
            for entry in entries:
                try:
                    text = entry.read_text(encoding="utf-8")
                except OSError:
                    continue
                match = re.search(r"^map_id:\s*(\d+)\s*$", text, re.MULTILINE)
                if match is not None:
                    map_ids.add(int(match.group(1)))
        except OSError as exc:
            raise BpfCleanupError(
                f"could not inspect BPF owner process {pid}: {exc}"
            ) from exc
        after = SysdigComparisonSuite._process_start_ticks(pid)
        if after != before:
            raise BpfCleanupError(
                f"BPF owner process {pid} changed identity during fdinfo scan"
            )
        return map_ids

    @staticmethod
    def _validate_modern_program_graph(
        map_id: int,
        entries: Mapping[int, Mapping[str, object]],
        programs: Mapping[int, Mapping[str, object]],
    ) -> Dict[str, object]:
        if set(entries) != set(range(len(SYSDIG_EXTRA_EXIT_PROGRAMS))):
            raise BpfCleanupError(
                "Sysdig extra-exit map does not contain the exact 13-key graph"
            )
        graph: List[Dict[str, object]] = []
        for key, expected_name in enumerate(SYSDIG_EXTRA_EXIT_PROGRAMS):
            program_id = int(entries[key]["program_id"])
            program = programs.get(program_id)
            if program is None:
                raise BpfCleanupError(
                    f"Sysdig extra-exit key {key} references missing program {program_id}"
                )
            actual_name = str(program.get("name", ""))
            if actual_name != expected_name:
                raise BpfCleanupError(
                    f"Sysdig extra-exit key {key} references {actual_name!r}, "
                    f"expected {expected_name!r}"
                )
            map_ids = {
                int(value)
                for value in program.get("map_ids", [])
                if isinstance(value, int)
            }
            if key <= 5 and map_id not in map_ids:
                raise BpfCleanupError(
                    f"Sysdig extra-exit key {key} does not prove the tail-call cycle"
                )
            graph.append(
                {
                    **dict(entries[key]),
                    "program_name": actual_name,
                    "program_tag": str(program.get("tag", "")),
                    "self_map_reference": map_id in map_ids,
                }
            )
        return {"entries": graph}

    def _record_modern_bpf_ownership(
        self,
        before: Mapping[str, Sequence[Mapping[str, object]]],
        collector_pid: int,
        case_dir: Path,
    ) -> Dict[str, object]:
        before_map_ids = {
            int(entry["id"])
            for entry in before.get("map", [])
            if isinstance(entry.get("id"), int)
        }
        deadline = time.monotonic() + 5.0
        last_reason = "candidate did not appear"
        while time.monotonic() < deadline:
            loaded = self._bpf_inventory()
            candidates = [
                entry
                for entry in loaded.get("map", [])
                if isinstance(entry.get("id"), int)
                and int(entry["id"]) not in before_map_ids
                and exact_bpf_fields(entry, SYSDIG_EXTRA_EXIT_MAP_SIGNATURE)
            ]
            if len(candidates) != 1:
                last_reason = f"expected one new exact map, found {len(candidates)}"
                time.sleep(0.1)
                continue
            candidate = candidates[0]
            map_id = int(candidate["id"])
            if _pinned_paths(candidate):
                raise BpfCleanupError("case-owned Sysdig extra-exit map is pinned")
            pids = bpf_entry_pids(candidate)
            owner_map_ids = (
                self._process_bpf_map_ids(collector_pid)
                if pids is None
                else set()
            )
            if (
                pids is not None
                and collector_pid not in pids
            ) or (
                pids is None
                and map_id not in owner_map_ids
            ):
                raise BpfCleanupError(
                    "case-owned Sysdig extra-exit map lacks live collector ownership"
                )
            entries = self._bpftool_map_dump_or_none(map_id)
            if entries is None:
                last_reason = "candidate disappeared during ownership capture"
                time.sleep(0.1)
                continue
            programs = {
                int(entry["id"]): entry
                for entry in loaded.get("prog", [])
                if isinstance(entry.get("id"), int)
            }
            graph = self._validate_modern_program_graph(map_id, entries, programs)
            confirmed = self._bpftool_object_or_none("map", map_id)
            if confirmed is None:
                last_reason = "candidate disappeared before ownership confirmation"
                time.sleep(0.1)
                continue
            if not exact_bpf_fields(confirmed, SYSDIG_EXTRA_EXIT_MAP_SIGNATURE):
                raise BpfCleanupError("Sysdig extra-exit map identity changed during capture")
            if confirmed.get("btf_id") != candidate.get("btf_id"):
                raise BpfCleanupError("Sysdig extra-exit map BTF identity changed during capture")
            confirmed_pids = bpf_entry_pids(confirmed)
            confirmed_owner_map_ids = (
                self._process_bpf_map_ids(collector_pid)
                if confirmed_pids is None
                else set()
            )
            if (
                confirmed_pids is not None
                and collector_pid not in confirmed_pids
            ) or (
                confirmed_pids is None
                and map_id not in confirmed_owner_map_ids
            ):
                raise BpfCleanupError(
                    "Sysdig extra-exit map collector ownership changed during capture"
                )
            evidence = {
                "schema": "nodrop.benchmark.sysdig-owned-bpf/v1",
                "status": "owned-live",
                "collector_pid": collector_pid,
                "owner_proof": "bpftool-pids" if pids is not None else "proc-fdinfo-map-id",
                "map": dict(candidate),
                "graph": graph,
            }
            write_json_atomic(case_dir / "bpf.loaded.json", loaded)
            write_json_atomic(case_dir / "bpf-owned-start.json", evidence)
            return evidence
        raise BpfCleanupError(
            f"could not authenticate the case-owned Sysdig extra-exit map: {last_reason}"
        )

    def _cleanup_owned_modern_bpf(
        self, ownership: Mapping[str, object], case_dir: Path
    ) -> None:
        map_entry = ownership.get("map")
        graph_entry = ownership.get("graph")
        if not isinstance(map_entry, dict) or not isinstance(graph_entry, dict):
            raise BpfCleanupError("Sysdig BPF ownership evidence is incomplete")
        map_id = int(map_entry.get("id", -1))
        original_entries = {
            int(item["key"]): dict(item)
            for item in graph_entry.get("entries", [])
            if isinstance(item, dict) and isinstance(item.get("key"), int)
        }
        evidence: Dict[str, object] = {
            "schema": "nodrop.benchmark.sysdig-owned-bpf-cleanup/v1",
            "map_id": map_id,
            "status": "failed",
            "method": "pending",
            "deletions": [],
            "poll": [],
        }
        try:
            for attempt in range(10):
                current = self._bpftool_object_or_none("map", map_id)
                evidence["poll"].append(
                    {"phase": "natural", "attempt": attempt, "present": current is not None}
                )
                if current is None:
                    evidence["status"] = "released"
                    evidence["method"] = "natural"
                    return
                time.sleep(0.1)

            current = self._bpftool_object_or_none("map", map_id)
            if current is None:
                evidence["status"] = "released"
                evidence["method"] = "natural"
                return
            if not exact_bpf_fields(current, SYSDIG_EXTRA_EXIT_MAP_SIGNATURE):
                raise BpfCleanupError("owned Sysdig map metadata changed before cleanup")
            if current.get("btf_id") != map_entry.get("btf_id"):
                raise BpfCleanupError("owned Sysdig map BTF identity changed before cleanup")
            if _pinned_paths(current):
                raise BpfCleanupError("owned Sysdig map became pinned before cleanup")
            current_pids = bpf_entry_pids(current)
            if current_pids:
                raise BpfCleanupError(
                    "owned Sysdig map still has a live or foreign process owner"
                )
            current_entries = self._bpftool_map_dump_or_none(map_id)
            if current_entries is None:
                evidence["status"] = "released"
                evidence["method"] = "natural"
                return
            if not current_entries:
                raise BpfCleanupError("empty Sysdig tail-call map remained alive")
            for key, item in current_entries.items():
                original = original_entries.get(key)
                if original is None or any(
                    item.get(field) != original.get(field)
                    for field in ("key_hex", "value_hex", "program_id")
                ):
                    raise BpfCleanupError(
                        f"owned Sysdig map key {key} changed before cleanup"
                    )
            programs = self._bpf_inventory().get("prog", [])
            by_id = {
                int(entry["id"]): entry
                for entry in programs
                if isinstance(entry.get("id"), int)
            }
            for key, item in current_entries.items():
                program = by_id.get(int(item["program_id"]))
                original = original_entries[key]
                if program is None or str(program.get("name", "")) != str(
                    original.get("program_name", "")
                ) or str(program.get("tag", "")) != str(
                    original.get("program_tag", "")
                ):
                    raise BpfCleanupError(
                        f"owned Sysdig map key {key} program identity changed"
                    )
                map_ids = {
                    int(value)
                    for value in program.get("map_ids", [])
                    if isinstance(value, int)
                }
                if key <= 5 and map_id not in map_ids:
                    raise BpfCleanupError(
                        f"owned Sysdig map key {key} lost its self-map proof"
                    )

            evidence["method"] = "verified-tailcall-key-delete"
            for key in [*range(6, 13), *range(0, 6)]:
                item = current_entries.get(key)
                if item is None:
                    continue
                command = [
                    "bpftool",
                    "map",
                    "delete",
                    "id",
                    str(map_id),
                    "key",
                    "hex",
                    *(str(value) for value in item["key_hex"]),
                ]
                proc = run_command(command, timeout=20)
                action = {
                    "key": key,
                    "command": command,
                    "returncode": proc.returncode,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                }
                evidence["deletions"].append(action)
                if proc.returncode != 0:
                    if self._bpftool_object_or_none("map", map_id) is None:
                        break
                    raise BpfCleanupError(
                        f"failed to delete owned Sysdig map key {key}: "
                        f"{(proc.stderr or proc.stdout).strip()}"
                    )

            for attempt in range(50):
                current = self._bpftool_object_or_none("map", map_id)
                evidence["poll"].append(
                    {"phase": "post-delete", "attempt": attempt, "present": current is not None}
                )
                if current is None:
                    evidence["status"] = "released"
                    return
                time.sleep(0.1)
            raise BpfCleanupError("owned Sysdig map remained after verified key deletion")
        except Exception as exc:
            evidence["error"] = str(exc)
            raise
        finally:
            write_json_atomic(case_dir / "bpf-owned-cleanup.json", evidence)

    def _snapshot_nodrop_armed(
        self, collector_pid: int
    ) -> Dict[str, object]:
        inventory = self._bpf_inventory()
        candidates = [
            entry
            for entry in inventory.get("map", [])
            if exact_bpf_fields(entry, NODROP_ARMED_MAP_SIGNATURE)
        ]
        if len(candidates) != 1:
            raise NoDropDrainPending(
                f"expected one NoDrop armed map, found {len(candidates)}"
            )
        candidate = candidates[0]
        map_id = int(candidate.get("id", -1))
        pids = bpf_entry_pids(candidate)
        owner_map_ids = (
            self._process_bpf_map_ids(collector_pid)
            if pids is None
            else set()
        )
        if (
            pids is not None
            and collector_pid not in pids
        ) or (
            pids is None
            and map_id not in owner_map_ids
        ):
            raise NoDropDrainPending(
                "NoDrop armed map lacks the recorded collector owner"
            )
        if _pinned_paths(candidate):
            raise NoDropDrainPending("NoDrop armed map unexpectedly became pinned")
        command = ["bpftool", "-j", "map", "dump", "id", str(map_id)]
        proc = run_command(command, timeout=20)
        if proc.returncode != 0:
            raise NoDropDrainPending(
                f"NoDrop armed map dump failed: {(proc.stderr or proc.stdout).strip()}"
            )
        try:
            tids = parse_armed_tid_dump(json.loads(proc.stdout))
        except json.JSONDecodeError as exc:
            raise NoDropDrainPending("NoDrop armed map dump is invalid JSON") from exc
        confirmed = self._bpftool_object_or_none("map", map_id)
        if confirmed is None or not exact_bpf_fields(
            confirmed, NODROP_ARMED_MAP_SIGNATURE
        ):
            raise NoDropDrainPending("NoDrop armed map identity changed during snapshot")
        if confirmed.get("btf_id") != candidate.get("btf_id"):
            raise NoDropDrainPending("NoDrop armed map BTF identity changed during snapshot")
        confirmed_pids = bpf_entry_pids(confirmed)
        confirmed_owner_map_ids = (
            self._process_bpf_map_ids(collector_pid)
            if confirmed_pids is None
            else set()
        )
        if (
            confirmed_pids is not None
            and collector_pid not in confirmed_pids
        ) or (
            confirmed_pids is None
            and map_id not in confirmed_owner_map_ids
        ):
            raise NoDropDrainPending(
                "NoDrop armed map collector ownership changed during snapshot"
            )
        digest = hashlib.sha256(
            ",".join(str(tid) for tid in tids).encode("ascii")
        ).hexdigest()
        return {
            "map_id": map_id,
            "btf_id": candidate.get("btf_id"),
            "armed_count": len(tids),
            "armed_tids": tids,
            "armed_tids_sha256": digest,
            "owner_proof": "bpftool-pids" if pids is not None else "proc-fdinfo-map-id",
        }

    @staticmethod
    def _read_task_identity(tid: int) -> Dict[str, object]:
        root = Path(f"/proc/{tid}")
        try:
            stat_text = (root / "stat").read_text(encoding="utf-8")
            close = stat_text.rfind(")")
            fields = stat_text[close + 2 :].split() if close > 0 else []
            if len(fields) < 20:
                raise NoDropDrainPending("task stat is incomplete")
            exe_stat = os.stat(root / "exe")
            return {
                "start_ticks": int(fields[19]),
                "comm": (root / "comm").read_text(encoding="utf-8").strip(),
                "exe": os.readlink(root / "exe"),
                "exe_dev": exe_stat.st_dev,
                "exe_ino": exe_stat.st_ino,
            }
        except (OSError, ValueError) as exc:
            raise NoDropDrainPending(
                f"could not revalidate armed task identity: {exc}"
            ) from exc

    @staticmethod
    def _process_identity(pid: int) -> Optional[Tuple[int, str]]:
        try:
            value = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            close = value.rfind(")")
            fields = value[close + 2 :].split() if close > 0 else []
            return (int(fields[19]), fields[0]) if len(fields) >= 20 else None
        except (OSError, ValueError):
            return None

    @staticmethod
    def _process_start_ticks(pid: int) -> Optional[int]:
        identity = SysdigComparisonSuite._process_identity(pid)
        return identity[0] if identity is not None else None

    @staticmethod
    def _require_same_task_identity(
        current: Mapping[str, object],
        expected: Mapping[str, object],
        *,
        executable: str,
        label: str,
    ) -> None:
        if any(
            current.get(field) != expected.get(field)
            for field in ("start_ticks", "comm", "exe_dev", "exe_ino")
        ) or current.get("exe") != executable:
            raise NoDropDrainPending(f"{label} task identity changed")

    def _read_collector_stop_wait_proof(
        self, collector_pid: int, collector_start_ticks: int
    ) -> Dict[str, object]:
        root = Path(f"/proc/{collector_pid}")
        identity = self._process_identity(collector_pid)
        if identity is None:
            raise NoDropDrainPending(
                "collector exited before the post-STOP task-work nudge"
            )
        if identity[0] != collector_start_ticks:
            raise NoDropDrainPending(
                "collector PID identity changed before the post-STOP task-work nudge"
            )
        if identity[1] != "D":
            raise NoDropDrainPending(
                f"collector is not blocked in the STOP ioctl: state={identity[1]!r}"
            )
        task = self._read_task_identity(collector_pid)
        if task["start_ticks"] != collector_start_ticks:
            raise NoDropDrainPending(
                "collector task identity changed while proving the STOP ioctl"
            )
        expected_exe = self.nodrop_bin.stat()
        if (
            task["exe_dev"] != expected_exe.st_dev
            or task["exe_ino"] != expected_exe.st_ino
        ):
            raise NoDropDrainPending(
                "collector executable identity does not match the pinned NoDrop binary"
            )
        try:
            fields = (root / "syscall").read_text(encoding="utf-8").split()
            if len(fields) < 3 or fields[0] == "running":
                raise NoDropDrainPending(
                    "collector has no stable STOP ioctl syscall evidence"
                )
            syscall_nr = int(fields[0], 0)
            control_fd = int(fields[1], 0)
            request = int(fields[2], 0)
            control_path = os.readlink(root / "fd" / str(control_fd))
            wchan = (root / "wchan").read_text(encoding="utf-8").strip()
        except (OSError, ValueError) as exc:
            raise NoDropDrainPending(
                f"could not prove the collector STOP ioctl wait: {exc}"
            ) from exc
        if platform.machine() != "x86_64" or syscall_nr != 16:
            raise NoDropDrainPending(
                "collector is not blocked in an allowlisted x86-64 ioctl"
            )
        if request != NODROP_STOP_IOCTL:
            raise NoDropDrainPending(
                f"collector ioctl request is not STOP_RECORDING: {request:#x}"
            )
        if control_path != "/proc/nodrop_bpf":
            raise NoDropDrainPending(
                f"collector STOP fd targets an unexpected path: {control_path!r}"
            )
        if not wchan:
            raise NoDropDrainPending("collector STOP ioctl wait channel is empty")
        return {
            "pid": collector_pid,
            "start_ticks": collector_start_ticks,
            "task_state": identity[1],
            "exe_dev": task["exe_dev"],
            "exe_ino": task["exe_ino"],
            "syscall_nr": syscall_nr,
            "control_fd": control_fd,
            "request": request,
            "control_path": control_path,
            "wchan": wchan,
            "proof": "x86-64-stop-recording-ioctl-wait/v1",
        }

    def _wait_collector_stop_wait_proof(
        self, collector_pid: int, collector_start_ticks: int
    ) -> Dict[str, object]:
        deadline = time.monotonic() + 2.0
        last_error = "collector did not enter the STOP ioctl"
        while time.monotonic() < deadline:
            try:
                return self._read_collector_stop_wait_proof(
                    collector_pid, collector_start_ticks
                )
            except NoDropDrainPending as exc:
                identity = self._process_identity(collector_pid)
                if identity is None:
                    raise
                if identity[0] != collector_start_ticks:
                    raise NoDropDrainPending(
                        "collector PID identity changed while waiting for the STOP ioctl"
                    ) from exc
                last_error = str(exc)
                time.sleep(0.01)
        raise NoDropDrainPending(
            "collector did not enter an authenticated STOP ioctl wait before the "
            f"post-STOP task-work nudge: {last_error}"
        )

    def _collector_queue_proof_identity_live(
        self,
        collector_pid: int,
        collector_start_ticks: int,
        *,
        context: str,
    ) -> bool:
        identity = self._process_identity(collector_pid)
        if identity is None or identity[1] == "Z":
            return False
        if identity[0] != collector_start_ticks:
            raise NoDropDrainPending(
                f"collector PID identity changed {context}"
            )
        return True

    @staticmethod
    def _read_collector_log_snapshot(path: Path) -> Tuple[bytes, os.stat_result]:
        try:
            before = path.stat()
            data = path.read_bytes()
            after = path.stat()
        except OSError as exc:
            raise NoDropDrainPending(
                f"could not read the collector log for STOP queue proof: {exc}"
            ) from exc
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise NoDropDrainPending(
                "collector log was replaced while reading the STOP queue proof"
            )
        return data, after

    def _wait_collector_log_baseline(
        self,
        *,
        collector_pid: int,
        collector_start_ticks: int,
        case_dir: Path,
    ) -> Optional[CollectorLogBaseline]:
        path = case_dir / "collector.log"
        deadline = time.monotonic() + NODROP_STOP_QUEUE_PROOF_TIMEOUT_SEC
        last_error = "collector log has no complete sys-exit-detached line"
        while time.monotonic() < deadline:
            if not self._collector_queue_proof_identity_live(
                collector_pid,
                collector_start_ticks,
                context="while establishing the post-rearm log baseline",
            ):
                return None
            data, file_stat = self._read_collector_log_snapshot(path)
            if file_stat.st_size != len(data):
                last_error = "collector log grew while establishing its baseline"
                time.sleep(NODROP_STOP_QUEUE_PROOF_POLL_INTERVAL_SEC)
                continue
            if data and not data.endswith(b"\n"):
                last_error = "collector log baseline ends with a partial line"
                time.sleep(NODROP_STOP_QUEUE_PROOF_POLL_INTERVAL_SEC)
                continue
            try:
                lines = tuple(data.decode("utf-8", errors="strict").splitlines())
            except UnicodeDecodeError as exc:
                raise NoDropDrainPending(
                    "collector log baseline is not valid UTF-8"
                ) from exc
            retry_lines = [
                line_number
                for line_number, line in enumerate(lines, 1)
                if NODROP_STOP_RETRY_RE.match(line) is not None
            ]
            if retry_lines:
                raise NoDropDrainPending(
                    "collector log contains a STOP retry error before the queue proof"
                )
            sys_exit_lines = [
                line_number
                for line_number, line in enumerate(lines, 1)
                if line == NODROP_SYS_EXIT_DETACHED_MARKER
            ]
            if len(sys_exit_lines) > 1:
                raise NoDropDrainPending(
                    "collector log has repeated sys-exit-detached markers"
                )
            if len(sys_exit_lines) == 1:
                return CollectorLogBaseline(
                    data=data,
                    lines=lines,
                    device=file_stat.st_dev,
                    inode=file_stat.st_ino,
                    sys_exit_detached_line=sys_exit_lines[0],
                )
            time.sleep(NODROP_STOP_QUEUE_PROOF_POLL_INTERVAL_SEC)
        raise NoDropDrainPending(
            "collector log did not reach a complete post-rearm baseline before "
            f"the STOP queue-proof deadline: {last_error}"
        )

    def _wait_collector_stop_queue_proof(
        self,
        *,
        collector_pid: int,
        collector_start_ticks: int,
        stop_attempt: int,
        case_dir: Path,
        baseline: CollectorLogBaseline,
    ) -> Optional[Dict[str, object]]:
        path = case_dir / "collector.log"
        baseline_lines = len(baseline.lines)
        baseline_bytes = len(baseline.data)
        deadline = time.monotonic() + NODROP_STOP_QUEUE_PROOF_TIMEOUT_SEC
        while time.monotonic() < deadline:
            if not self._collector_queue_proof_identity_live(
                collector_pid,
                collector_start_ticks,
                context="while waiting for the post-rearm STOP queue proof",
            ):
                return None
            data, file_stat = self._read_collector_log_snapshot(path)
            if (file_stat.st_dev, file_stat.st_ino) != (
                baseline.device,
                baseline.inode,
            ):
                raise NoDropDrainPending(
                    "collector log was replaced after the post-rearm baseline"
                )
            if len(data) < baseline_bytes:
                raise NoDropDrainPending(
                    "collector log was truncated after the post-rearm baseline"
                )
            if data[:baseline_bytes] != baseline.data:
                raise NoDropDrainPending(
                    "collector log prefix changed after the post-rearm baseline"
                )
            complete_end = data.rfind(b"\n") + 1
            complete = data[:complete_end]
            try:
                lines = complete.decode("utf-8", errors="strict").splitlines()
            except UnicodeDecodeError as exc:
                raise NoDropDrainPending(
                    "collector log queue-proof prefix is not valid UTF-8"
                ) from exc
            retry_lines = [
                line_number
                for line_number, line in enumerate(lines, 1)
                if NODROP_STOP_RETRY_RE.match(line) is not None
            ]
            if retry_lines:
                raise NoDropDrainPending(
                    "collector log contains a STOP retry error before the queue proof"
                )
            sys_exit_lines = [
                line_number
                for line_number, line in enumerate(lines, 1)
                if line == NODROP_SYS_EXIT_DETACHED_MARKER
            ]
            if sys_exit_lines != [baseline.sys_exit_detached_line]:
                raise NoDropDrainPending(
                    "collector log sys-exit-detached ordering changed after the baseline"
                )
            new_pending_lines = [
                line_number
                for line_number, line in enumerate(lines, 1)
                if line_number > baseline_lines
                and line == NODROP_STOP_PENDING_MARKER
            ]
            if new_pending_lines:
                stop_pending_line = new_pending_lines[0]
                if baseline.sys_exit_detached_line > baseline_lines:
                    raise NoDropDrainPending(
                        "collector sys-exit-detached marker is outside the baseline"
                    )
                kernel_complete_lines = [
                    line_number
                    for line_number, line in enumerate(lines, 1)
                    if line == NODROP_KERNEL_STOP_COMPLETE_MARKER
                ]
                if any(
                    line_number < stop_pending_line
                    for line_number in kernel_complete_lines
                ):
                    raise NoDropDrainPending(
                        "collector STOP pending marker followed kernel-stop-complete"
                    )
                line_chunks = complete.splitlines(keepends=True)
                prefix_bytes = sum(
                    len(chunk) for chunk in line_chunks[:stop_pending_line]
                )
                prefix = complete[:prefix_bytes]
                return {
                    "schema": "nodrop.collector.stop-queue-proof/v1",
                    "collector_pid": collector_pid,
                    "collector_start_ticks": collector_start_ticks,
                    "stop_attempt": stop_attempt,
                    "collector_log": "collector.log",
                    "baseline_lines": baseline_lines,
                    "baseline_bytes": baseline_bytes,
                    "baseline_sha256": hashlib.sha256(
                        baseline.data
                    ).hexdigest(),
                    "sys_exit_detached_line": baseline.sys_exit_detached_line,
                    "stop_pending_line": stop_pending_line,
                    "prefix_lines": stop_pending_line,
                    "prefix_bytes": prefix_bytes,
                    "prefix_sha256": hashlib.sha256(prefix).hexdigest(),
                    "proof": "post-rearm-stop-pending/v1",
                }
            time.sleep(NODROP_STOP_QUEUE_PROOF_POLL_INTERVAL_SEC)
        raise NoDropDrainPending(
            "collector did not append a new post-rearm stop-pending marker before "
            "the STOP queue-proof deadline"
        )

    def _wait_journald_rearm_proof(
        self, tid: int, expected: Mapping[str, object]
    ) -> Dict[str, object]:
        deadline = time.monotonic() + 2.0
        last_error = "journald did not return to its authenticated epoll wait"
        while time.monotonic() < deadline:
            current_identity = self._read_task_identity(tid)
            self._require_same_task_identity(
                current_identity,
                expected,
                executable=JOURNALD_EXE,
                label="journald",
            )
            try:
                current = self._read_journald_wait_proof(tid)
            except NoDropDrainPending as exc:
                last_error = str(exc)
                time.sleep(0.01)
                continue
            self._require_same_journald_wait(
                current,
                expected,
                context="before the post-STOP task-work nudge",
            )
            return current
        raise NoDropDrainPending(
            "journald did not return to the authenticated wait resource before the "
            f"post-STOP task-work nudge: {last_error}"
        )

    @staticmethod
    def _require_same_journald_wait(
        current: Mapping[str, object],
        expected: Mapping[str, object],
        *,
        context: str,
    ) -> None:
        changed = [
            field
            for field in JOURNALD_STABLE_FIELDS
            if current.get(field) != expected.get(field)
        ]
        if changed:
            raise NoDropDrainPending(
                f"journald wait resource identity changed {context}: "
                + ",".join(changed)
            )

    def _nudge_journald_stop_task_work(
        self,
        *,
        collector_pid: int,
        collector_start_ticks: int,
        case_dir: Path,
        stop_attempt: int,
        tid: int,
        proof: Mapping[str, object],
        empty_snapshot: Mapping[str, object],
        evidence: Dict[str, object],
        phase_one_wake_sent: bool,
    ) -> Dict[str, object]:
        revalidated = self._wait_journald_rearm_proof(tid, proof)
        evidence["task_revalidated"] = revalidated
        baseline = self._wait_collector_log_baseline(
            collector_pid=collector_pid,
            collector_start_ticks=collector_start_ticks,
            case_dir=case_dir,
        )
        if baseline is None:
            evidence["status"] = "natural-after-marker-empty"
            evidence["collector_exited"] = True
            return evidence
        try:
            stop_wait = self._wait_collector_stop_wait_proof(
                collector_pid, collector_start_ticks
            )
        except NoDropDrainPending:
            if not self._collector_queue_proof_identity_live(
                collector_pid,
                collector_start_ticks,
                context="after the first phase-2 STOP proof",
            ):
                evidence["status"] = "natural-after-marker-empty"
                evidence["collector_exited"] = True
                return evidence
            raise
        evidence["post_stop_wait"] = stop_wait
        queue_proof = self._wait_collector_stop_queue_proof(
            collector_pid=collector_pid,
            collector_start_ticks=collector_start_ticks,
            stop_attempt=stop_attempt,
            case_dir=case_dir,
            baseline=baseline,
        )
        if queue_proof is None:
            evidence["status"] = "natural-after-stop-proof"
            evidence["collector_exited"] = True
            return evidence
        evidence["post_stop_queue_proof"] = queue_proof
        try:
            stop_wait_recheck = self._wait_collector_stop_wait_proof(
                collector_pid, collector_start_ticks
            )
        except NoDropDrainPending:
            if not self._collector_queue_proof_identity_live(
                collector_pid,
                collector_start_ticks,
                context="after the post-queue phase-2 STOP proof",
            ):
                evidence["status"] = "natural-after-stop-proof"
                evidence["collector_exited"] = True
                return evidence
            raise
        evidence["post_stop_wait_recheck"] = stop_wait_recheck
        changed_stop_fields = sorted(
            field
            for field in set(stop_wait) | set(stop_wait_recheck)
            if stop_wait_recheck.get(field) != stop_wait.get(field)
        )
        evidence["post_stop_wait_changed_fields"] = changed_stop_fields
        changed_stable_fields = [
            field
            for field in NODROP_STOP_WAIT_STABLE_FIELDS
            if stop_wait_recheck.get(field) != stop_wait.get(field)
        ]
        if changed_stable_fields:
            raise NoDropDrainPending(
                "collector STOP ioctl stable identity changed between phase-2 "
                "proofs: " + ",".join(changed_stable_fields)
            )
        try:
            pre_second_nudge = self._snapshot_nodrop_armed(collector_pid)
        except NoDropDrainPending:
            if self._process_start_ticks(collector_pid) is None:
                evidence["status"] = "natural-after-stop-proof"
                evidence["collector_exited"] = True
                return evidence
            raise
        if pre_second_nudge["armed_tids"]:
            raise NoDropDrainPending(
                "armed-map was not empty before the post-STOP task-work nudge"
            )
        if any(
            pre_second_nudge.get(field) != empty_snapshot.get(field)
            for field in ("map_id", "btf_id", "owner_proof")
        ):
            raise NoDropDrainPending(
                "armed-map identity changed before the post-STOP task-work nudge"
            )
        evidence["pre_second_nudge_armed"] = pre_second_nudge
        fresh = self._read_journald_wait_proof(tid)
        self._require_same_journald_wait(
            fresh,
            proof,
            context="in the final pre-send proof",
        )
        self._require_same_journald_wait(
            fresh,
            revalidated,
            context="after the rearm proof",
        )
        evidence["task_fresh_pre_send"] = fresh
        with socket.socket(
            socket.AF_UNIX,
            socket.SOCK_DGRAM | socket.SOCK_NONBLOCK,
        ) as second_wake:
            second_sent = second_wake.sendto(
                b"", str(JOURNALD_NATIVE_SOCKET)
            )
        evidence["second_wake_send_rc"] = second_sent
        evidence["wake_sequence"].append(
            {"phase": "post-stop-task-work", "send_rc": second_sent}
        )
        if second_sent != 0:
            raise NoDropDrainPending(
                "journald post-STOP empty datagram returned unexpected "
                f"byte count {second_sent}"
            )
        after_second = self._read_task_identity(tid)
        self._require_same_task_identity(
            after_second,
            proof,
            executable=JOURNALD_EXE,
            label="journald",
        )
        evidence["post_stop_target_identity_unchanged"] = True
        evidence["status"] = (
            "two-stage-woken"
            if phase_one_wake_sent
            else "natural-marker-phase2-woken"
        )
        return evidence

    def _wait_nodrop_collector_completion(
        self,
        *,
        collector_pid: int,
        collector_start_ticks: int,
        receipt_path: Path,
        run_id: str,
        case_dir: Path,
        stop_attempt: int,
    ) -> None:
        timeout_sec = float(self.args.nodrop_stop_timeout_sec)
        if not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise NoDropDrainPending(
                "NoDrop collector drain phase timeout must be finite and positive"
            )
        started = time.monotonic()
        phase = "armed_pairing"
        phase_started = started
        phase_deadline = phase_started + timeout_sec
        evidence_path = case_dir / "collector.drain-settle.json"
        evidence: Dict[str, object] = {
            "schema": "nodrop.collector.drain-settle/v2",
            "status": "pending",
            "collector_pid": collector_pid,
            "collector_start_ticks": collector_start_ticks,
            "run_id": run_id,
            "stop_attempt": stop_attempt,
            "drain_evidence": str(
                (
                    case_dir / f"nodrop-drain-{stop_attempt:02d}.json"
                ).relative_to(self.out_dir)
            ),
            "collector_log": "collector.log",
            "phase_timeouts_sec": {
                "armed_pairing": timeout_sec,
                "stop_and_receipt": timeout_sec,
            },
            "phase_elapsed_ms": {
                "armed_pairing": 0,
                "stop_and_receipt": 0,
            },
            "sys_exit_detached_line": 0,
            "sys_exit_detached_prefix_bytes": 0,
            "sys_exit_detached_prefix_sha256": "",
            "timeout_phase": "",
            "samples": [],
        }
        samples = evidence["samples"]
        assert isinstance(samples, list)
        phase_elapsed = evidence["phase_elapsed_ms"]
        assert isinstance(phase_elapsed, dict)
        collector_log = case_dir / "collector.log"
        collector_log_identity: Optional[Tuple[int, int]] = None
        collector_log_prefix = b""
        marker_line = 0
        marker_prefix = b""

        def elapsed_ms(now: float, origin: float) -> int:
            return int(max(0.0, now - origin) * 1000)

        def read_sys_exit_marker() -> bool:
            nonlocal collector_log_identity
            nonlocal collector_log_prefix
            nonlocal marker_line
            nonlocal marker_prefix

            data, file_stat = self._read_collector_log_snapshot(
                collector_log
            )
            identity = (file_stat.st_dev, file_stat.st_ino)
            if collector_log_identity is None:
                collector_log_identity = identity
            elif identity != collector_log_identity:
                raise NoDropDrainPending(
                    "collector log was replaced during drain settle"
                )
            if len(data) < len(collector_log_prefix):
                raise NoDropDrainPending(
                    "collector log was truncated during drain settle"
                )
            if data[: len(collector_log_prefix)] != collector_log_prefix:
                raise NoDropDrainPending(
                    "collector log prefix changed during drain settle"
                )
            if file_stat.st_size != len(data):
                return marker_line != 0
            collector_log_prefix = data
            complete_end = data.rfind(b"\n") + 1
            complete = data[:complete_end]
            try:
                lines = complete.decode(
                    "utf-8", errors="strict"
                ).splitlines()
            except UnicodeDecodeError as exc:
                raise NoDropDrainPending(
                    "collector log drain-settle prefix is not valid UTF-8"
                ) from exc
            marker_lines = [
                line_number
                for line_number, line in enumerate(lines, 1)
                if line == NODROP_SYS_EXIT_DETACHED_MARKER
            ]
            if len(marker_lines) > 1:
                raise NoDropDrainPending(
                    "collector log has repeated sys-exit-detached markers "
                    "during drain settle"
                )
            if not marker_lines:
                if marker_line != 0:
                    raise NoDropDrainPending(
                        "collector log lost its sys-exit-detached marker "
                        "during drain settle"
                    )
                return False

            current_line = marker_lines[0]
            line_chunks = complete.splitlines(keepends=True)
            prefix_bytes = sum(
                len(chunk) for chunk in line_chunks[:current_line]
            )
            current_prefix = complete[:prefix_bytes]
            if marker_line != 0 and (
                current_line != marker_line or current_prefix != marker_prefix
            ):
                raise NoDropDrainPending(
                    "collector log sys-exit-detached marker binding changed "
                    "during drain settle"
                )
            marker_line = current_line
            marker_prefix = current_prefix
            evidence["sys_exit_detached_line"] = marker_line
            evidence["sys_exit_detached_prefix_bytes"] = len(marker_prefix)
            evidence["sys_exit_detached_prefix_sha256"] = hashlib.sha256(
                marker_prefix
            ).hexdigest()
            return True

        try:
            while True:
                sample_started = time.monotonic()
                if sample_started >= phase_deadline:
                    evidence["status"] = "timeout"
                    evidence["timeout_phase"] = phase
                    phase_elapsed[phase] = elapsed_ms(
                        sample_started, phase_started
                    )
                    evidence["elapsed_ms"] = elapsed_ms(
                        sample_started, started
                    )
                    raise NoDropDrainPending(
                        f"NoDrop collector drain phase {phase!r} exceeded "
                        "the configured absolute timeout"
                    )

                identity = self._process_identity(collector_pid)
                identity_state = "gone"
                if identity is not None:
                    if identity[0] != collector_start_ticks:
                        raise NoDropDrainPending(
                            "collector PID identity changed during drain settle"
                        )
                    identity_state = identity[1]
                receipt_ready = False
                if receipt_path.is_file():
                    try:
                        receipt = parse_completion_receipt(
                            receipt_path, run_id
                        )
                        receipt_ready = all(
                            int(receipt[field]) == 0
                            for field in (
                                "enabled",
                                "runtime_state",
                                "nodrop_bpf_gate",
                                "active_threads",
                            )
                        )
                    except RuntimeError:
                        receipt_ready = False
                sys_exit_detached = read_sys_exit_marker()
                sample_completed = time.monotonic()
                current_phase_elapsed_ms = elapsed_ms(
                    sample_completed, phase_started
                )
                phase_elapsed[phase] = current_phase_elapsed_ms
                samples.append(
                    {
                        "phase": phase,
                        "elapsed_ms": elapsed_ms(sample_completed, started),
                        "phase_elapsed_ms": current_phase_elapsed_ms,
                        "collector_state": identity_state,
                        "receipt_ready": receipt_ready,
                        "sys_exit_detached": sys_exit_detached,
                    }
                )
                if sample_completed >= phase_deadline:
                    evidence["status"] = "timeout"
                    evidence["timeout_phase"] = phase
                    evidence["elapsed_ms"] = elapsed_ms(
                        sample_completed, started
                    )
                    raise NoDropDrainPending(
                        f"NoDrop collector drain phase {phase!r} completed "
                        "a sample at or after its absolute timeout"
                    )

                if phase == "armed_pairing":
                    if sys_exit_detached:
                        phase = "stop_and_receipt"
                        phase_started = sample_completed
                        phase_deadline = phase_started + timeout_sec
                        continue
                    if identity_state in {"gone", "Z"}:
                        raise NoDropDrainPending(
                            "collector exited before the exact same-log "
                            "sys-exit-detached marker was observed"
                        )
                elif identity_state in {"gone", "Z"} and receipt_ready:
                    evidence["status"] = "settled"
                    evidence["elapsed_ms"] = elapsed_ms(
                        sample_completed, started
                    )
                    return
                else:
                    assert phase == "stop_and_receipt"

                remaining = phase_deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(0.25, remaining))
        except Exception as exc:
            if evidence["status"] == "pending":
                evidence["status"] = "rejected"
            evidence["error"] = str(exc)
            now = time.monotonic()
            phase_elapsed[phase] = max(
                int(phase_elapsed[phase]), elapsed_ms(now, phase_started)
            )
            evidence["elapsed_ms"] = max(
                int(evidence.get("elapsed_ms", 0)),
                elapsed_ms(now, started),
            )
            raise
        finally:
            write_json_atomic(evidence_path, evidence)
            self._record_artifact(evidence_path, "nodrop-drain-settle")

    @staticmethod
    def _read_journald_wait_proof(tid: int) -> Dict[str, object]:
        root = Path(f"/proc/{tid}")
        try:
            stat_text = (root / "stat").read_text(encoding="utf-8")
            close = stat_text.rfind(")")
            if close <= 0:
                raise NoDropDrainPending("task stat has no comm terminator")
            fields = stat_text[close + 2 :].split()
            if len(fields) < 20:
                raise NoDropDrainPending("task stat is incomplete")
            task_state = fields[0]
            start_ticks = int(fields[19])
            comm = (root / "comm").read_text(encoding="utf-8").strip()
            exe_path = os.readlink(root / "exe")
            exe_stat = os.stat(root / "exe")
            cgroups = (root / "cgroup").read_text(encoding="utf-8").splitlines()
            status = (root / "status").read_text(encoding="utf-8")
            tgid_match = re.search(r"^Tgid:\s*(\d+)\s*$", status, re.MULTILINE)
            if tgid_match is None:
                raise NoDropDrainPending("task status has no TGID")
            if comm != JOURNALD_COMM:
                raise NoDropDrainPending(f"armed task comm {comm!r} is not journald")
            if exe_path != JOURNALD_EXE:
                raise NoDropDrainPending(
                    f"armed task executable {exe_path!r} is not journald"
                )
            if JOURNALD_CGROUP not in cgroups:
                raise NoDropDrainPending(
                    "armed task is outside systemd-journald.service"
                )
            if task_state != "S":
                raise NoDropDrainPending(
                    f"armed journald task state {task_state!r} is not sleeping"
                )
            syscall_fields = (root / "syscall").read_text(encoding="utf-8").split()
            if not syscall_fields or syscall_fields[0] == "running":
                raise NoDropDrainPending("task is not blocked in a syscall")
            syscall_nr = int(syscall_fields[0], 0)
            syscall_name = X86_64_EPOLL_SYSCALLS.get(syscall_nr)
            if platform.machine() != "x86_64" or syscall_name is None:
                raise NoDropDrainPending("task is not in an allowlisted x86-64 epoll wait")
            if len(syscall_fields) < 2:
                raise NoDropDrainPending("epoll syscall evidence has no epoll fd")
            epoll_fd = int(syscall_fields[1], 0)
            epoll_link = os.readlink(root / "fd" / str(epoll_fd))
            if epoll_link != "anon_inode:[eventpoll]":
                raise NoDropDrainPending("epoll syscall fd is not an eventpoll instance")
            fdinfo = (root / "fdinfo" / str(epoll_fd)).read_text(encoding="utf-8")
            target_fds = sorted(
                {int(value) for value in re.findall(r"^tfd:\s*(\d+)\b", fdinfo, re.MULTILINE)}
            )
            unix_rows: Dict[int, Tuple[str, str]] = {}
            for line in Path("/proc/net/unix").read_text(encoding="utf-8").splitlines()[1:]:
                columns = line.split()
                if len(columns) < 7 or not columns[6].isdigit():
                    continue
                unix_rows[int(columns[6])] = (
                    columns[4],
                    columns[7] if len(columns) >= 8 else "",
                )
            journal_matches: List[Tuple[int, int]] = []
            for target_fd in target_fds:
                try:
                    target_link = os.readlink(root / "fd" / str(target_fd))
                except OSError:
                    continue
                match = re.fullmatch(r"socket:\[(\d+)\]", target_link)
                if match is None:
                    continue
                inode = int(match.group(1))
                sock_type, path = unix_rows.get(inode, ("", ""))
                if sock_type == "0002" and path == str(JOURNALD_NATIVE_SOCKET):
                    journal_matches.append((target_fd, inode))
            if len(journal_matches) != 1:
                raise NoDropDrainPending(
                    "epoll instance does not contain exactly one journald native socket"
                )
            socket_stat = JOURNALD_NATIVE_SOCKET.stat()
            wchan = (root / "wchan").read_text(encoding="utf-8").strip()
        except (OSError, ValueError) as exc:
            raise NoDropDrainPending(f"could not prove armed task identity: {exc}") from exc

        if "ep_poll" not in wchan and "do_epoll_wait" not in wchan:
            raise NoDropDrainPending(f"armed journald wait channel {wchan!r} is not epoll")
        if not stat.S_ISSOCK(socket_stat.st_mode) or socket_stat.st_uid != 0:
            raise NoDropDrainPending("journald native endpoint is not a root-owned socket")
        target_fd, socket_inode = journal_matches[0]
        return {
            "tid": tid,
            "tgid": int(tgid_match.group(1)),
            "start_ticks": start_ticks,
            "comm": comm,
            "exe_dev": exe_stat.st_dev,
            "exe_ino": exe_stat.st_ino,
            "cgroup": JOURNALD_CGROUP,
            "task_state": task_state,
            "syscall_nr": syscall_nr,
            "syscall_name": syscall_name,
            "epoll_fd": epoll_fd,
            "wchan": wchan,
            "journal_target_fd": target_fd,
            "journal_socket_inode": socket_inode,
            "adapter": "journald-native-empty-dgram/v1",
        }

    @staticmethod
    def _read_armed_task_diagnostics(tid: int) -> Dict[str, object]:
        root = Path(f"/proc/{tid}")
        evidence: Dict[str, object] = {"tid": tid}
        try:
            identity = SysdigComparisonSuite._read_task_identity(tid)
            evidence.update(identity)
            stat_text = (root / "stat").read_text(encoding="utf-8")
            close = stat_text.rfind(")")
            fields = stat_text[close + 2 :].split() if close > 0 else []
            evidence["task_state"] = fields[0] if fields else "unknown"
            evidence["cgroup"] = sorted(
                (root / "cgroup").read_text(encoding="utf-8").splitlines()
            )
            evidence["wchan"] = (root / "wchan").read_text(
                encoding="utf-8"
            ).strip()
            syscall_fields = (root / "syscall").read_text(
                encoding="utf-8"
            ).split()
            if not syscall_fields or syscall_fields[0] == "running":
                evidence["syscall"] = "running"
                return evidence
            syscall_nr = int(syscall_fields[0], 0)
            evidence["syscall_nr"] = syscall_nr
            evidence["syscall_name"] = X86_64_EPOLL_SYSCALLS.get(
                syscall_nr, "not-allowlisted"
            )
            if syscall_nr not in X86_64_EPOLL_SYSCALLS or len(syscall_fields) < 2:
                return evidence
            epoll_fd = int(syscall_fields[1], 0)
            evidence["epoll_fd"] = epoll_fd
            fdinfo = (root / "fdinfo" / str(epoll_fd)).read_text(
                encoding="utf-8"
            )
            target_fds = sorted(
                {
                    int(value)
                    for value in re.findall(
                        r"^tfd:\s*(\d+)\b", fdinfo, re.MULTILINE
                    )
                }
            )
            unix_rows: Dict[int, Tuple[str, str]] = {}
            for line in Path("/proc/net/unix").read_text(
                encoding="utf-8"
            ).splitlines()[1:]:
                columns = line.split()
                if len(columns) < 7 or not columns[6].isdigit():
                    continue
                unix_rows[int(columns[6])] = (
                    columns[4],
                    columns[7] if len(columns) >= 8 else "",
                )
            targets: List[Dict[str, object]] = []
            for target_fd in target_fds:
                try:
                    link = os.readlink(root / "fd" / str(target_fd))
                except OSError:
                    targets.append({"fd": target_fd, "kind": "unreadable"})
                    continue
                socket_match = re.fullmatch(r"socket:\[(\d+)\]", link)
                if socket_match is not None:
                    inode = int(socket_match.group(1))
                    sock_type, path = unix_rows.get(inode, ("", ""))
                    targets.append(
                        {
                            "fd": target_fd,
                            "kind": "unix-socket",
                            "inode": inode,
                            "socket_type": sock_type,
                            "path": path if path.startswith("/run/") else "",
                        }
                    )
                elif link.startswith("anon_inode:"):
                    targets.append(
                        {"fd": target_fd, "kind": link[:64]}
                    )
                elif link.startswith("pipe:"):
                    targets.append({"fd": target_fd, "kind": "pipe"})
                else:
                    targets.append(
                        {
                            "fd": target_fd,
                            "kind": "other",
                            "identity_sha256": hashlib.sha256(
                                link.encode("utf-8", errors="replace")
                            ).hexdigest(),
                        }
                    )
            evidence["epoll_targets"] = targets
        except Exception as exc:
            evidence["diagnostic_error"] = str(exc)
        return evidence

    @staticmethod
    def _armed_task_diagnostic_identity(
        candidate: Mapping[str, object], *, context: str
    ) -> Tuple[object, ...]:
        numeric = ("tid", "start_ticks", "exe_dev", "exe_ino")
        textual = ("comm", "exe")
        if any(
            isinstance(candidate.get(field), bool)
            or not isinstance(candidate.get(field), int)
            or int(candidate[field]) <= 0
            for field in numeric
        ) or any(
            not isinstance(candidate.get(field), str)
            or not candidate[field]
            for field in textual
        ):
            raise NoDropDrainPending(
                f"{context} task diagnostic identity is incomplete"
            )
        return tuple(
            candidate[field]
            for field in ARMED_TASK_DIAGNOSTIC_IDENTITY_FIELDS
        )

    @classmethod
    def _require_same_armed_task_diagnostic(
        cls,
        current: Mapping[str, object],
        expected: Tuple[object, ...],
        *,
        context: str,
    ) -> None:
        identity = cls._armed_task_diagnostic_identity(
            current, context=context
        )
        if identity != expected:
            raise NoDropDrainPending(
                f"unresolved singleton task identity changed {context}"
            )

    @classmethod
    def _initial_armed_task_identity(
        cls,
        candidates: Sequence[Mapping[str, object]],
        tid: int,
        *,
        context: str,
    ) -> Tuple[object, ...]:
        matches = [
            candidate for candidate in candidates if candidate.get("tid") == tid
        ]
        if len(matches) != 1:
            raise NoDropDrainPending(
                "surviving singleton has no unique initial task identity"
            )
        return cls._armed_task_diagnostic_identity(
            matches[0], context=context
        )

    def _resolve_nodrop_stop_pending(
        self,
        collector_pid: int,
        collector_start_ticks: int,
        case_dir: Path,
        stop_attempt: int,
    ) -> Dict[str, object]:
        evidence: Dict[str, object] = {
            "schema": "nodrop.collector.drain/v1",
            "stop_attempt": stop_attempt,
            "status": "rejected",
            "adapter": "journald-native-empty-dgram/v1",
            "wake_bytes": 0,
            "wake_sequence": [],
        }
        path = case_dir / f"nodrop-drain-{stop_attempt:02d}.json"
        try:
            first = self._snapshot_nodrop_armed(collector_pid)
            evidence["initial"] = first
            first_tids = set(int(value) for value in first["armed_tids"])
            map_identity_fields = ("map_id", "btf_id", "owner_proof")
            initial_map_identity = tuple(
                first.get(field) for field in map_identity_fields
            )
            initial_task_candidates = [
                self._read_armed_task_diagnostics(tid)
                for tid in sorted(first_tids)
            ]
            evidence["initial_task_candidates"] = initial_task_candidates
            preauthenticated: Optional[Dict[str, object]] = None
            initial_singleton_read_only = False
            initial_singleton_identity: Optional[Tuple[object, ...]] = None
            if len(first_tids) == 1:
                initial_tid = next(iter(first_tids))
                evidence["initial_task_candidate"] = initial_task_candidates[0]
                try:
                    preauthenticated = self._read_journald_wait_proof(
                        initial_tid
                    )
                    evidence["task_pre_authenticated"] = preauthenticated
                except NoDropDrainPending as exc:
                    evidence["task_pre_authentication_error"] = str(exc)
                    initial_singleton_read_only = True
                    initial_singleton_identity = (
                        self._armed_task_diagnostic_identity(
                            initial_task_candidates[0],
                            context="initial unresolved singleton",
                        )
                    )
            time.sleep(0.25)
            try:
                second = self._snapshot_nodrop_armed(collector_pid)
            except NoDropDrainPending:
                if self._process_start_ticks(collector_pid) is None:
                    evidence["status"] = "natural"
                    evidence["collector_exited"] = True
                    return evidence
                raise
            evidence["passive"] = second
            second_tids = set(int(value) for value in second["armed_tids"])
            if tuple(
                second.get(field) for field in map_identity_fields
            ) != initial_map_identity:
                raise NoDropDrainPending(
                    "armed-map identity changed before passive observation"
                )
            passive_task_candidates = [
                self._read_armed_task_diagnostics(tid)
                for tid in sorted(second_tids)
            ]
            evidence["passive_task_candidates"] = passive_task_candidates
            if not second_tids.issubset(first_tids):
                raise NoDropDrainPending("armed-map gained a marker after sys_enter detach")
            if initial_singleton_read_only and second_tids:
                assert initial_singleton_identity is not None
                self._require_same_armed_task_diagnostic(
                    passive_task_candidates[0],
                    initial_singleton_identity,
                    context="before passive observation",
                )
            elif len(first_tids) > 1 and len(second_tids) == 1:
                surviving_tid = next(iter(second_tids))
                surviving_identity = self._initial_armed_task_identity(
                    initial_task_candidates,
                    surviving_tid,
                    context="initial surviving singleton",
                )
                self._require_same_armed_task_diagnostic(
                    passive_task_candidates[0],
                    surviving_identity,
                    context="before passive observation",
                )
            evidence["natural_tids"] = sorted(first_tids - second_tids)
            if not second_tids:
                if preauthenticated is not None:
                    tid = int(preauthenticated["tid"])
                    after = self._read_task_identity(tid)
                    self._require_same_task_identity(
                        after,
                        preauthenticated,
                        executable=JOURNALD_EXE,
                        label="journald",
                    )
                    evidence["target_identity_unchanged"] = True
                    return self._nudge_journald_stop_task_work(
                        collector_pid=collector_pid,
                        collector_start_ticks=collector_start_ticks,
                        case_dir=case_dir,
                        stop_attempt=stop_attempt,
                        tid=tid,
                        proof=preauthenticated,
                        empty_snapshot=second,
                        evidence=evidence,
                        phase_one_wake_sent=False,
                    )
                evidence["status"] = "natural"
                return evidence
            final_task_candidates: Optional[List[Dict[str, object]]] = None
            if len(second_tids) > 1 or preauthenticated is None:
                passive_poll: List[Dict[str, object]] = []
                evidence["passive_poll"] = passive_poll
                passive_started = time.monotonic()
                passive_deadline = (
                    passive_started + NODROP_PASSIVE_DRAIN_TIMEOUT_SEC
                )
                previous_tids = set(second_tids)
                max_samples = math.ceil(
                    NODROP_PASSIVE_DRAIN_TIMEOUT_SEC
                    / NODROP_PASSIVE_DRAIN_POLL_INTERVAL_SEC
                )
                evidence["passive_policy"] = {
                    "timeout_sec": NODROP_PASSIVE_DRAIN_TIMEOUT_SEC,
                    "poll_interval_sec": NODROP_PASSIVE_DRAIN_POLL_INTERVAL_SEC,
                    "max_samples": max_samples,
                }
                for sample in range(1, max_samples + 1):
                    remaining = passive_deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    time.sleep(
                        min(NODROP_PASSIVE_DRAIN_POLL_INTERVAL_SEC, remaining)
                    )
                    sample_time = time.monotonic()
                    if sample_time > passive_deadline:
                        break
                    try:
                        current = self._snapshot_nodrop_armed(collector_pid)
                    except Exception:
                        live_start = self._process_start_ticks(collector_pid)
                        if live_start is None:
                            evidence["passive_final"] = {
                                "map_id": first["map_id"],
                                "btf_id": first.get("btf_id"),
                                "armed_count": 0,
                                "armed_tids": [],
                                "armed_tids_sha256": hashlib.sha256(
                                    b""
                                ).hexdigest(),
                                "owner_proof": first.get("owner_proof"),
                                "task_candidates": [],
                                "snapshot_status": (
                                    "collector-exited-map-unavailable"
                                ),
                            }
                            evidence["natural_tids"] = sorted(first_tids)
                            evidence["status"] = "natural"
                            evidence["collector_exited"] = True
                            return evidence
                        if live_start != collector_start_ticks:
                            raise NoDropDrainPending(
                                "collector PID identity changed while the armed map disappeared"
                            )
                        raise

                    snapshot_completed = time.monotonic()
                    if snapshot_completed > passive_deadline:
                        break

                    current_tids = set(
                        int(value) for value in current["armed_tids"]
                    )
                    if tuple(
                        current.get(field) for field in map_identity_fields
                    ) != initial_map_identity:
                        raise NoDropDrainPending(
                            "armed-map identity changed during passive multi-task observation"
                        )
                    if not current_tids.issubset(first_tids):
                        raise NoDropDrainPending(
                            "armed-map gained a marker after sys_enter detach"
                        )
                    if not current_tids.issubset(previous_tids):
                        raise NoDropDrainPending(
                            "armed-map task set grew during passive multi-task observation"
                        )

                    row: Dict[str, object] = {
                        "sample": sample,
                        "elapsed_ms": int(
                            round((snapshot_completed - passive_started) * 1000)
                        ),
                        "armed_count": len(current_tids),
                        "armed_tids": sorted(current_tids),
                        "armed_tids_sha256": current["armed_tids_sha256"],
                    }
                    if current_tids != previous_tids or initial_singleton_read_only:
                        row["task_candidates"] = [
                            self._read_armed_task_diagnostics(tid)
                            for tid in sorted(current_tids)
                        ]
                        if initial_singleton_read_only and current_tids:
                            assert initial_singleton_identity is not None
                            self._require_same_armed_task_diagnostic(
                                row["task_candidates"][0],
                                initial_singleton_identity,
                                context="during passive observation",
                            )
                        elif len(first_tids) > 1 and len(current_tids) == 1:
                            surviving_tid = next(iter(current_tids))
                            surviving_identity = (
                                self._initial_armed_task_identity(
                                    initial_task_candidates,
                                    surviving_tid,
                                    context="initial surviving singleton",
                                )
                            )
                            self._require_same_armed_task_diagnostic(
                                row["task_candidates"][0],
                                surviving_identity,
                                context="during passive observation",
                            )
                    passive_poll.append(row)
                    second = current
                    second_tids = current_tids
                    previous_tids = set(current_tids)
                    if not second_tids:
                        final_task_candidates = []
                        evidence["passive_final"] = {
                            **second,
                            "task_candidates": final_task_candidates,
                        }
                        evidence["natural_tids"] = sorted(first_tids)
                        evidence["status"] = "natural"
                        return evidence

                if not passive_poll:
                    raise NoDropDrainPending(
                        "passive observation produced no completed in-budget sample"
                    )
                final_task_candidates = [
                    self._read_armed_task_diagnostics(tid)
                    for tid in sorted(second_tids)
                ]
                if initial_singleton_read_only and second_tids:
                    assert initial_singleton_identity is not None
                    self._require_same_armed_task_diagnostic(
                        final_task_candidates[0],
                        initial_singleton_identity,
                        context="at passive terminal snapshot",
                    )
                evidence["passive_final"] = {
                    **second,
                    "task_candidates": final_task_candidates,
                }
                evidence["natural_tids"] = sorted(first_tids - second_tids)
            if len(second_tids) != 1:
                evidence["status"] = "passive-pending"
                evidence["pending_reason"] = (
                    f"armed-map has {len(second_tids)} unresolved tasks; "
                    "continuing authenticated natural drain without broad wake"
                )
                return evidence
            tid = next(iter(second_tids))
            evidence["task_candidate"] = (
                final_task_candidates[0]
                if final_task_candidates is not None
                else passive_task_candidates[0]
            )
            initial_survivor_identity: Optional[Tuple[object, ...]] = None
            if len(first_tids) > 1:
                initial_survivor_identity = self._initial_armed_task_identity(
                    initial_task_candidates,
                    tid,
                    context="initial surviving singleton",
                )
                self._require_same_armed_task_diagnostic(
                    evidence["task_candidate"],
                    initial_survivor_identity,
                    context="at passive terminal snapshot",
                )
            if initial_singleton_read_only:
                evidence["task_authentication_error"] = evidence[
                    "task_pre_authentication_error"
                ]
                evidence["status"] = "passive-pending"
                evidence["pending_reason"] = (
                    f"armed-map has {len(second_tids)} unresolved tasks; "
                    "continuing authenticated natural drain without broad wake"
                )
                return evidence
            try:
                current_proof = self._read_journald_wait_proof(tid)
            except NoDropDrainPending as exc:
                if preauthenticated is not None:
                    raise
                evidence["task_authentication_error"] = str(exc)
                evidence["status"] = "passive-pending"
                evidence["pending_reason"] = (
                    f"armed-map has {len(second_tids)} unresolved tasks; "
                    "continuing authenticated natural drain without broad wake"
                )
                return evidence
            if initial_survivor_identity is not None:
                self._require_same_armed_task_diagnostic(
                    {
                        "tid": current_proof["tid"],
                        "start_ticks": current_proof["start_ticks"],
                        "comm": current_proof["comm"],
                        "exe": JOURNALD_EXE,
                        "exe_dev": current_proof["exe_dev"],
                        "exe_ino": current_proof["exe_ino"],
                    },
                    initial_survivor_identity,
                    context="before the phase-1 marker nudge",
                )
            proof = (
                preauthenticated
                if preauthenticated is not None
                and int(preauthenticated["tid"]) == tid
                else current_proof
            )
            self._require_same_journald_wait(
                current_proof,
                proof,
                context="before the phase-1 marker nudge",
            )
            evidence["task"] = current_proof
            try:
                before_send = self._snapshot_nodrop_armed(collector_pid)
            except NoDropDrainPending:
                if self._process_start_ticks(collector_pid) is None:
                    evidence["status"] = "natural"
                    evidence["collector_exited"] = True
                    return evidence
                raise
            if tuple(
                before_send.get(field) for field in map_identity_fields
            ) != initial_map_identity:
                raise NoDropDrainPending(
                    "armed-map identity changed before journald wake"
                )
            if tid not in set(int(value) for value in before_send["armed_tids"]):
                evidence["status"] = "natural"
                evidence["pre_send"] = before_send
                return evidence
            if set(int(value) for value in before_send["armed_tids"]) != second_tids:
                raise NoDropDrainPending("armed-map identity changed before journald wake")
            evidence["pre_send"] = before_send
            phase_one_fresh = self._read_journald_wait_proof(tid)
            self._require_same_journald_wait(
                phase_one_fresh,
                proof,
                context="in the final phase-1 pre-send proof",
            )
            evidence["task_phase1_fresh_pre_send"] = phase_one_fresh
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK) as wake:
                sent = wake.sendto(b"", str(JOURNALD_NATIVE_SOCKET))
            evidence["wake_send_rc"] = sent
            evidence["wake_sequence"].append(
                {"phase": "armed-marker", "send_rc": sent}
            )
            if sent != 0:
                raise NoDropDrainPending(
                    f"journald empty datagram returned unexpected byte count {sent}"
                )
            deadline = time.monotonic() + 2.0
            poll: List[Dict[str, object]] = []
            while time.monotonic() < deadline:
                try:
                    current = self._snapshot_nodrop_armed(collector_pid)
                except NoDropDrainPending:
                    live_start = self._process_start_ticks(collector_pid)
                    if live_start not in (None, collector_start_ticks):
                        raise NoDropDrainPending(
                            "collector PID identity changed while the armed map disappeared"
                        )
                    if live_start is None:
                        after = self._read_task_identity(tid)
                        self._require_same_task_identity(
                            after,
                            proof,
                            executable=JOURNALD_EXE,
                            label="journald",
                        )
                        poll.append(
                            {
                                "armed_count": 0,
                                "collector_exited": True,
                            }
                        )
                        evidence["poll"] = poll
                        evidence["target_identity_unchanged"] = True
                        evidence["collector_exited"] = True
                        evidence["status"] = "woken-collector-exited"
                        return evidence
                    raise
                if tuple(
                    current.get(field) for field in map_identity_fields
                ) != initial_map_identity:
                    raise NoDropDrainPending(
                        "armed-map identity changed during journald wake poll"
                    )
                remaining = set(int(value) for value in current["armed_tids"])
                poll.append(
                    {
                        "armed_count": len(remaining),
                        "armed_tids_sha256": current["armed_tids_sha256"],
                    }
                )
                if tid not in remaining:
                    if remaining:
                        raise NoDropDrainPending(
                            "journald marker cleared but an unknown armed task remains"
                        )
                    after = self._read_task_identity(tid)
                    self._require_same_task_identity(
                        after,
                        proof,
                        executable=JOURNALD_EXE,
                        label="journald",
                    )
                    evidence["poll"] = poll
                    evidence["target_identity_unchanged"] = True
                    return self._nudge_journald_stop_task_work(
                        collector_pid=collector_pid,
                        collector_start_ticks=collector_start_ticks,
                        case_dir=case_dir,
                        stop_attempt=stop_attempt,
                        tid=tid,
                        proof=proof,
                        empty_snapshot=current,
                        evidence=evidence,
                        phase_one_wake_sent=True,
                    )
                time.sleep(0.1)
            evidence["poll"] = poll
            raise NoDropDrainPending("journald marker did not clear within the wake budget")
        except Exception as exc:
            evidence["error"] = str(exc)
            raise
        finally:
            contract_error: Optional[NoDropDrainPending] = None
            if evidence.get("status") == "passive-pending":
                passive_final = evidence.get("passive_final")
                unresolved_tids = (
                    passive_final.get("armed_tids", [])
                    if isinstance(passive_final, dict)
                    else []
                )
                unresolved_count = len(unresolved_tids)
                expected_reason = (
                    f"armed-map has {unresolved_count} unresolved tasks; "
                    "continuing authenticated natural drain without broad wake"
                )
                if (
                    unresolved_count < 1
                    or not isinstance(passive_final, dict)
                    or passive_final.get("armed_count") != unresolved_count
                    or evidence.get("pending_reason") != expected_reason
                    or (
                        unresolved_count == 1
                        and (
                            not isinstance(
                                evidence.get("task_authentication_error"), str
                            )
                            or not evidence["task_authentication_error"]
                        )
                    )
                ):
                    contract_error = NoDropDrainPending(
                        "passive-pending evidence has an invalid unresolved-task reason"
                    )
            elif "pending_reason" in evidence:
                contract_error = NoDropDrainPending(
                    "non-passive drain evidence carries pending_reason"
                )
            if contract_error is not None:
                evidence["status"] = "rejected"
                evidence["error"] = str(contract_error)
            write_json_atomic(path, evidence)
            if contract_error is not None and sys.exc_info()[0] is None:
                raise contract_error

    def _monitor_files(self) -> set[Path]:
        if not self.monitor_dir.exists():
            return set()
        return {path.resolve() for path in self.monitor_dir.glob("*.buf") if path.is_file()}

    def _preflight_paths(self) -> None:
        required = (
            self.nodrop_bin,
            self.nodrop_ctl,
            self.nodrop_ko,
            self.pwrite_bench,
            self.oracle_bin,
            self.nginx_bin,
            self.wrk_bin,
            self.wrk_latency_script,
            self.redis_server,
            self.redis_benchmark,
            self.sysdig_bin,
            self.sysdig_kmod_ko,
            self.sysdig_artifact_manifest,
        )
        missing = [str(path) for path in required if not path.is_file()]
        if missing:
            raise RuntimeError("missing benchmark artifacts: " + ", ".join(missing))
        if not self.nginx_html.is_dir() or not (
            self.nginx_html / "test.html"
        ).is_file():
            raise RuntimeError(
                f"missing benchmark Nginx document root: {self.nginx_html}"
            )
        loaded = [name for name in ("nodrop_bpf", "scap") if Path(f"/sys/module/{name}").exists()]
        if loaded:
            raise RuntimeError("capture module already loaded before suite: " + ",".join(loaded))

    def _required_free_gib(self) -> float:
        requested = max(0.0, float(self.args.min_free_gb))
        if self.args.smoke:
            return requested
        if self.cleanup_reserve_active:
            return max(
                float(FORMAL_ACTIVE_FREE_GIB),
                requested - float(FORMAL_CLEANUP_RESERVE_GIB),
            )
        return max(float(FORMAL_PREFLIGHT_FREE_GIB), requested)

    def _disk_guard(self, stage: str) -> None:
        required_gib = self._required_free_gib()
        required = int(required_gib * GIB)
        failures = []
        if not self.args.smoke and self.cleanup_reserve_active:
            reserve_bytes = FORMAL_CLEANUP_RESERVE_GIB * GIB
            try:
                reserve_stat = self.cleanup_reserve_path.stat()
                allocated_bytes = reserve_stat.st_blocks * 512
                if (
                    reserve_stat.st_size != reserve_bytes
                    or allocated_bytes < reserve_bytes
                ):
                    failures.append(
                        "cleanup reserve is not fully allocated: "
                        f"size={reserve_stat.st_size} allocated={allocated_bytes} "
                        f"required={reserve_bytes}"
                    )
            except OSError as exc:
                failures.append(f"cleanup reserve is unavailable: {exc}")
        for path in (self.out_dir, self.monitor_dir):
            free = shutil.disk_usage(path).free
            if free < required:
                failures.append(
                    f"{path} free={free} required={required} "
                    f"required_gib={required_gib:g}"
                )
        if failures:
            raise RuntimeError(f"disk guard failed at {stage}: " + "; ".join(failures))

    def _cleanup_reserve_summary(self) -> Dict[str, object]:
        return {
            "required": not self.args.smoke,
            "path": CLEANUP_RESERVE_NAME,
            "bytes": FORMAL_CLEANUP_RESERVE_GIB * GIB,
            "active": self.cleanup_reserve_active,
            "events": list(self.cleanup_reserve_events),
        }

    def _allocate_cleanup_reserve(self) -> None:
        if self.args.smoke:
            return
        if self.cleanup_reserve_active or self.cleanup_reserve_path.exists():
            raise RuntimeError("formal cleanup reserve already exists")
        allocator = getattr(os, "posix_fallocate", None)
        if allocator is None:
            raise RuntimeError("formal cleanup reserve requires os.posix_fallocate")
        self._disk_guard("pre-cleanup-reserve")
        reserve_bytes = FORMAL_CLEANUP_RESERVE_GIB * GIB
        temporary = self.out_dir / (
            f".{CLEANUP_RESERVE_NAME.lstrip('.')}.tmp-{os.getpid()}-{time.time_ns()}"
        )
        descriptor: Optional[int] = None
        published = False
        try:
            descriptor = os.open(
                temporary,
                os.O_CREAT
                | os.O_EXCL
                | os.O_RDWR
                | getattr(os, "O_CLOEXEC", 0),
                0o600,
            )
            allocator(descriptor, 0, reserve_bytes)
            if os.fstat(descriptor).st_size != reserve_bytes:
                raise RuntimeError("cleanup reserve allocation size is incomplete")
            os.fsync(descriptor)
            os.close(descriptor)
            descriptor = None
            os.replace(temporary, self.cleanup_reserve_path)
            published = True
            fsync_directory(self.out_dir)
            self.cleanup_reserve_active = True
            self._disk_guard("post-cleanup-reserve")
            self.cleanup_reserve_events.append(
                {
                    "action": "allocated",
                    "status": "active",
                    "bytes": reserve_bytes,
                }
            )
        except Exception as exc:
            if descriptor is not None:
                os.close(descriptor)
            cleanup_error = ""
            try:
                target = self.cleanup_reserve_path if published else temporary
                if target.exists():
                    target.unlink()
                    fsync_directory(self.out_dir)
            except Exception as cleanup_exc:
                cleanup_error = f"; reserve cleanup failed: {cleanup_exc}"
            self.cleanup_reserve_active = False
            self.cleanup_reserve_events.append(
                {
                    "action": "allocate",
                    "status": "failed",
                    "bytes": reserve_bytes,
                    "error": str(exc),
                }
            )
            raise RuntimeError(
                f"formal cleanup reserve allocation failed: {exc}{cleanup_error}"
            ) from exc

    def _release_cleanup_reserve(self, reason: str) -> None:
        if not self.cleanup_reserve_path.exists():
            self.cleanup_reserve_active = False
            return
        self.cleanup_reserve_path.unlink()
        fsync_directory(self.out_dir)
        self.cleanup_reserve_active = False
        self.cleanup_reserve_events.append(
            {
                "action": "released",
                "status": "removed",
                "bytes": FORMAL_CLEANUP_RESERVE_GIB * GIB,
                "reason": reason,
            }
        )

    @staticmethod
    def _first_line(command: Sequence[object]) -> str:
        try:
            proc = run_command(command, timeout=20)
        except (FileNotFoundError, OSError):
            return "unavailable"
        lines = (proc.stdout or proc.stderr).strip().splitlines()
        return lines[0] if proc.returncode == 0 and lines else "unavailable"

    @staticmethod
    def _governors() -> Dict[str, str]:
        values: Dict[str, str] = {}
        for path in sorted(
            Path("/sys/devices/system/cpu").glob(
                "cpu[0-9]*/cpufreq/scaling_governor"
            )
        ):
            cpu = path.parent.parent.name
            try:
                values[cpu] = path.read_text(encoding="utf-8").strip()
            except OSError:
                values[cpu] = "unreadable"
        return values

    def preflight(self) -> None:
        self._validate_contract()
        self._validate_guest_environment()
        self._preflight_paths()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        if any(self.out_dir.iterdir()):
            raise RuntimeError(f"benchmark output directory is not empty: {self.out_dir}")
        (self.out_dir / "cases").mkdir()
        self._prepare_guest_egress_isolation()
        self.monitor_dir.mkdir(parents=True, exist_ok=True)
        missing_noise_tools = [
            name for name in ("systemctl", "fuser") if shutil.which(name) is None
        ]
        if missing_noise_tools:
            raise RuntimeError(
                "Sysdig Guest noise control is missing tools: "
                + ",".join(missing_noise_tools)
            )
        self.noise.discover()
        if not self.args.smoke:
            if os.stat(self.out_dir).st_dev != os.stat(self.monitor_dir).st_dev:
                raise RuntimeError(
                    "formal NoDrop and Sysdig captures must use the same filesystem"
                )
            findmnt = run_command(
                ["findmnt", "-n", "-o", "FSTYPE", "--target", self.out_dir], timeout=20
            )
            if findmnt.returncode != 0 or findmnt.stdout.strip() != "ext4":
                raise RuntimeError("formal comparison output filesystem must be ext4")
        self._disk_guard("preflight")
        self._initial_monitor_files = self._monitor_files()
        if self._initial_monitor_files and not self.args.allow_existing_artifacts:
            raise RuntimeError("pre-existing NoDrop monitor artifacts are not allowed")
        source_commit, source_dirty = resolve_source_metadata(
            self.repo,
            source_commit=self.args.source_commit,
            source_dirty=self.args.source_dirty,
        )
        if not self.args.smoke and source_dirty:
            raise RuntimeError("formal comparison requires a clean source commit")
        source_snapshot_sha = self.args.source_snapshot_sha256 or os.environ.get(
            "NODROP_BPF_SOURCE_SNAPSHOT_SHA256", ""
        )
        if not self.args.smoke and not re.fullmatch(r"[0-9a-f]{64}", source_snapshot_sha):
            raise RuntimeError("formal comparison requires --source-snapshot-sha256")
        provision = self._verify_provision()
        if "nginx_wrk_6s" in self.workloads:
            nginx_document = provision["workloads"]["nginx_html"]
            document_bytes = nginx_document.get("bytes")
            if (
                isinstance(document_bytes, bool)
                or not isinstance(document_bytes, int)
                or document_bytes <= 0
            ):
                raise RuntimeError(
                    "Sysdig provision Nginx document byte count is invalid"
                )
            self.nginx_document_sha256 = str(nginx_document["sha256"])
            self.nginx_document_bytes = document_bytes
            self.nginx_worker = self._authenticate_nginx_worker()
        self.initial_bpf_inventory = self._bpf_inventory()
        stale_extra_maps = [
            entry
            for entry in self.initial_bpf_inventory.get("map", [])
            if exact_bpf_fields(entry, SYSDIG_EXTRA_EXIT_MAP_SIGNATURE)
        ]
        if stale_extra_maps:
            raise RuntimeError(
                "preflight found a stale Sysdig extra-exit tail-call map"
            )
        provision_copy = self.out_dir / "sysdig-provision.json"
        shutil.copy2(self.sysdig_artifact_manifest, provision_copy)
        provision_copy_sha256 = sha256_file(provision_copy)
        self._record_artifact(provision_copy, "sysdig-provision")
        build_dependency_materialization = (
            self._prepare_build_dependency_materialization(
                provision_manifest_sha256=provision_copy_sha256,
                source_snapshot_sha256=source_snapshot_sha,
            )
        )
        cgroup = cgroup_v2_probe()
        if not self.args.smoke and not cgroup.get("available"):
            raise RuntimeError(f"formal cgroup v2 accounting is unavailable: {cgroup.get('reason')}")
        host_environment: Dict[str, object] = {}
        if self.args.host_environment:
            host_path = Path(self.args.host_environment)
            if not host_path.is_file():
                raise RuntimeError(f"host environment evidence is missing: {host_path}")
            host_environment = json.loads(host_path.read_text(encoding="utf-8"))
        cpuinfo = Path("/proc/cpuinfo").read_text(
            encoding="utf-8", errors="replace"
        )
        cpu_match = re.search(
            r"^(?:model name|Hardware)\s*:\s*(.+)$", cpuinfo, re.MULTILINE
        )
        meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
        mem_match = re.search(
            r"^MemTotal:\s*(\d+)\s+kB", meminfo, re.MULTILINE
        )
        storage = run_command(
            [
                "findmnt",
                "-J",
                "-o",
                "SOURCE,FSTYPE,OPTIONS,TARGET",
                "--target",
                self.out_dir,
            ],
            timeout=20,
        )
        storage_facts: object = {"status": "unavailable"}
        if storage.returncode == 0:
            try:
                storage_facts = json.loads(storage.stdout)
            except json.JSONDecodeError:
                storage_facts = {"status": "invalid-json"}
        configuration = {
            "modes": self.modes,
            "workloads": self.workloads,
            "repeats": self.args.repeats,
            "seed": self.args.seed,
            "case_retries": self.args.case_retries,
            "warmups_per_workload_mode": 1,
            "snaplen": SNAPLEN,
            "capture_scope": COMPARABILITY,
            "native_capture_formats": {
                "nodrop-global": "formatted-text-buf",
                "sysdig-kmod": "binary-scap",
                "sysdig-modern-bpf": "binary-scap",
                "bytes_comparable_as_encoding_efficiency": False,
            },
            "mode_orders": self.orders,
            "oracle_threads": self.oracle_threads,
            "oracle_events_per_thread": self.oracle_events_per_thread,
            "workload_sec": (
                self.args.smoke_workload_sec
                if self.args.smoke
                else self.args.workload_sec
            ),
            "pwrite_workers": 4,
            "pwrite_block_size": 4096,
            "pwrite_block_count": 1,
            "nginx_wrk_threads": 4,
            "nginx_wrk_connections": 200,
            "nginx_worker_processes": 4,
            "redis_clients": 100,
            "redis_transport": "per-case-unix-socket",
            "redis_service_order": [
                "server-ready-and-authenticated",
                "capture-start",
                "benchmark-business-requests",
                "server-exact-stop-and-socket-removal",
                "capture-stop",
            ],
            "redis_readiness": "unix-socket-ping-plus-leader-owner-proof/v1",
            "redis_pre_capture_filesystem_quiet_state": {
                "required_formal": True,
                "smoke_status": "skipped-smoke",
                "required_consecutive_samples": CASE_FILESYSTEM_QUIET_SAMPLES,
                "dirty_writeback_max_kib": FILESYSTEM_QUIET_MAX_KIB,
            },
            "redis_workload_cgroup_accounting": {
                "cpu_and_io": "business-command-pre-post-delta",
                "memory_peak": "post-business-absolute",
                "formal_only": True,
            },
            "redis_requests_per_operation": (
                1000 if self.args.smoke else 300000
            ),
            "minimum_free_gib_requested": self.args.min_free_gb,
            "minimum_free_gib": (
                self.args.min_free_gb
                if self.args.smoke
                else max(float(self.args.min_free_gb), FORMAL_PREFLIGHT_FREE_GIB)
            ),
            "minimum_free_gib_effective_pre_reserve": (
                self.args.min_free_gb
                if self.args.smoke
                else max(float(self.args.min_free_gb), FORMAL_PREFLIGHT_FREE_GIB)
            ),
            "raw_capacity_contract": {
                "case_capture_gib": FORMAL_CASE_CAPTURE_GIB,
                "case_auxiliary_gib": FORMAL_CASE_AUXILIARY_GIB,
                "cleanup_reserve_gib": (
                    0 if self.args.smoke else FORMAL_CLEANUP_RESERVE_GIB
                ),
                "pre_reserve_free_gib": (
                    self.args.min_free_gb
                    if self.args.smoke
                    else max(
                        float(self.args.min_free_gb), FORMAL_PREFLIGHT_FREE_GIB
                    )
                ),
                "active_free_gib": (
                    self.args.min_free_gb
                    if self.args.smoke
                    else max(
                        float(FORMAL_ACTIVE_FREE_GIB),
                        float(self.args.min_free_gb)
                        - float(FORMAL_CLEANUP_RESERVE_GIB),
                    )
                ),
            },
            "guest_noise_control": self.noise.fingerprint_contract(),
            "guest_egress_isolation": self.egress_isolation_identity,
        }
        contract_digest = hashlib.sha256()
        for path in (
            Path(__file__).resolve(),
            self.repo / "scripts/tests/lua_overhead_suite.py",
            self.repo / "scripts/tests/unified_capture_bench.py",
            self.repo / "scripts/tests/nodrop_common_event_oracle.c",
            self.repo / "scripts/tests/nodrop_pwrite_bench.c",
            self.wrk_latency_script,
        ):
            contract_digest.update(path.name.encode("utf-8"))
            contract_digest.update(path.read_bytes())
        configuration["benchmark_contract_sha256"] = contract_digest.hexdigest()
        guest_environment = {
            "kernel": platform.release(),
            "machine": platform.machine(),
            "cpu_model": cpu_match.group(1).strip() if cpu_match else "",
            "logical_cpus": os.cpu_count(),
            "affinity_cpus": sorted(os.sched_getaffinity(0)),
            "mem_total_kib": int(mem_match.group(1)) if mem_match else 0,
            "governors": self._governors(),
            "storage": storage_facts,
            "toolchain": {
                "cc": self._first_line([self.args.cc, "--version"]),
                "cmake": self._first_line(["cmake", "--version"]),
                "python": self._first_line(
                    [self.args.python_executable, "--version"]
                ),
            },
            "vm": self.args.vm_name
            or os.environ.get("NODROP_BPF_VM_NAME")
            or os.environ.get("VM")
            or self.args.performance_vm_name,
            "host": host_environment,
            "cgroup_v2": cgroup,
        }
        fingerprint_payload = {
            "schema": SCHEMA,
            "source_commit": source_commit,
            "environment": guest_environment,
            "configuration": configuration,
            "sysdig_binary_sha256": sha256_file(self.sysdig_bin),
            "sysdig_kmod_sha256": sha256_file(self.sysdig_kmod_ko),
            "sysdig_provision": provision_fingerprint_identity(
                provision, provision_copy_sha256
            ),
            "build_dependency_materialization": (
                build_dependency_fingerprint_identity(
                    build_dependency_materialization
                )
            ),
        }
        fingerprint = hashlib.sha256(
            json.dumps(fingerprint_payload, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        self.manifest = {
            "schema": SCHEMA,
            "suite": SUITE,
            "status": "preflight",
            "conclusion": "smoke" if self.args.smoke else "pending",
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "source_commit": source_commit,
            "source_dirty": source_dirty,
            "source_clean": not source_dirty,
            "source_snapshot_sha256": source_snapshot_sha,
            "repository": {
                "path": str(self.repo),
                "commit": source_commit,
                "dirty": source_dirty,
                "snapshot_sha256": source_snapshot_sha,
            },
            "environment_fingerprint": fingerprint,
            "environment_fingerprint_payload": fingerprint_payload,
            "kernel": platform.release(),
            "machine": platform.machine(),
            "vm_name": self.args.performance_vm_name,
            "smoke": self.args.smoke,
            "repeats": self.args.repeats,
            "seed": self.args.seed,
            "case_retries": self.args.case_retries,
            "modes": self.modes,
            "workloads": self.workloads,
            "orders": self.orders,
            "snaplen": SNAPLEN,
            "capture_scope": COMPARABILITY,
            "sysdig_artifacts": provision,
            "sysdig_provision": {
                "evidence": provision_copy.name,
                "sha256": provision_copy_sha256,
                "schema": provision.get("schema"),
                "version": provision.get("version"),
                "source_commit": provision.get("source_commit"),
            },
            "build_dependency_materialization": {
                "evidence": "build-dependency-materialization.json",
                "sha256": sha256_file(
                    self.out_dir / "build-dependency-materialization.json"
                ),
                "identity": build_dependency_materialization,
            },
            "cgroup_v2": cgroup,
            "host_environment": host_environment,
            "environment": guest_environment,
            "configuration": configuration,
            "guest_noise_control": self.noise.manifest_summary(),
            "guest_egress_isolation": {
                "evidence": "guest-egress-isolation.json",
                "sha256": sha256_file(
                    self.out_dir / "guest-egress-isolation.json"
                ),
                "identity": self.egress_isolation_identity,
            },
            "suite_filesystem_settle": {
                "evidence": "suite-filesystem-settle.json",
                "sha256": "",
                "status": "skipped-smoke" if self.args.smoke else "pending",
            },
            "initial_module_loaded": False,
            "initial_bpf_inventory": self.initial_bpf_inventory,
            "evidence_class": "smoke/debug" if self.args.smoke else "formal",
            "cleanup_reserve": self._cleanup_reserve_summary(),
            "raw_capture_cleanup": {
                "status": RAW_DELETE_PENDING,
                "files": 0,
                "bytes": 0,
            },
        }
        try:
            self._allocate_cleanup_reserve()
            self._write_outputs()
        except Exception:
            if self.cleanup_reserve_path.exists():
                self._release_cleanup_reserve("preflight-failure")
            raise

    def _write_manifest(self) -> None:
        if self.manifest:
            self.manifest["guest_noise_control"] = self.noise.manifest_summary()
            self.manifest["cleanup_reserve"] = self._cleanup_reserve_summary()
            self.manifest["raw_capture_cleanup"] = self._raw_capture_cleanup_summary()
            settle = self.out_dir / "suite-filesystem-settle.json"
            self.manifest["suite_filesystem_settle"] = {
                "evidence": settle.name,
                "sha256": sha256_file(settle) if settle.is_file() else "",
                "status": (
                    json.loads(settle.read_text(encoding="utf-8")).get("status", "unknown")
                    if settle.is_file()
                    else ("skipped-smoke" if self.args.smoke else "pending")
                ),
            }
        write_json_atomic(self.out_dir / "manifest.json", self.manifest)

    def _runtime_evidence_disposition(self) -> str:
        noise = self.noise.manifest_summary()
        if not isinstance(noise, Mapping):
            return "not-accepted"
        if (
            noise.get("status") == "restored"
            and noise.get("mode") == NOISE_RESTORE_MODE_LIVE
            and noise.get("restore_exact") is True
        ):
            return "restored"
        if (
            noise.get("status") == "handoff-ready"
            and noise.get("mode") == NOISE_RESTORE_EVIDENCE_MODE_DEFERRED
            and noise.get("restore_exact") is False
            and noise.get("handoff_ready") is True
        ):
            return "provisional-awaiting-host-revert"
        return "not-accepted"

    def _write_artifact_manifest(self) -> None:
        write_json_atomic(
            self.out_dir / "artifact_manifest.json",
            {
                "schema": ARTIFACT_SCHEMA,
                "suite": SUITE,
                "files": self.artifacts,
                "raw_removals": self.raw_removals,
            },
        )

    def _write_outputs(self) -> Tuple[List[Dict[str, object]], List[Dict[str, object]], List[Dict[str, object]]]:
        summary = build_summary(self.rows, self.args.repeats, self.args.smoke)
        comparisons = build_comparisons(summary)
        violations = self._violations(summary)
        if self.out_dir.exists():
            write_tsv(self.out_dir / "raw_runs.tsv", RAW_COLUMNS, self.rows)
            write_tsv(self.out_dir / "summary.tsv", SUMMARY_COLUMNS, summary)
            write_tsv(self.out_dir / "comparisons.tsv", COMPARISON_COLUMNS, comparisons)
            write_tsv(self.out_dir / "invariant_violations.tsv", VIOLATION_COLUMNS, violations)
            write_tsv(self.out_dir / "common_event_oracle.tsv", ORACLE_COLUMNS, self.oracle_rows)
            self._write_artifact_manifest()
            self._write_manifest()
        return summary, comparisons, violations

    def _record_artifact(self, path: Path, role: str, retained: str = "yes") -> Dict[str, object]:
        entry = {
            "role": role,
            "path": str(path.relative_to(self.out_dir)),
            "bytes": path.stat().st_size,
            "sha256": sha256_file(path),
            "retained": retained,
        }
        self.artifacts.append(entry)
        return entry

    def _raw_capture_cleanup_summary(self) -> Dict[str, object]:
        return {
            "status": self.raw_cleanup_status,
            "files": len(self.raw_removals),
            "bytes": sum(int(item["bytes"]) for item in self.raw_removals),
        }

    def _native_raw_entry(self, path: Path) -> Dict[str, object]:
        relative = str(path.relative_to(self.out_dir))
        matches = [
            entry
            for entry in self.artifacts
            if entry.get("path") == relative
            and str(entry.get("role", "")).removesuffix("-failure")
            in NATIVE_RAW_ROLES
        ]
        if len(matches) != 1:
            raise RuntimeError(
                f"native raw artifact inventory is not unique for {relative}"
            )
        return matches[0]

    def _remove_verified_case_raw(
        self,
        captures: Sequence[Path],
        verification: Mapping[str, object],
        case_dir: Path,
    ) -> Dict[str, int]:
        first = verification.get("first")
        second = verification.get("second")
        if not isinstance(first, list) or not first or first != second:
            raise RuntimeError("native capture removal requires double verification")
        verification_path = case_dir / "capture.verification.json"
        verification_relative = str(verification_path.relative_to(self.out_dir))
        verification_entries = [
            entry
            for entry in self.artifacts
            if entry.get("path") == verification_relative
            and entry.get("role") == "capture-verification"
        ]
        if (
            len(verification_entries) != 1
            or not verification_path.is_file()
            or int(verification_entries[0]["bytes"])
            != verification_path.stat().st_size
            or str(verification_entries[0]["sha256"])
            != sha256_file(verification_path)
        ):
            raise RuntimeError("capture verification artifact is not sealed")

        verification_by_name: Dict[str, Mapping[str, object]] = {}
        for item in first:
            if not isinstance(item, Mapping):
                raise RuntimeError("native capture verification metadata is malformed")
            name = str(item.get("path", ""))
            if not name or name in verification_by_name:
                raise RuntimeError("native capture verification paths are not unique")
            verification_by_name[name] = item

        planned: List[Tuple[Path, Dict[str, object]]] = []
        for path in captures:
            entry = self._native_raw_entry(path)
            item = verification_by_name.get(path.name)
            if item is None:
                raise RuntimeError(
                    f"native capture verification is missing {path.name}"
                )
            if entry.get("retained") != RAW_DELETE_PENDING:
                raise RuntimeError(
                    f"native capture {entry['path']} is not delete-pending"
                )
            expected = (
                path.name,
                int(item.get("bytes", -1)),
                str(item.get("sha256", "")),
            )
            artifact = (
                path.name,
                int(entry.get("bytes", -1)),
                str(entry.get("sha256", "")),
            )
            actual = (
                path.name,
                path.stat().st_size,
                sha256_file(path),
            )
            if expected != artifact or expected != actual:
                raise RuntimeError(
                    f"native capture metadata disagrees for {entry['path']}"
                )
            planned.append((path, entry))

        # Persist the delete-pending state and sealed verification before the
        # first unlink.  A crash can then be distinguished from an unverified
        # or unowned deletion.
        self._write_artifact_manifest()
        removed_bytes = 0
        removed_files = 0
        for path, entry in planned:
            path.unlink()
            fsync_directory(path.parent)
            entry["retained"] = RAW_REMOVED
            removed_bytes += int(entry["bytes"])
            removed_files += 1
            self.raw_removals.append(
                {
                    "path": entry["path"],
                    "bytes": entry["bytes"],
                    "sha256": entry["sha256"],
                    "status": RAW_REMOVED,
                    "verification": verification_relative,
                }
            )
            # Commit each removed receipt immediately after the directory
            # fsync, keeping the crash window bounded to one native file.
            self._write_artifact_manifest()
        self.raw_cleanup_status = RAW_REMOVED
        return {"files": removed_files, "bytes": removed_bytes}

    def _mark_case_raw_failure(
        self, mode: str, captures: Sequence[Path]
    ) -> None:
        role = "nodrop-raw" if mode == "nodrop-global" else "sysdig-scap"
        for path in captures:
            if not path.is_file():
                continue
            relative = str(path.relative_to(self.out_dir))
            matches = [
                entry for entry in self.artifacts if entry.get("path") == relative
            ]
            if len(matches) > 1:
                raise RuntimeError(
                    f"failure raw artifact inventory is duplicated for {relative}"
                )
            entry = (
                matches[0]
                if matches
                else self._record_artifact(
                    path, f"{role}-failure", RAW_RETAINED_FAILURE
                )
            )
            entry["role"] = f"{role}-failure"
            entry["retained"] = RAW_RETAINED_FAILURE
        self.raw_cleanup_status = RAW_RETAINED_FAILURE

    def _install_signal_handlers(self) -> None:
        def interrupted(signum, _frame):
            raise RuntimeError(f"benchmark interrupted by signal {signum}")

        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            self._previous_signal_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, interrupted)

    def _restore_signal_handlers(self) -> None:
        for signum, handler in self._previous_signal_handlers.items():
            signal.signal(signum, handler)
        self._previous_signal_handlers.clear()

    @staticmethod
    def _dirty_writeback_state() -> Dict[str, int]:
        return parse_dirty_writeback_kib(
            Path("/proc/meminfo").read_text(encoding="utf-8")
        )

    def _prepare_filesystem_settle(
        self,
        evidence_path: Path,
        *,
        schema: str,
        scope: str,
        required: bool,
        required_samples: int,
        timeout_sec: float,
    ) -> Dict[str, object]:
        evidence: Dict[str, object] = {
            "schema": schema,
            "scope": scope,
            "required": required,
            "status": "pending" if required else "skipped-smoke",
            "sync_called": False,
            "dirty_writeback_max_kib": FILESYSTEM_QUIET_MAX_KIB,
            "required_consecutive_samples": required_samples,
            "poll_interval_sec": FILESYSTEM_QUIET_POLL_INTERVAL_SEC,
            "timeout_sec": timeout_sec,
            "samples": [],
        }
        write_json_atomic(evidence_path, evidence)
        if not required:
            return evidence

        started = time.monotonic()
        consecutive = 0
        try:
            evidence["before_sync"] = self._dirty_writeback_state()
            os.sync()
            evidence["sync_called"] = True
            evidence["sync_elapsed_ms"] = round(
                (time.monotonic() - started) * 1000.0, 3
            )
            deadline = time.monotonic() + timeout_sec
            samples: List[Dict[str, object]] = []
            evidence["samples"] = samples
            while True:
                sample: Dict[str, object] = dict(self._dirty_writeback_state())
                sample["elapsed_ms"] = round(
                    (time.monotonic() - started) * 1000.0, 3
                )
                quiet = (
                    int(sample["dirty_writeback_kib"])
                    <= FILESYSTEM_QUIET_MAX_KIB
                )
                sample["quiet"] = quiet
                consecutive = consecutive + 1 if quiet else 0
                sample["consecutive_quiet_samples"] = consecutive
                samples.append(sample)
                write_json_atomic(evidence_path, evidence)
                if consecutive >= required_samples:
                    evidence["status"] = "settled"
                    evidence["final"] = sample
                    break
                if time.monotonic() >= deadline:
                    evidence["status"] = "failed"
                    evidence["error"] = (
                        "Dirty+Writeback did not reach the quiet-state contract "
                        f"within {timeout_sec:g}s"
                    )
                    break
                time.sleep(FILESYSTEM_QUIET_POLL_INTERVAL_SEC)
        except BaseException as exc:
            evidence["status"] = "failed"
            evidence["error"] = str(exc)
            evidence["interrupted"] = isinstance(
                exc, (KeyboardInterrupt, SystemExit)
            )
            evidence["elapsed_ms"] = round(
                (time.monotonic() - started) * 1000.0, 3
            )
            write_json_atomic(evidence_path, evidence)
            if evidence["interrupted"]:
                raise
        evidence["elapsed_ms"] = round(
            (time.monotonic() - started) * 1000.0, 3
        )
        write_json_atomic(evidence_path, evidence)
        return evidence

    def _filesystem_settle(self) -> Dict[str, object]:
        return self._prepare_filesystem_settle(
            self.out_dir / "suite-filesystem-settle.json",
            schema="nodrop.benchmark.suite-filesystem-settle/v1",
            scope="suite",
            required=not self.args.smoke,
            required_samples=FILESYSTEM_QUIET_SAMPLES,
            timeout_sec=FILESYSTEM_QUIET_TIMEOUT_SEC,
        )

    def _case_filesystem_settle(self, case_dir: Path) -> Dict[str, object]:
        evidence_path = case_dir / "filesystem-settle.json"
        evidence = self._prepare_filesystem_settle(
            evidence_path,
            schema="nodrop.benchmark.filesystem-settle/v1",
            scope="case",
            required=not self.args.smoke,
            required_samples=CASE_FILESYSTEM_QUIET_SAMPLES,
            timeout_sec=CASE_FILESYSTEM_QUIET_TIMEOUT_SEC,
        )
        self._record_artifact(evidence_path, "filesystem-settle")
        return evidence

    def _redis_pre_capture_filesystem_settle(
        self, case_dir: Path
    ) -> Dict[str, object]:
        evidence_path = case_dir / "redis.pre-capture-filesystem-settle.json"
        evidence = self._prepare_filesystem_settle(
            evidence_path,
            schema="nodrop.benchmark.redis-pre-capture-filesystem-settle/v1",
            scope="redis-ready-before-capture",
            required=not self.args.smoke,
            required_samples=CASE_FILESYSTEM_QUIET_SAMPLES,
            timeout_sec=CASE_FILESYSTEM_QUIET_TIMEOUT_SEC,
        )
        self._record_artifact(
            evidence_path, "redis-pre-capture-filesystem-settle"
        )
        return evidence

    def _dmesg(self) -> List[str]:
        proc = run_command(["dmesg", "--color=never"], timeout=20)
        return proc.stdout.splitlines() if proc.returncode == 0 else []

    def _status_json(self, state_path: Path) -> Dict[str, object]:
        proc = run_command(
            [self.nodrop_ctl, "status", "--state-file", state_path, "--json"], timeout=20
        )
        text = proc.stdout or proc.stderr
        if proc.returncode != 0:
            return {}
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            return {}
        return value if isinstance(value, dict) else {}

    def _wait_nodrop_ready(self, state_path: Path, case_dir: Path) -> Dict[str, object]:
        deadline = time.monotonic() + self.args.nodrop_ready_timeout_sec
        last: Dict[str, object] = {}
        while time.monotonic() < deadline:
            last = self._status_json(state_path)
            if int(last.get("nodrop_bpf_gate", 0)) == 1 and int(last.get("collector_alive", 0)) == 1:
                write_json_atomic(case_dir / "status.ready.json", last)
                return last
            time.sleep(0.1)
        raise RuntimeError(f"NoDrop global collector did not become ready: {last}")

    def _validate_nodrop_stop_liveness(
        self, case_dir: Path, *, stop_attempts: int
    ) -> Dict[str, object]:
        collector_log = case_dir / "collector.log"
        evidence_path = case_dir / "nodrop.stop-liveness.json"
        evidence: Dict[str, object] = {
            "schema": "nodrop.benchmark.stop-liveness/v1",
            "status": "rejected",
            "collector_log": collector_log.name,
            "stop_attempts": stop_attempts,
            "outer_stop_pending_logs": [],
            "armed_wait_lines": 0,
            "phase_markers": {},
            "stop_pending_lines": 0,
            "stop_recording_retry_errors": [],
        }
        error: Optional[str] = None
        if not collector_log.is_file():
            error = "NoDrop collector log is missing"
            lines: List[str] = []
        else:
            lines = collector_log.read_text(
                encoding="utf-8", errors="strict"
            ).splitlines()
        evidence["collector_log_lines"] = len(lines)
        phase_markers = {
            marker: sum(1 for line in lines if line == marker)
            for marker in (
                "nodrop-bpf-drain=admission-closed",
                "nodrop-bpf-drain=sys-enter-detached",
                "nodrop-bpf-drain=sys-exit-detached",
                "nodrop-bpf-drain=kernel-stop-complete",
                "nodrop-bpf-drain=runtime-disabled",
            )
        }
        evidence["phase_markers"] = phase_markers
        evidence["armed_wait_lines"] = sum(
            1 for line in lines if line.startswith("nodrop-bpf-drain=armed-wait tid=")
        )
        evidence["stop_pending_lines"] = sum(
            1 for line in lines if line == "nodrop-bpf-drain=stop-pending"
        )
        retry_errors: List[Dict[str, object]] = []
        for line_number, line in enumerate(lines, 1):
            match = NODROP_STOP_RETRY_RE.match(line)
            if match is not None:
                retry_errors.append(
                    {
                        "line": line_number,
                        "error": int(match.group("error")),
                    }
                )
        evidence["stop_recording_retry_errors"] = retry_errors
        pending_logs = []
        for pending_path in sorted(
            case_dir.glob("collector.stop.*.stderr.log")
        ):
            text = pending_path.read_text(
                encoding="utf-8", errors="replace"
            )
            if "nodrop_bpf_ctl stop pending:" in text:
                pending_logs.append(pending_path.name)
        evidence["outer_stop_pending_logs"] = pending_logs
        if retry_errors:
            error = (
                "NoDrop stop_recording required an internal retry; the case is "
                "not stop-liveness-clean"
            )
        if error is None:
            evidence["status"] = "ok"
        else:
            evidence["error"] = error
        write_json_atomic(evidence_path, evidence)
        self._record_artifact(evidence_path, "nodrop-stop-liveness")
        if error is not None:
            raise RuntimeError(error)
        return evidence

    def _start_nodrop(self, case_dir: Path, cgroups: CaseCgroups) -> Tuple[Path, Path, set[Path]]:
        state_path = case_dir / "nodrop_bpf.state"
        stats_path = case_dir / "nodrop_bpf.stats.env"
        collector_log = case_dir / "collector.log"
        insmod = run_command(["insmod", self.nodrop_ko], timeout=20)
        write_text(case_dir / "insmod.stdout.log", insmod.stdout)
        write_text(case_dir / "insmod.stderr.log", insmod.stderr)
        if insmod.returncode != 0:
            raise RuntimeError(f"NoDrop insmod failed: {(insmod.stderr or insmod.stdout).strip()}")
        before = self._monitor_files()
        command = [
            self.nodrop_ctl,
            "start",
            "--mode",
            "global",
            "--uid",
            "all",
            "--data-snaplen",
            SNAPLEN,
            "--ring-size-mb",
            self.args.thread_ring_size_mb,
            "--state-file",
            state_path,
            "--stats-file",
            stats_path,
            "--log-file",
            collector_log,
            "--output-dir",
            self.monitor_dir,
            "--nodrop-bin",
            self.nodrop_bin,
        ]
        write_text(case_dir / "collector.command.txt", shlex.join(str(value) for value in command) + "\n")
        started = run_command(command, timeout=30, preexec_fn=cgroups.preexec("collector"))
        write_text(case_dir / "collector.start.stdout.log", started.stdout)
        write_text(case_dir / "collector.start.stderr.log", started.stderr)
        if started.returncode != 0:
            raise RuntimeError(f"NoDrop start failed: {(started.stderr or started.stdout).strip()}")
        self._wait_nodrop_ready(state_path, case_dir)
        return state_path, stats_path, before

    def _stop_nodrop(
        self, state_path: Path, stats_path: Path, case_dir: Path
    ) -> Tuple[Dict[str, object], Dict[str, str]]:
        state_text = state_path.read_text(encoding="utf-8", errors="strict")
        state = parse_key_values(state_text)
        run_id = state.get("run_id", "")
        receipt_text = state.get("completion_receipt", "")
        if (
            re.fullmatch(r"[0-9a-f]{32}", run_id) is None
            or state.get("mode") != "2"
            or state.get("target_uid") != str(NODROP_UID_ALL)
            or not receipt_text
        ):
            raise RuntimeError("NoDrop global state identity is incomplete")
        receipt_path = Path(receipt_text)
        before_stop = self._status_json(state_path)
        write_text(case_dir / "state.before-stop.env", state_text)
        self._record_artifact(
            case_dir / "state.before-stop.env", "nodrop-state-before-stop"
        )
        write_json_atomic(case_dir / "status.before-stop.json", before_stop)
        stop_stdout: List[str] = []
        stop_stderr: List[str] = []
        stopped: Optional[subprocess.CompletedProcess[str]] = None
        collector_pid = int(state.get("collector_pid", "0"))
        collector_start_ticks = int(state.get("collector_start_ticks", "0"))
        stop_attempt = 0
        for stop_attempt in range(1, NODROP_STOP_MAX_ATTEMPTS + 1):
            stopped = run_command(
                [self.nodrop_ctl, "stop", "--state-file", state_path],
                timeout=self.args.nodrop_stop_timeout_sec,
            )
            stop_stdout.append(stopped.stdout)
            stop_stderr.append(stopped.stderr)
            write_text(
                case_dir / f"collector.stop.{stop_attempt:02d}.stdout.log",
                stopped.stdout,
            )
            write_text(
                case_dir / f"collector.stop.{stop_attempt:02d}.stderr.log",
                stopped.stderr,
            )
            self._record_artifact(
                case_dir / f"collector.stop.{stop_attempt:02d}.stderr.log",
                "nodrop-stop-stderr",
            )
            if stopped.returncode == 0:
                break
            if stopped.returncode != NODROP_STOP_PENDING:
                raise RuntimeError(
                    f"NoDrop stop failed: {(stopped.stderr or stopped.stdout).strip()}"
                )
            if stop_attempt == NODROP_STOP_MAX_ATTEMPTS:
                raise NoDropDrainPending(
                    "NoDrop stop remained pending after the bounded retry budget"
                )
            self._resolve_nodrop_stop_pending(
                collector_pid,
                collector_start_ticks,
                case_dir,
                stop_attempt,
            )
            self._record_artifact(
                case_dir / f"nodrop-drain-{stop_attempt:02d}.json",
                "nodrop-drain",
            )
            self._wait_nodrop_collector_completion(
                collector_pid=collector_pid,
                collector_start_ticks=collector_start_ticks,
                receipt_path=receipt_path,
                run_id=run_id,
                case_dir=case_dir,
                stop_attempt=stop_attempt,
            )
        write_text(case_dir / "collector.stop.stdout.log", "".join(stop_stdout))
        write_text(case_dir / "collector.stop.stderr.log", "".join(stop_stderr))
        if stopped is None or stopped.returncode != 0:
            raise NoDropDrainPending("NoDrop stop did not reach completion")
        receipt = parse_completion_receipt(receipt_path, run_id)
        retained_receipt = case_dir / "collector.completion.env"
        shutil.copy2(receipt_path, retained_receipt)
        self._record_artifact(retained_receipt, "nodrop-completion-receipt")
        receipt_path.unlink()
        write_json_atomic(
            case_dir / "completion-receipt-cleanup.json",
            {
                "source": str(receipt_path),
                "retained": str(retained_receipt.relative_to(self.out_dir)),
                "source_removed": not receipt_path.exists(),
            },
        )
        deadline = time.monotonic() + self.args.nodrop_ready_timeout_sec
        stats: Dict[str, str] = {}
        while time.monotonic() < deadline:
            if stats_path.is_file():
                stats = parse_key_values(stats_path.read_text(encoding="utf-8", errors="replace"))
                if stats.get("tag") == "nodrop-final" and all(
                    stats.get(key, "").isdigit() for key in FINAL_STATS_KEYS
                ):
                    break
            time.sleep(0.1)
        if stats.get("tag") != "nodrop-final" or not all(
            stats.get(key, "").isdigit() for key in FINAL_STATS_KEYS
        ):
            raise RuntimeError("NoDrop final stats did not become complete")
        for stats_key, receipt_key in (
            ("seen", "ebpf_seen"),
            ("emitted", "ebpf_emitted"),
            ("dropped", "ebpf_dropped"),
            ("skipped", "ebpf_skipped"),
            ("filtered", "ebpf_filtered"),
            ("attach_fail", "ebpf_attach_fail"),
        ):
            if int(stats[stats_key]) != int(receipt[receipt_key]):
                raise RuntimeError(
                    "NoDrop final stats disagree with the completion receipt: "
                    f"{stats_key}={stats[stats_key]} "
                    f"{receipt_key}={receipt[receipt_key]}"
                )
        self._record_artifact(case_dir / "collector.log", "nodrop-collector-log")
        self._validate_nodrop_stop_liveness(
            case_dir, stop_attempts=stop_attempt
        )
        return receipt, stats

    def _start_sysdig(self, mode: str, capture: Path, case_dir: Path, cgroups: CaseCgroups) -> subprocess.Popen:
        if mode == "sysdig-kmod":
            loaded = run_command(["insmod", self.sysdig_kmod_ko], timeout=20)
            write_text(case_dir / "sysdig.insmod.stdout.log", loaded.stdout)
            write_text(case_dir / "sysdig.insmod.stderr.log", loaded.stderr)
            if loaded.returncode != 0:
                raise RuntimeError(f"Sysdig kmod insmod failed: {(loaded.stderr or loaded.stdout).strip()}")
        command = sysdig_capture_command(self.sysdig_bin, mode, capture)
        write_text(case_dir / "collector.command.txt", shlex.join(command) + "\n")
        env = sysdig_capture_environment()
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            preexec_fn=cgroups.preexec("collector"),
        )
        time.sleep(1.0)
        if proc.poll() is not None:
            out, err = proc.communicate()
            write_text(case_dir / "collector.stdout.log", out)
            write_text(case_dir / "collector.stderr.log", err)
            raise RuntimeError(f"Sysdig exited before workload: {(err or out).strip()}")
        return proc

    @staticmethod
    def _stop_process(
        proc: subprocess.Popen, case_dir: Path, timeout: float = 30.0
    ) -> Tuple[str, str]:
        def stream_text(value: object) -> str:
            if value is None:
                return ""
            if isinstance(value, bytes):
                return value.decode("utf-8", errors="replace")
            return str(value)

        out = ""
        err = ""
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGINT)
            try:
                stopped_out, stopped_err = proc.communicate(timeout=timeout)
                out = stream_text(stopped_out)
                err = stream_text(stopped_err)
                return out, err
            except subprocess.TimeoutExpired as exc:
                out = stream_text(exc.output)
                err = stream_text(exc.stderr)
                try:
                    proc.kill()
                    killed_out, killed_err = proc.communicate()
                    if killed_out is not None:
                        out = stream_text(killed_out)
                    if killed_err is not None:
                        err = stream_text(killed_err)
                except Exception as collection_exc:
                    if isinstance(collection_exc, subprocess.TimeoutExpired):
                        if collection_exc.output is not None:
                            out = stream_text(collection_exc.output)
                        if collection_exc.stderr is not None:
                            err = stream_text(collection_exc.stderr)
                    raise RuntimeError(
                        "collector did not stop after SIGINT and output collection failed"
                    ) from collection_exc
                raise RuntimeError("collector did not stop after SIGINT") from exc
        finally:
            write_text(case_dir / "collector.stdout.log", out)
            write_text(case_dir / "collector.stderr.log", err)

    @staticmethod
    def _wait_service(
        proc: subprocess.Popen,
        *,
        timeout: float,
        tcp: Optional[Tuple[str, int]] = None,
        unix_socket: Optional[Path] = None,
    ) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                out, err = proc.communicate()
                raise RuntimeError(
                    f"workload service exited before readiness: {(err or out).strip()}"
                )
            try:
                if tcp is not None:
                    with socket.create_connection(tcp, timeout=0.2):
                        return
                elif unix_socket is not None and unix_socket.exists():
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        client.settimeout(0.2)
                        client.connect(str(unix_socket))
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError("workload service did not become ready")

    @staticmethod
    def _stop_service(
        proc: subprocess.Popen, case_dir: Path, label: str, timeout: float = 30.0
    ) -> None:
        if proc.poll() is None:
            proc.terminate()
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            out, err = proc.communicate()
            write_text(case_dir / f"{label}.stdout.log", out)
            write_text(case_dir / f"{label}.stderr.log", err)
            raise RuntimeError(f"{label} did not stop after SIGTERM") from exc
        write_text(case_dir / f"{label}.stdout.log", out)
        write_text(case_dir / f"{label}.stderr.log", err)
        if proc.returncode != 0:
            raise RuntimeError(f"{label} exited with rc={proc.returncode}")

    def _authenticate_nginx_worker(self) -> Dict[str, object]:
        sudo_user = os.environ.get("SUDO_USER", "")
        sudo_uid = os.environ.get("SUDO_UID", "")
        sudo_gid = os.environ.get("SUDO_GID", "")
        if (
            re.fullmatch(r"[1-9][0-9]*", sudo_uid) is None
            or re.fullmatch(r"[1-9][0-9]*", sudo_gid) is None
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*[$]?", sudo_user) is None
        ):
            raise RuntimeError(
                "Nginx worker requires an authenticated non-root sudo caller"
            )
        uid = int(sudo_uid)
        gid = int(sudo_gid)
        try:
            user = pwd.getpwnam(sudo_user)
            group = grp.getgrgid(gid)
        except KeyError as exc:
            raise RuntimeError(
                "Nginx worker sudo identity is absent from the Guest account database"
            ) from exc
        if user.pw_uid != uid or user.pw_gid != gid:
            raise RuntimeError("Nginx worker sudo identity does not match passwd")
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*[$]?", group.gr_name) is None:
            raise RuntimeError("Nginx worker group name is unsafe for nginx.conf")
        document = self.nginx_html / "test.html"
        document_stat = document.lstat()
        if not stat.S_ISREG(document_stat.st_mode) or document.is_symlink():
            raise RuntimeError("Nginx provision document is not a plain file")
        for label, metadata in (
            ("repository", self.repo.stat()),
            ("Nginx provision document", document_stat),
        ):
            if metadata.st_uid != uid or metadata.st_gid != gid:
                raise RuntimeError(
                    f"Nginx worker sudo identity does not own the {label}"
                )
        return {
            "user": user.pw_name,
            "group": group.gr_name,
            "uid": uid,
            "gid": gid,
            "authentication": "sudo-caller-matches-repository-and-bundle-owner",
        }

    @staticmethod
    def _nginx_path_proof(
        path: Path,
        case_dir: Path,
        *,
        expected_mode: int,
        expected_uid: int,
        expected_gid: int,
        directory: bool,
    ) -> Dict[str, object]:
        metadata = path.lstat()
        expected_type = stat.S_ISDIR if directory else stat.S_ISREG
        if path.is_symlink() or not expected_type(metadata.st_mode):
            raise RuntimeError(f"Nginx case path has an invalid type: {path}")
        mode = stat.S_IMODE(metadata.st_mode)
        if (
            mode != expected_mode
            or metadata.st_uid != expected_uid
            or metadata.st_gid != expected_gid
        ):
            raise RuntimeError(
                "Nginx case path ownership or mode mismatch: "
                f"{path} mode={mode:04o} uid={metadata.st_uid} gid={metadata.st_gid}"
            )
        return {
            "path": path.relative_to(case_dir).as_posix(),
            "mode": f"{mode:04o}",
            "uid": metadata.st_uid,
            "gid": metadata.st_gid,
        }

    def _prepare_nginx_document_root(self, case_dir: Path) -> Path:
        expected_sha = self.nginx_document_sha256
        expected_bytes = self.nginx_document_bytes
        if re.fullmatch(r"[0-9a-f]{64}", expected_sha) is None or expected_bytes <= 0:
            raise RuntimeError("Nginx provision document identity is unavailable")
        worker = self.nginx_worker
        if set(worker) != {"user", "group", "uid", "gid", "authentication"}:
            raise RuntimeError("Nginx worker identity is incomplete")
        uid = int(worker["uid"])
        gid = int(worker["gid"])
        source = self.nginx_html / "test.html"
        source_stat = source.lstat()
        if source.is_symlink() or not stat.S_ISREG(source_stat.st_mode):
            raise RuntimeError("Nginx provision document is not a plain file")
        source_sha = sha256_file(source)
        if source_stat.st_size != expected_bytes or source_sha != expected_sha:
            raise RuntimeError("Nginx provision document identity changed before case setup")

        os.chmod(case_dir, NGINX_DIRECTORY_MODE)
        prefix = case_dir / "nginx-prefix"
        if os.path.lexists(prefix):
            raise RuntimeError("Nginx case-owned prefix already exists")
        prefix.mkdir(mode=NGINX_DIRECTORY_MODE)
        directories = [prefix]
        for relative in (
            "html",
            "logs",
            "client_body_temp",
            "proxy_temp",
            "fastcgi_temp",
            "uwsgi_temp",
            "scgi_temp",
        ):
            path = prefix / relative
            path.mkdir(mode=NGINX_DIRECTORY_MODE)
            directories.append(path)
        for path in directories:
            os.chown(path, uid, gid)
            os.chmod(path, NGINX_DIRECTORY_MODE)

        target = prefix / "html" / "test.html"
        with source.open("rb") as input_stream, target.open("xb") as output_stream:
            shutil.copyfileobj(input_stream, output_stream)
            output_stream.flush()
            os.fsync(output_stream.fileno())
        os.chown(target, uid, gid)
        os.chmod(target, NGINX_DOCUMENT_MODE)
        target_stat = target.lstat()
        target_sha = sha256_file(target)
        if target_stat.st_size != expected_bytes or target_sha != expected_sha:
            raise RuntimeError("Nginx case-owned document copy failed identity verification")

        directory_proofs = [
            self._nginx_path_proof(
                path,
                case_dir,
                expected_mode=NGINX_DIRECTORY_MODE,
                expected_uid=uid,
                expected_gid=gid,
                directory=True,
            )
            for path in directories
        ]
        document_proof = self._nginx_path_proof(
            target,
            case_dir,
            expected_mode=NGINX_DOCUMENT_MODE,
            expected_uid=uid,
            expected_gid=gid,
            directory=False,
        )
        document_proof.update({"bytes": target_stat.st_size, "sha256": target_sha})
        proof = {
            "schema": NGINX_DOCUMENT_PROOF_SCHEMA,
            "status": "prepared",
            "error": "",
            "source": {
                "path": "workloads/nginx-html/test.html",
                "bytes": source_stat.st_size,
                "sha256": source_sha,
            },
            "worker": dict(worker),
            "runtime_directories": directory_proofs,
            "document_root": next(
                item for item in directory_proofs if item["path"] == "nginx-prefix/html"
            ),
            "document": document_proof,
            "http_probe": {},
        }
        write_json_atomic(case_dir / "nginx.document-root.json", proof)
        self._record_artifact(target, "nginx-document-root")
        return prefix / "html"

    def _write_nginx_config(self, case_dir: Path, document_root: Path) -> Path:
        config = case_dir / "nginx.conf"
        worker = self.nginx_worker
        config.write_text(
            f"user {worker['user']} {worker['group']};\n"
            "worker_processes 4;\n"
            f"pid {case_dir / 'nginx.pid'};\n"
            f"error_log {case_dir / 'nginx.error.log'} notice;\n"
            "events { worker_connections 1024; }\n"
            "http {\n"
            "  access_log off;\n"
            "  server {\n"
            "    listen 127.0.0.1:8089;\n"
            "    location / {\n"
            f"      root {document_root};\n"
            "    }\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        os.chmod(config, NGINX_DOCUMENT_MODE)
        self._record_artifact(config, "nginx-config")
        return config

    def _nginx_service_command(self, case_dir: Path) -> List[object]:
        prefix = case_dir / "nginx-prefix"
        document_root = self._prepare_nginx_document_root(case_dir)
        config = self._write_nginx_config(case_dir, document_root)
        return [
            self.nginx_bin,
            "-p",
            str(prefix) + "/",
            "-c",
            config,
            "-g",
            "daemon off; master_process on;",
        ]

    def _probe_nginx_document(
        self, proc: subprocess.Popen, case_dir: Path, timeout: float = 20.0
    ) -> None:
        proof_path = case_dir / "nginx.document-root.json"
        proof = json.loads(proof_path.read_text(encoding="utf-8"))
        expected_sha = str(proof["document"]["sha256"])
        expected_bytes = int(proof["document"]["bytes"])
        url = "http://127.0.0.1:8089/test.html"
        attempts = 0
        last_error = ""
        probe: Dict[str, object] = {"url": url, "attempts": 0}
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("Nginx exited before the HTTP document probe")
                attempts += 1
                connection: Optional[http.client.HTTPConnection] = None
                try:
                    connection = http.client.HTTPConnection(
                        "127.0.0.1", 8089, timeout=min(0.5, timeout)
                    )
                    connection.request(
                        "GET",
                        "/test.html",
                        headers={"Host": "127.0.0.1:8089", "Connection": "close"},
                    )
                    response = connection.getresponse()
                    body = response.read(expected_bytes + 1)
                except (OSError, http.client.HTTPException) as exc:
                    last_error = str(exc)
                    time.sleep(0.05)
                    continue
                finally:
                    if connection is not None:
                        connection.close()
                body_sha = hashlib.sha256(body).hexdigest()
                probe = {
                    "url": url,
                    "attempts": attempts,
                    "status_code": response.status,
                    "body_bytes": len(body),
                    "body_sha256": body_sha,
                }
                if response.status != 200:
                    raise RuntimeError(
                        f"Nginx document probe returned HTTP {response.status}"
                    )
                if len(body) != expected_bytes or body_sha != expected_sha:
                    raise RuntimeError("Nginx document probe body identity mismatch")
                proof["status"] = "verified"
                proof["http_probe"] = probe
                break
            else:
                raise RuntimeError(
                    "Nginx document probe timed out"
                    + (f": {last_error}" if last_error else "")
                )
        except Exception as exc:
            proof["status"] = "failed"
            proof["error"] = str(exc)
            probe["attempts"] = attempts
            proof["http_probe"] = probe
            raise
        finally:
            write_json_atomic(proof_path, proof)
            self._record_artifact(proof_path, "nginx-document-proof")

    @staticmethod
    def _redis_socket_path(case_dir: Path) -> Path:
        identity = hashlib.sha256(
            os.fsencode(str(case_dir.resolve()))
        ).hexdigest()[:16]
        path = Path("/tmp") / f"nodrop-redis-{identity}.sock"
        if len(os.fsencode(str(path))) >= 100:
            raise RuntimeError("generated Redis unix socket path is too long")
        return path

    def _redis_service_command(
        self, case_dir: Path, redis_socket: Path
    ) -> List[object]:
        redis_dir = case_dir / "redis-data"
        redis_dir.mkdir()
        return [
            self.redis_server,
            "--port",
            "0",
            "--unixsocket",
            redis_socket,
            "--unixsocketperm",
            "700",
            "--save",
            "",
            "--appendonly",
            "no",
            "--daemonize",
            "no",
            "--dir",
            redis_dir,
            "--pidfile",
            case_dir / "redis.pid",
            "--logfile",
            case_dir / "redis.log",
        ]

    @staticmethod
    def _redis_ping(redis_socket: Path) -> None:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(1.0)
            client.connect(str(redis_socket))
            client.sendall(b"*1\r\n$4\r\nPING\r\n")
            response = b""
            while not response.endswith(b"\r\n") and len(response) < 64:
                chunk = client.recv(64 - len(response))
                if not chunk:
                    break
                response += chunk
        if response != b"+PONG\r\n":
            raise RuntimeError(
                "Redis readiness PING returned an unexpected response"
            )

    @staticmethod
    def _cgroup_role_line(
        cgroups: CaseCgroups, role: str
    ) -> Optional[str]:
        if not cgroups.enabled:
            return None
        try:
            relative = cgroups.paths[role].relative_to(cgroups.mount)
        except (KeyError, ValueError) as exc:
            raise RuntimeError(
                f"cannot derive the {role} cgroup v2 identity"
            ) from exc
        return "0::/" + str(relative)

    def _read_redis_service_proof(
        self,
        process: subprocess.Popen,
        redis_socket: Path,
        *,
        expected_cgroup: Optional[str],
    ) -> Dict[str, object]:
        if process.poll() is not None:
            raise RuntimeError("Redis leader exited before identity verification")
        identity = self._read_task_identity(process.pid)
        if identity["start_ticks"] <= 0 or identity["comm"] != REDIS_COMM:
            raise RuntimeError("Redis leader process identity is invalid")
        expected_exe = self.redis_server.stat()
        if (
            identity["exe_dev"] != expected_exe.st_dev
            or identity["exe_ino"] != expected_exe.st_ino
        ):
            raise RuntimeError(
                "Redis leader executable does not match the pinned server binary"
            )
        try:
            status = Path(f"/proc/{process.pid}/status").read_text(
                encoding="utf-8"
            )
            tgid_match = re.search(
                r"^Tgid:\s*([0-9]+)\s*$", status, re.MULTILINE
            )
            if tgid_match is None:
                raise RuntimeError("Redis leader status has no TGID")
            tgid = int(tgid_match.group(1))
            cgroup_lines = Path(f"/proc/{process.pid}/cgroup").read_text(
                encoding="utf-8"
            ).splitlines()
            path_stat = redis_socket.lstat()
        except OSError as exc:
            raise RuntimeError(
                f"Redis process or case-owned socket evidence is unavailable: {exc}"
            ) from exc
        if tgid != process.pid:
            raise RuntimeError(
                f"Redis leader TGID does not match its PID: {tgid}!={process.pid}"
            )
        if expected_cgroup is not None and cgroup_lines != [expected_cgroup]:
            raise RuntimeError(
                "Redis leader is outside the exact workload cgroup"
            )
        if not stat.S_ISSOCK(path_stat.st_mode):
            raise RuntimeError("Redis case-owned path is not a unix socket")
        if path_stat.st_uid != 0 or path_stat.st_gid != 0:
            raise RuntimeError("Redis case-owned socket is not root-owned")
        if stat.S_IMODE(path_stat.st_mode) != 0o700:
            raise RuntimeError(
                "Redis case-owned socket permissions are not exactly 0700"
            )

        unix_table_path = Path(f"/proc/{process.pid}/net/unix")
        try:
            unix_table = unix_table_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise RuntimeError(
                f"could not read the Redis network-namespace unix socket table: {exc}"
            ) from exc
        listener = _redis_unix_listener_identity(unix_table, redis_socket)
        socket_inode = int(listener["socket_inode"])
        leader_fds: List[int] = []
        try:
            for fd_path in Path(f"/proc/{process.pid}/fd").iterdir():
                try:
                    link = os.readlink(fd_path)
                except OSError:
                    continue
                if link == f"socket:[{socket_inode}]":
                    leader_fds.append(int(fd_path.name))
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"could not authenticate Redis leader socket ownership: {exc}"
            ) from exc
        if len(leader_fds) != 1:
            raise RuntimeError(
                "Redis leader does not own exactly one matching listener socket"
            )
        return {
            "schema": "nodrop.benchmark.redis-service-proof/v1",
            "pid": process.pid,
            "tgid": tgid,
            "start_ticks": identity["start_ticks"],
            "comm": identity["comm"],
            "exe_dev": identity["exe_dev"],
            "exe_ino": identity["exe_ino"],
            "path": str(redis_socket),
            "path_dev": path_stat.st_dev,
            "path_ino": path_stat.st_ino,
            "path_uid": path_stat.st_uid,
            "path_gid": path_stat.st_gid,
            "path_permissions": stat.S_IMODE(path_stat.st_mode),
            "cgroup": (
                expected_cgroup
                if expected_cgroup is not None
                else "unavailable-smoke"
            ),
            "cgroup_verified": expected_cgroup is not None,
            "socket_inode": socket_inode,
            "socket_flags": listener["socket_flags"],
            "socket_type": listener["socket_type"],
            "socket_state": listener["socket_state"],
            "socket_listener": listener["socket_listener"],
            "leader_fd": leader_fds[0],
        }

    def _start_redis_service(
        self, case_dir: Path, cgroups: CaseCgroups
    ) -> RedisService:
        redis_socket = self._redis_socket_path(case_dir)
        if os.path.lexists(redis_socket):
            raise RuntimeError(
                f"Redis unix socket path already exists: {redis_socket}"
            )
        write_text(case_dir / "redis.socket.path", str(redis_socket) + "\n")
        command = self._redis_service_command(case_dir, redis_socket)
        write_text(
            case_dir / "redis-server.command.txt",
            shlex.join(str(value) for value in command) + "\n",
        )
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=cgroups.preexec("workload"),
        )
        try:
            self._wait_service(
                process, timeout=20.0, unix_socket=redis_socket
            )
            self._redis_ping(redis_socket)
            expected_cgroup = self._cgroup_role_line(cgroups, "workload")
            ready_proof = self._read_redis_service_proof(
                process,
                redis_socket,
                expected_cgroup=expected_cgroup,
            )
            write_json_atomic(
                case_dir / "redis.service.ready.json", ready_proof
            )
            return RedisService(process, redis_socket, ready_proof)
        except Exception as exc:
            cleanup_error = ""
            try:
                self._stop_service(process, case_dir, REDIS_COMM)
            except Exception as stop_exc:
                cleanup_error = f"; Redis startup cleanup failed: {stop_exc}"
            if os.path.lexists(redis_socket):
                cleanup_error += "; Redis startup cleanup left its unix socket"
            raise RuntimeError(
                f"Redis did not reach an authenticated ready state: {exc}"
                f"{cleanup_error}"
            ) from exc

    def _stop_redis_service(
        self, service: RedisService, case_dir: Path
    ) -> None:
        canonical_proof = case_dir / "redis.service.stop.json"
        proof_path = canonical_proof
        attempt = 1
        while proof_path.exists():
            attempt += 1
            proof_path = (
                case_dir / f"redis.service.stop.attempt-{attempt}.json"
            )
        evidence: Dict[str, object] = {
            "schema": "nodrop.benchmark.redis-service-stop/v1",
            "attempt": attempt,
            "status": "rejected",
            "ready": dict(service.ready_proof),
        }
        if attempt > 1:
            evidence["canonical_proof_preserved"] = canonical_proof.name
        stable_fields = (
            "pid",
            "tgid",
            "start_ticks",
            "comm",
            "exe_dev",
            "exe_ino",
            "path",
            "path_dev",
            "path_ino",
            "path_uid",
            "path_gid",
            "path_permissions",
            "cgroup",
            "cgroup_verified",
            "socket_inode",
            "socket_flags",
            "socket_type",
            "socket_state",
            "socket_listener",
            "leader_fd",
        )
        try:
            expected_cgroup = (
                str(service.ready_proof["cgroup"])
                if service.ready_proof.get("cgroup_verified") is True
                else None
            )
            current = self._read_redis_service_proof(
                service.process,
                service.socket_path,
                expected_cgroup=expected_cgroup,
            )
            evidence["pre_stop"] = current
            changed = [
                field
                for field in stable_fields
                if current.get(field) != service.ready_proof.get(field)
            ]
            if changed:
                raise RuntimeError(
                    "Redis service identity changed before exact shutdown: "
                    + ",".join(changed)
                )
            self._stop_service(service.process, case_dir, REDIS_COMM)
            if self._process_identity(service.process.pid) is not None:
                raise RuntimeError("Redis leader identity remained after shutdown")
            if os.path.lexists(service.socket_path):
                raise RuntimeError(
                    "Redis left its case-owned unix socket after shutdown"
                )
            evidence["leader_gone"] = True
            evidence["socket_gone"] = True
            evidence["status"] = "stopped"
        except Exception as exc:
            evidence["error"] = str(exc)
            raise
        finally:
            write_json_atomic(proof_path, evidence)

    @staticmethod
    def _business_cgroup_delta(
        before: Mapping[str, int], after: Mapping[str, int]
    ) -> Dict[str, int]:
        delta: Dict[str, int] = {}
        for field in CGROUP_BUSINESS_DELTA_FIELDS:
            if field not in before or field not in after:
                raise RuntimeError(
                    f"Redis business cgroup evidence is missing {field}"
                )
            start = int(before[field])
            end = int(after[field])
            if start < 0 or end < start:
                raise RuntimeError(
                    f"Redis business cgroup counter regressed: {field}={start}->{end}"
                )
            delta[field] = end - start
        peak = int(after.get("memory_peak_bytes", -1))
        if peak < 0:
            raise RuntimeError(
                "Redis post-business memory.peak evidence is missing"
            )
        delta["memory_peak_bytes"] = peak
        return delta

    def _run_workload(
        self,
        workload: str,
        case_dir: Path,
        cgroups: CaseCgroups,
        redis_service: Optional[RedisService] = None,
    ) -> WorkloadResult:
        service: Optional[subprocess.Popen] = None
        service_label = ""
        if workload == "io_pwrite_6s":
            duration = self.args.smoke_workload_sec if self.args.smoke else self.args.workload_sec
            command = [
                self.pwrite_bench,
                duration,
                4,
                4096,
                1,
                case_dir / "io-work",
            ]
            timeout = duration + 45
        elif workload == "nginx_wrk_6s":
            service_label = "nginx"
            nginx_command = self._nginx_service_command(case_dir)
            write_text(
                case_dir / "nginx.command.txt",
                shlex.join(str(value) for value in nginx_command) + "\n",
            )
            service = subprocess.Popen(
                nginx_command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=cgroups.preexec("workload"),
            )
            try:
                self._probe_nginx_document(service, case_dir, timeout=20.0)
            except Exception:
                self._stop_service(service, case_dir, service_label)
                raise
            command = [
                self.wrk_bin,
                "--latency",
                "-s",
                self.wrk_latency_script,
                "-t",
                "4",
                "-c",
                "200",
                "-d",
                f"{self.args.smoke_workload_sec if self.args.smoke else self.args.workload_sec}s",
                "http://127.0.0.1:8089/test.html",
            ]
            timeout = self.args.workload_sec + 45
        elif workload in ("redis_get_300k", "redis_set_300k"):
            operation = "get" if workload.startswith("redis_get") else "set"
            if redis_service is None or redis_service.process.poll() is not None:
                raise RuntimeError(
                    "Redis workload requires a live service prepared before capture"
                )
            redis_socket = redis_service.socket_path
            requests = 1000 if self.args.smoke else 300000
            command = [
                self.redis_benchmark,
                "-s",
                redis_socket,
                "-n",
                requests,
                "-c",
                100,
                "-t",
                operation,
            ]
            timeout = 600
        elif workload == "common_event_oracle":
            command = [
                self.oracle_bin,
                "--threads",
                self.oracle_threads,
                "--events-per-thread",
                self.oracle_events_per_thread,
                "--expected",
                case_dir / "oracle.expected.jsonl",
                "--data-file",
                case_dir / "oracle.data",
            ]
            timeout = 120
        else:
            raise RuntimeError(f"unsupported comparison workload: {workload}")

        write_text(case_dir / "workload.command.txt", shlex.join(str(value) for value in command) + "\n")
        redis_business_before: Optional[Dict[str, int]] = None
        redis_business_metrics: Optional[Dict[str, int]] = None
        if workload.startswith("redis_") and cgroups.enabled:
            redis_business_before = cgroups.metrics(
                "workload", strict=not self.args.smoke
            )
        try:
            proc = run_command(command, timeout=timeout, preexec_fn=cgroups.preexec("workload"))
            if redis_business_before is not None:
                redis_business_after = cgroups.metrics(
                    "workload", strict=not self.args.smoke
                )
                redis_business_metrics = self._business_cgroup_delta(
                    redis_business_before, redis_business_after
                )
                business_evidence = case_dir / "redis.business-cgroup.json"
                write_json_atomic(
                    business_evidence,
                    {
                        "schema": "nodrop.benchmark.redis-business-cgroup/v1",
                        "accounting_window": "business-command",
                        "before": redis_business_before,
                        "after": redis_business_after,
                        "row_metrics": redis_business_metrics,
                        "cpu_io_semantics": "pre-post-delta",
                        "memory_peak_semantics": "post-business-absolute",
                    },
                )
                self._record_artifact(
                    business_evidence, "redis-business-cgroup"
                )
        finally:
            if service is not None:
                self._stop_service(service, case_dir, service_label)
        write_text(case_dir / "workload.stdout.log", proc.stdout)
        write_text(case_dir / "workload.stderr.log", proc.stderr)
        if workload == "nginx_wrk_6s":
            self._record_artifact(
                case_dir / "workload.stdout.log", "nginx-wrk-stdout"
            )
            self._record_artifact(
                case_dir / "workload.stderr.log", "nginx-wrk-stderr"
            )
        if proc.returncode != 0:
            raise RuntimeError(f"workload failed: {(proc.stderr or proc.stdout).strip()}")
        if workload == "io_pwrite_6s":
            values = parse_key_values(proc.stdout + "\n" + proc.stderr)
            loops = int(values.get("producer_loops", "0"))
            pwrite_calls = int(values.get("producer_pwrite_calls", "0"))
            read_calls = int(values.get("producer_read_calls", "-1"))
            elapsed_ns = int(values.get("producer_elapsed_ns", "0"))
            workers = int(values.get("producer_workers", "0"))
            completed = int(values.get("producer_workers_completed", "0"))
            failures = int(values.get("producer_failures", "-1"))
            if (
                loops <= 0
                or pwrite_calls != loops
                or read_calls != 0
                or elapsed_ns <= 0
                or workers != 4
                or completed != 4
                or failures != 0
            ):
                raise RuntimeError(f"invalid fixed I/O result: {values}")
            return WorkloadResult("io_ops_per_sec", loops * 1e9 / elapsed_ns)
        if workload == "nginx_wrk_6s":
            return parse_wrk_output(proc.stdout + "\n" + proc.stderr)
        if workload.startswith("redis_"):
            parsed = parse_redis_output(
                proc.stdout,
                "GET" if workload.startswith("redis_get") else "SET",
            )
            return replace(
                parsed,
                business_cgroup_metrics=redis_business_metrics,
            )
        values = parse_key_values(proc.stdout + "\n" + proc.stderr)
        expected = int(values.get("oracle_expected", "0"))
        failures = int(values.get("oracle_failures", "-1"))
        elapsed_ns = int(values.get("oracle_elapsed_ns", "0"))
        required = self.oracle_threads * self.oracle_events_per_thread
        if expected != required or failures != 0 or elapsed_ns <= 0:
            raise RuntimeError(f"oracle workload budget mismatch: {values}")
        return WorkloadResult("oracle_events_per_sec", expected * 1e9 / elapsed_ns)

    def _collect_nodrop_files(self, before: set[Path], case_dir: Path) -> List[Path]:
        created = sorted(self._monitor_files() - before)
        if not created:
            raise RuntimeError("NoDrop created no raw output files")
        raw_dir = case_dir / "raw"
        raw_dir.mkdir(exist_ok=True)
        retained: List[Path] = []
        retention = (
            RAW_RETAINED_REQUEST
            if self.args.smoke and self.args.retain_raw_captures
            else RAW_DELETE_PENDING
        )
        self.raw_cleanup_status = retention
        for source in created:
            destination = raw_dir / source.name
            os.replace(source, destination)
            self._record_artifact(destination, "nodrop-raw", retention)
            retained.append(destination)
        return retained

    def _parse_sysdig_oracle_capture(self, capture: Path, case_dir: Path) -> List[Dict[str, object]]:
        command = [
            self.sysdig_bin,
            "-r",
            capture,
            "-p",
            SYSDIG_ORACLE_PRINT_FORMAT,
            "evt.type=pwrite and evt.dir=<",
        ]
        proc = run_command(command, timeout=120)
        write_text(case_dir / "sysdig.oracle.stdout.log", proc.stdout)
        write_text(case_dir / "sysdig.oracle.stderr.log", proc.stderr)
        failure = sysdig_offline_parse_failure(
            proc.returncode, proc.stdout, proc.stderr
        )
        if failure is not None:
            raise RuntimeError(f"Sysdig offline oracle parse failed: {failure}")
        # The format string uses escaped tabs because Sysdig expands them.
        return parse_sysdig_oracle_lines(proc.stdout.replace("\\t", "\t"))

    @staticmethod
    def _line_count(path: Path) -> int:
        count = 0
        with path.open("rb") as stream:
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    return count
                count += block.count(b"\n")

    def _verify_native_capture(
        self, mode: str, captures: Sequence[Path], case_dir: Path
    ) -> Dict[str, object]:
        sync_evidence = [fsync_capture_and_parent(path) for path in captures]
        first = [
            {"path": path.name, "bytes": path.stat().st_size, "sha256": sha256_file(path)}
            for path in captures
        ]
        second = [
            {"path": path.name, "bytes": path.stat().st_size, "sha256": sha256_file(path)}
            for path in captures
        ]
        if first != second or any(int(item["bytes"]) <= 0 for item in first):
            raise RuntimeError("native capture changed during settle/hash verification")
        evidence: Dict[str, object] = {
            "fsync": sync_evidence,
            "first": first,
            "second": second,
        }
        if mode == "nodrop-global":
            first_lines = [self._line_count(path) for path in captures]
            second_lines = [self._line_count(path) for path in captures]
            if first_lines != second_lines:
                raise RuntimeError("NoDrop raw line count changed during verification")
            evidence["line_counts"] = first_lines
        elif mode.startswith("sysdig-"):
            inspections: List[Dict[str, object]] = []
            for pass_number in (1, 2):
                parsed = run_sysdig_full_parse(
                    self.sysdig_bin, captures[0], timeout=300
                )
                write_text(
                    case_dir / f"sysdig.capture-verify.{pass_number}.stdout.log",
                    "",
                )
                write_text(
                    case_dir / f"sysdig.capture-verify.{pass_number}.stderr.log",
                    str(parsed["stderr"]),
                )
                inspections.append(
                    {
                        "pass": pass_number,
                        "read_mode": "stream-count-full-eof",
                        "command": parsed["command"],
                        "returncode": parsed["returncode"],
                        "event_count": parsed["event_count"],
                        "stdout_bytes": parsed["stdout_bytes"],
                        "stdout_sha256": parsed["stdout_sha256"],
                        "stderr_sha256": parsed["stderr_sha256"],
                    }
                )
                failure = sysdig_offline_parse_failure(
                    int(parsed["returncode"]), "", str(parsed["stderr"])
                )
                if failure is not None:
                    raise RuntimeError(
                        f"Sysdig native capture verification failed: {failure}"
                    )
            event_counts = [int(item["event_count"]) for item in inspections]
            if any(value <= 0 for value in event_counts):
                raise RuntimeError("Sysdig full-parse produced no events")
            if len(set(event_counts)) != 1:
                raise RuntimeError(
                    "Sysdig full-parse event counts disagree: "
                    + ",".join(str(value) for value in event_counts)
                )
            parse_hashes = [str(item["stdout_sha256"]) for item in inspections]
            if len(set(parse_hashes)) != 1:
                raise RuntimeError("Sysdig full-parse stream hashes disagree")
            evidence["offline_inspections"] = inspections
            evidence["event_count"] = event_counts[0]
        write_json_atomic(case_dir / "capture.verification.json", evidence)
        self._record_artifact(case_dir / "capture.verification.json", "capture-verification")
        return evidence

    def _oracle_evidence(
        self,
        *,
        phase: str,
        mode: str,
        run_idx: int,
        attempt: int,
        case_dir: Path,
        captures: Sequence[Path],
        capture_drops: Optional[int],
    ) -> Dict[str, object]:
        expected_path = case_dir / "oracle.expected.jsonl"
        expected = read_expected_oracle(expected_path)
        expected_entry = self._record_artifact(
            expected_path, "oracle-expected-full", "until-double-parse"
        )
        if mode == "baseline":
            evidence = {
                "expected": len(expected),
                "observed": "",
                "matched": "",
                "duplicates": "",
                "missing": "",
                "unexpected": "",
                "success_ratio": "",
            }
            observed: List[Dict[str, object]] = []
        elif mode == "nodrop-global":
            observed = parse_nodrop_oracle_lines(captures)
            repeated = parse_nodrop_oracle_lines(captures)
            if [oracle_key(item) for item in observed] != [oracle_key(item) for item in repeated]:
                raise RuntimeError("NoDrop oracle double parse did not agree")
            evidence = compare_oracle(expected, observed)
        else:
            observed = self._parse_sysdig_oracle_capture(captures[0], case_dir)
            repeated = self._parse_sysdig_oracle_capture(captures[0], case_dir)
            if [oracle_key(item) for item in observed] != [oracle_key(item) for item in repeated]:
                raise RuntimeError("Sysdig oracle double parse did not agree")
            evidence = compare_oracle(expected, observed)
        canonical_path = case_dir / "oracle.observed.canonical.jsonl"
        canonical_sha = canonical_oracle_jsonl(canonical_path, observed)
        canonical_entry = self._record_artifact(
            canonical_path, "oracle-canonical-full", "until-double-parse"
        )
        expected_sample_records = (
            list(expected)
            if len(expected) <= 64
            else list(expected[:32]) + list(expected[-32:])
        )
        expected_sample = case_dir / "oracle.expected.sample.jsonl"
        with expected_sample.open("w", encoding="utf-8") as stream:
            for record in expected_sample_records:
                stream.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
        self._record_artifact(expected_sample, "oracle-expected-sample")
        canonical_sample = case_dir / "oracle.observed.sample.jsonl"
        ordered_observed = sorted(observed, key=oracle_key)
        observed_sample_records = (
            ordered_observed
            if len(ordered_observed) <= 64
            else ordered_observed[:32] + ordered_observed[-32:]
        )
        canonical_oracle_jsonl(
            canonical_sample,
            observed_sample_records,
        )
        self._record_artifact(canonical_sample, "oracle-canonical-sample")
        capture_sha = ""
        if captures:
            capture_sha = hashlib.sha256(
                "".join(sha256_file(path) for path in captures).encode("ascii")
            ).hexdigest()
        row = {
            "phase": phase,
            "mode": mode,
            "run_idx": run_idx,
            "attempt": attempt,
            "status": "ok",
            "error": "",
            **evidence,
            "self_reported_drops": "" if capture_drops is None else capture_drops,
            "capture_sha256": capture_sha,
            "canonical_sha256": canonical_sha,
            "case_dir": str(case_dir.relative_to(self.out_dir)),
        }
        self.oracle_rows.append(row)
        for path, entry in (
            (expected_path, expected_entry),
            (canonical_path, canonical_entry),
        ):
            path.unlink()
            entry["retained"] = "removed-after-double-parse"
        data_path = case_dir / "oracle.data"
        if data_path.is_file():
            data_entry = self._record_artifact(
                data_path, "oracle-workload-data", "until-double-parse"
            )
            data_path.unlink()
            data_entry["retained"] = "removed-after-double-parse"
        return evidence

    @staticmethod
    def _metric_prefix(role: str, metrics: Mapping[str, int]) -> Dict[str, object]:
        mapping = {
            "cpu_usec": "cpu_usec",
            "user_usec": "user_usec",
            "system_usec": "system_usec",
            "memory_peak_bytes": "memory_peak_bytes",
            "io_rbytes": "io_rbytes",
            "io_wbytes": "io_wbytes",
            "io_rios": "io_rios",
            "io_wios": "io_wios",
        }
        if not metrics:
            return {f"{role}_{target}": "" for target in mapping.values()}
        missing = [source for source in mapping if source not in metrics]
        if missing:
            raise RuntimeError(
                f"{role} cgroup metrics are missing normalized fields: "
                + ",".join(missing)
            )
        prefixed: Dict[str, object] = {}
        for source, target in mapping.items():
            try:
                value = int(metrics[source])
            except (TypeError, ValueError) as exc:
                raise RuntimeError(
                    f"{role} cgroup metric {source} is not an integer"
                ) from exc
            if value < 0:
                raise RuntimeError(
                    f"{role} cgroup metric {source} is negative: {value}"
                )
            prefixed[f"{role}_{target}"] = value
        return prefixed

    def _cleanup_modules(self, case_dir: Path) -> List[str]:
        errors: List[str] = []
        for module in ("nodrop_bpf", "scap"):
            if not Path(f"/sys/module/{module}").exists():
                continue
            proc = run_command(["rmmod", module], timeout=30)
            write_text(case_dir / f"cleanup.{module}.stdout.log", proc.stdout)
            write_text(case_dir / f"cleanup.{module}.stderr.log", proc.stderr)
            if proc.returncode != 0 or Path(f"/sys/module/{module}").exists():
                errors.append(f"{module} remained loaded")
        return errors

    def _emergency_stop_nodrop(
        self, state_path: Path, stats_path: Path, case_dir: Path
    ) -> bool:
        if not self._status_json(state_path).get("collector_alive"):
            return False
        self._stop_nodrop(state_path, stats_path, case_dir)
        return True

    def execute_case(self, phase: str, workload: str, mode: str, run_idx: int, order_position: int) -> Dict[str, object]:
        attempt = 1
        case_name = f"{phase}-{run_idx:02d}-{order_position:02d}-{workload}-{mode}"
        case_dir = self.out_dir / "cases" / case_name
        case_dir.mkdir()
        row: Dict[str, object] = {column: "" for column in RAW_COLUMNS}
        row.update(
            {
                "run_ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                "phase": phase,
                "suite": SUITE,
                "workload": workload,
                "mode": mode,
                "run_idx": run_idx,
                "attempt": attempt,
                "order_position": order_position,
                "status": "failed",
                "conclusion": "failed",
                "comparability": COMPARABILITY,
                "case_dir": str(case_dir.relative_to(self.out_dir)),
            }
        )
        before_dmesg: List[str] = []
        before_bpf: Dict[str, List[Dict[str, object]]] = {}
        cgroups: Optional[CaseCgroups] = None
        state_path: Optional[Path] = None
        stats_path: Optional[Path] = None
        nodrop_before: set[Path] = set()
        sysdig_proc: Optional[subprocess.Popen] = None
        redis_service: Optional[RedisService] = None
        modern_bpf_ownership: Optional[Dict[str, object]] = None
        modern_bpf_cleaned = False
        nodrop_drain_pending = False
        capture_paths: List[Path] = []
        verification: Optional[Dict[str, object]] = None
        cleanup_errors: List[str] = []
        try:
            self._disk_guard(f"case-start:{case_name}")
            filesystem_settle = self._case_filesystem_settle(case_dir)
            row["filesystem_settle_status"] = filesystem_settle.get(
                "status", ""
            )
            row["filesystem_settle_evidence"] = str(
                (case_dir / "filesystem-settle.json").relative_to(self.out_dir)
            )
            if (
                not self.args.smoke
                and filesystem_settle.get("status") != "settled"
            ):
                raise RuntimeError("case filesystem did not settle")
            before_dmesg = self._dmesg()
            before_bpf = self._bpf_inventory()
            write_json_atomic(case_dir / "bpf.before.json", before_bpf)
            cgroups = CaseCgroups(case_name, required=not self.args.smoke)
            if workload in ("redis_get_300k", "redis_set_300k"):
                redis_service = self._start_redis_service(case_dir, cgroups)
                redis_quiet = self._redis_pre_capture_filesystem_settle(
                    case_dir
                )
                if (
                    not self.args.smoke
                    and redis_quiet.get("status") != "settled"
                ):
                    raise RuntimeError(
                        "Redis ready-state filesystem did not settle before capture"
                    )
            if mode == "nodrop-global":
                state_path, stats_path, nodrop_before = self._start_nodrop(case_dir, cgroups)
            elif mode.startswith("sysdig-"):
                capture = case_dir / "capture.scap"
                sysdig_proc = self._start_sysdig(mode, capture, case_dir, cgroups)
                capture_paths = [capture]
                if mode == "sysdig-modern-bpf":
                    modern_bpf_ownership = self._record_modern_bpf_ownership(
                        before_bpf, sysdig_proc.pid, case_dir
                    )
            result = self._run_workload(
                workload,
                case_dir,
                cgroups,
                redis_service=redis_service,
            )
            row.update(
                {
                    "throughput_metric": result.throughput_metric,
                    "throughput_value": result.throughput_value,
                    "latency_method": result.latency_method,
                    "latency_p50_us": "" if result.latency_p50_us is None else result.latency_p50_us,
                    "latency_p95_us": "" if result.latency_p95_us is None else result.latency_p95_us,
                    "latency_p99_us": "" if result.latency_p99_us is None else result.latency_p99_us,
                }
            )
            if redis_service is not None:
                self._stop_redis_service(redis_service, case_dir)
                redis_service = None

            capture_drops: Optional[int] = None
            if mode == "nodrop-global":
                assert state_path is not None and stats_path is not None
                receipt, stats = self._stop_nodrop(
                    state_path, stats_path, case_dir
                )
                capture_paths = self._collect_nodrop_files(nodrop_before, case_dir)
                for key in (
                    "seen", "emitted", "dropped", "dropped_ring_full", "dropped_not_ready",
                    "drop_build_fail", "drop_submit_enospc", "drop_submit_not_ready",
                    "drop_output_full", "skipped", "skip_tail_call_miss",
                    "skip_filler_internal", "filtered", "attach_fail",
                ):
                    if stats.get(key, "").isdigit():
                        target = {"seen": "capture_seen", "emitted": "capture_success", "dropped": "capture_drops"}.get(key, key)
                        row[target] = int(stats[key])
                row.update(
                    {
                        "capture_seen": receipt["ebpf_seen"],
                        "capture_success": receipt["ebpf_emitted"],
                        "capture_drops": receipt["ebpf_dropped"],
                        "skipped": receipt["ebpf_skipped"],
                        "filtered": receipt["ebpf_filtered"],
                        "attach_fail": receipt["ebpf_attach_fail"],
                        "ebpf_seen": receipt["ebpf_seen"],
                        "ebpf_emitted": receipt["ebpf_emitted"],
                        "ebpf_dropped": receipt["ebpf_dropped"],
                        "threadlet_seen": receipt["threadlet_seen"],
                        "threadlet_emitted": receipt["threadlet_emitted"],
                        "threadlet_dropped": receipt["threadlet_dropped"],
                        "invariant_violation": receipt[
                            "threadlet_invariant_violation"
                        ],
                    }
                )
                seen = _number(row["capture_seen"])
                success = _number(row["capture_success"])
                row["capture_success_ratio"] = "" if not seen else success / seen
                capture_drops = int(_number(row["capture_drops"]) or 0)
            elif mode.startswith("sysdig-"):
                assert sysdig_proc is not None
                out, err = self._stop_process(sysdig_proc, case_dir)
                if modern_bpf_ownership is not None:
                    self._cleanup_owned_modern_bpf(
                        modern_bpf_ownership, case_dir
                    )
                    modern_bpf_cleaned = True
                if sysdig_proc.returncode != 0:
                    raise RuntimeError(f"Sysdig exited with rc={sysdig_proc.returncode}: {(err or out).strip()}")
                stats = parse_sysdig_stats(out + "\n" + err)
                capture_drops = int(stats["driver_drops"] or 0)
                row.update(sysdig_capture_row_fields(stats))
                if not capture_paths[0].is_file() or capture_paths[0].stat().st_size == 0:
                    raise RuntimeError("Sysdig produced no capture file")
                retention = (
                    RAW_RETAINED_REQUEST
                    if self.args.smoke and self.args.retain_raw_captures
                    else RAW_DELETE_PENDING
                )
                self.raw_cleanup_status = retention
                self._record_artifact(
                    capture_paths[0], "sysdig-scap", retention
                )

            if capture_paths:
                verification = self._verify_native_capture(
                    mode, capture_paths, case_dir
                )
                row["capture_bytes"] = sum(path.stat().st_size for path in capture_paths)
                if mode == "nodrop-global":
                    row["capture_events"] = sum(verification["line_counts"])
                else:
                    row["capture_events"] = int(verification["event_count"])

            if workload == "common_event_oracle":
                evidence = self._oracle_evidence(
                    phase=phase,
                    mode=mode,
                    run_idx=run_idx,
                    attempt=attempt,
                    case_dir=case_dir,
                    captures=capture_paths,
                    capture_drops=capture_drops,
                )
                for key, value in evidence.items():
                    row[f"oracle_{key}"] = value

            if cgroups is not None:
                workload_metrics = (
                    result.business_cgroup_metrics
                    if result.business_cgroup_metrics is not None
                    else cgroups.metrics(
                        "workload", strict=not self.args.smoke
                    )
                )
                row.update(
                    self._metric_prefix("workload", workload_metrics)
                )
                row.update(self._metric_prefix("collector", cgroups.metrics("collector", strict=not self.args.smoke)))
                row["cgroup_status"] = "available" if cgroups.enabled else "unavailable"
            row["status"] = "ok"
            row["conclusion"] = "smoke" if self.args.smoke else "valid"
        except Exception as exc:
            if isinstance(exc, NoDropDrainPending):
                nodrop_drain_pending = True
                self.suite_fatal_reason = str(exc)
            elif isinstance(exc, BpfCleanupError):
                self.suite_fatal_reason = str(exc)
            if not self.args.smoke and self.cleanup_reserve_active:
                try:
                    self._release_cleanup_reserve("case-exception")
                except Exception as reserve_exc:
                    cleanup_errors.append(
                        f"cleanup reserve release failed: {reserve_exc}"
                    )
            row["error"] = str(exc)
            if workload == "common_event_oracle" and not any(
                value.get("phase") == phase and value.get("mode") == mode and value.get("run_idx") == run_idx
                for value in self.oracle_rows
            ):
                self.oracle_rows.append(
                    {
                        "phase": phase,
                        "mode": mode,
                        "run_idx": run_idx,
                        "attempt": attempt,
                        "status": "failed",
                        "error": str(exc),
                        "case_dir": str(case_dir.relative_to(self.out_dir)),
                    }
                )
        finally:
            if redis_service is not None:
                try:
                    self._stop_redis_service(redis_service, case_dir)
                    redis_service = None
                except Exception as exc:
                    cleanup_errors.append(f"Redis exact shutdown failed: {exc}")
                    if redis_service.process.poll() is not None:
                        redis_service = None
                    elif state_path is not None:
                        nodrop_drain_pending = True
                        self.suite_fatal_reason = (
                            "Redis leader remained alive after exact shutdown failed; "
                            "preserving the NoDrop owner for clean-snapshot recovery"
                        )
                        cleanup_errors.append(self.suite_fatal_reason)
            if sysdig_proc is not None and not (
                case_dir / "collector.stdout.log"
            ).is_file():
                try:
                    if sysdig_proc.poll() is None:
                        self._stop_process(sysdig_proc, case_dir)
                    else:
                        out, err = sysdig_proc.communicate()
                        write_text(case_dir / "collector.stdout.log", out)
                        write_text(case_dir / "collector.stderr.log", err)
                except Exception as exc:
                    cleanup_errors.append(str(exc))
            if modern_bpf_ownership is not None and not modern_bpf_cleaned:
                try:
                    if sysdig_proc is None or sysdig_proc.poll() is None:
                        raise BpfCleanupError(
                            "Sysdig collector remained alive before owned-map cleanup"
                        )
                    self._cleanup_owned_modern_bpf(
                        modern_bpf_ownership, case_dir
                    )
                    modern_bpf_cleaned = True
                except Exception as exc:
                    cleanup_errors.append(str(exc))
                    self.suite_fatal_reason = str(exc)
            if (
                state_path is not None
                and stats_path is not None
                and not nodrop_drain_pending
            ):
                try:
                    self._emergency_stop_nodrop(
                        state_path, stats_path, case_dir
                    )
                except NoDropDrainPending as exc:
                    nodrop_drain_pending = True
                    self.suite_fatal_reason = str(exc)
                    cleanup_errors.append(str(exc))
                except Exception as exc:
                    cleanup_errors.append(
                        f"NoDrop emergency stop failed: {exc}"
                    )
                    if self._status_json(state_path).get("collector_alive"):
                        nodrop_drain_pending = True
                        self.suite_fatal_reason = (
                            "NoDrop emergency stop failed while the collector "
                            "remained alive; preserving the owner for "
                            "clean-snapshot recovery"
                        )
                        cleanup_errors.append(self.suite_fatal_reason)
            if state_path is not None and not capture_paths:
                try:
                    created = sorted(self._monitor_files() - nodrop_before)
                    if created:
                        capture_paths = self._collect_nodrop_files(
                            nodrop_before, case_dir
                        )
                except Exception as exc:
                    cleanup_errors.append(f"failed NoDrop capture preservation: {exc}")
            if not nodrop_drain_pending:
                cleanup_errors.extend(self._cleanup_modules(case_dir))
            try:
                after_bpf = self._bpf_inventory()
                write_json_atomic(case_dir / "bpf.after.json", after_bpf)
                restoration = compare_bpf_inventories(before_bpf, after_bpf)
                write_json_atomic(case_dir / "bpf.restoration.json", restoration)
                if restoration["status"] != "restored":
                    cleanup_errors.append(
                        "BPF stable inventory changed across case: "
                        + json.dumps(
                            restoration["differences"],
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                    )
            except Exception as exc:
                cleanup_errors.append(f"BPF cleanup inventory failed: {exc}")
            if cgroups is not None and not nodrop_drain_pending:
                if not cgroups.cleanup():
                    cleanup_errors.append("case cgroup cleanup failed")
                if cgroups.forced_kills:
                    cleanup_errors.append("case cgroup cleanup required cgroup.kill")
            after_dmesg = self._dmesg()
            delta = after_dmesg[len(before_dmesg):] if after_dmesg[: len(before_dmesg)] == before_dmesg else after_dmesg
            write_text(case_dir / "dmesg.delta.log", "\n".join(delta) + ("\n" if delta else ""))
            bad = [line for line in delta if BAD_DMESG.search(line)]
            row["dmesg_bad_count"] = len(bad)
            if bad:
                cleanup_errors.append("unexpected kernel diagnostics")
            row["cleanup_status"] = "ok" if not cleanup_errors else "failed: " + "; ".join(cleanup_errors)
            row["module_loaded_after"] = int(
                Path("/sys/module/nodrop_bpf").exists() or Path("/sys/module/scap").exists()
            )
            if cleanup_errors or row["module_loaded_after"]:
                row["status"] = "failed"
                row["conclusion"] = "failed"
                suffix = "; ".join(cleanup_errors)
                row["error"] = (str(row["error"]) + "; " + suffix).strip("; ")
            if not self.args.smoke and row.get("status") == "ok":
                case_violations = self._row_violations(row)
                if case_violations:
                    row["status"] = "failed"
                    row["conclusion"] = "failed"
                    rules = ",".join(
                        str(item["rule"]) for item in case_violations
                    )
                    row["error"] = f"case invariant violation(s): {rules}"
            if (
                row.get("status") == "ok"
                and capture_paths
                and not (self.args.smoke and self.args.retain_raw_captures)
            ):
                try:
                    if verification is None:
                        raise RuntimeError(
                            "native capture removal is missing verification"
                        )
                    self._remove_verified_case_raw(
                        capture_paths, verification, case_dir
                    )
                except Exception as exc:
                    row["status"] = "failed"
                    row["conclusion"] = "failed"
                    row["error"] = (
                        str(row["error"]) + "; raw removal failed: " + str(exc)
                    ).strip("; ")
            elif (
                row.get("status") == "ok"
                and capture_paths
                and self.args.smoke
                and self.args.retain_raw_captures
            ):
                self.raw_cleanup_status = RAW_RETAINED_REQUEST

            if row.get("status") != "ok":
                if not self.args.smoke and self.cleanup_reserve_active:
                    try:
                        self._release_cleanup_reserve("case-failure")
                    except Exception as exc:
                        row["error"] = (
                            str(row["error"])
                            + "; cleanup reserve release failed: "
                            + str(exc)
                        ).strip("; ")
                try:
                    self._mark_case_raw_failure(mode, capture_paths)
                except Exception as exc:
                    row["error"] = (
                        str(row["error"])
                        + "; failure raw preservation failed: "
                        + str(exc)
                    ).strip("; ")
                write_text(case_dir / "failure.txt", str(row["error"]) + "\n")
        return row

    def _schedule(self) -> Iterable[Tuple[str, int, str, Sequence[str]]]:
        for workload in self.workloads:
            yield "warmup", 0, workload, self.orders[workload][0]
        for run_idx in range(1, self.args.repeats + 1):
            workload_order = balanced_mode_orders(
                self.workloads, self.args.repeats, self.args.seed, salt="workloads"
            )[run_idx - 1]
            for workload in workload_order:
                yield "measured", run_idx, workload, self.orders[workload][run_idx - 1]

    def _violation(self, row: Mapping[str, object], rule: str, evidence: str) -> Dict[str, object]:
        return {
            "rule": rule,
            "phase": row.get("phase", ""),
            "workload": row.get("workload", ""),
            "mode": row.get("mode", ""),
            "run_idx": row.get("run_idx", ""),
            "attempt": row.get("attempt", ""),
            "evidence": evidence,
            "case_dir": row.get("case_dir", ""),
        }

    def _row_violations(self, row: Mapping[str, object]) -> List[Dict[str, object]]:
        violations: List[Dict[str, object]] = []
        if row.get("status") != "ok":
            return [
                self._violation(
                    row, "case_completed", str(row.get("error", "failed"))
                )
            ]
        if row.get("mode") != "nodrop-global":
            return violations
        zero_keys = (
            "capture_drops", "ebpf_dropped", "threadlet_dropped", "dropped_ring_full",
            "dropped_not_ready", "drop_build_fail", "drop_submit_enospc",
            "drop_submit_not_ready", "drop_output_full", "skipped",
            "skip_tail_call_miss", "skip_filler_internal", "filtered",
            "attach_fail", "invariant_violation",
        )
        for key in zero_keys:
            if _number(row.get(key)) != 0:
                violations.append(self._violation(row, f"nodrop_{key}_is_zero", f"{key}={row.get(key)}"))
        seen = _number(row.get("capture_seen"))
        emitted = _number(row.get("capture_success"))
        threadlet_seen = _number(row.get("threadlet_seen"))
        threadlet = _number(row.get("threadlet_emitted"))
        lines = _number(row.get("capture_events"))
        if seen is None or seen <= 0 or emitted != seen:
            violations.append(self._violation(row, "nodrop_seen_equals_emitted", f"seen={seen} emitted={emitted}"))
        if threadlet_seen is None or threadlet is None or threadlet_seen != threadlet:
            violations.append(
                self._violation(
                    row,
                    "nodrop_threadlet_seen_equals_emitted",
                    f"seen={threadlet_seen} emitted={threadlet}",
                )
            )
        if threadlet is None or emitted != threadlet:
            violations.append(self._violation(row, "nodrop_emitted_equals_threadlet", f"emitted={emitted} threadlet={threadlet}"))
        if lines is None or threadlet != lines:
            violations.append(self._violation(row, "nodrop_raw_lines_equal_threadlet", f"lines={lines} threadlet={threadlet}"))
        if _number(row.get("capture_success_ratio")) != 1.0:
            violations.append(
                self._violation(
                    row,
                    "nodrop_capture_success_ratio_is_one",
                    f"ratio={row.get('capture_success_ratio')}",
                )
            )
        if row.get("workload") == "common_event_oracle" and _number(row.get("oracle_success_ratio")) != 1.0:
            violations.append(self._violation(row, "nodrop_oracle_complete", f"ratio={row.get('oracle_success_ratio')}"))
        return violations

    def _violations(self, summary: Sequence[Mapping[str, object]]) -> List[Dict[str, object]]:
        violations: List[Dict[str, object]] = []
        for row in self.rows:
            violations.extend(self._row_violations(row))
        return violations

    def _enforce_formal_fail_fast(self, row: Mapping[str, object]) -> None:
        if self.args.smoke or row.get("status") == "ok":
            return
        raise RuntimeError(
            "formal Sysdig comparison stopped after first failed case: "
            f"case={row.get('case_dir')} error={row.get('error')}"
        )

    def run(self) -> None:
        self.preflight()
        failure: Optional[BaseException] = None
        cleanup_errors: List[str] = []
        summary: List[Dict[str, object]] = []
        violations: List[Dict[str, object]] = []
        try:
            self._install_signal_handlers()
            self.noise.activate()
            if not self.args.smoke:
                settled = self._filesystem_settle()
                if settled.get("status") != "settled":
                    raise RuntimeError("suite filesystem did not settle")
            self.manifest["status"] = "running"
            self._write_manifest()
            for phase, run_idx, workload, order in self._schedule():
                for position, mode in enumerate(order, start=1):
                    print(
                        f"[{phase}] workload={workload} mode={mode} run={run_idx} position={position}",
                        flush=True,
                    )
                    row = self.execute_case(phase, workload, mode, run_idx, position)
                    self.rows.append(row)
                    self._write_outputs()
                    suite_fatal_reason = getattr(self, "suite_fatal_reason", "")
                    if suite_fatal_reason:
                        raise RuntimeError(
                            "suite-fatal lifecycle failure: "
                            + suite_fatal_reason
                        )
                    self._enforce_formal_fail_fast(row)
                    time.sleep(self.args.cooldown_sec)
        except BaseException as exc:
            failure = exc
        finally:
            try:
                if self.cleanup_reserve_path.exists():
                    self._release_cleanup_reserve("suite-finalization")
            except BaseException as exc:
                cleanup_errors.append(f"cleanup reserve release failed: {exc}")
            if not cleanup_cgroup_root():
                cleanup_errors.append("final cgroup root cleanup failed")
            try:
                if self.args.noise_restore_mode == NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT:
                    cleanup_errors.extend(self.noise.defer_restore())
                else:
                    cleanup_errors.extend(self.noise.restore())
            except BaseException as exc:
                cleanup_errors.append(f"Guest noise-control restore failed: {exc}")
            try:
                self._restore_signal_handlers()
            except Exception as exc:
                cleanup_errors.append(f"signal restore failed: {exc}")
            summary, _, violations = self._write_outputs()
            conclusions = {str(row.get("conclusion")) for row in summary}
            if failure is not None or cleanup_errors or violations or "failed" in conclusions:
                conclusion = "failed"
            elif self.args.smoke:
                conclusion = "smoke"
            elif "inconclusive" in conclusions:
                conclusion = "inconclusive"
            elif conclusions == {"conclusive"}:
                conclusion = "conclusive"
            else:
                conclusion = "inconclusive"
            deferred = (
                self.args.noise_restore_mode == NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                and failure is None
                and not cleanup_errors
                and not violations
            )
            runtime_evidence_disposition = (
                self._runtime_evidence_disposition()
            )
            native_entries = [
                entry
                for entry in self.artifacts
                if str(entry.get("role", "")).removesuffix("-failure")
                in NATIVE_RAW_ROLES
            ]
            if any(
                entry.get("retained") == RAW_RETAINED_FAILURE
                for entry in native_entries
            ) or self.raw_cleanup_status == RAW_RETAINED_FAILURE:
                self.raw_cleanup_status = RAW_RETAINED_FAILURE
            elif any(
                entry.get("retained") == RAW_RETAINED_REQUEST
                for entry in native_entries
            ):
                self.raw_cleanup_status = RAW_RETAINED_REQUEST
            elif any(
                entry.get("retained") == RAW_DELETE_PENDING
                for entry in native_entries
            ):
                self.raw_cleanup_status = RAW_DELETE_PENDING
            else:
                self.raw_cleanup_status = RAW_REMOVED
            self.manifest.update(
                {
                    "status": (
                        "completed"
                        if conclusion in ("conclusive", "inconclusive", "smoke")
                        else "failed"
                    ),
                    "conclusion": conclusion,
                    "completed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                    "cleanup_errors": cleanup_errors,
                    "final_module_loaded": bool(
                        Path("/sys/module/nodrop_bpf").exists() or Path("/sys/module/scap").exists()
                    ),
                    "runtime_evidence_disposition": runtime_evidence_disposition,
                    "accepted_baseline_eligible": conclusion == "conclusive" and deferred,
                }
            )
            self._write_outputs()

        if failure is not None:
            raise failure
        if cleanup_errors:
            raise RuntimeError("final cleanup failed: " + "; ".join(cleanup_errors))
        if violations and (not self.args.smoke or self.args.strict_invariants):
            raise RuntimeError(
                f"{len(violations)} comparison invariant violation(s); inspect invariant_violations.tsv"
            )
        if self.manifest.get("conclusion") == "inconclusive":
            raise RuntimeError(
                "comparison completed but CV gates are inconclusive; rerun the complete matrix"
            )
        print("PASS: Sysdig comparison suite completed", flush=True)
        for name in (
            "manifest.json", "raw_runs.tsv", "summary.tsv", "comparisons.tsv",
            "invariant_violations.tsv", "common_event_oracle.tsv", "artifact_manifest.json",
        ):
            print(f"{name.removesuffix('.json').removesuffix('.tsv')}={self.out_dir / name}", flush=True)


def run_sysdig_comparison_suite(args) -> None:
    SysdigComparisonSuite(args).run()


def _guest_egress_cli(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        description="Install or verify formal Guest nft egress isolation"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    install = subparsers.add_parser("guest-egress-install")
    verify = subparsers.add_parser("guest-egress-verify")
    for subparser in (install, verify):
        subparser.add_argument("--evidence", type=Path, required=True)
        subparser.add_argument("--run-id", required=True)
        subparser.add_argument("--vm", required=True)
        subparser.add_argument("--snapshot", required=True)
    install.add_argument("--guest-marker", type=Path, required=True)
    verify.add_argument("--quiet", action="store_true")
    args = parser.parse_args(list(argv))
    ssh_connection = os.environ.get("NODROP_BPF_SSH_CONNECTION", "")
    if not ssh_connection:
        raise RuntimeError(
            "NODROP_BPF_SSH_CONNECTION is required for authenticated isolation"
        )
    if args.command == "guest-egress-install":
        result = install_guest_egress_isolation(
            args.evidence,
            owner_run_id=args.run_id,
            vm_name=args.vm,
            snapshot_name=args.snapshot,
            guest_marker=args.guest_marker,
            ssh_connection=ssh_connection,
        )
    else:
        result = verify_guest_egress_isolation(
            args.evidence,
            expected_run_id=args.run_id,
            expected_vm=args.vm,
            expected_snapshot=args.snapshot,
            ssh_connection=ssh_connection,
        )
        if args.quiet:
            return 0
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(_guest_egress_cli(sys.argv[1:]))
