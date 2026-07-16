"""Lua overhead benchmark implementation used by unified_capture_bench.py.

This module intentionally has no command-line entry point.  The unified runner
is the single benchmark entry point; keeping the suite here makes its evidence
and statistics helpers independently testable.
"""

from __future__ import annotations

import csv
import datetime as dt
import errno
import hashlib
import json
import math
import os
import random
import re
import shlex
import shutil
import signal
import stat
import statistics
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple


LUA_MODES = ("baseline", "raw", "lua-count", "lua-selective")
LUA_WORKLOADS = (
    "io_super_producer_6s",
    "latency_isolation_off",
    "latency_isolation_on",
)
LUA_COMPARABILITY = "targeted-workload"
FORMAL_IO_OPERATIONS_PER_WORKER = 400000
SMOKE_IO_OPERATIONS_PER_WORKER = 10000
LATENCY_WRITE_SIZE = 1
LATENCY_ROUNDS = 1
LATENCY_PRODUCER_INTERVAL_US = 1000
GIB_BYTES = 1024 * 1024 * 1024
FORMAL_RAW_BYTES_PER_EVENT = 160
FORMAL_RAW_FIXED_EVENTS_PER_CASE = 256
FORMAL_IO_EVENTS_PER_OPERATION = 2
FORMAL_DISK_MARGIN_PERCENT = 10
FORMAL_DISK_AUXILIARY_BYTES = 512 * 1024 * 1024
FORMAL_DISK_RESERVE_BYTES = 5 * GIB_BYTES
SMOKE_MIN_FREE_BYTES = int(0.2 * GIB_BYTES)
FILESYSTEM_QUIET_MAX_KIB = 1024
FILESYSTEM_QUIET_REQUIRED_SAMPLES = 2
FILESYSTEM_QUIET_POLL_INTERVAL_SEC = 0.25
FILESYSTEM_QUIET_TIMEOUT_SEC = 30.0
SUITE_FILESYSTEM_QUIET_TIMEOUT_SEC = 180.0
SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES = 8
FILESYSTEM_WRITER_DIAGNOSTIC_LIMIT = 32
GUEST_NOISE_WAIT_TIMEOUT_SEC = 180.0
GUEST_NOISE_WAIT_POLL_INTERVAL_SEC = 0.5
GUEST_NOISE_REQUIRED_IDLE_SAMPLES = 2
GUEST_NOISE_INACTIVE_TIMEOUT_SEC = 30.0
GUEST_NOISE_INACTIVE_POLL_INTERVAL_SEC = 0.25
GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES = 2
GUEST_RESTORE_SETTLE_TIMEOUT_SEC = 180.0
GUEST_RESTORE_SETTLE_POLL_INTERVAL_SEC = 0.5
GUEST_RESTORE_SETTLE_REQUIRED_SAMPLES = 2
GUEST_RESTORE_TIMER_TRIGGER_NORMALIZATION_REASON = (
    "active-timer-running-with-active-or-activating-trigger-restores-to-active-waiting"
)
NOISE_RESTORE_MODE_LIVE = "live"
NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT = "host-clean-snapshot"
NOISE_RESTORE_EVIDENCE_MODE_DEFERRED = "deferred-clean-snapshot"
FORMAL_BENCHMARK_VM_NAME = "nodrop-perf-68"
FORMAL_BENCHMARK_SNAPSHOT = "clean"
FORMAL_RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7}")
GUEST_NOISE_TIMER_UNITS = (
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    "dpkg-db-backup.timer",
    "update-notifier-download.timer",
    "update-notifier-motd.timer",
    "fwupd-refresh.timer",
    "logrotate.timer",
    "man-db.timer",
    "motd-news.timer",
    "snapd.snap-repair.timer",
    "systemd-tmpfiles-clean.timer",
    "fstrim.timer",
    "e2scrub_all.timer",
    "ua-timer.timer",
    "anacron.timer",
)
GUEST_NOISE_SCHEDULER_UNITS = ("cron.service",)
GUEST_NOISE_UNITS = GUEST_NOISE_TIMER_UNITS + GUEST_NOISE_SCHEDULER_UNITS
GUEST_PACKAGE_PROCESS_PREFIXES = ("apt", "dpkg", "unattended-upgr")
GUEST_BENIGN_PACKAGE_HELPER_COMM = "unattended-upgr"
GUEST_BENIGN_PACKAGE_HELPER_SCRIPT = (
    "/usr/share/unattended-upgrades/unattended-upgrade-shutdown"
)
GUEST_BENIGN_PACKAGE_HELPER_FLAG = "--wait-for-signal"
GUEST_BENIGN_PACKAGE_HELPER_CGROUP = (
    "0::/system.slice/unattended-upgrades.service"
)
GUEST_BENIGN_PACKAGE_HELPER_ROLE = "benign-unattended-shutdown-waiter"
GUEST_BLOCKING_PACKAGE_PROCESS_ROLE = "blocking-package-process"
GUEST_PACKAGE_PROCESS_READ_ERROR_ROLE = "package-process-read-error"
GUEST_PACKAGE_LOCK_PATHS = (
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
    "/var/lib/apt/periodic/lock",
    "/run/unattended-upgrades.lock",
)
GUEST_NOISE_SYSTEMCTL_PROPERTIES = (
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "FragmentPath",
    "Triggers",
    "KillMode",
    "Job",
    "JobType",
    "NeedDaemonReload",
    "ActiveEnterTimestampMonotonic",
    "InactiveEnterTimestampMonotonic",
    "LastTriggerUSec",
    "NextElapseUSecRealtime",
)
GUEST_NOISE_REQUIRED_COMMON_PROPERTIES = frozenset(
    {
        "LoadState",
        "ActiveState",
        "SubState",
        "UnitFileState",
        "FragmentPath",
        "Triggers",
        "Job",
        "NeedDaemonReload",
        "ActiveEnterTimestampMonotonic",
        "InactiveEnterTimestampMonotonic",
    }
)
GUEST_NOISE_REQUIRED_TIMER_PROPERTIES = frozenset(
    {"LastTriggerUSec", "NextElapseUSecRealtime"}
)
GUEST_NOISE_REQUIRED_SERVICE_PROPERTIES = frozenset({"KillMode"})
SETTLE_REQUIRED_CONSECUTIVE = 2
SETTLE_POLL_INTERVAL_SEC = 1.1
CGROUP_CONTROLLERS = ("cpu", "memory", "io")
CGROUP_METRIC_SUFFIXES = (
    "cpu_usec",
    "user_usec",
    "system_usec",
    "memory_peak_bytes",
    "io_rbytes",
    "io_wbytes",
    "io_rios",
    "io_wios",
)
CGROUP_METRIC_COLUMNS = tuple(
    f"{role}_{metric}"
    for role in ("workload", "collector")
    for metric in CGROUP_METRIC_SUFFIXES
)

SETTLED_STATUS_KEYS = (
    "enabled",
    "seen",
    "emitted",
    "dropped",
    "ebpf_seen",
    "ebpf_emitted",
    "ebpf_dropped",
    "threadlet_seen",
    "threadlet_emitted",
    "threadlet_dropped",
    "active_threads",
    "threadlet_active_threads",
    "collector_alive",
    "nodrop_bpf_gate",
    "invariant_violation",
    "lua_status_available",
    "lua_state",
    "lua_ready",
    "lua_loads_ok",
    "lua_load_errors",
    "lua_init_errors",
    "lua_events_seen",
    "lua_events_processed",
    "lua_runtime_errors",
    "lua_unknown_fields",
    "lua_results_emitted",
    "lua_result_errors",
)

FINAL_STATS_KEYS = (
    "seen",
    "emitted",
    "dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "skipped",
    "skip_tail_call_miss",
    "skip_filler_internal",
    "filtered",
    "drop_build_fail",
    "drop_submit_enospc",
    "drop_submit_not_ready",
    "drop_output_full",
    "attach_ok",
    "attach_fail",
    "active_threads",
)

BAD_DMESG = re.compile(
    r"\b(?:BUG|Oops|panic|general protection|KASAN|invalid opcode|WARNING|"
    r"Call Trace|segfault|verifier)\b",
    re.IGNORECASE,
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
    "error",
    "comparability",
    "throughput_metric",
    "throughput_value",
    "latency_samples",
    "latency_p50_ns",
    "latency_p95_ns",
    "latency_p99_ns",
    "latency_max_ns",
    "producer_syscalls",
    "producer_error_syscalls",
    "producer_syscalls_per_sec",
    "seen",
    "emitted",
    "dropped",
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
    "capture_success_ratio",
    "gate_ready",
    "stats_source",
    "lua_status_available",
    "lua_state",
    "lua_ready",
    "lua_loads_ok",
    "lua_load_errors",
    "lua_init_errors",
    "lua_events_seen",
    "lua_events_processed",
    "lua_runtime_errors",
    "lua_unknown_fields",
    "lua_results_emitted",
    "lua_result_errors",
    "raw_bytes",
    "raw_event_lines",
    "analysis_bytes",
    "workload_cpu_usec",
    "workload_user_usec",
    "workload_system_usec",
    "workload_memory_peak_bytes",
    "workload_io_rbytes",
    "workload_io_wbytes",
    "workload_io_rios",
    "workload_io_wios",
    "collector_cpu_usec",
    "collector_user_usec",
    "collector_system_usec",
    "collector_memory_peak_bytes",
    "collector_io_rbytes",
    "collector_io_wbytes",
    "collector_io_rios",
    "collector_io_wios",
    "cgroup_status",
    "cgroup_forced_kill_pids",
    "filesystem_settle_status",
    "filesystem_settle_evidence",
    "settled_snapshot_attempts",
    "settled_snapshot_evidence",
    "dmesg_bad_count",
    "cleanup_status",
    "module_loaded_after",
    "case_dir",
]

SUMMARY_METRICS = [
    "throughput_value",
    "latency_p50_ns",
    "latency_p95_ns",
    "latency_p99_ns",
    "producer_syscalls_per_sec",
    "raw_bytes",
    "raw_event_lines",
    "analysis_bytes",
    "workload_cpu_usec",
    "workload_memory_peak_bytes",
    "workload_io_rbytes",
    "workload_io_wbytes",
    "collector_cpu_usec",
    "collector_memory_peak_bytes",
    "collector_io_rbytes",
    "collector_io_wbytes",
]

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
    "stability",
]
for _metric in SUMMARY_METRICS:
    SUMMARY_COLUMNS.extend(
        [
            f"{_metric}_p50",
            f"{_metric}_p95",
            f"{_metric}_p99",
            f"{_metric}_cv",
        ]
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
    "threshold",
    "result",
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


def percentile(values: Sequence[float], quantile: float) -> float:
    """Return a deterministic nearest-rank percentile."""
    if not values:
        return float("nan")
    if not 0.0 <= quantile <= 1.0:
        raise ValueError(f"invalid quantile: {quantile}")
    ordered = sorted(values)
    rank = max(1, math.ceil(quantile * len(ordered)))
    return ordered[min(len(ordered), rank) - 1]


def coefficient_of_variation(values: Sequence[float]) -> float:
    if not values:
        return float("nan")
    mean = statistics.mean(values)
    if mean == 0.0 or len(values) == 1:
        return 0.0
    return statistics.pstdev(values) / mean


def balanced_mode_orders(
    modes: Sequence[str], repeats: int, seed: int, salt: str = ""
) -> List[List[str]]:
    """Build seeded rotations whose position counts differ by at most one."""
    if repeats < 1:
        raise ValueError("repeats must be positive")
    if not modes:
        raise ValueError("at least one mode is required")
    base = list(modes)
    random.Random(f"{seed}:{salt}").shuffle(base)
    orders: List[List[str]] = []
    for run_idx in range(repeats):
        block = run_idx // len(base)
        source = list(reversed(base)) if block % 2 else list(base)
        offset = run_idx % len(source)
        orders.append(source[offset:] + source[:offset])
    return orders


def raw_case_estimate_bytes(
    workload: str,
    mode: str,
    *,
    producer_workers: int,
    io_operations_per_worker: int,
    latency_samples: int,
    latency_interval_us: int,
) -> int:
    """Return a conservative upper estimate for one retained raw capture."""
    if mode == "baseline":
        return 0
    if mode not in LUA_MODES:
        raise ValueError(f"unsupported lua-overhead mode: {mode}")
    for label, value in (
        ("producer_workers", producer_workers),
        ("io_operations_per_worker", io_operations_per_worker),
        ("latency_samples", latency_samples),
        ("latency_interval_us", latency_interval_us),
    ):
        if value < 0:
            raise ValueError(f"{label} cannot be negative")

    events = FORMAL_RAW_FIXED_EVENTS_PER_CASE
    if workload == "io_super_producer_6s":
        events += (
            producer_workers
            * io_operations_per_worker
            * FORMAL_IO_EVENTS_PER_OPERATION
        )
    elif workload == "latency_isolation_on":
        producer_events = math.ceil(
            latency_samples
            * latency_interval_us
            / LATENCY_PRODUCER_INTERVAL_US
        )
        events += producer_events
    elif workload != "latency_isolation_off":
        raise ValueError(f"unsupported lua-overhead workload: {workload}")
    return events * FORMAL_RAW_BYTES_PER_EVENT


def parse_key_values(text: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.strip().split("=", 1)
        if re.fullmatch(r"[A-Za-z0-9_]+", key):
            values[key] = value
    return values


def parse_cpu_stat(text: str, *, strict: bool = False) -> Dict[str, int]:
    values: Dict[str, str] = {}
    for line_number, line in enumerate(text.splitlines(), start=1):
        parts = line.split()
        if not parts:
            continue
        if len(parts) != 2:
            if strict:
                raise RuntimeError(
                    f"cpu.stat line {line_number} is malformed: {line!r}"
                )
            continue
        key, value = parts
        if strict and key in values:
            raise RuntimeError(f"cpu.stat contains duplicate key {key!r}")
        values[key] = value

    required = {
        "usage_usec": "cpu_usec",
        "user_usec": "user_usec",
        "system_usec": "system_usec",
    }
    if strict:
        missing = [key for key in required if key not in values]
        if missing:
            raise RuntimeError(
                "cpu.stat is missing required keys: " + ",".join(missing)
            )
        invalid = [
            key
            for key, value in values.items()
            if re.fullmatch(r"[0-9]+", value) is None
        ]
        if invalid:
            raise RuntimeError(
                "cpu.stat contains non-integer values for: " + ",".join(invalid)
            )

    return {
        output_key: int(values.get(input_key, "0"))
        for input_key, output_key in required.items()
    }


def parse_io_stat(text: str, *, strict: bool = False) -> Dict[str, int]:
    totals = {"io_rbytes": 0, "io_wbytes": 0, "io_rios": 0, "io_wios": 0}
    mapping = {
        "rbytes": "io_rbytes",
        "wbytes": "io_wbytes",
        "rios": "io_rios",
        "wios": "io_wios",
    }
    for line_number, line in enumerate(text.splitlines(), start=1):
        parts = line.split()
        if not parts:
            continue
        if strict and re.fullmatch(r"[0-9]+:[0-9]+", parts[0]) is None:
            raise RuntimeError(
                f"io.stat line {line_number} has invalid device: {parts[0]!r}"
            )
        present: set[str] = set()
        for token in parts[1:]:
            if "=" not in token:
                if strict:
                    raise RuntimeError(
                        f"io.stat line {line_number} has malformed token: {token!r}"
                    )
                continue
            key, value = token.split("=", 1)
            if strict:
                if not key or re.fullmatch(r"[0-9]+", value) is None:
                    raise RuntimeError(
                        f"io.stat line {line_number} has invalid token: {token!r}"
                    )
                if key in present:
                    raise RuntimeError(
                        f"io.stat line {line_number} repeats key {key!r}"
                    )
                present.add(key)
            if key in mapping and re.fullmatch(r"[0-9]+", value) is not None:
                totals[mapping[key]] += int(value)
        if strict and present:
            missing = [key for key in mapping if key not in present]
            if missing:
                raise RuntimeError(
                    f"io.stat line {line_number} is missing required keys: "
                    + ",".join(missing)
                )
    return totals


def line_delta(before: Sequence[str], after: Sequence[str]) -> List[str]:
    if len(after) >= len(before) and list(after[: len(before)]) == list(before):
        return list(after[len(before) :])
    max_overlap = min(len(before), len(after))
    for overlap in range(max_overlap, 0, -1):
        if list(before[-overlap:]) == list(after[:overlap]):
            return list(after[overlap:])
    return list(after)


def safe_component(value: object) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(value)).strip("._") or "case"


def run_command(
    cmd: Sequence[object],
    *,
    timeout: Optional[float] = None,
    check: bool = False,
    env: Optional[Dict[str, str]] = None,
    preexec_fn: Optional[Callable[[], None]] = None,
) -> subprocess.CompletedProcess:
    rendered = [str(item) for item in cmd]
    try:
        proc = subprocess.run(
            rendered,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
            env=env,
            preexec_fn=preexec_fn,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode(errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode(errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        stderr += f"\nTIMEOUT: command exceeded {timeout} seconds\n"
        proc = subprocess.CompletedProcess(rendered, 124, stdout, stderr)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {shlex.join(rendered)}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or "", encoding="utf-8")


def write_json_atomic(path: Path, value: object) -> None:
    """Publish JSON evidence without exposing a partially written document."""

    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}-{time.time_ns()}")
    try:
        with temporary.open("w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def write_tsv(path: Path, columns: Sequence[str], rows: Iterable[Dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=list(columns), delimiter="\t", extrasaction="ignore"
        )
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_dirty_writeback_kib(text: str) -> Dict[str, int]:
    """Parse the two /proc/meminfo fields used by the quiet-state gate."""
    values: Dict[str, int] = {}
    names = {"Dirty": "dirty_kib", "Writeback": "writeback_kib"}
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = re.fullmatch(r"(Dirty|Writeback):\s+([0-9]+)\s+kB", line.strip())
        if match is None:
            continue
        source_name, value = match.groups()
        output_name = names[source_name]
        if output_name in values:
            raise RuntimeError(
                f"/proc/meminfo repeats {source_name} at line {line_number}"
            )
        values[output_name] = int(value)
    missing = [output for output in names.values() if output not in values]
    if missing:
        raise RuntimeError(
            "/proc/meminfo is missing writeback fields: " + ",".join(missing)
        )
    values["dirty_writeback_kib"] = (
        values["dirty_kib"] + values["writeback_kib"]
    )
    return values


def parse_systemctl_properties(text: str) -> Dict[str, str]:
    """Parse stable ``systemctl show`` key/value output."""

    values: Dict[str, str] = {}
    for raw in text.splitlines():
        key, separator, value = raw.partition("=")
        if separator and key:
            values[key] = value
    return values


def move_artifact_atomic(
    source: Path,
    destination: Path,
    *,
    expected_size: int,
    expected_sha256: str,
) -> str:
    """Atomically relocate an artifact, with a verified EXDEV fallback."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(f"artifact destination already exists: {destination}")
    try:
        os.replace(source, destination)
        return "rename"
    except OSError as exc:
        if exc.errno != errno.EXDEV:
            raise

    temporary = destination.parent / (
        f".{destination.name}.tmp-{os.getpid()}-{time.time_ns()}"
    )
    try:
        shutil.copy2(source, temporary)
        with temporary.open("r+b") as stream:
            os.fsync(stream.fileno())
        copied_size = temporary.stat().st_size
        copied_sha256 = sha256_file(temporary)
        if copied_size != expected_size or copied_sha256 != expected_sha256:
            raise RuntimeError(
                "cross-filesystem artifact copy verification failed: "
                f"size={copied_size}/{expected_size} "
                f"sha256={copied_sha256}/{expected_sha256}"
            )
        os.replace(temporary, destination)
        source.unlink()
        if source.exists():
            raise RuntimeError(
                f"cross-filesystem artifact source remained after removal: {source}"
            )
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
    return "copy-verify-rename"


def environment_fingerprint_payload(
    environment: Dict[str, object],
    configuration: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    """Return only stable environment identity/configuration fields."""

    def stable_storage(value: object) -> Dict[str, object]:
        stable: Dict[str, object] = {}
        if isinstance(value, dict):
            for key in ("source", "fstype", "options", "total_bytes"):
                if key in value:
                    stable[key] = value[key]
        return stable

    def stable_cgroup(value: object) -> Dict[str, object]:
        if not isinstance(value, dict):
            return {}
        chain = []
        for item in value.get("controller_chain", []):
            if not isinstance(item, dict):
                continue
            chain.append(
                {
                    "level": item.get("level"),
                    "available": sorted(
                        str(name) for name in item.get("available", [])
                    ),
                    "enabled": sorted(str(name) for name in item.get("enabled", [])),
                }
            )
        return {
            "available": bool(value.get("available")),
            "required_controllers": sorted(
                str(name) for name in value.get("required_controllers", [])
            ),
            "controller_chain": chain,
        }

    payload = {
        "kernel": environment.get("kernel"),
        "machine": environment.get("machine"),
        "cpu_model": environment.get("cpu_model"),
        "logical_cpus": environment.get("logical_cpus"),
        "affinity_cpus": environment.get("affinity_cpus"),
        "mem_total_kib": environment.get("mem_total_kib"),
        "governors": environment.get("governors"),
        "storage": stable_storage(environment.get("storage", {})),
        "toolchain": environment.get("toolchain"),
        "vm": environment.get("vm"),
        "host": environment.get("host"),
        "monitor_storage": stable_storage(
            environment.get("monitor_storage", {})
        ),
        "cgroup_v2": stable_cgroup(environment.get("cgroup_v2", {})),
    }
    if configuration is not None:
        payload["configuration"] = configuration
    return payload


def environment_fingerprint(
    environment: Dict[str, object],
    configuration: Optional[Dict[str, object]] = None,
) -> str:
    return hashlib.sha256(
        json.dumps(
            environment_fingerprint_payload(environment, configuration),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def resolve_source_metadata(
    repo: Path,
    *,
    source_commit: str = "",
    source_dirty: str = "",
    environ: Optional[Dict[str, str]] = None,
) -> Tuple[str, bool]:
    env = os.environ if environ is None else environ
    commit = source_commit or env.get("NODROP_BPF_SOURCE_COMMIT", "")
    dirty_text = source_dirty or env.get("NODROP_BPF_SOURCE_DIRTY", "")
    if not commit:
        proc = run_command(["git", "-C", repo, "rev-parse", "HEAD"], timeout=10)
        if proc.returncode == 0:
            commit = proc.stdout.strip()
    if not dirty_text:
        proc = run_command(
            ["git", "-C", repo, "status", "--porcelain", "--untracked-files=normal"],
            timeout=10,
        )
        if proc.returncode == 0:
            dirty_text = "1" if proc.stdout.strip() else "0"
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
        raise RuntimeError(
            "source commit is unavailable; pass --source-commit from the host worktree"
        )
    if dirty_text not in ("0", "1"):
        raise RuntimeError(
            "source dirty state is unavailable; pass --source-dirty 0|1 from the host worktree"
        )
    return commit.lower(), dirty_text == "1"


@dataclass
class WorkloadResult:
    throughput_metric: str
    throughput_value: float
    latency_samples: Optional[int] = None
    latency_p50_ns: Optional[float] = None
    latency_p95_ns: Optional[float] = None
    latency_p99_ns: Optional[float] = None
    latency_max_ns: Optional[float] = None
    producer_syscalls: Optional[int] = None
    producer_error_syscalls: Optional[int] = None
    producer_syscalls_per_sec: Optional[float] = None


class CaseCgroups:
    """Per-case cgroup v2 scopes for workload and collector accounting."""

    def __init__(
        self, name: str, *, required: bool, mount: Optional[Path] = None
    ):
        self.mount = Path("/sys/fs/cgroup") if mount is None else Path(mount)
        self.root = self.mount / "nodrop-bench"
        self.case = self.root / safe_component(name)
        self.paths: Dict[str, Path] = {}
        self.forced_kills: List[Dict[str, object]] = []
        self._forced_kill_paths: set[Path] = set()
        self.controller_chain: List[Dict[str, object]] = []
        self.enabled = False
        self.reason = ""
        try:
            self.controller_chain.append(
                self._enable_controllers(self.mount, "mount")
            )
            self.root.mkdir(exist_ok=True)
            self.controller_chain.append(
                self._enable_controllers(self.root, "project")
            )
            self.case.mkdir()
            self.controller_chain.append(
                self._enable_controllers(self.case, "case")
            )
            for role in ("workload", "collector"):
                path = self.case / role
                path.mkdir()
                self.paths[role] = path
                for metric_file in ("cpu.stat", "memory.peak", "io.stat"):
                    if not (path / metric_file).exists():
                        raise RuntimeError(f"{path / metric_file} is unavailable")
            self.enabled = True
        except Exception as exc:
            self.reason = str(exc)
            self._remove_best_effort()
            if required:
                raise RuntimeError(f"cgroup v2 accounting unavailable: {exc}") from exc

    @staticmethod
    def _read_controller_names(path: Path) -> set[str]:
        return set(path.read_text(encoding="utf-8").split())

    @staticmethod
    def _write_controller_additions(
        path: Path, controllers: Sequence[str]
    ) -> None:
        payload = " ".join(f"+{name}" for name in controllers).encode("ascii")
        fd = os.open(str(path), os.O_WRONLY | os.O_CLOEXEC)
        try:
            written = os.write(fd, payload)
            if written != len(payload):
                raise OSError(
                    errno.EIO,
                    f"short cgroup.subtree_control write: {written}/{len(payload)}",
                )
        finally:
            os.close(fd)

    @staticmethod
    def _controller_error(
        path: Path,
        *,
        available: Iterable[str],
        before: Iterable[str],
        after: Iterable[str],
        error_number: object,
        detail: str,
    ) -> RuntimeError:
        def render(values: Iterable[str]) -> str:
            return "[" + ",".join(sorted(values)) + "]"

        return RuntimeError(
            "cgroup controller activation failed: "
            f"path={path} available={render(available)} "
            f"before={render(before)} after={render(after)} "
            f"errno={error_number} detail={detail}"
        )

    @classmethod
    def _enable_controllers(cls, path: Path, level: str) -> Dict[str, object]:
        controllers_path = path / "cgroup.controllers"
        subtree_path = path / "cgroup.subtree_control"
        available: set[str] = set()
        before: set[str] = set()
        after: set[str] = set()
        try:
            available = cls._read_controller_names(controllers_path)
            before = cls._read_controller_names(subtree_path)
        except OSError as exc:
            raise cls._controller_error(
                path,
                available=available,
                before=before,
                after=after,
                error_number=exc.errno,
                detail=f"controller state read failed: {exc.strerror or exc}",
            ) from exc

        unavailable = [name for name in CGROUP_CONTROLLERS if name not in available]
        if unavailable:
            raise cls._controller_error(
                path,
                available=available,
                before=before,
                after=before,
                error_number="none",
                detail="required controllers unavailable: " + ",".join(unavailable),
            )

        requested = tuple(name for name in CGROUP_CONTROLLERS if name not in before)
        if requested:
            try:
                cls._write_controller_additions(subtree_path, requested)
            except OSError as exc:
                try:
                    after = cls._read_controller_names(subtree_path)
                except OSError as verify_exc:
                    raise cls._controller_error(
                        path,
                        available=available,
                        before=before,
                        after=after,
                        error_number=f"write:{exc.errno},verify:{verify_exc.errno}",
                        detail=(
                            "controller enable write and verification read failed: "
                            f"write={exc.strerror or exc}; "
                            f"verify={verify_exc.strerror or verify_exc}"
                        ),
                    ) from exc
                raise cls._controller_error(
                    path,
                    available=available,
                    before=before,
                    after=after,
                    error_number=exc.errno,
                    detail=f"controller enable write failed: {exc.strerror or exc}",
                ) from exc

        try:
            after = cls._read_controller_names(subtree_path)
        except OSError as exc:
            raise cls._controller_error(
                path,
                available=available,
                before=before,
                after=after,
                error_number=exc.errno,
                detail=f"controller state verification failed: {exc.strerror or exc}",
            ) from exc
        missing_after = [name for name in CGROUP_CONTROLLERS if name not in after]
        if missing_after:
            raise cls._controller_error(
                path,
                available=available,
                before=before,
                after=after,
                error_number="none",
                detail="controller enable did not take effect: "
                + ",".join(missing_after),
            )
        return {
            "level": level,
            "available": sorted(available),
            "enabled": sorted(after),
        }

    def preexec(self, role: str) -> Optional[Callable[[], None]]:
        if not self.enabled:
            return None
        path = self.paths[role] / "cgroup.procs"

        def attach() -> None:
            fd = os.open(str(path), os.O_WRONLY)
            try:
                os.write(fd, str(os.getpid()).encode("ascii"))
            finally:
                os.close(fd)

        return attach

    def metrics(self, role: str, *, strict: bool = False) -> Dict[str, int]:
        if not self.enabled:
            return {}
        path = self.paths[role]
        cpu_path = path / "cpu.stat"
        memory_path = path / "memory.peak"
        io_path = path / "io.stat"
        try:
            values = parse_cpu_stat(
                cpu_path.read_text(encoding="utf-8"), strict=strict
            )
        except Exception as exc:
            raise RuntimeError(f"{cpu_path}: {exc}") from exc
        peak = memory_path.read_text(encoding="utf-8").strip()
        if strict and re.fullmatch(r"[0-9]+", peak) is None:
            raise RuntimeError(
                f"{memory_path} must contain one non-negative integer"
            )
        values["memory_peak_bytes"] = (
            int(peak) if re.fullmatch(r"[0-9]+", peak) is not None else 0
        )
        try:
            values.update(
                parse_io_stat(io_path.read_text(encoding="utf-8"), strict=strict)
            )
        except Exception as exc:
            raise RuntimeError(f"{io_path}: {exc}") from exc
        return values

    @staticmethod
    def _read_pids(path: Path) -> List[int]:
        procs = path / "cgroup.procs"
        if not procs.exists():
            return []
        pids: List[int] = []
        for value in procs.read_text(encoding="utf-8").split():
            if value.isdigit():
                pids.append(int(value))
        return pids

    def _remove_group(self, path: Path, *, allow_kill: bool = True) -> bool:
        if not path.exists():
            return True
        for _ in range(20):
            try:
                pids = self._read_pids(path)
                if pids and allow_kill:
                    kill_path = path / "cgroup.kill"
                    if kill_path.exists():
                        kill_path.write_text("1", encoding="utf-8")
                        if path not in self._forced_kill_paths:
                            self._forced_kill_paths.add(path)
                            self.forced_kills.append(
                                {"cgroup": str(path), "pids": pids}
                            )
                path.rmdir()
                return True
            except OSError:
                time.sleep(0.05)
        return False

    def _remove_best_effort(self) -> bool:
        ok = True
        for path in reversed(list(self.paths.values())):
            ok = self._remove_group(path, allow_kill=True) and ok
        # Parent cgroups are never kill targets; only owned role leaves may be killed.
        ok = self._remove_group(self.case, allow_kill=False) and ok
        return ok

    def cleanup(self) -> bool:
        return self._remove_best_effort()


def cgroup_v2_probe() -> Dict[str, object]:
    name = f"probe-{os.getpid()}-{time.time_ns()}"
    probe: Optional[CaseCgroups] = None
    result: Dict[str, object]
    try:
        probe = CaseCgroups(name, required=True)
        for role in ("workload", "collector"):
            probe.metrics(role, strict=True)
        result = {
            "available": True,
            "reason": "available",
            "required_controllers": list(CGROUP_CONTROLLERS),
            "controller_chain": probe.controller_chain,
        }
    except Exception as exc:
        result = {
            "available": False,
            "reason": str(exc),
            "required_controllers": list(CGROUP_CONTROLLERS),
            "controller_chain": (
                list(probe.controller_chain) if probe is not None else []
            ),
        }
    finally:
        cleanup_errors: List[str] = []
        if probe is not None:
            try:
                if not probe.cleanup():
                    cleanup_errors.append("probe leaf/case cleanup failed")
            except Exception as exc:
                cleanup_errors.append(f"probe leaf/case cleanup raised: {exc}")
            if probe.forced_kills:
                cleanup_errors.append("probe cleanup required cgroup.kill")
        try:
            if not cleanup_cgroup_root():
                cleanup_errors.append("project cgroup root cleanup failed")
        except Exception as exc:
            cleanup_errors.append(f"project cgroup root cleanup raised: {exc}")
        if cleanup_errors:
            prior_reason = str(result.get("reason", "")).strip()
            result["available"] = False
            result["reason"] = (
                ("" if prior_reason == "available" else prior_reason + "; ")
                + "cgroup v2 probe cleanup failed: "
                + "; ".join(cleanup_errors)
            )
            result["cleanup_errors"] = cleanup_errors
    return result


def cleanup_cgroup_root() -> bool:
    root = Path("/sys/fs/cgroup") / "nodrop-bench"
    if not root.exists():
        return True
    try:
        root.rmdir()
        return True
    except OSError:
        return False


class BenchmarkInterrupted(RuntimeError):
    """A termination signal interrupted a formal benchmark safely."""


class GuestNoiseControl:
    """Quiesce and restore Guest maintenance and selected noise sources.

    Timer, scheduler and explicitly configured service control is deliberately
    separate from benchmark cgroups.  Already-running timer-triggered services
    are allowed to finish naturally and are never stopped; configured quiesce
    services are stopped only after their original state has been captured.
    """

    def __init__(
        self,
        evidence_path: Path,
        *,
        required: bool,
        restore_mode: str = NOISE_RESTORE_MODE_LIVE,
        quiesce_service_units: Sequence[str] = (),
        deferred_vm_name: str = FORMAL_BENCHMARK_VM_NAME,
        deferred_snapshot_name: str = FORMAL_BENCHMARK_SNAPSHOT,
        proc_root: Path = Path("/proc"),
        runtime_unit_dir: Path = Path("/run/systemd/system"),
    ):
        if restore_mode not in (
            NOISE_RESTORE_MODE_LIVE,
            NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
        ):
            raise ValueError(f"unsupported Guest noise restore mode: {restore_mode}")
        configured_quiesce_services = tuple(quiesce_service_units)
        if len(configured_quiesce_services) != len(
            set(configured_quiesce_services)
        ):
            raise ValueError("duplicate Guest quiesce service unit")
        for unit in configured_quiesce_services:
            if not isinstance(unit, str) or not re.fullmatch(
                r"[A-Za-z0-9:_.@\-]+\.service", unit
            ):
                raise ValueError(
                    f"invalid Guest quiesce service unit name: {unit!r}"
                )
        if not deferred_vm_name or not deferred_snapshot_name:
            raise ValueError("deferred Guest VM and snapshot names must be non-empty")
        self.evidence_path = Path(evidence_path)
        self.required = required
        self.restore_mode = restore_mode
        self.quiesce_service_units = sorted(configured_quiesce_services)
        self.deferred_vm_name = deferred_vm_name
        self.deferred_snapshot_name = deferred_snapshot_name
        self.proc_root = Path(proc_root)
        self.runtime_unit_dir = Path(runtime_unit_dir)
        self.timer_units: List[str] = []
        self.enumerated_timer_units: set[str] = set()
        self.timer_template_units: List[str] = []
        self.unit_file_timer_units: List[str] = []
        self.loaded_timer_units: List[str] = []
        self.trigger_service_units: List[str] = []
        self.scheduler_units: List[str] = []
        self.before: Dict[str, Dict[str, object]] = {}
        self.created_runtime_masks: List[str] = []
        self.activation_started = False
        self.restore_attempted = False
        self.restore_errors: List[str] = []
        self.handoff_sealed = False
        self.deferred_identity: Dict[str, str] = {}
        policy: Dict[str, object] = {
            "formal_only": True,
            "timer_selection": "all-system-manager-timers",
            "runtime_mask": True,
            "wait_timeout_sec": GUEST_NOISE_WAIT_TIMEOUT_SEC,
            "poll_interval_sec": GUEST_NOISE_WAIT_POLL_INTERVAL_SEC,
            "required_idle_samples": GUEST_NOISE_REQUIRED_IDLE_SAMPLES,
            "inactive_timeout_sec": GUEST_NOISE_INACTIVE_TIMEOUT_SEC,
            "inactive_poll_interval_sec": (
                GUEST_NOISE_INACTIVE_POLL_INTERVAL_SEC
            ),
            "inactive_required_samples": (
                GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES
            ),
            "restore_timeout_sec": GUEST_RESTORE_SETTLE_TIMEOUT_SEC,
            "restore_poll_interval_sec": GUEST_RESTORE_SETTLE_POLL_INTERVAL_SEC,
            "restore_required_samples": GUEST_RESTORE_SETTLE_REQUIRED_SAMPLES,
            "deferred_restore_requires_host_clean_snapshot": True,
            "package_lock_paths": list(GUEST_PACKAGE_LOCK_PATHS),
            "force_kill_allowed": False,
        }
        if self.quiesce_service_units:
            policy["quiesce_service_units"] = list(self.quiesce_service_units)
        self.evidence: Dict[str, object] = {
            "schema": "nodrop.benchmark.guest-noise-control/v2",
            "required": required,
            "status": "pending" if required else "skipped-smoke",
            "configured_restore_mode": restore_mode,
            "policy": policy,
            "actions": [],
        }

    def _write(self) -> None:
        write_json_atomic(self.evidence_path, self.evidence)

    def validate_deferred_contract(self) -> Dict[str, str]:
        """Validate the explicit Host-owned clean-snapshot handoff contract."""

        if self.restore_mode != NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT:
            return {}
        if not self.required:
            raise RuntimeError(
                "deferred Guest noise restoration is formal-only and cannot be used by smoke"
            )
        values = {
            "restore_mode": os.environ.get("NODROP_BPF_NOISE_RESTORE_MODE", ""),
            "run_id": os.environ.get("NODROP_BPF_RUN_ID", ""),
            "owner": os.environ.get("NODROP_BPF_NOISE_RESTORE_OWNER", ""),
            "vm": os.environ.get("NODROP_BPF_VM_NAME", ""),
            "snapshot": os.environ.get("NODROP_BPF_VM_SNAPSHOT", ""),
            "guest_marker": os.environ.get("NODROP_BPF_GUEST_MARKER", ""),
        }
        if values["restore_mode"] != NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT:
            raise RuntimeError(
                "deferred Guest noise restoration requires explicit "
                "NODROP_BPF_NOISE_RESTORE_MODE=host-clean-snapshot ownership"
            )
        run_id = values["run_id"]
        if not FORMAL_RUN_ID_RE.fullmatch(run_id):
            raise RuntimeError(
                "deferred Guest noise restoration requires NODROP_BPF_RUN_ID "
                "in YYYYMMDDTHHMMSSZ-7hex format"
            )
        try:
            dt.datetime.strptime(run_id[:16], "%Y%m%dT%H%M%SZ")
        except ValueError as exc:
            raise RuntimeError(
                "deferred Guest noise restoration has an invalid RUN_ID timestamp"
            ) from exc
        if not values["owner"] or values["owner"] != run_id:
            raise RuntimeError(
                "deferred Guest noise restoration owner must exist and exactly match RUN_ID"
            )
        if values["vm"] != self.deferred_vm_name:
            raise RuntimeError(
                "deferred Guest noise restoration requires "
                f"NODROP_BPF_VM_NAME={self.deferred_vm_name}"
            )
        if values["snapshot"] != self.deferred_snapshot_name:
            raise RuntimeError(
                "deferred Guest noise restoration requires "
                f"NODROP_BPF_VM_SNAPSHOT={self.deferred_snapshot_name}"
            )
        marker_value = values["guest_marker"]
        if not marker_value:
            raise RuntimeError(
                "deferred Guest noise restoration requires explicit "
                "NODROP_BPF_GUEST_MARKER ownership"
            )
        marker_path = Path(marker_value)
        if not marker_path.is_absolute():
            raise RuntimeError(
                "deferred Guest noise restoration marker path must be absolute"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(marker_path, flags)
        except OSError as exc:
            raise RuntimeError(
                f"cannot open deferred Guest marker as a non-symlink file: {marker_path}: {exc}"
            ) from exc
        try:
            marker_stat = os.fstat(descriptor)
            if not stat.S_ISREG(marker_stat.st_mode):
                raise RuntimeError(
                    f"deferred Guest marker is not a regular file: {marker_path}"
                )
            with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
                descriptor = -1
                marker_content = stream.read(4096)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        expected_marker = f"nodrop-bpf-lab:{run_id}\n"
        if marker_content != expected_marker:
            raise RuntimeError(
                "deferred Guest marker content does not exactly match RUN_ID"
            )
        self.deferred_identity = dict(values)
        return dict(values)

    def _systemctl(
        self, *arguments: str, timeout: float = 20.0
    ) -> subprocess.CompletedProcess:
        return run_command(["systemctl", *arguments], timeout=timeout)

    def _systemctl_with_deadline(
        self,
        *arguments: str,
        deadline: Optional[float],
        operation: str,
    ) -> subprocess.CompletedProcess:
        if deadline is None:
            return self._systemctl(*arguments)
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise RuntimeError(f"{operation} exceeded its absolute deadline")
        proc = self._systemctl(*arguments, timeout=min(20.0, remaining))
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{operation} exceeded its absolute deadline")
        return proc

    def _runtime_mask(self, unit: str) -> Dict[str, object]:
        path = self.runtime_unit_dir / unit
        try:
            stat_result = path.lstat()
        except FileNotFoundError:
            return {"exists": False, "target": "", "mode": ""}
        target = os.readlink(path) if path.is_symlink() else ""
        return {
            "exists": True,
            "target": target,
            "mode": stat_result.st_mode,
        }

    @staticmethod
    def _required_state_properties(unit: str) -> set[str]:
        required = set(GUEST_NOISE_REQUIRED_COMMON_PROPERTIES)
        if unit.endswith(".timer"):
            required.update(GUEST_NOISE_REQUIRED_TIMER_PROPERTIES)
        elif unit.endswith(".service"):
            required.update(GUEST_NOISE_REQUIRED_SERVICE_PROPERTIES)
        return required

    def _unit_state(
        self,
        unit: str,
        *,
        allow_not_found: bool = False,
        deadline: Optional[float] = None,
    ) -> Dict[str, object]:
        command: List[str] = ["show", unit, "--no-pager"]
        for name in GUEST_NOISE_SYSTEMCTL_PROPERTIES:
            command.extend(("--property", name))
        proc = self._systemctl_with_deadline(
            *command,
            deadline=deadline,
            operation=f"systemctl show {unit}",
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(
                f"cannot read complete Guest systemd state for {unit}: "
                f"rc={proc.returncode}: {detail}"
            )
        properties = parse_systemctl_properties(proc.stdout)
        required = self._required_state_properties(unit)
        missing = sorted(required - set(properties))
        if missing:
            raise RuntimeError(
                f"incomplete Guest systemd state for {unit}: missing="
                + ",".join(missing)
            )
        load_state = properties["LoadState"]
        if load_state not in ("loaded", "masked", "not-found"):
            raise RuntimeError(
                f"invalid Guest systemd LoadState for {unit}: {load_state!r}"
            )
        for name in ("ActiveState", "SubState"):
            if not properties[name]:
                raise RuntimeError(
                    f"incomplete Guest systemd state for {unit}: empty={name}"
                )
        for name in (
            "ActiveEnterTimestampMonotonic",
            "InactiveEnterTimestampMonotonic",
        ):
            if not properties[name].isdigit():
                raise RuntimeError(
                    f"invalid Guest systemd state for {unit}: {name}="
                    f"{properties[name]!r}"
                )
        if properties["NeedDaemonReload"] not in ("yes", "no"):
            raise RuntimeError(
                f"invalid Guest systemd state for {unit}: NeedDaemonReload="
                f"{properties['NeedDaemonReload']!r}"
            )
        present = load_state != "not-found"
        if not present:
            if not allow_not_found:
                raise RuntimeError(
                    f"required Guest systemd unit disappeared: {unit}"
                )
            if (
                properties["ActiveState"] != "inactive"
                or properties["SubState"] != "dead"
                or properties["Job"].strip()
            ):
                raise RuntimeError(
                    f"optional Guest systemd unit {unit} has inconsistent "
                    "not-found state"
                )
        return {
            "name": unit,
            "present": present,
            "load_state": load_state,
            "active_state": properties.get("ActiveState", "inactive"),
            "sub_state": properties.get("SubState", "dead"),
            "unit_file_state": properties.get("UnitFileState", ""),
            "fragment_path": properties.get("FragmentPath", ""),
            "triggers": sorted(properties.get("Triggers", "").split()),
            "kill_mode": properties.get("KillMode", ""),
            "job": properties.get("Job", ""),
            "job_type": properties.get("JobType", ""),
            "need_daemon_reload": properties.get("NeedDaemonReload", ""),
            "active_enter_timestamp_monotonic": properties.get(
                "ActiveEnterTimestampMonotonic", ""
            ),
            "inactive_enter_timestamp_monotonic": properties.get(
                "InactiveEnterTimestampMonotonic", ""
            ),
            "last_trigger_usec": properties.get("LastTriggerUSec", ""),
            "next_elapse_usec_realtime": properties.get(
                "NextElapseUSecRealtime", ""
            ),
            "runtime_mask": self._runtime_mask(unit),
        }

    @staticmethod
    def _validate_timer_unit_name(unit: str, *, allow_template: bool) -> None:
        if not re.fullmatch(r"[A-Za-z0-9:_.@\\-]+\.timer", unit):
            raise RuntimeError(f"invalid Guest systemd timer unit name: {unit!r}")
        is_template = unit.endswith("@.timer")
        if is_template and not allow_template:
            raise RuntimeError(
                f"timer template definition is not a concrete unit: {unit}"
            )

    def _list_timer_units(self) -> List[str]:
        unit_files = self._systemctl(
            "list-unit-files", "--type=timer", "--no-legend", "--no-pager"
        )
        if unit_files.returncode != 0:
            raise RuntimeError(
                "cannot enumerate Guest systemd timer unit files: "
                + (unit_files.stderr or unit_files.stdout).strip()
            )
        concrete_unit_files: set[str] = set()
        template_units: set[str] = set()
        for line_number, line in enumerate(unit_files.stdout.splitlines(), start=1):
            fields = line.split()
            if len(fields) not in (2, 3):
                raise RuntimeError(
                    "malformed systemctl list-unit-files timer row "
                    f"{line_number}: {line!r}"
                )
            unit = fields[0]
            self._validate_timer_unit_name(unit, allow_template=True)
            if unit.endswith("@.timer"):
                template_units.add(unit)
            else:
                concrete_unit_files.add(unit)
        self.timer_template_units = sorted(template_units)
        self.unit_file_timer_units = sorted(concrete_unit_files)
        self.evidence["timer_discovery"] = {
            "status": "unit-files-enumerated",
            "timer_template_units": list(self.timer_template_units),
            "unit_file_timer_units": list(self.unit_file_timer_units),
            "loaded_timer_units": [],
        }
        self._write()

        loaded = self._systemctl(
            "list-units",
            "--type=timer",
            "--all",
            "--plain",
            "--full",
            "--no-legend",
            "--no-pager",
        )
        if loaded.returncode != 0:
            raise RuntimeError(
                "cannot enumerate loaded Guest systemd timer units: "
                + (loaded.stderr or loaded.stdout).strip()
            )
        loaded_units: set[str] = set()
        for line_number, line in enumerate(loaded.stdout.splitlines(), start=1):
            fields = line.split(maxsplit=5)
            if fields and fields[0] in ("*", "●"):
                fields = fields[1:]
            if len(fields) < 4:
                raise RuntimeError(
                    "malformed systemctl list-units timer row "
                    f"{line_number}: {line!r}"
                )
            unit = fields[0]
            self._validate_timer_unit_name(unit, allow_template=False)
            loaded_units.add(unit)

        enumerated = concrete_unit_files | loaded_units
        names = set(GUEST_NOISE_TIMER_UNITS) | enumerated
        self.loaded_timer_units = sorted(loaded_units)
        self.enumerated_timer_units = enumerated
        self.evidence["timer_discovery"] = {
            "status": "complete",
            "timer_template_units": list(self.timer_template_units),
            "unit_file_timer_units": list(self.unit_file_timer_units),
            "loaded_timer_units": list(self.loaded_timer_units),
        }
        self._write()
        return sorted(names)

    def _capture_units(
        self, *, deadline: Optional[float] = None
    ) -> Dict[str, Dict[str, object]]:
        return self._capture_named_units(
            set(self.timer_units)
            | set(self.trigger_service_units)
            | set(self.scheduler_units)
            | set(self.quiesce_service_units),
            deadline=deadline,
        )

    def _capture_named_units(
        self, units: Iterable[str], *, deadline: Optional[float] = None
    ) -> Dict[str, Dict[str, object]]:
        return {
            unit: self._unit_state(unit, deadline=deadline)
            for unit in sorted(set(units))
        }

    def discover(self) -> None:
        if not self.required:
            self._write()
            return
        try:
            listed_timer_units = self._list_timer_units()
            timer_states = {
                unit: self._unit_state(
                    unit,
                    allow_not_found=unit not in self.enumerated_timer_units,
                )
                for unit in listed_timer_units
            }
            self.timer_units = sorted(
                unit for unit, state in timer_states.items() if state["present"]
            )
            required_trigger_names: set[str] = set()
            optional_trigger_names: set[str] = {"anacron.service"}
            for unit in self.timer_units:
                triggers = timer_states[unit].get("triggers", [])
                if isinstance(triggers, list):
                    required_trigger_names.update(
                        str(value) for value in triggers if str(value).endswith(".service")
                    )
                if not triggers:
                    optional_trigger_names.add(
                        unit.removesuffix(".timer") + ".service"
                    )
            trigger_names = required_trigger_names | optional_trigger_names
            trigger_states = {
                unit: self._unit_state(
                    unit,
                    allow_not_found=unit not in required_trigger_names,
                )
                for unit in sorted(trigger_names)
            }
            self.trigger_service_units = sorted(
                unit for unit, state in trigger_states.items() if state["present"]
            )
            scheduler_states = {
                unit: self._unit_state(unit, allow_not_found=True)
                for unit in GUEST_NOISE_SCHEDULER_UNITS
            }
            self.scheduler_units = sorted(
                unit for unit, state in scheduler_states.items() if state["present"]
            )
            quiesce_service_states = {
                unit: self._unit_state(unit)
                for unit in self.quiesce_service_units
            }
            service_overlap = sorted(
                set(self.quiesce_service_units)
                & (
                    set(self.trigger_service_units)
                    | set(self.scheduler_units)
                )
            )
            if service_overlap:
                raise RuntimeError(
                    "Guest quiesce service overlaps another noise-control role: "
                    + ",".join(service_overlap)
                )
            self.before = {
                **{unit: timer_states[unit] for unit in self.timer_units},
                **{
                    unit: trigger_states[unit]
                    for unit in self.trigger_service_units
                },
                **{unit: scheduler_states[unit] for unit in self.scheduler_units},
                **quiesce_service_states,
            }
            for unit in self.scheduler_units:
                state = self.before[unit]
                if (
                    unit == "cron.service"
                    and state.get("active_state") == "active"
                    and state.get("kill_mode") != "process"
                ):
                    raise RuntimeError(
                        "formal Guest cron.service must use KillMode=process before it can be paused"
                    )
            before_evidence: Dict[str, object] = {
                "timer_template_units": list(self.timer_template_units),
                "unit_file_timer_units": list(self.unit_file_timer_units),
                "loaded_timer_units": list(self.loaded_timer_units),
                "timer_units": [self.before[unit] for unit in self.timer_units],
                "trigger_service_units": [
                    self.before[unit] for unit in self.trigger_service_units
                ],
                "scheduler_units": [
                    self.before[unit] for unit in self.scheduler_units
                ],
            }
            if self.quiesce_service_units:
                before_evidence["quiesce_service_units"] = [
                    self.before[unit] for unit in self.quiesce_service_units
                ]
            self.evidence["before"] = before_evidence
            self.evidence["status"] = "discovered"
            self._write()
        except Exception as exc:
            self.evidence["status"] = "failed-discovery"
            self.evidence["error"] = str(exc)
            self._write()
            raise

    @staticmethod
    def _fingerprint_unit_state(
        state: Dict[str, object]
    ) -> Dict[str, object]:
        return {
            "name": state.get("name"),
            "present": state.get("present"),
            "load_state": state.get("load_state"),
            "active_state": state.get("active_state"),
            "sub_state": state.get("sub_state"),
            "unit_file_state": state.get("unit_file_state"),
            "fragment_path": state.get("fragment_path"),
            "kill_mode": state.get("kill_mode"),
            "runtime_mask": state.get("runtime_mask"),
        }

    def fingerprint_contract(self) -> Dict[str, object]:
        contract: Dict[str, object] = {
            "required": self.required,
            "restore_mode": self.restore_mode,
            "timer_selection": "all-system-manager-timers",
            "timer_units": list(self.timer_units),
            "timer_template_units": list(self.timer_template_units),
            "unit_file_timer_units": list(self.unit_file_timer_units),
            "loaded_timer_units": list(self.loaded_timer_units),
            "trigger_service_units": list(self.trigger_service_units),
            "scheduler_units": list(self.scheduler_units),
            "runtime_mask": self.required,
            "activation_order": (
                "mask-timers-schedulers/settle/wait-unmasked-triggers/"
                "mask-triggers/final-verify"
            ),
            "wait_timeout_sec": GUEST_NOISE_WAIT_TIMEOUT_SEC,
            "poll_interval_sec": GUEST_NOISE_WAIT_POLL_INTERVAL_SEC,
            "required_idle_samples": GUEST_NOISE_REQUIRED_IDLE_SAMPLES,
            "inactive_timeout_sec": GUEST_NOISE_INACTIVE_TIMEOUT_SEC,
            "inactive_poll_interval_sec": GUEST_NOISE_INACTIVE_POLL_INTERVAL_SEC,
            "inactive_required_samples": GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES,
            "restore_timeout_sec": GUEST_RESTORE_SETTLE_TIMEOUT_SEC,
            "restore_poll_interval_sec": GUEST_RESTORE_SETTLE_POLL_INTERVAL_SEC,
            "restore_required_samples": GUEST_RESTORE_SETTLE_REQUIRED_SAMPLES,
            "package_lock_paths": list(GUEST_PACKAGE_LOCK_PATHS),
            "force_kill_allowed": False,
        }
        if self.quiesce_service_units:
            missing = sorted(
                set(self.quiesce_service_units) - set(self.before)
            )
            if missing:
                raise RuntimeError(
                    "Guest quiesce services were not discovered before "
                    "environment fingerprinting: " + ",".join(missing)
                )
            contract["quiesce_service_units"] = list(
                self.quiesce_service_units
            )
            contract["quiesce_service_states"] = {
                unit: self._fingerprint_unit_state(self.before[unit])
                for unit in self.quiesce_service_units
            }
        return contract

    def _record_action(
        self,
        phase: str,
        action: str,
        unit: str,
        proc: subprocess.CompletedProcess,
    ) -> None:
        actions = self.evidence.setdefault("actions", [])
        assert isinstance(actions, list)
        actions.append(
            {
                "phase": phase,
                "action": action,
                "unit": unit,
                "rc": proc.returncode,
                "error": (proc.stderr or "").strip()[:1000],
            }
        )
        self._write()

    def _mask(self, unit: str, *, action: str = "mask-runtime") -> None:
        before = self.before[unit]
        if before.get("unit_file_state") in ("masked", "masked-runtime"):
            return
        proc = self._systemctl("mask", "--runtime", "--", unit)
        if proc.returncode == 0:
            self.created_runtime_masks.append(unit)
        self._record_action("activate", action, unit, proc)
        if proc.returncode != 0:
            raise RuntimeError(
                f"cannot runtime-mask Guest maintenance unit {unit}: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )

    def _stop(self, unit: str, *, deadline: Optional[float] = None) -> None:
        if unit in self.trigger_service_units:
            raise RuntimeError(
                f"refusing to stop Guest timer trigger service {unit}; it must quiesce naturally"
            )
        proc = self._systemctl_with_deadline(
            "stop",
            "--",
            unit,
            deadline=deadline,
            operation=f"systemctl stop {unit}",
        )
        self._record_action("activate", "stop", unit, proc)
        if proc.returncode != 0:
            raise RuntimeError(
                f"cannot stop Guest maintenance unit {unit}: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )

    def _reset_failed(
        self, unit: str, *, deadline: Optional[float] = None
    ) -> None:
        if unit in self.trigger_service_units:
            raise RuntimeError(
                f"refusing to reset failed Guest timer trigger service {unit}"
            )
        proc = self._systemctl_with_deadline(
            "reset-failed",
            "--",
            unit,
            deadline=deadline,
            operation=f"systemctl reset-failed {unit}",
        )
        self._record_action("activate", "reset-failed", unit, proc)
        if proc.returncode != 0:
            raise RuntimeError(
                f"cannot reset failed Guest maintenance unit {unit}: "
                f"{(proc.stderr or proc.stdout).strip()}"
            )

    def _daemon_reload(
        self, *, action: str, deadline: Optional[float] = None
    ) -> None:
        proc = self._systemctl_with_deadline(
            "daemon-reload",
            deadline=deadline,
            operation="systemctl daemon-reload",
        )
        self._record_action("activate", action, "<system-manager>", proc)
        if proc.returncode != 0:
            raise RuntimeError(
                "cannot reload the Guest systemd manager after runtime masking: "
                + (proc.stderr or proc.stdout).strip()
            )

    @staticmethod
    def _mask_is_effective(state: Dict[str, object]) -> bool:
        unit_file_state = state.get("unit_file_state")
        if unit_file_state == "masked":
            return True
        if unit_file_state != "masked-runtime":
            return False
        runtime_mask = state.get("runtime_mask", {})
        return (
            isinstance(runtime_mask, dict)
            and runtime_mask.get("exists") is True
            and runtime_mask.get("target") == "/dev/null"
        )

    @staticmethod
    def _state_is_settled(state: Dict[str, object]) -> bool:
        return (
            state.get("active_state") == "inactive"
            and GuestNoiseControl._mask_is_effective(state)
            and not str(state.get("job", "")).strip()
            and state.get("need_daemon_reload") in ("", "no")
        )

    @staticmethod
    def _state_description(unit: str, state: Dict[str, object]) -> str:
        runtime_mask = state.get("runtime_mask", {})
        if isinstance(runtime_mask, dict):
            mask_description = (
                f"exists={str(runtime_mask.get('exists', False)).lower()}"
                f",target={runtime_mask.get('target', '')}"
            )
        else:
            mask_description = f"invalid={runtime_mask!r}"
        return (
            f"{unit}(active={state.get('active_state', '')},"
            f"sub={state.get('sub_state', '')},"
            f"load={state.get('load_state', '')},"
            f"unit_file={state.get('unit_file_state', '')},"
            f"job={state.get('job', '')},"
            f"job_type={state.get('job_type', '')},"
            f"need_reload={state.get('need_daemon_reload', '')},"
            f"active_enter_mono={state.get('active_enter_timestamp_monotonic', '')},"
            f"inactive_enter_mono={state.get('inactive_enter_timestamp_monotonic', '')},"
            f"mask={mask_description})"
        )

    def _inactive_candidates(self) -> List[str]:
        candidates = set(self.timer_units)
        candidates.update(self.quiesce_service_units)
        candidates.update(
            unit
            for unit in self.scheduler_units
            if self.before.get(unit, {}).get("active_state") == "active"
        )
        return sorted(candidates)

    def _wait_for_inactive_units(self) -> None:
        candidates = self._inactive_candidates()
        started = time.monotonic()
        deadline = started + GUEST_NOISE_INACTIVE_TIMEOUT_SEC
        consecutive = 0
        samples: List[Dict[str, object]] = []
        manager_retry_attempted = False
        reset_failed_attempted: set[str] = set()
        settle: Dict[str, object] = {
            "status": "waiting",
            "candidates": candidates,
            "timeout_sec": GUEST_NOISE_INACTIVE_TIMEOUT_SEC,
            "poll_interval_sec": GUEST_NOISE_INACTIVE_POLL_INTERVAL_SEC,
            "required_consecutive_samples": GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES,
            "retry_attempted": False,
            "manager_retry_attempted": False,
            "reset_failed_attempted": [],
            "samples": samples,
        }
        self.evidence["inactive_settle"] = settle
        self._write()

        def fail(error: str, observed_at: float) -> None:
            settle["status"] = "failed"
            settle["elapsed_ms"] = round(
                max(0.0, observed_at - started) * 1000.0, 3
            )
            settle["error"] = error
            self._write()
            raise RuntimeError(error)

        while True:
            before_capture = time.monotonic()
            if before_capture >= deadline:
                fail(
                    "Guest timer/scheduler inactive settle exceeded its "
                    f"absolute {GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s deadline "
                    "before the next state capture",
                    before_capture,
                )
            try:
                states = self._capture_named_units(
                    candidates, deadline=deadline
                )
            except Exception as exc:
                failed_at = time.monotonic()
                fail(
                    "Guest timer/scheduler state capture failed within the "
                    f"absolute {GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s deadline: "
                    f"{exc}",
                    failed_at,
                )
            observed_at = time.monotonic()
            unsettled_candidates = [
                unit
                for unit in candidates
                if not self._state_is_settled(states[unit])
            ]
            active_candidates = [
                unit
                for unit in candidates
                if states[unit].get("active_state") != "inactive"
            ]
            mask_failures = [
                unit
                for unit in candidates
                if not self._mask_is_effective(states[unit])
            ]
            pending_jobs = [
                unit
                for unit in candidates
                if str(states[unit].get("job", "")).strip()
            ]
            reload_needed = [
                unit
                for unit in candidates
                if states[unit].get("need_daemon_reload") not in ("", "no")
            ]
            reset_failed_candidates = [
                unit
                for unit in candidates
                if states[unit].get("active_state") == "failed"
                and self.before.get(unit, {}).get("active_state") == "active"
            ]
            new_reset_failed_candidates = [
                unit
                for unit in reset_failed_candidates
                if unit not in reset_failed_attempted
            ]
            preexisting_failed_candidates = [
                unit
                for unit in candidates
                if states[unit].get("active_state") == "failed"
                and self.before.get(unit, {}).get("active_state") != "active"
            ]
            settled_now = not unsettled_candidates
            deadline_exceeded = observed_at >= deadline
            if not deadline_exceeded:
                consecutive = consecutive + 1 if settled_now else 0
            sample = {
                "elapsed_ms": round((observed_at - started) * 1000.0, 3),
                "settled": settled_now and not deadline_exceeded,
                "deadline_exceeded": deadline_exceeded,
                "consecutive_settled_samples": consecutive,
                "unsettled_candidates": unsettled_candidates,
                "active_candidates": active_candidates,
                "mask_failures": mask_failures,
                "pending_jobs": pending_jobs,
                "reload_needed": reload_needed,
                "reset_failed_candidates": reset_failed_candidates,
                "new_reset_failed_candidates": new_reset_failed_candidates,
                "preexisting_failed_candidates": preexisting_failed_candidates,
                "units": [states[unit] for unit in candidates],
            }
            samples.append(sample)
            settle.update(
                {
                    "status": (
                        "settled"
                        if consecutive >= GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES
                        else "waiting"
                    ),
                    "elapsed_ms": sample["elapsed_ms"],
                    "retry_attempted": (
                        manager_retry_attempted or bool(reset_failed_attempted)
                    ),
                    "manager_retry_attempted": manager_retry_attempted,
                    "reset_failed_attempted": sorted(reset_failed_attempted),
                    "samples": samples,
                }
            )
            self._write()
            if deadline_exceeded:
                fail(
                    "Guest timer/scheduler inactive settle exceeded its "
                    f"absolute {GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s deadline "
                    "after state capture; late success is not accepted",
                    observed_at,
                )
            if consecutive >= GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES:
                return
            needs_manager_retry = (
                bool(unsettled_candidates) and not manager_retry_attempted
            )
            if needs_manager_retry or new_reset_failed_candidates:
                stop_candidates = [
                    unit
                    for unit in unsettled_candidates
                    if unit not in preexisting_failed_candidates
                    and states[unit].get("active_state") != "failed"
                    and (
                        states[unit].get("active_state") != "inactive"
                        or str(states[unit].get("job", "")).strip()
                    )
                ] if needs_manager_retry else []
                if needs_manager_retry:
                    manager_retry_attempted = True
                    settle["retry_candidates"] = [
                        self._state_description(unit, states[unit])
                        for unit in unsettled_candidates
                    ]
                reset_failed_attempted.update(new_reset_failed_candidates)
                settle["retry_attempted"] = True
                settle["manager_retry_attempted"] = manager_retry_attempted
                settle["reset_failed_attempted"] = sorted(
                    reset_failed_attempted
                )
                settle["retry_reset_failed_candidates"] = sorted(
                    reset_failed_attempted
                )
                settle["retry_stop_candidates"] = list(stop_candidates)
                settle["retry_preexisting_failed_candidates"] = list(
                    preexisting_failed_candidates
                )
                self._write()
                try:
                    if needs_manager_retry:
                        self._daemon_reload(
                            action="daemon-reload-retry", deadline=deadline
                        )
                    for unit in new_reset_failed_candidates:
                        self._reset_failed(unit, deadline=deadline)
                    for unit in stop_candidates:
                        self._stop(unit, deadline=deadline)
                except Exception as exc:
                    failed_at = time.monotonic()
                    fail(
                        "Guest timer/scheduler retry failed within the "
                        f"absolute {GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s "
                        f"deadline: {exc}",
                        failed_at,
                    )
                continue
            remaining = deadline - observed_at
            if remaining <= 0.0:
                diagnostic_units = unsettled_candidates or candidates
                descriptions = [
                    self._state_description(unit, states[unit])
                    for unit in diagnostic_units
                ]
                fail(
                    "Guest timer/scheduler units did not remain inactive, "
                    "runtime-masked, reload-clean, and job-free for "
                    f"{GUEST_NOISE_INACTIVE_REQUIRED_SAMPLES} consecutive "
                    f"samples within {GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s: "
                    + ",".join(descriptions),
                    observed_at,
                )
            time.sleep(min(GUEST_NOISE_INACTIVE_POLL_INTERVAL_SEC, remaining))

    def _lock_holders(
        self, *, deadline: Optional[float] = None
    ) -> List[Dict[str, object]]:
        holders: List[Dict[str, object]] = []
        for value in GUEST_PACKAGE_LOCK_PATHS:
            path = Path(value)
            if not path.exists():
                continue
            timeout = 10.0
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise RuntimeError(
                        "Guest package-lock scan exceeded its absolute deadline"
                    )
                timeout = min(timeout, remaining)
            proc = run_command(["fuser", "--", path], timeout=timeout)
            if deadline is not None and time.monotonic() >= deadline:
                raise RuntimeError(
                    "Guest package-lock scan exceeded its absolute deadline; "
                    "late fuser success is not accepted"
                )
            if proc.returncode not in (0, 1):
                raise RuntimeError(
                    f"cannot inspect Guest package lock {value}: "
                    f"fuser rc={proc.returncode}: "
                    f"{(proc.stderr or proc.stdout).strip()}"
                )
            pids = sorted(
                {int(item) for item in re.findall(r"\b[0-9]+\b", proc.stdout)}
            )
            if pids:
                holders.append({"path": value, "pids": pids})
        return holders

    @staticmethod
    def process_writer_inventory(
        proc_root: Path = Path("/proc"),
        *,
        prefixes: Sequence[str] = (),
        limit: Optional[int] = FILESYSTEM_WRITER_DIAGNOSTIC_LIMIT,
    ) -> List[Dict[str, object]]:
        rows: List[Dict[str, object]] = []
        try:
            entries = list(Path(proc_root).iterdir())
        except OSError:
            return rows
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                comm = (entry / "comm").read_text(
                    encoding="utf-8", errors="replace"
                ).strip()
                if prefixes and not comm.startswith(tuple(prefixes)):
                    continue
                io_text = (entry / "io").read_text(
                    encoding="utf-8", errors="replace"
                )
                match = re.search(r"^write_bytes:\s*([0-9]+)$", io_text, re.MULTILINE)
                write_bytes = int(match.group(1)) if match else 0
            except (OSError, ValueError):
                continue
            rows.append(
                {
                    "pid": int(entry.name),
                    "comm": comm[:128],
                    "write_bytes": max(0, write_bytes),
                }
            )
        rows.sort(key=lambda row: (-int(row["write_bytes"]), int(row["pid"])))
        return rows if limit is None else rows[: max(0, limit)]

    @staticmethod
    def _benign_package_helper_argv(
        comm: str, argv: Sequence[str], cgroup_lines: Sequence[str]
    ) -> bool:
        if comm != GUEST_BENIGN_PACKAGE_HELPER_COMM:
            return False
        if list(cgroup_lines) != [GUEST_BENIGN_PACKAGE_HELPER_CGROUP]:
            return False
        direct = (
            GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
            GUEST_BENIGN_PACKAGE_HELPER_FLAG,
        )
        if tuple(argv) == direct:
            return True
        if len(argv) != 3:
            return False
        interpreter, script, flag = argv
        return (
            re.fullmatch(r"/usr/bin/python(?:3(?:\.[0-9]+)?)?", interpreter)
            is not None
            and script == GUEST_BENIGN_PACKAGE_HELPER_SCRIPT
            and flag == GUEST_BENIGN_PACKAGE_HELPER_FLAG
        )

    @staticmethod
    def _redacted_package_process(
        pid: int, comm: str, write_bytes: int, role: str
    ) -> Dict[str, object]:
        return {
            "pid": pid,
            "comm": comm[:128],
            "write_bytes": max(0, write_bytes),
            "role": role,
        }

    @staticmethod
    def _argv_may_be_package_process(argv: Sequence[str]) -> bool:
        for argument in argv:
            basename = Path(argument).name
            if basename.startswith(("apt", "dpkg", "unattended-upgr")):
                return True
            if "/unattended-upgrades/" in argument:
                return True
        return False

    @classmethod
    def package_process_inventory(
        cls,
        proc_root: Path = Path("/proc"),
        *,
        prefixes: Sequence[str] = GUEST_PACKAGE_PROCESS_PREFIXES,
        limit: Optional[int] = FILESYSTEM_WRITER_DIAGNOSTIC_LIMIT,
    ) -> Dict[str, List[Dict[str, object]]]:
        blocking: List[Dict[str, object]] = []
        benign: List[Dict[str, object]] = []
        try:
            entries = list(Path(proc_root).iterdir())
        except OSError:
            blocking.append(
                cls._redacted_package_process(
                    0, "<proc-scan>", 0, GUEST_PACKAGE_PROCESS_READ_ERROR_ROLE
                )
            )
            return {"blocking": blocking, "benign_persistent_helpers": benign}

        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            comm_read_error = False
            try:
                comm = (entry / "comm").read_text(
                    encoding="utf-8", errors="strict"
                ).strip()
            except OSError:
                if not entry.exists():
                    continue
                comm = "<unreadable>"
                comm_read_error = True
            except UnicodeError:
                comm = "<invalid-comm>"
                comm_read_error = True
            if (
                not comm_read_error
                and prefixes
                and not comm.startswith(tuple(prefixes))
            ):
                continue

            write_bytes = 0
            read_error = False
            try:
                io_text = (entry / "io").read_text(
                    encoding="utf-8", errors="strict"
                )
                match = re.search(
                    r"^write_bytes:\s*([0-9]+)$", io_text, re.MULTILINE
                )
                if match is None:
                    read_error = True
                else:
                    write_bytes = int(match.group(1))
            except (OSError, UnicodeError, ValueError):
                if not entry.exists():
                    continue
                read_error = True

            argv: List[str] = []
            cgroup_lines: List[str] = []
            try:
                raw_cmdline = (entry / "cmdline").read_bytes()
                if len(raw_cmdline) > 4096 or not raw_cmdline.endswith(b"\0"):
                    read_error = True
                else:
                    raw_arguments = raw_cmdline[:-1].split(b"\0")
                    if not raw_arguments or any(not value for value in raw_arguments):
                        read_error = True
                    else:
                        argv = [value.decode("utf-8", errors="strict") for value in raw_arguments]
            except (OSError, UnicodeError):
                if not entry.exists():
                    continue
                read_error = True

            if comm_read_error:
                if argv and not cls._argv_may_be_package_process(argv):
                    continue
                read_error = True

            try:
                cgroup_text = (entry / "cgroup").read_text(
                    encoding="utf-8", errors="strict"
                )
                cgroup_lines = cgroup_text.splitlines()
                if not cgroup_lines:
                    read_error = True
            except (OSError, UnicodeError):
                if not entry.exists():
                    continue
                read_error = True

            if read_error:
                blocking.append(
                    cls._redacted_package_process(
                        pid,
                        comm,
                        write_bytes,
                        GUEST_PACKAGE_PROCESS_READ_ERROR_ROLE,
                    )
                )
            elif cls._benign_package_helper_argv(comm, argv, cgroup_lines):
                benign.append(
                    cls._redacted_package_process(
                        pid,
                        comm,
                        write_bytes,
                        GUEST_BENIGN_PACKAGE_HELPER_ROLE,
                    )
                )
            else:
                blocking.append(
                    cls._redacted_package_process(
                        pid,
                        comm,
                        write_bytes,
                        GUEST_BLOCKING_PACKAGE_PROCESS_ROLE,
                    )
                )

        for rows in (blocking, benign):
            rows.sort(key=lambda row: (-int(row["write_bytes"]), int(row["pid"])))
        if limit is not None:
            bounded = max(0, limit)
            blocking = blocking[:bounded]
            benign = benign[:bounded]
        return {"blocking": blocking, "benign_persistent_helpers": benign}

    def _package_activity(
        self, *, deadline: Optional[float] = None
    ) -> Dict[str, object]:
        non_inactive_units: List[str] = []
        states: List[Dict[str, object]] = []
        wait_units = set(self.trigger_service_units)
        wait_units.update(
            unit for unit in self.scheduler_units if unit != "cron.service"
        )
        for unit in sorted(wait_units):
            state = self._unit_state(unit, deadline=deadline)
            states.append(state)
            if state.get("active_state") != "inactive":
                non_inactive_units.append(unit)
        process_inventory = self.package_process_inventory(
            self.proc_root,
            prefixes=GUEST_PACKAGE_PROCESS_PREFIXES,
            limit=FILESYSTEM_WRITER_DIAGNOSTIC_LIMIT,
        )
        return {
            "active_trigger_services": non_inactive_units,
            "trigger_service_states": states,
            "lock_holders": self._lock_holders(deadline=deadline),
            "matching_processes": process_inventory["blocking"],
            "benign_persistent_helpers": process_inventory[
                "benign_persistent_helpers"
            ],
        }

    def unit_diagnostics(self) -> List[Dict[str, object]]:
        try:
            states = self._capture_units()
        except Exception as exc:
            return [{"name": "<unavailable>", "error": str(exc)}]
        return [states[unit] for unit in sorted(states)]

    def _wait_for_quiescence(self) -> None:
        started = time.monotonic()
        deadline = started + GUEST_NOISE_WAIT_TIMEOUT_SEC
        consecutive = 0
        samples: List[Dict[str, object]] = []
        quiesce: Dict[str, object] = {
            "status": "waiting",
            "timeout_sec": GUEST_NOISE_WAIT_TIMEOUT_SEC,
            "poll_interval_sec": GUEST_NOISE_WAIT_POLL_INTERVAL_SEC,
            "required_consecutive_samples": GUEST_NOISE_REQUIRED_IDLE_SAMPLES,
            "samples": samples,
        }
        self.evidence["package_quiesce"] = quiesce
        self._write()

        def fail(error: str, observed_at: float) -> None:
            quiesce["status"] = "failed"
            quiesce["elapsed_ms"] = round(
                max(0.0, observed_at - started) * 1000.0, 3
            )
            quiesce["error"] = error
            if samples:
                last = samples[-1]
                quiesce["diagnostics"] = {
                    "units": last.get("trigger_service_states", []),
                    "lock_holders": last.get("lock_holders", []),
                    "writers": last.get("matching_processes", []),
                    "benign_persistent_helpers": last.get(
                        "benign_persistent_helpers", []
                    ),
                }
            self._write()
            raise RuntimeError(error)

        while True:
            before_query = time.monotonic()
            if before_query >= deadline:
                fail(
                    "Guest maintenance/package quiescence exceeded its "
                    f"absolute {GUEST_NOISE_WAIT_TIMEOUT_SEC:g}s deadline "
                    "before the next activity query",
                    before_query,
                )
            try:
                activity = self._package_activity(deadline=deadline)
            except Exception as exc:
                failed_at = time.monotonic()
                fail(
                    "Guest maintenance/package activity query failed within "
                    f"the absolute {GUEST_NOISE_WAIT_TIMEOUT_SEC:g}s deadline: "
                    f"{exc}",
                    failed_at,
                )
            observed_at = time.monotonic()
            observed_idle = (
                not activity["active_trigger_services"]
                and not activity["lock_holders"]
                and not activity["matching_processes"]
            )
            deadline_exceeded = observed_at >= deadline
            if not deadline_exceeded:
                consecutive = consecutive + 1 if observed_idle else 0
            sample = {
                "elapsed_ms": round((observed_at - started) * 1000.0, 3),
                "idle": observed_idle and not deadline_exceeded,
                "observed_idle": observed_idle,
                "deadline_exceeded": deadline_exceeded,
                "consecutive_idle_samples": consecutive,
                **activity,
            }
            samples.append(sample)
            quiesce.update(
                {
                    "status": (
                        "settled"
                        if consecutive >= GUEST_NOISE_REQUIRED_IDLE_SAMPLES
                        else "waiting"
                    ),
                    "elapsed_ms": sample["elapsed_ms"],
                    "samples": samples,
                }
            )
            self._write()
            if deadline_exceeded:
                fail(
                    "Guest maintenance/package quiescence exceeded its "
                    f"absolute {GUEST_NOISE_WAIT_TIMEOUT_SEC:g}s deadline "
                    "after activity query; late idle is not accepted",
                    observed_at,
                )
            if consecutive >= GUEST_NOISE_REQUIRED_IDLE_SAMPLES:
                return
            remaining = deadline - observed_at
            time.sleep(min(GUEST_NOISE_WAIT_POLL_INTERVAL_SEC, remaining))

    def _record_activation_phase(
        self, name: str, *, status: str = "complete", **fields: object
    ) -> None:
        sequence = self.evidence.setdefault(
            "activation_sequence",
            {
                "status": "running",
                "primary_mask_units": sorted(
                    set(self.timer_units)
                    | set(self.scheduler_units)
                    | set(self.quiesce_service_units)
                ),
                "trigger_mask_units": sorted(set(self.trigger_service_units)),
                "phases": [],
            },
        )
        assert isinstance(sequence, dict)
        phases = sequence.setdefault("phases", [])
        assert isinstance(phases, list)
        actions = self.evidence.get("actions", [])
        phases.append(
            {
                "name": name,
                "status": status,
                "recorded_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "action_count": len(actions) if isinstance(actions, list) else 0,
                **fields,
            }
        )
        sequence["current_phase"] = name
        self._write()

    def activate(self) -> None:
        if not self.required:
            return
        current_phase = "contract-validation"
        try:
            identity = self.validate_deferred_contract()
            if identity:
                self.evidence["handoff_contract"] = {
                    "status": "validated",
                    "run_id": identity["run_id"],
                    "owner": identity["owner"],
                    "vm": identity["vm"],
                    "snapshot": identity["snapshot"],
                    "guest_marker": identity["guest_marker"],
                }
            if not self.before:
                self.discover()
            self.activation_started = True
            self.evidence["status"] = "activating"
            self.evidence["activation_sequence"] = {
                "status": "running",
                "primary_mask_units": sorted(
                    set(self.timer_units)
                    | set(self.scheduler_units)
                    | set(self.quiesce_service_units)
                ),
                "trigger_mask_units": sorted(set(self.trigger_service_units)),
                "phases": [],
            }
            self._write()
            primary_units = sorted(
                set(self.timer_units)
                | set(self.scheduler_units)
                | set(self.quiesce_service_units)
            )
            current_phase = "primary-mask"
            self._record_activation_phase(
                "primary-mask-started", status="started"
            )
            for unit in primary_units:
                self._mask(unit, action="mask-runtime-primary")
            self._daemon_reload(action="daemon-reload-after-primary-mask")
            self._record_activation_phase("primary-mask-complete")
            for unit in self.timer_units:
                self._stop(unit)
            for unit in self.scheduler_units:
                state = self.before[unit]
                if state.get("active_state") != "active":
                    continue
                self._stop(unit)
            for unit in self.quiesce_service_units:
                state = self.before[unit]
                if state.get("active_state") == "active":
                    self._stop(unit)
            current_phase = "primary-inactive-settle"
            self._wait_for_inactive_units()
            self._record_activation_phase("primary-inactive-settled")
            current_phase = "trigger-quiescence"
            self._record_activation_phase(
                "trigger-quiescence-started", status="started"
            )
            self._wait_for_quiescence()
            self._record_activation_phase("trigger-quiescence-complete")
            current_phase = "trigger-mask"
            self._record_activation_phase(
                "trigger-mask-started", status="started"
            )
            for unit in sorted(self.trigger_service_units):
                self._mask(unit, action="mask-runtime-trigger")
            if self.trigger_service_units:
                self._daemon_reload(action="daemon-reload-after-trigger-mask")
            self._record_activation_phase("trigger-mask-complete")
            current_phase = "final-active-verification"
            active_capture_started = time.monotonic()
            active_capture_deadline = (
                active_capture_started + GUEST_NOISE_INACTIVE_TIMEOUT_SEC
            )
            active_attempt: Dict[str, object] = {
                "status": "capturing",
                "capture_timeout_sec": GUEST_NOISE_INACTIVE_TIMEOUT_SEC,
                "all_quiet": False,
                "inactive_failures": [],
                "trigger_failures": [],
                "mask_failures": [],
                "job_failures": [],
                "reload_failures": [],
                "units": [],
            }
            self.evidence["active_attempt"] = active_attempt
            self._write()
            try:
                active = self._capture_units(deadline=active_capture_deadline)
            except BaseException as exc:
                failed_at = time.monotonic()
                active_attempt.update(
                    {
                        "status": "failed-capture",
                        "elapsed_ms": round(
                            max(0.0, failed_at - active_capture_started)
                            * 1000.0,
                            3,
                        ),
                        "error": str(exc),
                    }
                )
                self._write()
                raise
            captured_at = time.monotonic()
            if captured_at >= active_capture_deadline:
                error = (
                    "Guest noise-control final active capture exceeded its "
                    f"absolute {GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s deadline; "
                    "late success is not accepted"
                )
                active_attempt.update(
                    {
                        "status": "failed-capture",
                        "elapsed_ms": round(
                            (captured_at - active_capture_started) * 1000.0, 3
                        ),
                        "error": error,
                        "units": [active[unit] for unit in sorted(active)],
                    }
                )
                self._write()
                raise RuntimeError(error)
            active_failures = [
                unit
                for unit in (
                    self.timer_units
                    + self.scheduler_units
                    + self.quiesce_service_units
                )
                if active[unit].get("active_state") != "inactive"
            ]
            trigger_failures = [
                unit
                for unit in self.trigger_service_units
                if active[unit].get("active_state") != "inactive"
            ]
            mask_failures: List[str] = []
            for unit, state in active.items():
                if not self._mask_is_effective(state):
                    mask_failures.append(
                        "runtime-mask=" + self._state_description(unit, state)
                    )
            job_failures = [
                self._state_description(unit, state)
                for unit, state in active.items()
                if str(state.get("job", "")).strip()
            ]
            reload_failures = [
                self._state_description(unit, state)
                for unit, state in active.items()
                if state.get("need_daemon_reload") not in ("", "no")
            ]
            active_attempt.update(
                {
                    "status": (
                        "failed-verification"
                        if (
                            active_failures
                            or trigger_failures
                            or mask_failures
                            or job_failures
                            or reload_failures
                        )
                        else "verified"
                    ),
                    "elapsed_ms": round(
                        (captured_at - active_capture_started) * 1000.0, 3
                    ),
                    "all_quiet": not (
                        active_failures
                        or trigger_failures
                        or mask_failures
                        or job_failures
                        or reload_failures
                    ),
                    "inactive_failures": [
                        self._state_description(unit, active[unit])
                        for unit in active_failures
                    ],
                    "trigger_failures": [
                        self._state_description(unit, active[unit])
                        for unit in trigger_failures
                    ],
                    "mask_failures": mask_failures,
                    "job_failures": job_failures,
                    "reload_failures": reload_failures,
                    "units": [active[unit] for unit in sorted(active)],
                }
            )
            self._write()
            if (
                active_failures
                or trigger_failures
                or mask_failures
                or job_failures
                or reload_failures
            ):
                raise RuntimeError(
                    "Guest noise control active-state verification failed: "
                    + "; ".join(
                        value
                        for value in (
                            "inactive="
                            + ",".join(active_attempt["inactive_failures"]),
                            "triggers="
                            + ",".join(active_attempt["trigger_failures"]),
                            "masks=" + ",".join(mask_failures),
                            "jobs=" + ",".join(job_failures),
                            "reload=" + ",".join(reload_failures),
                        )
                        if not value.endswith("=")
                    )
                )
            self.evidence["active"] = active_attempt
            sequence = self.evidence.get("activation_sequence", {})
            if isinstance(sequence, dict):
                sequence["status"] = "verified"
            self._record_activation_phase("final-active-verified")
            self.evidence["status"] = "active"
            self._write()
        except BaseException as exc:
            sequence = self.evidence.get("activation_sequence", {})
            if isinstance(sequence, dict):
                sequence["status"] = "failed"
                sequence["failed_phase"] = current_phase
                sequence["error"] = str(exc)
            self.evidence["status"] = "failed-prepare"
            self.evidence["error"] = str(exc)
            self._write()
            raise

    @staticmethod
    def _restore_projection(
        states: Dict[str, Dict[str, object]],
        *,
        activity_units: Iterable[str],
    ) -> Dict[str, object]:
        activity = set(activity_units)
        projection: Dict[str, object] = {}
        for unit in sorted(states):
            state = states[unit]
            value: Dict[str, object] = {
                "present": state.get("present"),
                "load_state": state.get("load_state"),
                "unit_file_state": state.get("unit_file_state"),
                "runtime_mask": state.get("runtime_mask"),
            }
            if unit in activity:
                value["active_state"] = state.get("active_state")
                value["sub_state"] = state.get("sub_state")
            projection[unit] = value
        return projection

    @classmethod
    def _restore_target_projection(
        cls,
        states: Dict[str, Dict[str, object]],
        *,
        activity_units: Iterable[str],
    ) -> Tuple[Dict[str, object], List[Dict[str, object]]]:
        """Derive the exact live-restore target from authenticated takeover state.

        A timer can be observed as ``active/running`` while one of its trigger
        services is still active.  Restarting that timer after the trigger has
        naturally quiesced safely converges to ``active/waiting``.  Normalize
        only that authenticated transient; every other unit and state remains
        an exact takeover-state target.
        """

        activity = set(activity_units)
        projection = cls._restore_projection(
            states, activity_units=activity
        )
        normalizations: List[Dict[str, object]] = []
        for unit in sorted(activity):
            state = states.get(unit)
            if (
                not unit.endswith(".timer")
                or not isinstance(state, dict)
                or state.get("name") != unit
                or state.get("present") is not True
                or state.get("load_state") != "loaded"
                or state.get("active_state") != "active"
                or state.get("sub_state") != "running"
            ):
                continue
            triggers = state.get("triggers")
            if not isinstance(triggers, list):
                continue
            authenticated_triggers: List[Dict[str, object]] = []
            for trigger in sorted(set(triggers)):
                if not isinstance(trigger, str) or not trigger.endswith(".service"):
                    continue
                trigger_state = states.get(trigger)
                if (
                    not isinstance(trigger_state, dict)
                    or trigger_state.get("name") != trigger
                    or trigger_state.get("present") is not True
                    or trigger_state.get("load_state") != "loaded"
                    or trigger_state.get("active_state")
                    not in ("active", "activating")
                ):
                    continue
                authenticated_triggers.append(
                    {
                        "name": trigger,
                        "present": True,
                        "load_state": "loaded",
                        "active_state": trigger_state.get("active_state"),
                        "sub_state": trigger_state.get("sub_state"),
                    }
                )
            if not authenticated_triggers:
                continue
            target = projection.get(unit)
            if not isinstance(target, dict):
                continue
            original_state = {
                "active_state": state.get("active_state"),
                "sub_state": state.get("sub_state"),
            }
            expected_state = {
                "active_state": "active",
                "sub_state": "waiting",
            }
            target.update(expected_state)
            normalizations.append(
                {
                    "unit": unit,
                    "original_state": original_state,
                    "expected_state": expected_state,
                    "authenticated_triggers": authenticated_triggers,
                    "reason": GUEST_RESTORE_TIMER_TRIGGER_NORMALIZATION_REASON,
                }
            )
        return projection, normalizations

    @staticmethod
    def _projection_sha256(projection: Dict[str, object]) -> str:
        return hashlib.sha256(
            json.dumps(
                projection, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
        ).hexdigest()

    def _wait_for_restore_settle(
        self, expected_projection: Dict[str, object]
    ) -> Tuple[
        Dict[str, Dict[str, object]], Dict[str, object], Optional[str]
    ]:
        started = time.monotonic()
        deadline = started + GUEST_RESTORE_SETTLE_TIMEOUT_SEC
        expected_sha = self._projection_sha256(expected_projection)
        consecutive = 0
        samples: List[Dict[str, object]] = []
        last_after: Dict[str, Dict[str, object]] = {}
        last_projection: Dict[str, object] = {}
        last_error = ""
        settle: Dict[str, object] = {
            "status": "waiting",
            "timeout_sec": GUEST_RESTORE_SETTLE_TIMEOUT_SEC,
            "poll_interval_sec": GUEST_RESTORE_SETTLE_POLL_INTERVAL_SEC,
            "required_consecutive_samples": GUEST_RESTORE_SETTLE_REQUIRED_SAMPLES,
            "expected_projection_sha256": expected_sha,
            "samples": samples,
            "last_error": "",
        }
        self.evidence["restore_settle"] = settle
        self._write()
        while True:
            before_capture = time.monotonic()
            if before_capture >= deadline:
                error = (
                    "Guest restore settle exceeded its absolute "
                    f"{GUEST_RESTORE_SETTLE_TIMEOUT_SEC:g}s deadline"
                )
                settle.update(
                    {
                        "status": "failed",
                        "elapsed_ms": round(
                            (before_capture - started) * 1000.0, 3
                        ),
                        "error": error,
                        "last_error": last_error,
                    }
                )
                self._write()
                return last_after, last_projection, error
            try:
                after = self._capture_units(deadline=deadline)
            except Exception as exc:
                observed_at = time.monotonic()
                last_error = str(exc)
                consecutive = 0
                sample = {
                    "elapsed_ms": round(
                        (observed_at - started) * 1000.0, 3
                    ),
                    "status": "query-error",
                    "error": last_error,
                    "deadline_exceeded": observed_at >= deadline,
                    "consecutive_exact_samples": consecutive,
                }
            else:
                observed_at = time.monotonic()
                projection = self._restore_projection(
                    after,
                    activity_units=(
                        self.timer_units
                        + self.scheduler_units
                        + self.quiesce_service_units
                    ),
                )
                projection_sha = self._projection_sha256(projection)
                pending_jobs = [
                    self._state_description(unit, state)
                    for unit, state in after.items()
                    if str(state.get("job", "")).strip()
                ]
                noninactive_triggers = [
                    self._state_description(unit, after[unit])
                    for unit in self.trigger_service_units
                    if after[unit].get("active_state") != "inactive"
                ]
                reload_needed = [
                    self._state_description(unit, state)
                    for unit, state in after.items()
                    if state.get("need_daemon_reload") not in ("", "no")
                ]
                exact = projection == expected_projection
                deadline_exceeded = observed_at >= deadline
                ready = (
                    exact
                    and not pending_jobs
                    and not noninactive_triggers
                    and not reload_needed
                    and not deadline_exceeded
                )
                consecutive = consecutive + 1 if ready else 0
                sample = {
                    "elapsed_ms": round(
                        (observed_at - started) * 1000.0, 3
                    ),
                    "status": "exact" if ready else "waiting",
                    "projection_exact": exact,
                    "projection_sha256": projection_sha,
                    "pending_jobs": pending_jobs,
                    "noninactive_trigger_services": noninactive_triggers,
                    "reload_needed": reload_needed,
                    "deadline_exceeded": deadline_exceeded,
                    "consecutive_exact_samples": consecutive,
                }
                last_after = after
                last_projection = projection
            samples.append(sample)
            settle.update(
                {
                    "elapsed_ms": sample["elapsed_ms"],
                    "samples": samples,
                    "last_error": last_error,
                }
            )
            self._write()
            if sample.get("deadline_exceeded") is True:
                error = (
                    "Guest restore settle exceeded its absolute "
                    f"{GUEST_RESTORE_SETTLE_TIMEOUT_SEC:g}s deadline; "
                    "late state or query result is not accepted"
                )
                settle.update({"status": "failed", "error": error})
                self._write()
                return last_after, last_projection, error
            if consecutive >= GUEST_RESTORE_SETTLE_REQUIRED_SAMPLES:
                settle["status"] = "settled"
                settle["final_projection_sha256"] = self._projection_sha256(
                    last_projection
                )
                self._write()
                return last_after, last_projection, None
            remaining = deadline - observed_at
            time.sleep(min(GUEST_RESTORE_SETTLE_POLL_INTERVAL_SEC, remaining))

    @staticmethod
    def _full_projection(
        states: Dict[str, Dict[str, object]]
    ) -> Dict[str, object]:
        return {
            unit: json.loads(json.dumps(states[unit], sort_keys=True))
            for unit in sorted(states)
        }

    def defer_restore(self) -> List[str]:
        """Seal a Host-owned handoff without mutating Guest systemd state."""

        if self.restore_attempted:
            return list(self.restore_errors)
        self.restore_attempted = True
        handoff: Dict[str, object] = {
            "status": "validating",
            "sealed": False,
        }
        self.evidence["handoff"] = handoff
        try:
            if self.restore_mode != NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT:
                raise RuntimeError(
                    "defer_restore requires host-clean-snapshot mode"
                )
            identity = self.validate_deferred_contract()
            if not self.activation_started or self.evidence.get("status") != "active":
                raise RuntimeError(
                    "Guest noise control was not fully active before deferred handoff"
                )

            selected_by_kind = {
                "timers": sorted(set(self.timer_units)),
                "trigger_services": sorted(set(self.trigger_service_units)),
                "schedulers": sorted(set(self.scheduler_units)),
            }
            if self.quiesce_service_units:
                selected_by_kind["quiesce_services"] = sorted(
                    set(self.quiesce_service_units)
                )
            selected_units = sorted(
                set().union(*[set(value) for value in selected_by_kind.values()])
            )
            # Evidence is canonical and globally sorted across activation
            # phases.  The internal list retains real creation order so live
            # restore can still unmask in exact reverse order.
            created_masks = sorted(self.created_runtime_masks)
            if len(created_masks) != len(set(created_masks)):
                raise RuntimeError(
                    "deferred Guest handoff contains duplicate created runtime masks"
                )
            unexpected_created_masks = sorted(set(created_masks) - set(selected_units))
            if unexpected_created_masks:
                raise RuntimeError(
                    "deferred Guest handoff contains masks outside selected units: "
                    + ",".join(unexpected_created_masks)
                )

            started = time.monotonic()
            deadline = started + GUEST_NOISE_INACTIVE_TIMEOUT_SEC
            states = self._capture_units(deadline=deadline)
            activity = self._package_activity(deadline=deadline)
            sealed_observed_at = time.monotonic()
            if sealed_observed_at >= deadline:
                raise RuntimeError(
                    "deferred Guest handoff verification exceeded its absolute "
                    f"{GUEST_NOISE_INACTIVE_TIMEOUT_SEC:g}s deadline; late success is not accepted"
                )

            observed_units = set(states)
            missing_units = sorted(set(selected_units) - observed_units)
            extra_units = sorted(observed_units - set(selected_units))
            inactive_failures = [
                self._state_description(unit, states[unit])
                for unit in selected_units
                if unit in states and states[unit].get("active_state") != "inactive"
            ]
            mask_failures = [
                self._state_description(unit, states[unit])
                for unit in selected_units
                if unit in states and not self._mask_is_effective(states[unit])
            ]
            pending_jobs = [
                self._state_description(unit, states[unit])
                for unit in selected_units
                if unit in states and str(states[unit].get("job", "")).strip()
            ]
            reload_required = [
                self._state_description(unit, states[unit])
                for unit in selected_units
                if unit in states
                and states[unit].get("need_daemon_reload") not in ("", "no")
            ]
            active_triggers = list(activity.get("active_trigger_services", []))
            lock_holders = list(activity.get("lock_holders", []))
            package_processes = list(activity.get("matching_processes", []))
            gates: Dict[str, Dict[str, object]] = {
                "selected_units": {
                    "passed": not missing_units and not extra_units,
                    "missing": missing_units,
                    "extra": extra_units,
                },
                "inactive": {
                    "passed": not inactive_failures,
                    "failures": inactive_failures,
                },
                "masked": {
                    "passed": not mask_failures,
                    "failures": mask_failures,
                },
                "jobs": {
                    "passed": not pending_jobs,
                    "pending": pending_jobs,
                },
                "reload": {
                    "passed": not reload_required,
                    "required": reload_required,
                },
                "package_triggers": {
                    "passed": not active_triggers,
                    "active": active_triggers,
                },
                "package_locks": {
                    "passed": not lock_holders,
                    "holders": lock_holders,
                },
                "package_processes": {
                    "passed": not package_processes,
                    "processes": package_processes,
                },
            }
            full_projection = self._full_projection(states)
            full_projection_sha = self._projection_sha256(full_projection)
            handoff = {
                "status": "verified",
                "sealed": False,
                "run_id": identity["run_id"],
                "owner": identity["owner"],
                "vm": identity["vm"],
                "snapshot": identity["snapshot"],
                "guest_marker": identity["guest_marker"],
                "selected_units": {
                    **selected_by_kind,
                    "all": selected_units,
                },
                "created_runtime_masks": created_masks,
                "quiesced_full_projection": full_projection,
                "quiesced_full_projection_sha256": full_projection_sha,
                "gates": gates,
                "package_activity": {
                    "active_trigger_services": active_triggers,
                    "trigger_service_states": list(
                        activity.get("trigger_service_states", [])
                    ),
                    "lock_holders": lock_holders,
                    "matching_processes": list(
                        package_processes
                    ),
                },
                "verification_elapsed_ms": round(
                    (sealed_observed_at - started) * 1000.0, 3
                ),
            }
            failed_gates = [
                name for name, gate in gates.items() if gate.get("passed") is not True
            ]
            if failed_gates:
                self.evidence["handoff"] = handoff
                raise RuntimeError(
                    "deferred Guest handoff verification failed gates: "
                    + ",".join(failed_gates)
                )

            handoff["status"] = "sealed"
            handoff["sealed"] = True
            handoff["sealed_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
            handoff["seal_algorithm"] = (
                "sha256(canonical-json(handoff excluding seal_sha256))"
            )
            handoff["seal_sha256"] = self._projection_sha256(handoff)
            self.evidence["handoff"] = handoff
            self.evidence["restore"] = {
                "mode": NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                "status": "awaiting-host-revert",
                "live_restore_attempted": False,
                "host_revert_required": True,
                "units_unmasked": [],
                "units_restarted": [],
                "errors": [],
            }
            self.evidence["status"] = "handoff-ready"
            self.restore_errors = []
            self._write()
            self.handoff_sealed = True
            return []
        except BaseException as exc:
            error = (
                "deferred Guest noise-control handoff failed: "
                f"{type(exc).__name__}: {exc}"
            )
            self.restore_errors = [error]
            current_handoff = self.evidence.get("handoff", handoff)
            if not isinstance(current_handoff, dict):
                current_handoff = {}
            current_handoff.update(
                {"status": "failed", "sealed": False, "error": error}
            )
            self.evidence["handoff"] = current_handoff
            self.evidence["restore"] = {
                "mode": NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                "status": "failed-handoff",
                "live_restore_attempted": False,
                "host_revert_required": True,
                "units_unmasked": [],
                "units_restarted": [],
                "errors": list(self.restore_errors),
            }
            self.evidence["status"] = "failed-handoff"
            try:
                self._write()
            except BaseException as write_exc:
                self.restore_errors.append(
                    "cannot persist deferred Guest handoff failure: "
                    f"{type(write_exc).__name__}: {write_exc}"
                )
            return list(self.restore_errors)

    def restore(self) -> List[str]:
        if self.handoff_sealed or self.evidence.get("status") == "handoff-ready":
            return list(self.restore_errors)
        if self.restore_attempted:
            return list(self.restore_errors)
        self.restore_attempted = True
        if not self.required:
            return []
        if not self.activation_started:
            self.evidence["restore"] = {
                "mode": NOISE_RESTORE_MODE_LIVE,
                "status": "not-activated",
                "live_restore_attempted": False,
                "host_revert_required": False,
                "created_masks_removed": [],
                "units_unmasked": [],
                "units_restarted": [],
                "normalized_before_sha256": "",
                "normalized_after_sha256": "",
                "exact_match": True,
                "errors": [],
            }
            self._write()
            return []
        errors: List[str] = []
        removed: List[str] = []
        restarted: List[str] = []
        for unit in reversed(self.created_runtime_masks):
            try:
                proc = self._systemctl("unmask", "--runtime", "--", unit)
                if proc.returncode == 0:
                    removed.append(unit)
                try:
                    self._record_action("restore", "unmask-runtime", unit, proc)
                except Exception as exc:
                    errors.append(f"cannot record unmask action for {unit}: {exc}")
                if proc.returncode != 0:
                    errors.append(
                        f"cannot remove runtime mask for {unit}: "
                        f"{(proc.stderr or proc.stdout).strip()}"
                    )
            except BaseException as exc:
                errors.append(f"cannot remove runtime mask for {unit}: {exc}")
        for unit in (
            self.timer_units
            + self.scheduler_units
            + self.quiesce_service_units
        ):
            before = self.before.get(unit, {})
            if before.get("active_state") != "active":
                continue
            try:
                proc = self._systemctl("start", "--", unit)
                if proc.returncode == 0:
                    restarted.append(unit)
                try:
                    self._record_action("restore", "start", unit, proc)
                except Exception as exc:
                    errors.append(f"cannot record start action for {unit}: {exc}")
                if proc.returncode != 0:
                    errors.append(
                        f"cannot restore active Guest unit {unit}: "
                        f"{(proc.stderr or proc.stdout).strip()}"
                    )
            except BaseException as exc:
                errors.append(f"cannot restore active Guest unit {unit}: {exc}")
        activity_units = (
            self.timer_units
            + self.scheduler_units
            + self.quiesce_service_units
        )
        raw_takeover_projection = self._restore_projection(
            self.before, activity_units=activity_units
        )
        expected_projection, target_normalizations = (
            self._restore_target_projection(
                self.before, activity_units=activity_units
            )
        )
        raw_takeover_sha = self._projection_sha256(raw_takeover_projection)
        expected_sha = self._projection_sha256(expected_projection)
        self.evidence["restore_target"] = {
            "raw_takeover_projection_sha256": raw_takeover_sha,
            "expected_projection_sha256": expected_sha,
            "normalizations": target_normalizations,
        }
        self._write()
        after, after_projection, settle_error = self._wait_for_restore_settle(
            expected_projection
        )
        if settle_error:
            errors.append(settle_error)
        before_sha = expected_sha
        after_sha = self._projection_sha256(after_projection)
        if expected_projection != after_projection and not settle_error:
            errors.append(
                "restored Guest timer/service state differs from takeover state"
            )
        self.restore_errors = errors
        self.evidence["after"] = {
            "units": [after[unit] for unit in sorted(after)] if after else []
        }
        self.evidence["restore"] = {
            "mode": NOISE_RESTORE_MODE_LIVE,
            "status": "failed" if errors else "restored",
            "live_restore_attempted": True,
            "host_revert_required": False,
            "created_masks_removed": removed,
            "units_unmasked": removed,
            "units_restarted": restarted,
            "raw_takeover_projection_sha256": raw_takeover_sha,
            "normalized_before_sha256": before_sha,
            "normalized_after_sha256": after_sha,
            "target_normalizations": target_normalizations,
            "exact_match": (
                not errors
                and expected_projection == after_projection
                and self.evidence.get("restore_settle", {}).get("status")
                == "settled"
            ),
            "settle": self.evidence.get("restore_settle", {}),
            "errors": errors,
        }
        self.evidence["status"] = "failed-restore" if errors else "restored"
        self._write()
        return list(errors)

    def manifest_summary(self) -> Dict[str, object]:
        digest = sha256_file(self.evidence_path) if self.evidence_path.is_file() else ""
        restore = self.evidence.get("restore", {})
        handoff = self.evidence.get("handoff", {})
        if not isinstance(handoff, dict):
            handoff = {}
        gates = handoff.get("gates", {})
        if not isinstance(gates, dict):
            gates = {}
        seal_payload = {
            key: value for key, value in handoff.items() if key != "seal_sha256"
        }
        seal_valid = bool(handoff.get("seal_sha256")) and (
            self._projection_sha256(seal_payload) == handoff.get("seal_sha256")
        )
        restore_mode = (
            restore.get("mode")
            if isinstance(restore, dict) and restore.get("mode")
            else (
                NOISE_RESTORE_EVIDENCE_MODE_DEFERRED
                if self.restore_mode == NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                else NOISE_RESTORE_MODE_LIVE
            )
        )
        required_gate_names = {
            "selected_units",
            "inactive",
            "masked",
            "jobs",
            "reload",
            "package_triggers",
            "package_locks",
            "package_processes",
        }
        gate_summary = {
            name: value.get("passed") is True
            for name, value in gates.items()
            if isinstance(value, dict)
        }
        gates_valid = (
            set(gates) == required_gate_names
            and set(gate_summary) == required_gate_names
            and all(gate_summary.values())
            and gates["selected_units"].get("missing") == []
            and gates["selected_units"].get("extra") == []
            and gates["inactive"].get("failures") == []
            and gates["masked"].get("failures") == []
            and gates["jobs"].get("pending") == []
            and gates["reload"].get("required") == []
            and gates["package_triggers"].get("active") == []
            and gates["package_locks"].get("holders") == []
            and gates["package_processes"].get("processes") == []
        )
        selected = handoff.get("selected_units", {})
        selected_valid = False
        selected_all: List[str] = []
        if isinstance(selected, dict):
            base_selected_keys = {
                "timers",
                "trigger_services",
                "schedulers",
                "all",
            }
            selected_keys = set(selected)
            selected_shape_valid = selected_keys in (
                base_selected_keys,
                base_selected_keys | {"quiesce_services"},
            )
            selected_lists = [
                selected.get("timers"),
                selected.get("trigger_services"),
                selected.get("schedulers"),
            ]
            if "quiesce_services" in selected:
                selected_lists.append(selected.get("quiesce_services"))
            if selected_shape_valid and all(
                isinstance(value, list)
                and all(isinstance(unit, str) and unit for unit in value)
                and value == sorted(set(value))
                for value in selected_lists
            ):
                selected_all = sorted(
                    set().union(*[set(value) for value in selected_lists])
                )
                selected_valid = (
                    bool(selected_all) and selected.get("all") == selected_all
                )
        created_masks = handoff.get("created_runtime_masks", [])
        created_masks_valid = (
            isinstance(created_masks, list)
            and all(isinstance(unit, str) and unit for unit in created_masks)
            and created_masks == sorted(set(created_masks))
            and set(created_masks).issubset(set(selected_all))
        )
        full_projection = handoff.get("quiesced_full_projection", {})
        projection_valid = (
            selected_valid
            and isinstance(full_projection, dict)
            and set(full_projection) == set(selected_all)
            and all(isinstance(value, dict) for value in full_projection.values())
            and handoff.get("quiesced_full_projection_sha256")
            == self._projection_sha256(full_projection)
        )
        projection_gates_valid = projection_valid and all(
            state.get("active_state") == "inactive"
            and self._mask_is_effective(state)
            and not str(state.get("job", "")).strip()
            and state.get("need_daemon_reload") in ("", "no")
            for state in full_projection.values()
        )
        package_activity = handoff.get("package_activity", {})
        package_activity_valid = (
            isinstance(package_activity, dict)
            and package_activity.get("active_trigger_services") == []
            and package_activity.get("lock_holders") == []
            and package_activity.get("matching_processes") == []
        )
        run_id = handoff.get("run_id", "")
        run_id_timestamp_valid = False
        if isinstance(run_id, str) and FORMAL_RUN_ID_RE.fullmatch(run_id):
            try:
                dt.datetime.strptime(run_id[:16], "%Y%m%dT%H%M%SZ")
                run_id_timestamp_valid = True
            except ValueError:
                pass
        identity_valid = (
            isinstance(run_id, str)
            and run_id_timestamp_valid
            and handoff.get("owner") == run_id
            and handoff.get("vm") == self.deferred_vm_name
            and handoff.get("snapshot") == self.deferred_snapshot_name
            and isinstance(handoff.get("guest_marker"), str)
            and bool(handoff.get("guest_marker"))
        )
        sealed_at_valid = False
        try:
            sealed_at = dt.datetime.fromisoformat(str(handoff.get("sealed_at", "")))
            sealed_at_valid = sealed_at.tzinfo is not None
        except ValueError:
            pass
        handoff_ready = (
            self.evidence.get("status") == "handoff-ready"
            and restore_mode == NOISE_RESTORE_EVIDENCE_MODE_DEFERRED
            and isinstance(restore, dict)
            and restore.get("status") == "awaiting-host-revert"
            and restore.get("live_restore_attempted") is False
            and restore.get("host_revert_required") is True
            and restore.get("units_unmasked") == []
            and restore.get("units_restarted") == []
            and restore.get("errors") == []
            and handoff.get("status") == "sealed"
            and handoff.get("sealed") is True
            and seal_valid
            and gates_valid
            and selected_valid
            and created_masks_valid
            and projection_valid
            and projection_gates_valid
            and package_activity_valid
            and identity_valid
            and sealed_at_valid
        )
        return {
            "evidence": self.evidence_path.name,
            "sha256": digest,
            "status": self.evidence.get("status", "pending"),
            "mode": restore_mode,
            "timer_template_units": list(self.timer_template_units),
            "restore_exact": (
                restore.get("exact_match", False)
                if isinstance(restore, dict)
                else False
            ),
            "handoff_ready": handoff_ready,
            "handoff": {
                "status": handoff.get("status", "pending"),
                "sealed": handoff.get("sealed") is True,
                "seal_valid": seal_valid,
                "identity_valid": identity_valid,
                "selected_units_valid": selected_valid,
                "created_runtime_masks_valid": created_masks_valid,
                "projection_valid": projection_valid,
                "projection_gates_valid": projection_gates_valid,
                "package_activity_valid": package_activity_valid,
                "gates_valid": gates_valid,
                "sealed_at_valid": sealed_at_valid,
                "seal_sha256": handoff.get("seal_sha256", ""),
                "run_id": handoff.get("run_id", ""),
                "owner": handoff.get("owner", ""),
                "vm": handoff.get("vm", ""),
                "snapshot": handoff.get("snapshot", ""),
                "guest_marker": handoff.get("guest_marker", ""),
                "sealed_at": handoff.get("sealed_at", ""),
                "selected_units": handoff.get("selected_units", {}),
                "created_runtime_masks": handoff.get(
                    "created_runtime_masks", []
                ),
                "quiesced_full_projection_sha256": handoff.get(
                    "quiesced_full_projection_sha256", ""
                ),
                "gates": gate_summary,
            },
        }


class LuaOverheadSuite:
    def __init__(self, args):
        self.args = args
        self.noise_restore_mode = getattr(
            args, "noise_restore_mode", NOISE_RESTORE_MODE_LIVE
        )
        self.repo = Path(args.repo_root).resolve()
        self.out_dir = Path(args.out_dir).resolve()
        self.build_dir = Path(args.build_dir).resolve()
        self.nodrop_bin = Path(args.nodrop_ebpf_bin).resolve()
        self.nodrop_bpf_ctl = Path(args.nodrop_bpf_ctl).resolve()
        self.nodrop_bpf_ko = Path(args.nodrop_bpf_ko).resolve()
        self.io_producer = Path(args.io_producer).resolve()
        self.latency_source = Path(args.latency_isolation_source).resolve()
        self.latency_bin = Path(args.latency_isolation_bin).resolve()
        self.lua_count_script = Path(args.lua_count_script).resolve()
        self.lua_selective_script = Path(args.lua_selective_script).resolve()
        self.monitor_dir = Path(args.nodrop_monitor_dir).resolve()
        host_environment = getattr(args, "host_environment", "")
        self.host_environment_path = (
            Path(host_environment).resolve() if host_environment else None
        )
        self.host_environment: Dict[str, object] = {}
        self.rows: List[Dict[str, object]] = []
        self.manifest: Dict[str, object] = {}
        self.initial_artifacts: set[Path] = set()
        self.warmups: List[Dict[str, object]] = []
        self.cgroup_v2: Dict[str, object] = {
            "available": False,
            "reason": "not probed",
            "required_controllers": list(CGROUP_CONTROLLERS),
            "controller_chain": [],
        }
        self.guest_noise_control = GuestNoiseControl(
            self.out_dir / "guest-noise-control.json",
            required=not args.smoke,
            restore_mode=self.noise_restore_mode,
        )
        self.suite_filesystem_settle: Dict[str, object] = {}
        self._previous_signal_handlers: Dict[int, object] = {}

        selected_modes = self._comma_values(args.modes)
        if selected_modes:
            normalized = []
            for item in selected_modes:
                value = item.split(":", 1)[-1]
                if value not in LUA_MODES:
                    raise RuntimeError(
                        f"invalid lua-overhead mode {item!r}; expected one of "
                        + ",".join(LUA_MODES)
                    )
                if value not in normalized:
                    normalized.append(value)
            self.modes = normalized
        else:
            self.modes = list(LUA_MODES)

        selected_workloads = self._comma_values(args.workloads)
        if selected_workloads:
            unknown = [item for item in selected_workloads if item not in LUA_WORKLOADS]
            if unknown:
                raise RuntimeError(
                    "invalid lua-overhead workloads: " + ",".join(unknown)
                )
            self.workloads = selected_workloads
        else:
            self.workloads = list(LUA_WORKLOADS)

        self.effective_latency_samples = (
            min(args.latency_samples, args.smoke_latency_samples)
            if args.smoke
            else args.latency_samples
        )
        self.effective_io_operations_per_worker = (
            SMOKE_IO_OPERATIONS_PER_WORKER
            if args.smoke
            else FORMAL_IO_OPERATIONS_PER_WORKER
        )
        self.require_cgroup = not args.smoke
        order_repeats = max(1, args.repeats)
        self.orders = {
            workload: balanced_mode_orders(
                self.modes, order_repeats, args.seed, salt=workload
            )
            for workload in self.workloads
        }
        latency_workloads = [
            workload
            for workload in ("latency_isolation_off", "latency_isolation_on")
            if workload in self.workloads
        ]
        self.latency_workload_orders = (
            balanced_mode_orders(
                latency_workloads,
                order_repeats,
                args.seed,
                salt="latency-producer-state",
            )
            if latency_workloads
            else []
        )
        self.user_minimum_free_bytes = max(
            0, int(float(args.min_free_gb) * GIB_BYTES)
        )
        planned_attempts_per_pair = 1 + max(0, args.repeats) * (
            max(0, args.case_retries) + 1
        )
        self._planned_disk_case_counts: Dict[Tuple[str, str], int] = {
            (workload, mode): planned_attempts_per_pair
            for workload in self.workloads
            for mode in self.modes
        }
        self._remaining_disk_case_counts = dict(self._planned_disk_case_counts)
        self.disk_budget_checks: List[Dict[str, object]] = []
        self._initial_disk_budget = self._disk_budget_components()
        self.required_free_gb = (
            int(self._initial_disk_budget["required_bytes"]) / GIB_BYTES
        )

    @staticmethod
    def _comma_values(value: str) -> List[str]:
        return [item.strip() for item in (value or "").split(",") if item.strip()]

    def _module_loaded(self) -> bool:
        return Path("/sys/module/nodrop_bpf").exists()

    def _formal_contract_complete(self) -> bool:
        return (
            not self.args.smoke
            and self.args.repeats >= 10
            and len(self.modes) == len(LUA_MODES)
            and set(self.modes) == set(LUA_MODES)
            and len(self.workloads) == len(LUA_WORKLOADS)
            and set(self.workloads) == set(LUA_WORKLOADS)
            and self.require_cgroup
            and not self.args.allow_missing_cgroup_v2
        )

    def _validate_run_contract(self) -> None:
        if self.args.repeats < 1:
            raise RuntimeError("--repeats must be positive")
        if self.args.case_retries < 0:
            raise RuntimeError("--case-retries cannot be negative")
        if self.args.smoke:
            if self.noise_restore_mode != NOISE_RESTORE_MODE_LIVE:
                raise RuntimeError(
                    "smoke/debug lua-overhead runs require live Guest noise restoration"
                )
            if self.args.accepted_baseline or self.args.write_accepted_baseline:
                raise RuntimeError(
                    "smoke/debug lua-overhead runs cannot read or write an accepted baseline"
                )
            return
        if self.args.allow_missing_cgroup_v2:
            raise RuntimeError(
                "formal lua-overhead runs cannot use --allow-missing-cgroup-v2"
            )
        if self.args.repeats < 10:
            raise RuntimeError(
                "formal lua-overhead runs require --repeats >= 10; "
                "use --smoke for smaller debug runs"
            )
        if len(self.modes) != len(LUA_MODES) or set(self.modes) != set(LUA_MODES):
            raise RuntimeError(
                "formal lua-overhead runs require all four modes; "
                "use --smoke for a mode subset"
            )
        if len(self.workloads) != len(LUA_WORKLOADS) or set(self.workloads) != set(
            LUA_WORKLOADS
        ):
            raise RuntimeError(
                "formal lua-overhead runs require all three workloads; "
                "use --smoke for a workload subset"
            )

    def _target_comm_for_workload(self, workload: str) -> str:
        if workload == "io_super_producer_6s":
            executable = self.io_producer
        elif workload in ("latency_isolation_off", "latency_isolation_on"):
            executable = self.latency_bin
        else:
            raise RuntimeError(f"unsupported lua-overhead workload: {workload}")
        target_comm = executable.name[:15]
        if not target_comm:
            raise RuntimeError(f"workload executable has no basename: {executable}")
        return target_comm

    def _measured_schedule(self) -> List[Tuple[int, str, List[str]]]:
        schedule: List[Tuple[int, str, List[str]]] = []
        non_latency = [
            workload
            for workload in self.workloads
            if workload not in ("latency_isolation_off", "latency_isolation_on")
        ]
        for workload in non_latency:
            for run_idx, order in enumerate(self.orders[workload], start=1):
                schedule.append((run_idx, workload, order))
        for run_idx, workload_order in enumerate(
            self.latency_workload_orders, start=1
        ):
            for workload in workload_order:
                schedule.append((run_idx, workload, self.orders[workload][run_idx - 1]))
        return schedule

    def _execution_workload_groups(self) -> List[List[str]]:
        """Keep formal latency evidence ahead of high-volume disk traffic."""
        if self.args.smoke:
            return [list(self.workloads)]

        latency = [
            workload
            for workload in ("latency_isolation_off", "latency_isolation_on")
            if workload in self.workloads
        ]
        high_volume = [
            workload
            for workload in self.workloads
            if workload not in ("latency_isolation_off", "latency_isolation_on")
        ]
        return [group for group in (latency, high_volume) if group]

    def _execution_schedule(
        self,
    ) -> List[Tuple[str, int, str, List[str]]]:
        schedule: List[Tuple[str, int, str, List[str]]] = []
        measured = self._measured_schedule()
        for workload_group in self._execution_workload_groups():
            for workload in workload_group:
                schedule.append(("warmup", 0, workload, self.orders[workload][0]))
            selected = set(workload_group)
            schedule.extend(
                ("measured", run_idx, workload, order)
                for run_idx, workload, order in measured
                if workload in selected
            )
        return schedule

    def _monitor_artifacts(self) -> set[Path]:
        if not self.monitor_dir.exists():
            return set()
        files: set[Path] = set()
        for pattern in ("*.buf", "*.analysis.jsonl"):
            files.update(path for path in self.monitor_dir.glob(pattern) if path.is_file())
        return files

    def _compile_latency_harness(self) -> None:
        if (
            self.latency_bin.exists()
            and self.latency_bin.stat().st_mtime_ns
            >= self.latency_source.stat().st_mtime_ns
        ):
            return
        self.latency_bin.parent.mkdir(parents=True, exist_ok=True)
        proc = run_command(
            [
                self.args.cc,
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-std=c11",
                "-pthread",
                self.latency_source,
                "-o",
                self.latency_bin,
            ],
            timeout=60,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"failed to build latency isolation harness:\n"
                f"{proc.stdout}\n{proc.stderr}"
            )

    def preflight(self) -> None:
        self._validate_run_contract()
        if os.geteuid() != 0:
            raise RuntimeError("lua-overhead benchmark requires root inside the Guest")
        if not os.environ.get("NODROP_BPF_GUEST_MARKER"):
            raise RuntimeError(
                "lua-overhead benchmark requires NODROP_BPF_GUEST_MARKER and must run in a disposable Guest"
            )
        self.guest_noise_control.validate_deferred_contract()
        if not self.args.smoke and self.args.latency_samples < 20000:
            raise RuntimeError("formal latency isolation runs require at least 20000 samples")
        if self.args.latency_cpu == self.args.producer_cpu:
            raise RuntimeError("latency and producer CPUs must differ")
        if self.args.producer_error_every < 0:
            raise RuntimeError("--producer-error-every cannot be negative")
        allowed_cpus = os.sched_getaffinity(0)
        for label, cpu in (
            ("latency", self.args.latency_cpu),
            ("producer", self.args.producer_cpu),
        ):
            if cpu not in allowed_cpus:
                raise RuntimeError(
                    f"{label} CPU {cpu} is outside the Guest affinity set "
                    f"{sorted(allowed_cpus)}"
                )
        if not self.args.smoke:
            vm_name = (
                self.args.vm_name
                or os.environ.get("NODROP_BPF_VM_NAME")
                or os.environ.get("VM")
                or ""
            )
            if vm_name != self.args.performance_vm_name:
                raise RuntimeError(
                    "formal lua-overhead evidence requires performance VM "
                    f"{self.args.performance_vm_name}, saw {vm_name or 'unknown'}"
                )
            if len(allowed_cpus) < self.args.min_performance_cpus:
                raise RuntimeError(
                    "formal lua-overhead evidence requires at least "
                    f"{self.args.min_performance_cpus} allowed vCPUs"
                )
            meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
            match = re.search(r"^MemTotal:\s*(\d+)\s+kB", meminfo, re.MULTILINE)
            mem_total_kib = int(match.group(1)) if match else 0
            min_kib = int(
                self.args.min_performance_memory_gib * 1024 * 1024
            )
            if mem_total_kib < min_kib:
                raise RuntimeError(
                    "formal lua-overhead evidence requires at least "
                    f"{self.args.min_performance_memory_gib:g} GiB visible memory"
                )
            if self.host_environment_path is None:
                raise RuntimeError(
                    "formal lua-overhead evidence requires --host-environment"
                )
        if self.host_environment_path is not None:
            if not self.host_environment_path.is_file():
                raise RuntimeError(
                    f"host environment evidence is missing: {self.host_environment_path}"
                )
            value = json.loads(
                self.host_environment_path.read_text(encoding="utf-8")
            )
            if not isinstance(value, dict):
                raise RuntimeError("host environment evidence must be a JSON object")
            self.host_environment = value
        required = [
            self.nodrop_bin,
            self.nodrop_bpf_ctl,
            self.nodrop_bpf_ko,
            self.io_producer,
            self.latency_source,
            self.lua_count_script,
            self.lua_selective_script,
        ]
        missing = [str(path) for path in required if not path.exists()]
        if missing:
            raise RuntimeError("missing lua-overhead inputs:\n" + "\n".join(missing))
        for executable in (self.nodrop_bin, self.nodrop_bpf_ctl, self.io_producer):
            if not os.access(executable, os.X_OK):
                raise RuntimeError(f"benchmark input is not executable: {executable}")
        if self._module_loaded():
            raise RuntimeError(
                "nodrop_bpf is already loaded; restore the clean performance snapshot"
            )

        self.out_dir.mkdir(parents=True, exist_ok=True)
        existing_outputs = [
            self.out_dir / name
            for name in (
                "manifest.json",
                "raw_runs.tsv",
                "summary.tsv",
                "comparisons.tsv",
                "invariant_violations.tsv",
                "guest-noise-control.json",
                "suite-filesystem-settle.json",
            )
            if (self.out_dir / name).exists()
        ]
        if existing_outputs:
            raise RuntimeError(
                "output directory already contains benchmark evidence: "
                + ", ".join(str(path) for path in existing_outputs)
            )
        self.monitor_dir.mkdir(parents=True, exist_ok=True)
        self._require_free_disk()
        self.initial_artifacts = self._monitor_artifacts()
        if self.initial_artifacts and not self.args.allow_existing_artifacts:
            raise RuntimeError(
                "monitor output directory is not clean: "
                + ", ".join(str(path) for path in sorted(self.initial_artifacts))
            )
        self._compile_latency_harness()
        self.cgroup_v2 = cgroup_v2_probe()
        self.cgroup_v2["required"] = self.require_cgroup
        if self.require_cgroup and not self.cgroup_v2.get("available"):
            raise RuntimeError(str(self.cgroup_v2.get("reason", "unavailable")))
        if self.args.write_accepted_baseline:
            baseline_dir = Path(self.args.write_accepted_baseline).resolve()
            if baseline_dir.exists():
                raise RuntimeError(
                    f"accepted baseline path already exists and will not be overwritten: {baseline_dir}"
                )
        if not self.args.smoke:
            missing_noise_tools = [
                name for name in ("systemctl", "fuser") if shutil.which(name) is None
            ]
            if missing_noise_tools:
                raise RuntimeError(
                    "formal Guest noise control is missing tools: "
                    + ",".join(missing_noise_tools)
                )
        self.guest_noise_control.discover()

    def _first_line(self, cmd: Sequence[object]) -> str:
        try:
            proc = run_command(cmd, timeout=10)
        except Exception as exc:
            return f"unavailable: {exc}"
        text = (proc.stdout or proc.stderr or "").strip()
        return text.splitlines()[0] if text else f"rc={proc.returncode}"

    def _storage_facts(self, path: Path) -> Dict[str, object]:
        usage = shutil.disk_usage(path)
        facts: Dict[str, object] = {
            "path": str(path),
            "total_bytes": usage.total,
            "free_bytes": usage.free,
        }
        proc = run_command(
            ["findmnt", "-J", "-T", path, "-o", "SOURCE,FSTYPE,OPTIONS"],
            timeout=10,
        )
        if proc.returncode == 0:
            try:
                filesystems = json.loads(proc.stdout).get("filesystems", [])
                if filesystems:
                    facts.update(filesystems[0])
            except json.JSONDecodeError:
                facts["findmnt_error"] = "invalid JSON"
        else:
            facts["findmnt_error"] = (proc.stderr or "").strip()
        return facts

    def _raw_case_estimate_bytes(self, workload: str, mode: str) -> int:
        return raw_case_estimate_bytes(
            workload,
            mode,
            producer_workers=self.args.producer_workers,
            io_operations_per_worker=self.effective_io_operations_per_worker,
            latency_samples=self.effective_latency_samples,
            latency_interval_us=self.args.latency_interval_us,
        )

    def _disk_budget_components(self) -> Dict[str, object]:
        if self.args.smoke:
            required = max(self.user_minimum_free_bytes, SMOKE_MIN_FREE_BYTES)
            return {
                "policy": "fixed-smoke-minimum",
                "dynamic_estimate_applied": False,
                "remaining_raw_estimate_bytes": 0,
                "margin_bytes": 0,
                "largest_remaining_case_bytes": 0,
                "auxiliary_bytes": 0,
                "reserve_bytes": 0,
                "calculated_required_bytes": SMOKE_MIN_FREE_BYTES,
                "user_minimum_bytes": self.user_minimum_free_bytes,
                "required_bytes": required,
            }

        remaining = 0
        largest = 0
        for (workload, mode), count in self._remaining_disk_case_counts.items():
            if count <= 0:
                continue
            estimate = self._raw_case_estimate_bytes(workload, mode)
            remaining += count * estimate
            largest = max(largest, estimate)
        margin = (
            remaining * FORMAL_DISK_MARGIN_PERCENT + 99
        ) // 100
        calculated = (
            remaining
            + margin
            + largest
            + FORMAL_DISK_AUXILIARY_BYTES
            + FORMAL_DISK_RESERVE_BYTES
        )
        return {
            "policy": "formal-dynamic-remaining-plan",
            "dynamic_estimate_applied": True,
            "remaining_raw_estimate_bytes": remaining,
            "margin_bytes": margin,
            "largest_remaining_case_bytes": largest,
            "auxiliary_bytes": FORMAL_DISK_AUXILIARY_BYTES,
            "reserve_bytes": FORMAL_DISK_RESERVE_BYTES,
            "calculated_required_bytes": calculated,
            "user_minimum_bytes": self.user_minimum_free_bytes,
            "required_bytes": max(calculated, self.user_minimum_free_bytes),
        }

    def _disk_budget_inputs(self) -> Dict[str, object]:
        attempts_per_pair = 1 + max(0, self.args.repeats) * (
            max(0, self.args.case_retries) + 1
        )
        return {
            "modes": list(self.modes),
            "workloads": list(self.workloads),
            "repeats": self.args.repeats,
            "case_retries": self.args.case_retries,
            "warmup_attempts_per_workload_mode": 1,
            "maximum_measured_attempts_per_workload_mode": (
                max(0, self.args.repeats)
                * (max(0, self.args.case_retries) + 1)
            ),
            "maximum_attempts_per_workload_mode": attempts_per_pair,
            "planned_raw_case_attempts": sum(
                count
                for (workload, mode), count in self._planned_disk_case_counts.items()
                if mode != "baseline"
            ),
            "producer_workers": self.args.producer_workers,
            "io_operations_per_worker": self.effective_io_operations_per_worker,
            "io_events_per_operation": FORMAL_IO_EVENTS_PER_OPERATION,
            "latency_samples": self.effective_latency_samples,
            "latency_interval_us": self.args.latency_interval_us,
            "latency_producer_interval_us": LATENCY_PRODUCER_INTERVAL_US,
            "raw_bytes_per_event": FORMAL_RAW_BYTES_PER_EVENT,
            "fixed_events_per_case": FORMAL_RAW_FIXED_EVENTS_PER_CASE,
            "margin_percent": FORMAL_DISK_MARGIN_PERCENT,
            "auxiliary_bytes": FORMAL_DISK_AUXILIARY_BYTES,
            "reserve_bytes": FORMAL_DISK_RESERVE_BYTES,
        }

    def _disk_budget_manifest(self) -> Dict[str, object]:
        return {
            "schema": "nodrop.benchmark.guest-disk-budget/v1",
            "formula": (
                "max(user_minimum_bytes, remaining_raw_estimate_bytes + "
                f"ceil(remaining_raw_estimate_bytes * "
                f"{FORMAL_DISK_MARGIN_PERCENT} / 100) + "
                "largest_remaining_case_bytes + auxiliary_bytes + reserve_bytes)"
                if not self.args.smoke
                else "max(user_minimum_bytes, smoke_minimum_bytes)"
            ),
            "inputs": self._disk_budget_inputs(),
            "initial": dict(self._initial_disk_budget),
            "current": self._disk_budget_components(),
            "checks": list(self.disk_budget_checks),
        }

    def _refresh_manifest_disk_budget(self) -> None:
        if self.manifest:
            self.manifest["guest_disk_budget"] = self._disk_budget_manifest()

    def _release_case_disk_budget(
        self, workload: str, mode: str, count: int = 1
    ) -> None:
        if count < 0:
            raise RuntimeError("disk budget release count cannot be negative")
        key = (workload, mode)
        available = self._remaining_disk_case_counts.get(key, 0)
        if count > available:
            raise RuntimeError(
                "disk budget accounting underflow for "
                f"workload={workload} mode={mode}: release={count} "
                f"remaining={available}"
            )
        self._remaining_disk_case_counts[key] = available - count
        self._refresh_manifest_disk_budget()

    def _require_free_disk(
        self,
        *,
        phase: str = "preflight",
        workload: str = "",
        mode: str = "",
        run_idx: Optional[int] = None,
        attempt: Optional[int] = None,
    ) -> None:
        components = self._disk_budget_components()
        required = int(components["required_bytes"])
        check: Dict[str, object] = {
            "phase": phase,
            "workload": workload,
            "mode": mode,
            "run_idx": "" if run_idx is None else run_idx,
            "attempt": "" if attempt is None else attempt,
            **components,
            "filesystems": [],
        }
        failures: List[Dict[str, object]] = []
        filesystems = check["filesystems"]
        assert isinstance(filesystems, list)
        for label, path in (("evidence", self.out_dir), ("monitor", self.monitor_dir)):
            path.mkdir(parents=True, exist_ok=True)
            free = shutil.disk_usage(path).free
            item = {
                "label": label,
                "path": str(path),
                "free_bytes": free,
                "required_bytes": required,
                "status": "pass" if free >= required else "failed",
            }
            filesystems.append(item)
            if free < required:
                failures.append(item)
        check["status"] = "failed" if failures else "pass"
        self.disk_budget_checks.append(check)
        self._refresh_manifest_disk_budget()
        if not failures:
            return

        failed_text = "; ".join(
            f"{item['label']} path={item['path']} free_bytes={item['free_bytes']}"
            for item in failures
        )
        if self.args.smoke:
            raise RuntimeError(
                f"{failed_text}; lua-overhead requires at least "
                f"required_bytes={required}"
            )
        raise RuntimeError(
            "formal lua-overhead Guest disk budget failed: "
            f"{failed_text}; required_bytes={required} "
            f"remaining_raw_estimate_bytes="
            f"{components['remaining_raw_estimate_bytes']} "
            f"margin_bytes={components['margin_bytes']} "
            f"largest_remaining_case_bytes="
            f"{components['largest_remaining_case_bytes']} "
            f"auxiliary_bytes={components['auxiliary_bytes']} "
            f"reserve_bytes={components['reserve_bytes']} "
            f"user_minimum_bytes={components['user_minimum_bytes']}"
        )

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
        required: bool,
        required_samples: int,
        timeout_sec: float,
        scope: str,
    ) -> Dict[str, object]:
        evidence: Dict[str, object] = {
            "schema": schema,
            "scope": scope,
            "required": required,
            "status": "skipped-smoke" if not required else "pending",
            "sync_called": False,
            "dirty_writeback_max_kib": FILESYSTEM_QUIET_MAX_KIB,
            "required_consecutive_samples": required_samples,
            "poll_interval_sec": FILESYSTEM_QUIET_POLL_INTERVAL_SEC,
            "timeout_sec": timeout_sec,
            "samples": [],
        }
        if not required:
            write_json_atomic(evidence_path, evidence)
            return evidence

        started = time.monotonic()
        consecutive = 0
        write_json_atomic(evidence_path, evidence)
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
                    evidence["diagnostics"] = {
                        "units": self.guest_noise_control.unit_diagnostics(),
                        "lock_holders": self.guest_noise_control._lock_holders(),
                        "writers": GuestNoiseControl.process_writer_inventory(
                            limit=FILESYSTEM_WRITER_DIAGNOSTIC_LIMIT
                        ),
                        "writer_limit": FILESYSTEM_WRITER_DIAGNOSTIC_LIMIT,
                    }
                    break
                time.sleep(FILESYSTEM_QUIET_POLL_INTERVAL_SEC)
        except BaseException as exc:
            evidence["status"] = "failed"
            evidence["error"] = str(exc)
            evidence["interrupted"] = isinstance(
                exc, (BenchmarkInterrupted, KeyboardInterrupt, SystemExit)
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

    def _prepare_case_filesystem(self, case_dir: Path) -> Dict[str, object]:
        return self._prepare_filesystem_settle(
            case_dir / "filesystem-settle.json",
            schema="nodrop.benchmark.filesystem-settle/v1",
            required=not self.args.smoke,
            required_samples=FILESYSTEM_QUIET_REQUIRED_SAMPLES,
            timeout_sec=FILESYSTEM_QUIET_TIMEOUT_SEC,
            scope="case",
        )

    def _prepare_suite_filesystem(self) -> Dict[str, object]:
        self.suite_filesystem_settle = self._prepare_filesystem_settle(
            self.out_dir / "suite-filesystem-settle.json",
            schema="nodrop.benchmark.suite-filesystem-settle/v1",
            required=not self.args.smoke,
            required_samples=SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES,
            timeout_sec=SUITE_FILESYSTEM_QUIET_TIMEOUT_SEC,
            scope="suite",
        )
        return self.suite_filesystem_settle

    def _governors(self) -> Dict[str, str]:
        governors: Dict[str, str] = {}
        for path in sorted(
            Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor")
        ):
            governors[path.parent.parent.name] = path.read_text(encoding="utf-8").strip()
        return governors

    def _environment_manifest(self) -> Dict[str, object]:
        cpu_model = ""
        cpuinfo = Path("/proc/cpuinfo")
        if cpuinfo.exists():
            match = re.search(
                r"^(?:model name|Hardware)\s*:\s*(.+)$",
                cpuinfo.read_text(encoding="utf-8", errors="replace"),
                re.MULTILINE,
            )
            cpu_model = match.group(1).strip() if match else ""
        mem_total_kib = 0
        meminfo = Path("/proc/meminfo")
        if meminfo.exists():
            match = re.search(
                r"^MemTotal:\s*(\d+)\s+kB",
                meminfo.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
            mem_total_kib = int(match.group(1)) if match else 0
        commit, dirty = resolve_source_metadata(
            self.repo,
            source_commit=self.args.source_commit,
            source_dirty=self.args.source_dirty,
        )
        contract_digest = hashlib.sha256()
        for path in (
            Path(__file__).resolve(),
            self.repo / "scripts/tests/unified_capture_bench.py",
            self.io_producer,
            self.latency_source,
        ):
            contract_digest.update(path.name.encode("utf-8"))
            contract_digest.update(path.read_bytes())
        configuration = {
            "modes": self.modes,
            "workloads": self.workloads,
            "repeats": self.args.repeats,
            "seed": self.args.seed,
            "smoke": self.args.smoke,
            "warmups_per_workload_mode": 1,
            "cooldown_sec": self.args.cooldown_sec,
            "case_retries": self.args.case_retries,
            "workload_sec": self.args.workload_sec,
            "smoke_workload_sec": self.args.smoke_workload_sec,
            "producer_workers": self.args.producer_workers,
            "producer_block_size": self.args.producer_block_size,
            "producer_block_count": self.args.producer_block_count,
            "io_operations_per_worker": self.effective_io_operations_per_worker,
            "formal_io_operations_per_worker": (
                FORMAL_IO_OPERATIONS_PER_WORKER
            ),
            "smoke_io_operations_per_worker": SMOKE_IO_OPERATIONS_PER_WORKER,
            "latency_samples": self.effective_latency_samples,
            "latency_interval_us": self.args.latency_interval_us,
            "latency_write_size": LATENCY_WRITE_SIZE,
            "latency_rounds": LATENCY_ROUNDS,
            "latency_producer_interval_us": LATENCY_PRODUCER_INTERVAL_US,
            "latency_cpu": self.args.latency_cpu,
            "producer_cpu": self.args.producer_cpu,
            "producer_error_every": self.args.producer_error_every,
            "thread_ring_size_mb": self.args.thread_ring_size_mb,
            "cgroup_v2_required": self.require_cgroup,
            "filesystem_quiet_state": {
                "required": not self.args.smoke,
                "sync_before_poll": not self.args.smoke,
                "dirty_writeback_max_kib": FILESYSTEM_QUIET_MAX_KIB,
                "required_consecutive_samples": (
                    FILESYSTEM_QUIET_REQUIRED_SAMPLES
                ),
                "poll_interval_sec": FILESYSTEM_QUIET_POLL_INTERVAL_SEC,
                "timeout_sec": FILESYSTEM_QUIET_TIMEOUT_SEC,
            },
            "suite_filesystem_quiet_state": {
                "required": not self.args.smoke,
                "sync_before_poll": not self.args.smoke,
                "dirty_writeback_max_kib": FILESYSTEM_QUIET_MAX_KIB,
                "required_consecutive_samples": (
                    SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES
                ),
                "poll_interval_sec": FILESYSTEM_QUIET_POLL_INTERVAL_SEC,
                "timeout_sec": SUITE_FILESYSTEM_QUIET_TIMEOUT_SEC,
            },
            "guest_noise_control": self.guest_noise_control.fingerprint_contract(),
            "capture_scope": LUA_COMPARABILITY,
            "target_comm_by_workload": {
                workload: self._target_comm_for_workload(workload)
                for workload in self.workloads
            },
            "benchmark_contract_sha256": contract_digest.hexdigest(),
            "performance_vm_name": self.args.performance_vm_name,
            "min_performance_cpus": self.args.min_performance_cpus,
            "min_performance_memory_gib": self.args.min_performance_memory_gib,
            "guest_disk_budget_contract": {
                "raw_bytes_per_event": FORMAL_RAW_BYTES_PER_EVENT,
                "fixed_events_per_case": FORMAL_RAW_FIXED_EVENTS_PER_CASE,
                "io_events_per_operation": FORMAL_IO_EVENTS_PER_OPERATION,
                "margin_percent": FORMAL_DISK_MARGIN_PERCENT,
                "auxiliary_bytes": FORMAL_DISK_AUXILIARY_BYTES,
                "reserve_bytes": FORMAL_DISK_RESERVE_BYTES,
            },
        }
        environment = {
            "kernel": os.uname().release,
            "machine": os.uname().machine,
            "cpu_model": cpu_model,
            "logical_cpus": os.cpu_count(),
            "affinity_cpus": sorted(os.sched_getaffinity(0)),
            "mem_total_kib": mem_total_kib,
            "governors": self._governors(),
            "storage": self._storage_facts(self.out_dir),
            "monitor_storage": self._storage_facts(self.monitor_dir),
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
            or "unknown",
            "host": self.host_environment,
            "cgroup_v2": {
                "available": bool(self.cgroup_v2.get("available")),
                "required_controllers": list(
                    self.cgroup_v2.get("required_controllers", [])
                ),
                "controller_chain": list(
                    self.cgroup_v2.get("controller_chain", [])
                ),
            },
        }
        fingerprint_configuration = {
            **configuration,
            "mode_orders": self.orders,
            "latency_workload_orders": self.latency_workload_orders,
            "execution_workload_groups": self._execution_workload_groups(),
        }
        fingerprint = environment_fingerprint(
            environment, fingerprint_configuration
        )
        return {
            "schema": "nodrop.benchmark.manifest/v1",
            "suite": "lua-overhead",
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "repository": {
                "path": str(self.repo),
                "commit": commit,
                "dirty": dirty,
            },
            "environment": environment,
            "environment_fingerprint": fingerprint,
            "configuration": fingerprint_configuration,
            "cgroup_v2": self.cgroup_v2,
            "status": "preflight",
            "evidence_class": "smoke/debug" if self.args.smoke else "formal",
            "accepted_baseline_eligible": False,
            "initial_module_loaded": self._module_loaded(),
            "required_free_gb": self.required_free_gb,
            "required_free_bytes": int(
                self._initial_disk_budget["required_bytes"]
            ),
            "guest_disk_budget": self._disk_budget_manifest(),
            "guest_noise_control": self.guest_noise_control.manifest_summary(),
            "suite_filesystem_settle": self._suite_filesystem_summary(),
        }

    def _suite_filesystem_summary(self) -> Dict[str, object]:
        path = self.out_dir / "suite-filesystem-settle.json"
        return {
            "evidence": path.name,
            "sha256": sha256_file(path) if path.is_file() else "",
            "status": self.suite_filesystem_settle.get(
                "status", "skipped-smoke" if self.args.smoke else "pending"
            ),
        }

    def _refresh_runtime_evidence_manifest(self) -> None:
        if not self.manifest:
            return
        self.manifest["guest_noise_control"] = (
            self.guest_noise_control.manifest_summary()
        )
        self.manifest["suite_filesystem_settle"] = (
            self._suite_filesystem_summary()
        )

    def _runtime_evidence_accepted(self) -> bool:
        if not self._formal_contract_complete():
            return False
        noise = self.guest_noise_control.manifest_summary()
        settle = self._suite_filesystem_summary()
        live_restored = (
            noise.get("status") == "restored"
            and noise.get("mode") == NOISE_RESTORE_MODE_LIVE
            and noise.get("restore_exact") is True
        )
        deferred_handoff = (
            noise.get("status") == "handoff-ready"
            and noise.get("mode") == NOISE_RESTORE_EVIDENCE_MODE_DEFERRED
            and noise.get("restore_exact") is False
            and noise.get("handoff_ready") is True
        )
        return (
            self.cgroup_v2.get("available") is True
            and (live_restored or deferred_handoff)
            and settle.get("status") == "settled"
        )

    def _runtime_evidence_disposition(self) -> str:
        noise = self.guest_noise_control.manifest_summary()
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

    def _write_manifest(self) -> None:
        write_text(
            self.out_dir / "manifest.json",
            json.dumps(self.manifest, indent=2, sort_keys=True) + "\n",
        )

    @staticmethod
    def _benchmark_signal_handler(signum: int, _frame: object) -> None:
        if signum == signal.SIGINT:
            raise KeyboardInterrupt
        raise BenchmarkInterrupted(f"benchmark interrupted by signal {signum}")

    def _install_signal_handlers(self) -> None:
        if self.args.smoke or self._previous_signal_handlers:
            return
        for signum in (signal.SIGINT, signal.SIGTERM):
            self._previous_signal_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, self._benchmark_signal_handler)

    def _restore_signal_handlers(self) -> None:
        for signum, handler in self._previous_signal_handlers.items():
            signal.signal(signum, handler)
        self._previous_signal_handlers.clear()

    def _dmesg_lines(self) -> List[str]:
        proc = run_command(["dmesg"], timeout=15)
        if proc.returncode != 0:
            raise RuntimeError(f"dmesg failed: {proc.stderr.strip()}")
        return proc.stdout.splitlines()

    def _status_json(self, state_path: Path) -> Tuple[Dict[str, object], str]:
        proc = run_command(
            [
                self.nodrop_bpf_ctl,
                "status",
                "--state-file",
                state_path,
                "--json",
            ],
            timeout=10,
        )
        text = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                return value, text
        return {}, text

    @staticmethod
    def _number(source: Dict[str, object], key: str) -> Optional[float]:
        value = source.get(key)
        if isinstance(value, bool):
            return float(int(value))
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str):
            try:
                return float(value)
            except ValueError:
                pass
        return None

    @staticmethod
    def _stats_snapshot(stats_path: Path) -> Tuple[Dict[str, str], str]:
        try:
            text = stats_path.read_text(encoding="utf-8")
        except OSError as exc:
            return {}, f"ERROR: {exc}\n"
        return parse_key_values(text), text

    def _snapshot_complete(
        self,
        status: Dict[str, object],
        stats: Dict[str, str],
        *,
        expected_tag: str,
    ) -> Tuple[bool, List[str]]:
        reasons: List[str] = []
        missing_status = [key for key in SETTLED_STATUS_KEYS if key not in status]
        missing_stats = [key for key in FINAL_STATS_KEYS if key not in stats]
        if missing_status:
            reasons.append("missing status keys: " + ",".join(missing_status))
        if missing_stats:
            reasons.append("missing stats keys: " + ",".join(missing_stats))
        if stats.get("tag") != expected_tag:
            reasons.append(
                f"stats tag={stats.get('tag', 'missing')} expected={expected_tag}"
            )
        for key in FINAL_STATS_KEYS:
            value = stats.get(key)
            if value is not None and not value.isdigit():
                reasons.append(f"stats {key} is not an unsigned integer: {value}")
        if stats.get("active_threads", "").isdigit() and int(
            stats["active_threads"]
        ) != 0:
            reasons.append(f"stats active_threads={stats['active_threads']} expected=0")
        for key in ("active_threads", "threadlet_active_threads"):
            value = self._number(status, key)
            if value is not None and int(value) != 0:
                reasons.append(f"status {key}={int(value)} expected=0")
        for status_key, stats_key in (
            ("ebpf_seen", "seen"),
            ("ebpf_emitted", "emitted"),
            ("ebpf_dropped", "dropped"),
        ):
            status_value = self._number(status, status_key)
            stats_value = stats.get(stats_key)
            if status_value is None or stats_value is None or not stats_value.isdigit():
                continue
            if int(status_value) != int(stats_value):
                reasons.append(
                    f"status {status_key}={int(status_value)} != "
                    f"stats {stats_key}={stats_value}"
                )
        return not reasons, reasons

    def _wait_settled_capture(
        self, state_path: Path, stats_path: Path, case_dir: Path
    ) -> Tuple[Dict[str, object], Dict[str, str], int]:
        evidence_dir = case_dir / "settled"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.args.nodrop_ready_timeout_sec
        previous: Optional[str] = None
        consecutive = 0
        attempt = 0
        last_reasons: List[str] = ["no snapshot collected"]
        while time.monotonic() < deadline:
            attempt += 1
            status, status_text = self._status_json(state_path)
            stats, stats_text = self._stats_snapshot(stats_path)
            complete, reasons = self._snapshot_complete(
                status, stats, expected_tag="nodrop"
            )
            snapshot = {"status": status, "stats": stats}
            canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
            if complete and canonical == previous:
                consecutive += 1
            elif complete:
                consecutive = 1
            else:
                consecutive = 0
            previous = canonical if complete else None
            last_reasons = reasons
            stem = evidence_dir / f"snapshot-{attempt:03d}"
            write_text(stem.with_suffix(".status.raw.log"), status_text)
            write_text(stem.with_suffix(".stats.env"), stats_text)
            write_text(
                stem.with_suffix(".json"),
                json.dumps(
                    {
                        "attempt": attempt,
                        "complete": complete,
                        "consecutive_identical": consecutive,
                        "reasons": reasons,
                        **snapshot,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
            )
            if complete and consecutive >= SETTLE_REQUIRED_CONSECUTIVE:
                write_text(
                    case_dir / "status.settled.json",
                    json.dumps(status, indent=2, sort_keys=True) + "\n",
                )
                write_text(case_dir / "stats.settled.env", stats_text)
                return status, stats, attempt
            time.sleep(SETTLE_POLL_INTERVAL_SEC)
        raise RuntimeError(
            "capture status/stats did not produce two consecutive identical "
            f"complete snapshots after {attempt} attempts: "
            + "; ".join(last_reasons)
        )

    def _wait_final_stats(
        self, stats_path: Path, case_dir: Path
    ) -> Dict[str, str]:
        deadline = time.monotonic() + self.args.nodrop_ready_timeout_sec
        previous: Optional[str] = None
        consecutive = 0
        attempt = 0
        last_reason = "final stats were not observed"
        while time.monotonic() < deadline:
            attempt += 1
            stats, text = self._stats_snapshot(stats_path)
            missing = [key for key in FINAL_STATS_KEYS if key not in stats]
            valid = stats.get("tag") == "nodrop-final" and not missing
            if valid:
                invalid = [key for key in FINAL_STATS_KEYS if not stats[key].isdigit()]
                if invalid:
                    valid = False
                    last_reason = "non-numeric final stats: " + ",".join(invalid)
            else:
                last_reason = (
                    f"tag={stats.get('tag', 'missing')} missing={','.join(missing)}"
                )
            canonical = json.dumps(stats, sort_keys=True, separators=(",", ":"))
            if valid and canonical == previous:
                consecutive += 1
            elif valid:
                consecutive = 1
            else:
                consecutive = 0
            previous = canonical if valid else None
            write_text(
                case_dir / f"stats.final-{attempt:03d}.env",
                text,
            )
            if valid and consecutive >= SETTLE_REQUIRED_CONSECUTIVE:
                write_text(case_dir / "stats.final.env", text)
                return stats
            time.sleep(0.1)
        raise RuntimeError(
            f"final stats did not settle after {attempt} attempts: {last_reason}"
        )

    def _wait_ready(
        self, state_path: Path, case_dir: Path
    ) -> Dict[str, object]:
        deadline = time.monotonic() + self.args.nodrop_ready_timeout_sec
        last: Dict[str, object] = {}
        last_text = ""
        while time.monotonic() < deadline:
            last, last_text = self._status_json(state_path)
            if (
                int(last.get("nodrop_bpf_gate", 0)) == 1
                and int(last.get("collector_alive", 0)) == 1
                and int(last.get("invariant_violation", 0)) == 0
            ):
                write_text(case_dir / "status.ready.json", json.dumps(last, indent=2) + "\n")
                return last
            time.sleep(0.1)
        write_text(case_dir / "status.ready.raw.log", last_text)
        raise RuntimeError(
            "NoDrop did not reach gate+collector readiness: "
            + json.dumps(last, sort_keys=True)
        )

    def _script_for_mode(self, mode: str) -> Optional[Path]:
        if mode == "lua-count":
            return self.lua_count_script
        if mode == "lua-selective":
            return self.lua_selective_script
        if mode in ("baseline", "raw"):
            return None
        raise RuntimeError(f"unsupported lua-overhead mode: {mode}")

    def _start_nodrop(
        self,
        mode: str,
        workload: str,
        case_dir: Path,
        cgroups: CaseCgroups,
    ) -> Tuple[Path, Dict[str, object]]:
        state_path = case_dir / "nodrop_bpf.state"
        stats_path = case_dir / "nodrop_bpf.stats.env"
        collector_log = case_dir / "collector.log"
        insmod = run_command(["insmod", self.nodrop_bpf_ko], timeout=15)
        write_text(case_dir / "insmod.stdout.log", insmod.stdout)
        write_text(case_dir / "insmod.stderr.log", insmod.stderr)
        if insmod.returncode != 0:
            raise RuntimeError(
                f"insmod failed ({insmod.returncode}): "
                f"{(insmod.stderr or insmod.stdout).strip()}"
            )
        command: List[object] = [
            self.nodrop_bpf_ctl,
            "start",
            "--mode",
            "targeted",
            "--name",
            self._target_comm_for_workload(workload),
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
        script = self._script_for_mode(mode)
        if script is not None:
            command.extend(["--script", script])
        start = run_command(
            command,
            timeout=20,
            preexec_fn=cgroups.preexec("collector"),
        )
        write_text(case_dir / "start.stdout.log", start.stdout)
        write_text(case_dir / "start.stderr.log", start.stderr)
        write_text(
            case_dir / "start.command.txt",
            shlex.join(str(part) for part in command) + "\n",
        )
        if start.returncode != 0:
            raise RuntimeError(
                f"nodrop_bpf_ctl start failed ({start.returncode}): "
                f"{(start.stderr or start.stdout).strip()}"
            )
        return state_path, self._wait_ready(state_path, case_dir)

    def _stop_nodrop(
        self,
        state_path: Path,
        stats_path: Path,
        settled_stats: Optional[Dict[str, str]],
        case_dir: Path,
    ) -> List[str]:
        cleanup_errors: List[str] = []
        stop = run_command(
            [
                self.nodrop_bpf_ctl,
                "stop",
                "--state-file",
                state_path,
            ],
            timeout=self.args.nodrop_stop_timeout_sec,
        )
        write_text(case_dir / "stop.stdout.log", stop.stdout)
        write_text(case_dir / "stop.stderr.log", stop.stderr)
        if stop.returncode != 0:
            cleanup_errors.append(f"ctl stop rc={stop.returncode}")
        final_status, final_text = self._status_json(state_path)
        write_text(case_dir / "status.after-stop.raw.log", final_text)
        if final_status:
            write_text(
                case_dir / "status.after-stop.json",
                json.dumps(final_status, indent=2, sort_keys=True) + "\n",
            )
        try:
            final_stats = self._wait_final_stats(stats_path, case_dir)
            if settled_stats is not None:
                comparison_keys = sorted(
                    (set(final_stats) | set(settled_stats)) - {"tag"}
                )
                mismatches = [
                    key
                    for key in comparison_keys
                    if final_stats.get(key) != settled_stats.get(key)
                ]
                if mismatches:
                    cleanup_errors.append(
                        "final stats differ from settled capture: "
                        + ", ".join(
                            f"{key}={settled_stats.get(key)}->{final_stats.get(key)}"
                            for key in mismatches
                        )
                    )
        except Exception as exc:
            cleanup_errors.append(f"final stats validation failed: {exc}")
        return cleanup_errors

    def _run_workload(
        self,
        workload: str,
        case_dir: Path,
        cgroups: CaseCgroups,
    ) -> WorkloadResult:
        if workload == "io_super_producer_6s":
            duration = (
                self.args.smoke_workload_sec
                if self.args.smoke
                else self.args.workload_sec
            )
            command: List[object] = [
                self.io_producer,
                duration,
                self.args.producer_workers,
                self.args.producer_block_size,
                self.args.producer_block_count,
                case_dir / "io-work",
                "--operations-per-worker",
                self.effective_io_operations_per_worker,
            ]
            timeout = duration + 30
        elif workload in ("latency_isolation_off", "latency_isolation_on"):
            producer = "on" if workload.endswith("_on") else "off"
            samples_path = case_dir / "latency_samples_ns.tsv"
            command = [
                self.latency_bin,
                "--samples",
                self.effective_latency_samples,
                "--rounds",
                LATENCY_ROUNDS,
                "--interval-us",
                self.args.latency_interval_us,
                "--latency-cpu",
                self.args.latency_cpu,
                "--producer-cpu",
                self.args.producer_cpu,
                "--producer",
                producer,
                "--producer-interval-us",
                LATENCY_PRODUCER_INTERVAL_US,
                "--write-size",
                LATENCY_WRITE_SIZE,
                "--error-every",
                self.args.producer_error_every,
                "--samples-file",
                samples_path,
            ]
            timeout = (
                self.effective_latency_samples
                * self.args.latency_interval_us
                / 1_000_000.0
                + 45.0
            )
        else:
            raise RuntimeError(f"unsupported lua-overhead workload: {workload}")

        write_text(
            case_dir / "workload.command.txt",
            shlex.join(str(part) for part in command) + "\n",
        )
        proc = run_command(
            command,
            timeout=timeout,
            preexec_fn=cgroups.preexec("workload"),
        )
        write_text(case_dir / "workload.stdout.log", proc.stdout)
        write_text(case_dir / "workload.stderr.log", proc.stderr)
        if proc.returncode != 0:
            raise RuntimeError(
                f"workload failed ({proc.returncode}): "
                f"{(proc.stderr or proc.stdout).strip()}"
            )
        values = parse_key_values(proc.stdout + "\n" + proc.stderr)
        if workload == "io_super_producer_6s":
            required = (
                "producer_workers_requested",
                "producer_workers",
                "producer_workers_completed",
                "producer_workers_deadline_hit",
                "producer_loops",
                "producer_elapsed_ns",
                "producer_operations_per_worker_limit",
                "producer_operations_budget",
                "producer_operations_completed",
                "producer_block_size",
                "producer_block_count",
            )
            missing = [key for key in required if key not in values]
            if missing:
                raise RuntimeError(
                    "I/O producer output is missing: " + ",".join(missing)
                )
            workers_requested = int(values["producer_workers_requested"])
            workers = int(values["producer_workers"])
            workers_completed = int(values["producer_workers_completed"])
            workers_deadline_hit = int(values["producer_workers_deadline_hit"])
            loops = int(values["producer_loops"])
            elapsed_ns = int(values["producer_elapsed_ns"])
            per_worker_limit = int(values["producer_operations_per_worker_limit"])
            operation_budget = int(values["producer_operations_budget"])
            operations_completed = int(values["producer_operations_completed"])
            block_size = int(values["producer_block_size"])
            block_count = int(values["producer_block_count"])
            if elapsed_ns <= 0:
                raise RuntimeError("I/O producer reported non-positive elapsed time")
            expected_workers = int(self.args.producer_workers)
            expected_budget = (
                expected_workers * self.effective_io_operations_per_worker
            )
            if (
                workers_requested != expected_workers
                or workers != expected_workers
                or per_worker_limit != self.effective_io_operations_per_worker
                or operation_budget != expected_budget
                or workers_completed != expected_workers
                or workers_deadline_hit != 0
                or operations_completed != 1
                or loops != expected_budget
                or block_size != int(self.args.producer_block_size)
                or block_count != int(self.args.producer_block_count)
            ):
                raise RuntimeError(
                    "I/O producer did not complete the fixed operation budget: "
                    f"workers={workers}/{workers_requested}/{expected_workers} "
                    "limit="
                    f"{per_worker_limit}/{self.effective_io_operations_per_worker} "
                    f"budget={operation_budget}/{expected_budget} "
                    f"workers_completed={workers_completed}/{expected_workers} "
                    f"deadline_hit={workers_deadline_hit} "
                    f"operations_completed={operations_completed} "
                    f"loops={loops}/{expected_budget} "
                    f"block={block_size}x{block_count}/"
                    f"{self.args.producer_block_size}x{self.args.producer_block_count}"
                )
            return WorkloadResult(
                throughput_metric="io_ops_per_sec",
                throughput_value=loops * 1_000_000_000.0 / elapsed_ns,
            )

        required = (
            "latency_samples",
            "latency_rounds",
            "latency_elapsed_ns",
            "latency_p50_ns",
            "latency_p95_ns",
            "latency_p99_ns",
            "latency_max_ns",
            "producer_syscalls",
            "producer_error_syscalls",
            "producer_syscalls_per_sec",
            "latency_rounds_requested",
            "latency_budget_samples",
            "latency_budget_completed",
            "worker_ready_expected",
            "worker_ready_observed",
            "worker_ready_completed",
            "producer_interval_ns",
            "write_size",
        )
        missing = [key for key in required if key not in values]
        if missing:
            raise RuntimeError(
                "latency harness output is missing: " + ",".join(missing)
            )
        samples = int(values["latency_samples"])
        rounds = int(values["latency_rounds"])
        elapsed_ns = int(values["latency_elapsed_ns"])
        producer_syscalls = int(values["producer_syscalls"])
        rounds_requested = int(values["latency_rounds_requested"])
        budget_samples = int(values["latency_budget_samples"])
        budget_completed = int(values["latency_budget_completed"])
        worker_ready_expected = int(values["worker_ready_expected"])
        worker_ready_observed = int(values["worker_ready_observed"])
        worker_ready_completed = int(values["worker_ready_completed"])
        producer_interval_ns = int(values["producer_interval_ns"])
        write_size = int(values["write_size"])
        if samples != self.effective_latency_samples or elapsed_ns <= 0:
            raise RuntimeError(
                f"invalid latency harness result samples={samples} elapsed_ns={elapsed_ns}"
            )
        if rounds != LATENCY_ROUNDS:
            raise RuntimeError(
                f"latency harness rounds changed: {rounds} != {LATENCY_ROUNDS}"
            )
        if (
            rounds_requested != LATENCY_ROUNDS
            or budget_samples != self.effective_latency_samples * LATENCY_ROUNDS
            or budget_completed != 1
            or worker_ready_expected != 2
            or worker_ready_observed != 2
            or worker_ready_completed != 1
        ):
            raise RuntimeError(
                "latency harness did not complete the fixed worker/sample budget: "
                f"rounds_requested={rounds_requested}/{LATENCY_ROUNDS} "
                f"budget_samples={budget_samples}/"
                f"{self.effective_latency_samples * LATENCY_ROUNDS} "
                f"budget_completed={budget_completed} "
                f"worker_ready={worker_ready_observed}/{worker_ready_expected} "
                f"worker_ready_completed={worker_ready_completed}"
            )
        expected_producer_interval_ns = LATENCY_PRODUCER_INTERVAL_US * 1000
        if producer_interval_ns != expected_producer_interval_ns:
            raise RuntimeError(
                "latency producer interval changed: "
                f"{producer_interval_ns} != {expected_producer_interval_ns}"
            )
        if workload == "latency_isolation_on" and producer_syscalls <= 0:
            raise RuntimeError("producer-on isolation workload emitted no producer syscalls")
        if workload == "latency_isolation_off" and producer_syscalls != 0:
            raise RuntimeError("producer-off isolation workload emitted producer syscalls")
        if write_size != LATENCY_WRITE_SIZE:
            raise RuntimeError(
                f"latency harness write size changed: {write_size} != {LATENCY_WRITE_SIZE}"
            )
        return WorkloadResult(
            throughput_metric="wakeups_per_sec",
            throughput_value=samples * 1_000_000_000.0 / elapsed_ns,
            latency_samples=samples,
            latency_p50_ns=float(values["latency_p50_ns"]),
            latency_p95_ns=float(values["latency_p95_ns"]),
            latency_p99_ns=float(values["latency_p99_ns"]),
            latency_max_ns=float(values["latency_max_ns"]),
            producer_syscalls=producer_syscalls,
            producer_error_syscalls=int(values["producer_error_syscalls"]),
            producer_syscalls_per_sec=float(values["producer_syscalls_per_sec"]),
        )

    def _collect_artifacts(
        self, before: set[Path], case_dir: Path
    ) -> Tuple[int, int, int, List[str]]:
        current = self._monitor_artifacts()
        created = sorted(current - before)
        artifact_rows: List[Dict[str, object]] = []
        raw_bytes = 0
        raw_event_lines = 0
        analysis_bytes = 0
        analysis_dir = case_dir / "analysis"
        raw_dir = case_dir / "raw"
        errors: List[str] = []
        for path in created:
            size = path.stat().st_size
            kind = "analysis" if path.name.endswith(".analysis.jsonl") else "raw"
            digest = sha256_file(path)
            lines = path.read_bytes().count(b"\n")
            artifact_rows.append(
                {
                    "kind": kind,
                    "source": str(path),
                    "bytes": size,
                    "lines": lines,
                    "sha256": digest,
                    "retained": (
                        "yes"
                        if kind == "analysis" or self.args.retain_raw_captures
                        else "until-suite-acceptance"
                    ),
                }
            )
            if kind == "analysis":
                analysis_bytes += size
                destination = analysis_dir / path.name
            else:
                raw_bytes += size
                raw_event_lines += lines
                destination = raw_dir / path.name
            try:
                artifact_rows[-1]["relocation"] = move_artifact_atomic(
                    path,
                    destination,
                    expected_size=size,
                    expected_sha256=digest,
                )
            except (OSError, RuntimeError) as exc:
                artifact_rows[-1]["cleanup_error"] = str(exc)
                errors.append(f"cannot relocate monitor artifact {path}: {exc}")
        write_tsv(
            case_dir / "artifacts.tsv",
            [
                "kind",
                "source",
                "bytes",
                "lines",
                "sha256",
                "retained",
                "relocation",
                "cleanup_error",
            ],
            artifact_rows,
        )
        return raw_bytes, raw_event_lines, analysis_bytes, errors

    def _remove_accepted_raw_captures(self) -> Dict[str, int]:
        removed_files = 0
        removed_bytes = 0
        for path in sorted((self.out_dir / "cases").glob("*/raw/*")):
            if not path.is_file():
                continue
            removed_bytes += path.stat().st_size
            path.unlink()
            removed_files += 1
        for path in sorted((self.out_dir / "cases").glob("*/raw"), reverse=True):
            try:
                path.rmdir()
            except OSError:
                pass
        return {"files": removed_files, "bytes": removed_bytes}

    def _retained_raw_capture_inventory(self) -> Dict[str, int]:
        files = 0
        total_bytes = 0
        for path in sorted((self.out_dir / "cases").glob("*/raw/*")):
            if not path.is_file():
                continue
            files += 1
            total_bytes += path.stat().st_size
        return {"files": files, "bytes": total_bytes}

    def _row_from_status(
        self,
        row: Dict[str, object],
        ready: Dict[str, object],
        settled: Dict[str, object],
    ) -> None:
        row["gate_ready"] = int(
            int(ready.get("nodrop_bpf_gate", 0)) == 1
            and int(ready.get("collector_alive", 0)) == 1
            and int(settled.get("nodrop_bpf_gate", 0)) == 1
            and int(settled.get("collector_alive", 0)) == 1
        )
        numeric_keys = (
            "threadlet_seen",
            "threadlet_emitted",
            "threadlet_dropped",
            "invariant_violation",
            "lua_status_available",
            "lua_ready",
            "lua_loads_ok",
            "lua_load_errors",
            "lua_init_errors",
            "lua_events_seen",
            "lua_events_processed",
            "lua_runtime_errors",
            "lua_unknown_fields",
            "lua_results_emitted",
            "lua_result_errors",
        )
        for key in numeric_keys:
            value = self._number(settled, key)
            row[key] = "" if value is None else int(value)
        state = settled.get("lua_state", "")
        row["lua_state"] = state if isinstance(state, str) else str(state)

    def _row_from_stats_evidence(
        self,
        row: Dict[str, object],
        values: Dict[str, str],
        evidence_path: Path,
    ) -> None:
        row["stats_source"] = str(evidence_path)
        for key in (
            "seen",
            "emitted",
            "dropped",
            "dropped_ring_full",
            "dropped_not_ready",
            "skipped",
            "filtered",
            "attach_fail",
            "drop_build_fail",
            "drop_submit_enospc",
            "drop_submit_not_ready",
            "drop_output_full",
            "skip_tail_call_miss",
            "skip_filler_internal",
        ):
            value = values.get(key)
            if value is not None and value.isdigit():
                row[key] = int(value)
        if values.get("seen", "").isdigit():
            row["ebpf_seen"] = int(values["seen"])
        if values.get("emitted", "").isdigit():
            row["ebpf_emitted"] = int(values["emitted"])
        if values.get("dropped", "").isdigit():
            row["ebpf_dropped"] = int(values["dropped"])
        seen = self._float(row.get("ebpf_seen"))
        emitted = self._float(row.get("ebpf_emitted"))
        row["capture_success_ratio"] = (
            "" if seen is None or seen <= 0 or emitted is None else emitted / seen
        )

    @staticmethod
    def _float(value: object) -> Optional[float]:
        if value in ("", None):
            return None
        try:
            return float(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _nonnegative_int(value: object) -> Optional[int]:
        if isinstance(value, bool):
            return None
        rendered = str(value)
        if re.fullmatch(r"[0-9]+", rendered) is None:
            return None
        return int(rendered)

    def _cleanup_runtime(self, state_path: Optional[Path], case_dir: Path) -> List[str]:
        errors: List[str] = []
        if state_path is not None:
            stop = run_command(
                [
                    self.nodrop_bpf_ctl,
                    "stop",
                    "--state-file",
                    state_path,
                ],
                timeout=self.args.nodrop_stop_timeout_sec,
            )
            if stop.returncode != 0:
                errors.append(f"cleanup ctl stop rc={stop.returncode}")
        unload = run_command(["rmmod", "nodrop_bpf"], timeout=20)
        write_text(case_dir / "cleanup.rmmod.stdout.log", unload.stdout)
        write_text(case_dir / "cleanup.rmmod.stderr.log", unload.stderr)
        if self._module_loaded():
            errors.append("nodrop_bpf remained loaded")
        return errors

    def _cleanup_case_cgroups(
        self,
        cgroups: CaseCgroups,
        row: Dict[str, object],
        case_dir: Path,
    ) -> List[str]:
        errors: List[str] = []
        cleanup_ok = cgroups.cleanup()
        if cgroups.forced_kills:
            write_text(
                case_dir / "cgroup.forced-kill.json",
                json.dumps(cgroups.forced_kills, indent=2, sort_keys=True) + "\n",
            )
            forced_pids = sorted(
                {
                    int(pid)
                    for item in cgroups.forced_kills
                    for pid in item.get("pids", [])
                }
            )
            row["cgroup_forced_kill_pids"] = ",".join(
                str(pid) for pid in forced_pids
            )
            errors.append(
                "cgroup.kill was required for residual pids: "
                + row["cgroup_forced_kill_pids"]
            )
        elif not cleanup_ok:
            errors.append("cgroup cleanup failed")
        return errors

    def _base_row(
        self,
        phase: str,
        workload: str,
        mode: str,
        run_idx: int,
        attempt: int,
        order_position: int,
        case_dir: Path,
    ) -> Dict[str, object]:
        row = {column: "" for column in RAW_COLUMNS}
        row.update(
            {
                "run_ts": dt.datetime.now(dt.timezone.utc).isoformat(),
                "phase": phase,
                "suite": "lua-overhead",
                "workload": workload,
                "mode": mode,
                "run_idx": run_idx,
                "attempt": attempt,
                "order_position": order_position,
                "status": "fail",
                "comparability": LUA_COMPARABILITY,
                "case_dir": str(case_dir.relative_to(self.out_dir)),
            }
        )
        return row

    def execute_case(
        self,
        *,
        phase: str,
        workload: str,
        mode: str,
        run_idx: int,
        attempt: int,
        order_position: int,
    ) -> Dict[str, object]:
        self._require_free_disk(
            phase=phase,
            workload=workload,
            mode=mode,
            run_idx=run_idx,
            attempt=attempt,
        )
        case_name = (
            f"{phase}-run{run_idx:02d}-pos{order_position:02d}-"
            f"{safe_component(workload)}-{safe_component(mode)}-attempt{attempt}"
        )
        case_dir = self.out_dir / "cases" / case_name
        case_dir.mkdir(parents=True, exist_ok=False)
        row = self._base_row(
            phase,
            workload,
            mode,
            run_idx,
            attempt,
            order_position,
            case_dir,
        )
        before_dmesg: List[str] = []
        before_artifacts = self._monitor_artifacts()
        cgroups: Optional[CaseCgroups] = None
        state_path: Optional[Path] = None
        stats_path = case_dir / "nodrop_bpf.stats.env"
        ready: Dict[str, object] = {}
        settled_status: Dict[str, object] = {}
        settled_stats: Dict[str, str] = {}
        cleanup_errors: List[str] = []
        nodrop_stopped = mode == "baseline"

        try:
            before_dmesg = self._dmesg_lines()
            filesystem_settle = self._prepare_case_filesystem(case_dir)
            row["filesystem_settle_status"] = filesystem_settle.get("status", "")
            row["filesystem_settle_evidence"] = str(
                (case_dir / "filesystem-settle.json").relative_to(self.out_dir)
            )
            if not self.args.smoke and filesystem_settle.get("status") != "settled":
                raise RuntimeError(
                    "filesystem quiet-state gate failed: "
                    + str(filesystem_settle.get("error", "unknown error"))
                )
            if self._module_loaded():
                raise RuntimeError("case started with nodrop_bpf already loaded")
            cgroups = CaseCgroups(
                f"{os.getpid()}-{time.time_ns()}-{case_name}",
                required=self.require_cgroup,
            )
            row["cgroup_status"] = (
                "available" if cgroups.enabled else f"unavailable: {cgroups.reason}"
            )
            if mode != "baseline":
                state_path, ready = self._start_nodrop(
                    mode, workload, case_dir, cgroups
                )
            workload_result = self._run_workload(workload, case_dir, cgroups)
            row.update(
                {
                    "throughput_metric": workload_result.throughput_metric,
                    "throughput_value": workload_result.throughput_value,
                    "latency_samples": self._optional(workload_result.latency_samples),
                    "latency_p50_ns": self._optional(workload_result.latency_p50_ns),
                    "latency_p95_ns": self._optional(workload_result.latency_p95_ns),
                    "latency_p99_ns": self._optional(workload_result.latency_p99_ns),
                    "latency_max_ns": self._optional(workload_result.latency_max_ns),
                    "producer_syscalls": self._optional(
                        workload_result.producer_syscalls
                    ),
                    "producer_error_syscalls": self._optional(
                        workload_result.producer_error_syscalls
                    ),
                    "producer_syscalls_per_sec": self._optional(
                        workload_result.producer_syscalls_per_sec
                    ),
                }
            )
            if mode != "baseline" and state_path is not None:
                settled_status, settled_stats, settle_attempts = (
                    self._wait_settled_capture(
                        state_path, stats_path, case_dir
                    )
                )
                row["settled_snapshot_attempts"] = settle_attempts
                row["settled_snapshot_evidence"] = str(
                    (case_dir / "status.settled.json").relative_to(self.out_dir)
                )
                self._row_from_status(row, ready, settled_status)
                self._row_from_stats_evidence(
                    row,
                    settled_stats,
                    case_dir / "stats.settled.env",
                )
            row["status"] = "ok"
        except Exception as exc:
            row["error"] = str(exc).replace("\n", " ")[:2000]
        finally:
            if mode != "baseline" and state_path is not None:
                try:
                    stop_errors = self._stop_nodrop(
                        state_path,
                        stats_path,
                        settled_stats or None,
                        case_dir,
                    )
                    cleanup_errors.extend(stop_errors)
                    nodrop_stopped = True
                except Exception as exc:
                    cleanup_errors.append(f"stop failed: {exc}")
            try:
                (
                    raw_bytes,
                    raw_event_lines,
                    analysis_bytes,
                    artifact_errors,
                ) = self._collect_artifacts(before_artifacts, case_dir)
                row["raw_bytes"] = raw_bytes
                row["raw_event_lines"] = raw_event_lines
                row["analysis_bytes"] = analysis_bytes
                cleanup_errors.extend(artifact_errors)
            except Exception as exc:
                cleanup_errors.append(f"artifact collection failed: {exc}")

            if cgroups is not None:
                try:
                    for role in ("workload", "collector"):
                        metrics = cgroups.metrics(
                            role, strict=self.require_cgroup
                        )
                        for key, value in metrics.items():
                            row[f"{role}_{key}"] = value
                except Exception as exc:
                    cleanup_errors.append(f"cgroup metrics failed: {exc}")

            if mode != "baseline":
                if not nodrop_stopped:
                    cleanup_errors.extend(
                        self._cleanup_runtime(state_path, case_dir)
                    )
                else:
                    unload = run_command(["rmmod", "nodrop_bpf"], timeout=20)
                    write_text(case_dir / "rmmod.stdout.log", unload.stdout)
                    write_text(case_dir / "rmmod.stderr.log", unload.stderr)
                    if self._module_loaded():
                        cleanup_errors.append("nodrop_bpf remained loaded")
            elif self._module_loaded():
                unload = run_command(["rmmod", "nodrop_bpf"], timeout=20)
                if unload.returncode != 0 or self._module_loaded():
                    cleanup_errors.append(
                        "baseline cleanup found and could not unload nodrop_bpf"
                    )
            row["module_loaded_after"] = int(self._module_loaded())

            if cgroups is not None:
                cleanup_errors.extend(
                    self._cleanup_case_cgroups(cgroups, row, case_dir)
                )

            try:
                after_dmesg = self._dmesg_lines()
                delta = line_delta(before_dmesg, after_dmesg)
                bad = [line for line in delta if BAD_DMESG.search(line)]
                write_text(
                    case_dir / "dmesg.delta.log",
                    "\n".join(delta) + ("\n" if delta else ""),
                )
                write_text(
                    case_dir / "dmesg.bad.log",
                    "\n".join(bad) + ("\n" if bad else ""),
                )
                row["dmesg_bad_count"] = len(bad)
            except Exception as exc:
                cleanup_errors.append(f"dmesg evidence failed: {exc}")

            row["cleanup_status"] = (
                "ok" if not cleanup_errors else "failed: " + "; ".join(cleanup_errors)
            )
            if cleanup_errors and row["status"] == "ok":
                row["status"] = "fail"
                row["error"] = row["cleanup_status"]
        return row

    @staticmethod
    def _optional(value: object) -> object:
        return "" if value is None else value

    def build_summary(self) -> List[Dict[str, object]]:
        groups: Dict[Tuple[str, str], List[Dict[str, object]]] = {}
        for row in self.rows:
            if row.get("phase") != "measured":
                continue
            groups.setdefault(
                (str(row["workload"]), str(row["mode"])), []
            ).append(row)

        summary: List[Dict[str, object]] = []
        for (workload, mode), rows in sorted(groups.items()):
            ok_rows = [row for row in rows if row.get("status") == "ok"]
            successful_runs = {int(row["run_idx"]) for row in ok_rows}
            throughput_metric = next(
                (
                    str(row["throughput_metric"])
                    for row in ok_rows
                    if row.get("throughput_metric")
                ),
                "",
            )
            record: Dict[str, object] = {
                "suite": "lua-overhead",
                "workload": workload,
                "mode": mode,
                "comparability": LUA_COMPARABILITY,
                "throughput_metric": throughput_metric,
                "runs_requested": self.args.repeats,
                "attempts": len(rows),
                "runs_ok": len(successful_runs),
                "runs_failed": len([row for row in rows if row.get("status") != "ok"]),
            }
            for metric in SUMMARY_METRICS:
                values = [
                    value
                    for row in ok_rows
                    if (value := self._float(row.get(metric))) is not None
                ]
                if values:
                    record[f"{metric}_p50"] = percentile(values, 0.50)
                    record[f"{metric}_p95"] = percentile(values, 0.95)
                    record[f"{metric}_p99"] = percentile(values, 0.99)
                    record[f"{metric}_cv"] = coefficient_of_variation(values)
                else:
                    for suffix in ("p50", "p95", "p99", "cv"):
                        record[f"{metric}_{suffix}"] = ""

            if self.args.smoke:
                stability = "smoke"
            elif len(successful_runs) < self.args.repeats:
                stability = "incomplete"
            else:
                throughput_cv = self._float(record.get("throughput_value_cv"))
                latency_cv = self._float(record.get("latency_p99_ns_cv"))
                producer_cv = self._float(
                    record.get("producer_syscalls_per_sec_cv")
                )
                if throughput_cv is not None and throughput_cv > 0.05:
                    stability = "inconclusive"
                elif latency_cv is not None and latency_cv > 0.10:
                    stability = "inconclusive"
                elif (
                    workload == "latency_isolation_on"
                    and producer_cv is not None
                    and producer_cv > 0.05
                ):
                    stability = "inconclusive"
                else:
                    stability = "conclusive"
            record["stability"] = stability
            summary.append(record)
        return summary

    @staticmethod
    def _summary_index(
        rows: Iterable[Dict[str, object]]
    ) -> Dict[Tuple[str, str], Dict[str, object]]:
        return {
            (str(row.get("workload", "")), str(row.get("mode", ""))): row
            for row in rows
        }

    def _comparison_row(
        self,
        *,
        comparison: str,
        workload: str,
        mode: str,
        reference_mode: str,
        metric: str,
        reference: Optional[float],
        current: Optional[float],
        threshold: str = "",
        result: str = "informational",
        notes: str = "",
    ) -> Dict[str, object]:
        if reference is None or current is None:
            delta = None
            ratio = None
            if result == "informational":
                result = "n/a"
        else:
            delta = current - reference
            ratio = delta / reference if reference != 0 else None
        return {
            "comparison": comparison,
            "workload": workload,
            "mode": mode,
            "reference_mode": reference_mode,
            "metric": metric,
            "reference_value": "" if reference is None else reference,
            "current_value": "" if current is None else current,
            "delta": "" if delta is None else delta,
            "delta_ratio": "" if ratio is None else ratio,
            "threshold": threshold,
            "result": result,
            "notes": notes,
        }

    def _validate_accepted_baseline(self, root: Path) -> str:
        validator = self.repo / "scripts/lab/validate-benchmark-baseline.py"
        manifest_path = root / "manifest.json"
        if not validator.is_file():
            raise RuntimeError(
                f"accepted baseline validator is missing from the repository: {validator}"
            )
        proc = run_command(
            [self.args.python_executable, validator, manifest_path],
            timeout=120,
        )
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(
                f"accepted baseline validator rejected {root}: {detail}"
            )
        fingerprint = proc.stdout.strip()
        if re.fullmatch(r"[0-9a-f]{64}", fingerprint) is None:
            raise RuntimeError(
                f"accepted baseline validator returned an invalid fingerprint for {root}"
            )
        return fingerprint

    def _load_accepted_baseline(
        self,
    ) -> Tuple[List[Dict[str, str]], Optional[str], bool]:
        if not self.args.accepted_baseline:
            return [], None, False
        root = Path(self.args.accepted_baseline).resolve()
        if not root.is_dir():
            raise RuntimeError(
                f"accepted baseline must be a directory containing manifest.json and summary.tsv: {root}"
            )
        catalog = (root / "series").is_dir()
        validated_fingerprint: Optional[str] = None
        if catalog:
            current_fingerprint = str(
                self.manifest.get("environment_fingerprint", "")
            )
            matches: List[Tuple[Path, str]] = []
            for candidate in sorted((root / "series").iterdir()):
                if not candidate.is_dir() or candidate.is_symlink():
                    raise RuntimeError(
                        f"accepted baseline catalog contains a non-directory series: {candidate}"
                    )
                candidate_fingerprint = self._validate_accepted_baseline(
                    candidate
                )
                if candidate_fingerprint == current_fingerprint:
                    matches.append((candidate, candidate_fingerprint))
            if len(matches) > 1:
                raise RuntimeError(
                    f"accepted baseline catalog has duplicate fingerprint {current_fingerprint}: {root}"
                )
            if not matches:
                return [], None, True
            root, validated_fingerprint = matches[0]
        else:
            validated_fingerprint = self._validate_accepted_baseline(root)
        summary_path = root / "summary.tsv"
        manifest_path = root / "manifest.json"
        runtime_evidence = (
            root / "guest-noise-control.json",
            root / "suite-filesystem-settle.json",
        )
        if (
            not summary_path.is_file()
            or not manifest_path.is_file()
            or any(not path.is_file() for path in runtime_evidence)
        ):
            raise RuntimeError(f"incomplete accepted baseline: {root}")
        with summary_path.open(encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"invalid accepted baseline manifest after validation: {manifest_path}"
            ) from exc
        if manifest.get("status") != "completed":
            raise RuntimeError(
                f"accepted baseline manifest is not completed: {root}"
            )
        if manifest.get("accepted_baseline_eligible") is not True:
            raise RuntimeError(
                f"accepted baseline was not produced by a complete formal matrix: {root}"
            )
        fingerprint = str(manifest.get("environment_fingerprint", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
            raise RuntimeError(
                f"accepted baseline has no valid environment fingerprint: {root}"
            )
        if fingerprint != validated_fingerprint:
            raise RuntimeError(
                f"accepted baseline fingerprint changed after validation: {root}"
            )
        configuration = manifest.get("configuration", {})
        if not isinstance(configuration, dict):
            raise RuntimeError(f"accepted baseline configuration is invalid: {root}")
        expected = {
            (str(workload), str(mode))
            for workload in configuration.get("workloads", [])
            for mode in configuration.get("modes", [])
        }
        index = self._summary_index(rows)
        if not expected or len(rows) != len(index) or set(index) != expected:
            raise RuntimeError(
                f"accepted baseline summary matrix is incomplete or duplicated: {root}"
            )
        for key, row in index.items():
            if row.get("stability") != "conclusive":
                raise RuntimeError(
                    f"accepted baseline row is not conclusive for {key}: {root}"
                )
            if row.get("runs_ok") != row.get("runs_requested"):
                raise RuntimeError(
                    f"accepted baseline row is incomplete for {key}: {root}"
                )
        post_read_fingerprint = self._validate_accepted_baseline(root)
        if post_read_fingerprint != validated_fingerprint:
            raise RuntimeError(
                f"accepted baseline changed while it was being loaded: {root}"
            )
        return rows, fingerprint, catalog

    def build_comparisons(
        self, summary: List[Dict[str, object]]
    ) -> List[Dict[str, object]]:
        index = self._summary_index(summary)
        comparisons: List[Dict[str, object]] = []
        for workload in self.workloads:
            baseline = index.get((workload, "baseline"), {})
            for mode in self.modes:
                if mode == "baseline":
                    continue
                current = index.get((workload, mode), {})
                for metric in ("throughput_value_p50", "latency_p99_ns_p50"):
                    reference_value = self._float(baseline.get(metric))
                    current_value = self._float(current.get(metric))
                    comparisons.append(
                        self._comparison_row(
                            comparison="within-run",
                            workload=workload,
                            mode=mode,
                            reference_mode="baseline",
                            metric=metric.removesuffix("_p50"),
                            reference=reference_value,
                            current=current_value,
                        )
                    )

        if {
            "latency_isolation_off",
            "latency_isolation_on",
        }.issubset(self.workloads):
            for mode in self.modes:
                producer_off = index.get(("latency_isolation_off", mode), {})
                producer_on = index.get(("latency_isolation_on", mode), {})
                comparisons.append(
                    self._comparison_row(
                        comparison="producer-isolation",
                        workload="latency_isolation_on",
                        mode=mode,
                        reference_mode=f"{mode}:producer-off",
                        metric="latency_p99_ns",
                        reference=self._float(
                            producer_off.get("latency_p99_ns_p50")
                        ),
                        current=self._float(
                            producer_on.get("latency_p99_ns_p50")
                        ),
                        notes="producer-on P99 relative to producer-off control",
                    )
                )

        baseline_rows, baseline_fingerprint, baseline_catalog = (
            self._load_accepted_baseline()
        )
        if baseline_rows:
            baseline_index = self._summary_index(baseline_rows)
            current_fingerprint = str(
                self.manifest.get("environment_fingerprint", "")
            )
            same_environment = baseline_fingerprint == current_fingerprint
            for current in summary:
                workload = str(current["workload"])
                mode = str(current["mode"])
                previous = baseline_index.get((workload, mode), {})
                for metric in ("throughput_value_p50", "latency_p99_ns_p50"):
                    reference_value = self._float(previous.get(metric))
                    current_value = self._float(current.get(metric))
                    if not same_environment:
                        result = "new-series"
                        threshold = "environment fingerprint must match"
                        notes = (
                            f"accepted={baseline_fingerprint} "
                            f"current={current_fingerprint}"
                        )
                    elif reference_value is None or current_value is None:
                        result = "n/a"
                        threshold = ""
                        notes = "metric unavailable"
                    elif metric == "throughput_value_p50":
                        threshold_value = reference_value * 0.90
                        result = "pass" if current_value >= threshold_value else "fail"
                        threshold = f">={threshold_value:.6f} (90% of accepted)"
                        notes = ""
                    else:
                        threshold_value = max(
                            reference_value * 1.25, reference_value + 50000.0
                        )
                        result = "pass" if current_value <= threshold_value else "fail"
                        threshold = (
                            f"<={threshold_value:.6f} "
                            "(max(1.25x accepted, accepted+50000ns))"
                        )
                        notes = ""
                    comparisons.append(
                        self._comparison_row(
                            comparison="accepted-baseline",
                            workload=workload,
                            mode=mode,
                            reference_mode=mode,
                            metric=metric.removesuffix("_p50"),
                            reference=reference_value,
                            current=current_value,
                            threshold=threshold,
                            result=result,
                            notes=notes,
                        )
                    )
        elif baseline_catalog:
            current_fingerprint = str(
                self.manifest.get("environment_fingerprint", "")
            )
            for current in summary:
                for metric in ("throughput_value_p50", "latency_p99_ns_p50"):
                    current_value = self._float(current.get(metric))
                    comparisons.append(
                        self._comparison_row(
                            comparison="accepted-baseline",
                            workload=str(current["workload"]),
                            mode=str(current["mode"]),
                            reference_mode=str(current["mode"]),
                            metric=metric.removesuffix("_p50"),
                            reference=None,
                            current=current_value,
                            threshold="new environment fingerprint",
                            result="new-series",
                            notes=f"no accepted series for {current_fingerprint}",
                        )
                    )
        return comparisons

    @staticmethod
    def _violation(
        row: Dict[str, object], rule: str, evidence: str
    ) -> Dict[str, object]:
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

    def build_violations(
        self,
        summary: List[Dict[str, object]],
        comparisons: List[Dict[str, object]],
    ) -> List[Dict[str, object]]:
        violations: List[Dict[str, object]] = []
        for row in self.rows:
            if not self.args.smoke:
                if (
                    row.get("filesystem_settle_status") != "settled"
                    or not row.get("filesystem_settle_evidence")
                ):
                    violations.append(
                        self._violation(
                            row,
                            "formal_filesystem_quiet_state",
                            "status="
                            f"{row.get('filesystem_settle_status')} "
                            "evidence="
                            f"{row.get('filesystem_settle_evidence')}",
                        )
                    )
                if row.get("cgroup_status") != "available":
                    violations.append(
                        self._violation(
                            row,
                            "formal_cgroup_status_available",
                            f"cgroup_status={row.get('cgroup_status')}",
                        )
                    )
                missing_cgroup_metrics = [
                    key
                    for key in CGROUP_METRIC_COLUMNS
                    if self._nonnegative_int(row.get(key)) is None
                ]
                if missing_cgroup_metrics:
                    violations.append(
                        self._violation(
                            row,
                            "formal_cgroup_metrics_complete",
                            "missing_or_invalid=" + ",".join(missing_cgroup_metrics),
                        )
                    )
            if row.get("status") != "ok":
                violations.append(
                    self._violation(
                        row, "case_status_ok", str(row.get("error", "failed"))
                    )
                )
                continue
            if int(self._float(row.get("dmesg_bad_count")) or 0) != 0:
                violations.append(
                    self._violation(
                        row,
                        "dmesg_has_no_kernel_warning",
                        f"dmesg_bad_count={row.get('dmesg_bad_count')}",
                    )
                )
            if row.get("cleanup_status") != "ok":
                violations.append(
                    self._violation(
                        row,
                        "cleanup_succeeded",
                        str(row.get("cleanup_status")),
                    )
                )
            if row.get("comparability") != LUA_COMPARABILITY:
                violations.append(
                    self._violation(
                        row,
                        "capture_scope_is_targeted_workload",
                        f"comparability={row.get('comparability')}",
                    )
                )
            if int(self._float(row.get("module_loaded_after")) or 0) != 0:
                violations.append(
                    self._violation(
                        row, "module_state_restored", "nodrop_bpf remained loaded"
                    )
                )
            if row.get("mode") == "baseline":
                for key in (
                    "seen",
                    "emitted",
                    "dropped",
                    "raw_bytes",
                    "raw_event_lines",
                    "analysis_bytes",
                ):
                    if key in ("raw_bytes", "raw_event_lines", "analysis_bytes"):
                        if int(self._float(row.get(key)) or 0) != 0:
                            violations.append(
                                self._violation(
                                    row,
                                    "baseline_has_no_capture_artifacts",
                                    f"{key}={row.get(key)}",
                                )
                            )
                    elif row.get(key) not in ("", None):
                        violations.append(
                            self._violation(
                                row,
                                "baseline_capture_metrics_are_na",
                                f"{key}={row.get(key)}",
                            )
                        )
                continue

            seen = self._float(row.get("ebpf_seen"))
            emitted = self._float(row.get("ebpf_emitted"))
            threadlet_seen = self._float(row.get("threadlet_seen"))
            threadlet_emitted = self._float(row.get("threadlet_emitted"))
            zero_keys = (
                "dropped",
                "ebpf_dropped",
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
            )
            if seen is None or seen <= 0:
                violations.append(
                    self._violation(row, "capture_seen_positive", f"seen={seen}")
                )
            if emitted is None or seen is None or emitted != seen:
                violations.append(
                    self._violation(
                        row,
                        "capture_success_ratio_is_one",
                        f"seen={seen} emitted={emitted}",
                    )
                )
            if (
                threadlet_seen is None
                or threadlet_seen <= 0
                or threadlet_emitted is None
                or threadlet_seen != threadlet_emitted
            ):
                violations.append(
                    self._violation(
                        row,
                        "threadlet_seen_equals_emitted",
                        f"seen={threadlet_seen} emitted={threadlet_emitted}",
                    )
                )
            if seen is not None and threadlet_seen is not None and seen != threadlet_seen:
                violations.append(
                    self._violation(
                        row,
                        "ebpf_seen_equals_threadlet_seen",
                        f"ebpf_seen={seen} threadlet_seen={threadlet_seen}",
                    )
                )
            for key in zero_keys:
                value = self._float(row.get(key))
                if value is None or value != 0:
                    violations.append(
                        self._violation(row, f"{key}_is_zero", f"{key}={value}")
                    )
            if int(self._float(row.get("gate_ready")) or 0) != 1:
                violations.append(
                    self._violation(row, "capture_gate_ready", "gate_ready != 1")
                )
            if int(self._float(row.get("settled_snapshot_attempts")) or 0) < 2:
                violations.append(
                    self._violation(
                        row,
                        "capture_evidence_settled_twice",
                        f"attempts={row.get('settled_snapshot_attempts')}",
                    )
                )
            if not row.get("settled_snapshot_evidence"):
                violations.append(
                    self._violation(
                        row,
                        "settled_snapshot_evidence_recorded",
                        "settled snapshot evidence path is empty",
                    )
                )
            if int(self._float(row.get("raw_bytes")) or 0) <= 0:
                violations.append(
                    self._violation(row, "raw_output_nonempty", "raw_bytes <= 0")
                )
            raw_event_lines = self._float(row.get("raw_event_lines"))
            if (
                raw_event_lines is None
                or threadlet_emitted is None
                or raw_event_lines != threadlet_emitted
            ):
                violations.append(
                    self._violation(
                        row,
                        "raw_event_lines_equal_threadlet_emitted",
                        f"raw_event_lines={raw_event_lines} "
                        f"threadlet_emitted={threadlet_emitted}",
                    )
                )

            if str(row.get("mode")).startswith("lua-"):
                lua_seen = self._float(row.get("lua_events_seen"))
                lua_processed = self._float(row.get("lua_events_processed"))
                if int(self._float(row.get("lua_status_available")) or 0) != 1:
                    violations.append(
                        self._violation(
                            row, "lua_status_available", "lua status unavailable"
                        )
                    )
                if row.get("lua_state") != "ready" or int(
                    self._float(row.get("lua_ready")) or 0
                ) != 1:
                    violations.append(
                        self._violation(
                            row,
                            "lua_ready",
                            f"state={row.get('lua_state')} ready={row.get('lua_ready')}",
                        )
                    )
                if (
                    lua_seen is None
                    or lua_seen <= 0
                    or lua_processed is None
                    or lua_seen != lua_processed
                ):
                    violations.append(
                        self._violation(
                            row,
                            "lua_seen_equals_processed",
                            f"seen={lua_seen} processed={lua_processed}",
                        )
                    )
                if (
                    lua_seen is not None
                    and threadlet_emitted is not None
                    and lua_seen != threadlet_emitted
                ):
                    violations.append(
                        self._violation(
                            row,
                            "threadlet_emitted_equals_lua_seen",
                            f"threadlet_emitted={threadlet_emitted} lua_seen={lua_seen}",
                        )
                    )
                for key in (
                    "lua_load_errors",
                    "lua_init_errors",
                    "lua_runtime_errors",
                    "lua_unknown_fields",
                    "lua_result_errors",
                ):
                    value = self._float(row.get(key))
                    if value is None or value != 0:
                        violations.append(
                            self._violation(row, f"{key}_is_zero", f"{key}={value}")
                        )
                if int(self._float(row.get("lua_results_emitted")) or 0) <= 0:
                    violations.append(
                        self._violation(
                            row, "lua_results_emitted_positive", "no Lua result"
                        )
                    )
                if int(self._float(row.get("analysis_bytes")) or 0) <= 0:
                    violations.append(
                        self._violation(
                            row, "analysis_output_nonempty", "analysis_bytes <= 0"
                        )
                    )
            elif row.get("mode") == "raw":
                if row.get("lua_state") not in ("disabled", "") or int(
                    self._float(row.get("lua_ready")) or 0
                ) != 0:
                    violations.append(
                        self._violation(
                            row,
                            "raw_mode_has_no_lua_policy",
                            f"state={row.get('lua_state')} ready={row.get('lua_ready')}",
                        )
                    )

        if not self.args.smoke:
            for record in summary:
                if record.get("stability") != "conclusive":
                    violations.append(
                        {
                            "rule": "benchmark_group_conclusive",
                            "phase": "summary",
                            "workload": record.get("workload", ""),
                            "mode": record.get("mode", ""),
                            "run_idx": "",
                            "attempt": "",
                            "evidence": f"stability={record.get('stability')}",
                            "case_dir": "",
                        }
                    )
        for comparison in comparisons:
            if (
                comparison.get("comparison") == "accepted-baseline"
                and comparison.get("result") == "fail"
            ):
                violations.append(
                    {
                        "rule": "accepted_baseline_regression",
                        "phase": "comparison",
                        "workload": comparison.get("workload", ""),
                        "mode": comparison.get("mode", ""),
                        "run_idx": "",
                        "attempt": "",
                        "evidence": (
                            f"{comparison.get('metric')} "
                            f"current={comparison.get('current_value')} "
                            f"threshold={comparison.get('threshold')}"
                        ),
                        "case_dir": "",
                    }
                )
        return violations

    def _write_outputs(self) -> Tuple[
        List[Dict[str, object]],
        List[Dict[str, object]],
        List[Dict[str, object]],
    ]:
        summary = self.build_summary()
        comparisons = self.build_comparisons(summary)
        violations = self.build_violations(summary, comparisons)
        write_tsv(self.out_dir / "raw_runs.tsv", RAW_COLUMNS, self.rows)
        write_tsv(self.out_dir / "summary.tsv", SUMMARY_COLUMNS, summary)
        write_tsv(
            self.out_dir / "comparisons.tsv", COMPARISON_COLUMNS, comparisons
        )
        write_tsv(
            self.out_dir / "invariant_violations.tsv",
            VIOLATION_COLUMNS,
            violations,
        )
        return summary, comparisons, violations

    def _record_case(self, row: Dict[str, object]) -> None:
        self.rows.append(row)
        self._write_outputs()

    def _run_attempts(
        self,
        *,
        phase: str,
        workload: str,
        mode: str,
        run_idx: int,
        order_position: int,
    ) -> bool:
        attempts = 1 if phase == "warmup" else self.args.case_retries + 1
        for attempt in range(1, attempts + 1):
            print(
                f"[{phase}] workload={workload} mode={mode} "
                f"run={run_idx} attempt={attempt}",
                flush=True,
            )
            row = self.execute_case(
                phase=phase,
                workload=workload,
                mode=mode,
                run_idx=run_idx,
                attempt=attempt,
                order_position=order_position,
            )
            self._record_case(row)
            self._release_case_disk_budget(workload, mode)
            if row.get("status") == "ok":
                unused_attempts = attempts - attempt
                if unused_attempts:
                    self._release_case_disk_budget(
                        workload, mode, unused_attempts
                    )
                if phase == "warmup":
                    self.warmups.append(
                        {
                            "workload": workload,
                            "mode": mode,
                            "attempt": attempt,
                            "status": "ok",
                            "case_dir": row.get("case_dir", ""),
                        }
                    )
                return True
            if attempt < attempts:
                time.sleep(self.args.cooldown_sec)
        return False

    def _write_accepted_baseline(
        self, summary: List[Dict[str, object]]
    ) -> Optional[Path]:
        if not self.args.write_accepted_baseline:
            return None
        if self.manifest.get("status") != "completed":
            raise RuntimeError(
                "refusing to write accepted baseline for a non-completed benchmark"
            )
        if (
            not self._formal_contract_complete()
            or self.manifest.get("accepted_baseline_eligible") is not True
        ):
            raise RuntimeError(
                "refusing to write accepted baseline for smoke/debug or incomplete matrix"
            )
        target = Path(self.args.write_accepted_baseline).resolve()
        runtime_evidence = [
            self.out_dir / name
            for name in (
                "guest-noise-control.json",
                "suite-filesystem-settle.json",
            )
        ]
        missing = [str(path) for path in runtime_evidence if not path.is_file()]
        if missing:
            raise RuntimeError(
                "accepted baseline evidence is missing: " + ", ".join(missing)
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.mkdir()
        write_text(
            target / "manifest.json",
            json.dumps(self.manifest, indent=2, sort_keys=True) + "\n",
        )
        write_tsv(target / "summary.tsv", SUMMARY_COLUMNS, summary)
        for source in runtime_evidence:
            name = source.name
            shutil.copy2(source, target / name)
        return target

    def run(self) -> None:
        self.preflight()
        self.manifest.update(self._environment_manifest())
        self.manifest["status"] = "preparing"
        self._write_manifest()
        failure: Optional[BaseException] = None
        summary: List[Dict[str, object]] = []
        comparisons: List[Dict[str, object]] = []
        violations: List[Dict[str, object]] = []
        cleanup_errors: List[str] = []
        try:
            self._install_signal_handlers()
            if not self.args.smoke:
                self.guest_noise_control.activate()
                self._refresh_runtime_evidence_manifest()
                self._write_manifest()
                suite_settle = self._prepare_suite_filesystem()
                self._refresh_runtime_evidence_manifest()
                self._write_manifest()
                if suite_settle.get("status") != "settled":
                    raise RuntimeError(
                        "suite filesystem quiet-state gate failed: "
                        + str(suite_settle.get("error", "unknown error"))
                    )
            self.manifest["status"] = "running"
            self._write_manifest()
            for phase, run_idx, workload, order in self._execution_schedule():
                for position, mode in enumerate(order, start=1):
                    self._run_attempts(
                        phase=phase,
                        workload=workload,
                        mode=mode,
                        run_idx=run_idx,
                        order_position=position,
                    )
                    time.sleep(self.args.cooldown_sec)
        except BaseException as exc:
            failure = exc
        finally:
            if self._module_loaded():
                proc = run_command(["rmmod", "nodrop_bpf"], timeout=20)
                if proc.returncode != 0 or self._module_loaded():
                    cleanup_errors.append(
                        f"final rmmod failed rc={proc.returncode}: "
                        f"{(proc.stderr or proc.stdout).strip()}"
                    )
            if not cleanup_cgroup_root():
                cleanup_errors.append("final cgroup root cleanup failed")
            try:
                if (
                    self.noise_restore_mode
                    == NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                ):
                    cleanup_errors.extend(
                        self.guest_noise_control.defer_restore()
                    )
                else:
                    cleanup_errors.extend(self.guest_noise_control.restore())
            except BaseException as exc:
                cleanup_errors.append(f"Guest noise-control restore failed: {exc}")
            try:
                self._restore_signal_handlers()
            except Exception as exc:
                cleanup_errors.append(f"signal-handler restore failed: {exc}")
            self._refresh_runtime_evidence_manifest()
            try:
                summary, comparisons, violations = self._write_outputs()
            except Exception as exc:
                cleanup_errors.append(f"final evidence write failed: {exc}")
            runtime_evidence_disposition = self._runtime_evidence_disposition()
            deferred_pending_host_attestation = (
                runtime_evidence_disposition
                == "provisional-awaiting-host-revert"
                and failure is None
                and not cleanup_errors
                and not violations
            )
            raw_cleanup: Dict[str, object] = {
                "disposition": (
                    "retained_by_request"
                    if self.args.retain_raw_captures
                    else (
                        "retained-awaiting-host-attestation"
                        if deferred_pending_host_attestation
                        else "retained_for_failure_evidence"
                    )
                ),
                **self._retained_raw_capture_inventory(),
            }
            if (
                failure is None
                and not cleanup_errors
                and not violations
                and not self.args.retain_raw_captures
                and not deferred_pending_host_attestation
            ):
                try:
                    raw_cleanup.update(self._remove_accepted_raw_captures())
                    raw_cleanup["disposition"] = "removed_after_suite_acceptance"
                except OSError as exc:
                    cleanup_errors.append(
                        f"accepted raw capture cleanup failed: {exc}"
                    )
            self.manifest["raw_capture_cleanup"] = raw_cleanup
            self.manifest["warmups"] = self.warmups
            self.manifest["completed_at"] = dt.datetime.now(
                dt.timezone.utc
            ).isoformat()
            self.manifest["final_module_loaded"] = self._module_loaded()
            self.manifest["cleanup_errors"] = cleanup_errors
            self.manifest["status"] = (
                "failed"
                if failure is not None or cleanup_errors or violations
                else "completed"
            )
            self.manifest["accepted_baseline_eligible"] = (
                self.manifest["status"] == "completed"
                and self._runtime_evidence_accepted()
            )
            self.manifest["runtime_evidence_disposition"] = (
                runtime_evidence_disposition
            )
            self._refresh_runtime_evidence_manifest()
            self._write_manifest()

        if failure is not None:
            raise failure
        if self._module_loaded():
            raise RuntimeError("nodrop_bpf remained loaded after benchmark")
        if cleanup_errors:
            raise RuntimeError(
                f"{len(cleanup_errors)} final benchmark cleanup error(s): "
                + "; ".join(cleanup_errors)
            )
        if violations and (self.args.strict_invariants or not self.args.smoke):
            raise RuntimeError(
                f"{len(violations)} benchmark invariant violation(s); "
                f"inspect {self.out_dir / 'invariant_violations.tsv'}"
            )
        baseline_path = self._write_accepted_baseline(summary)
        print("PASS: lua-overhead benchmark completed", flush=True)
        print(f"manifest={self.out_dir / 'manifest.json'}", flush=True)
        print(f"raw_runs={self.out_dir / 'raw_runs.tsv'}", flush=True)
        print(f"summary={self.out_dir / 'summary.tsv'}", flush=True)
        print(f"comparisons={self.out_dir / 'comparisons.tsv'}", flush=True)
        print(
            f"invariant_violations={self.out_dir / 'invariant_violations.tsv'}",
            flush=True,
        )
        if baseline_path is not None:
            print(f"accepted_baseline={baseline_path}", flush=True)


def run_lua_overhead_suite(args) -> None:
    LuaOverheadSuite(args).run()
