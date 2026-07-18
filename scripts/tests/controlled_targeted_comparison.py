#!/usr/bin/env python3
"""Controlled, workload-filtered NoDrop versus Sysdig comparison.

This runner intentionally has a smaller safety surface than the system-wide
comparison.  Its only workload is ``common_event_oracle`` and its NoDrop
collector is selected by the workload's Linux ``comm``.  Sysdig receives one
userspace output filter; the driver still ingests system events globally.

The module is deliberately self-contained around the capture lifecycle.  The
oracle grammar and statistical helpers are shared with the established
comparison implementation, but no system-wide stop diagnostic is used here.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import signal
import statistics
import subprocess
import time
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from lua_overhead_suite import (
    CaseCgroups,
    balanced_mode_orders,
    cleanup_cgroup_root,
    coefficient_of_variation,
    parse_key_values,
    percentile,
    run_command,
    sha256_file,
    write_json_atomic,
    write_text,
    write_tsv,
)
from sysdig_comparison_suite import (
    BAD_DMESG,
    FINAL_STATS_KEYS,
    ORACLE_MARKER_RE,
    compare_oracle,
    canonical_oracle_jsonl,
    oracle_key,
    parse_completion_receipt,
    parse_nodrop_oracle_lines,
    parse_sysdig_oracle_lines,
    parse_sysdig_stats,
    read_expected_oracle,
    sysdig_offline_parse_failure,
    sysdig_capture_environment,
)


SUITE = "controlled-targeted"
SCHEMA = "nodrop.benchmark.controlled-targeted/v1"
COMPARABILITY = "targeted-workload"
MODES = (
    "baseline",
    "nodrop-targeted",
    "sysdig-kmod-filtered",
    "sysdig-modern-bpf-filtered",
)
WORKLOADS = ("common_event_oracle",)
SNAPLEN = 80
TARGETED_STATE_MODE = 3  # comm selector in nodrop_bpf_ctl's persisted state
STOP_PENDING = 75
SMOKE_REPEATS = 1
FORMAL_MIN_REPEATS = 10
SMOKE_ORACLE_THREADS = 2
SMOKE_ORACLE_EVENTS_PER_THREAD = 100
FORMAL_ORACLE_THREADS = 4
FORMAL_ORACLE_EVENTS_PER_THREAD = 10000
SYSDIG_ORACLE_FORMAT = (
    "*%thread.tid\\t%evt.type\\t%evt.rawarg.fd\\t%evt.arg.size\\t"
    "%evt.arg.pos\\t%evt.buffer"
)
SUMMARY_METRICS = (
    "throughput_value",
    "workload_cpu_usec",
    "total_cpu_usec",
    "collector_cpu_usec",
    "capture_bytes",
    "driver_events",
    "driver_drops",
    "oracle_success_ratio",
    "capture_drops",
    "nodrop_seen",
    "nodrop_emitted",
    "nodrop_dropped",
    "nodrop_skipped",
    "nodrop_filtered",
    "nodrop_attach_fail",
    "nodrop_threadlet_skipped",
    "nodrop_threadlet_filtered",
    "nodrop_invariant_violation",
)

RAW_COLUMNS = [
    "run_ts", "phase", "suite", "workload", "mode", "run_idx", "attempt",
    "order_position", "status", "conclusion", "comparability", "target_comm",
    "workload_command", "collector_command", "capture_scope", "throughput_metric",
    "throughput_value", "workload_cpu_usec", "workload_user_usec",
    "workload_system_usec", "workload_memory_peak_bytes", "workload_io_rbytes",
    "workload_io_wbytes", "collector_cpu_usec", "collector_user_usec",
    "collector_system_usec", "collector_memory_peak_bytes", "collector_io_rbytes",
    "collector_io_wbytes", "total_cpu_usec", "capture_bytes", "capture_events", "capture_seen",
    "capture_success", "capture_drops", "driver_events", "driver_drops",
    "nodrop_seen", "nodrop_emitted", "nodrop_dropped", "nodrop_skipped",
    "nodrop_filtered", "nodrop_attach_fail", "nodrop_threadlet_skipped",
    "nodrop_threadlet_filtered", "nodrop_invariant_violation", "nodrop_loss_conservation",
    "oracle_expected", "oracle_observed", "oracle_matched", "oracle_duplicates",
    "oracle_missing", "oracle_unexpected", "oracle_success_ratio", "oracle_sha256",
    "targeted_state_mode", "targeted_state_comm", "cleanup_status",
    "raw_capture_cleanup", "module_loaded_after", "dmesg_bad_count", "case_dir",
    "error",
]

SUMMARY_COLUMNS = [
    "suite", "workload", "mode", "comparability", "target_comm", "runs_requested",
    "attempts", "runs_ok", "runs_failed", "conclusion", "throughput_metric",
    *[f"{metric}_{q}" for metric in SUMMARY_METRICS for q in ("p50", "p95", "p99", "cv")],
]

COMPARISON_COLUMNS = [
    "comparison", "workload", "mode", "reference_mode", "metric",
    "reference_value", "current_value", "delta", "delta_ratio", "result", "notes",
]

VIOLATION_COLUMNS = [
    "rule", "phase", "workload", "mode", "run_idx", "attempt", "evidence", "case_dir",
]

NODROP_RECEIPT_ZERO_FIELDS = (
    "ebpf_dropped",
    "ebpf_skipped",
    "ebpf_filtered",
    "ebpf_attach_fail",
    "threadlet_dropped",
    "threadlet_skipped",
    "threadlet_filtered",
    "threadlet_invariant_violation",
    "threadlet_active_threads",
    "enabled",
    "runtime_state",
    "nodrop_bpf_gate",
    "active_threads",
)

NODROP_STATS_ZERO_FIELDS = (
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
    "attach_fail",
    "active_threads",
)


def _number(value: object) -> Optional[float]:
    if value in (None, "") or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def derive_target_comm(oracle_bin: Path | str) -> str:
    """Return the exact Linux comm selector used by both collectors."""
    name = Path(oracle_bin).name
    if not name:
        raise ValueError("common-event oracle path has no basename")
    target = name[:15]
    if not target or target in {".", ".."} or "/" in target:
        raise ValueError("derived target comm is invalid")
    return target


def nodrop_start_argv(
    ctl: Path | str,
    *,
    target_comm: str,
    state_file: Path | str,
    stats_file: Path | str,
    log_file: Path | str,
    output_dir: Path | str,
    nodrop_bin: Path | str,
    ring_size_mb: int = 8,
) -> List[str]:
    """Build the one canonical targeted NoDrop start command."""
    if not target_comm or len(target_comm) > 15:
        raise ValueError("target comm must contain 1..15 characters")
    return [
        str(ctl), "start", "--mode", "targeted", "--name", target_comm,
        "--data-snaplen", str(SNAPLEN), "--ring-size-mb", str(ring_size_mb),
        "--state-file", str(state_file), "--stats-file", str(stats_file),
        "--log-file", str(log_file), "--output-dir", str(output_dir),
        "--nodrop-bin", str(nodrop_bin),
    ]


def sysdig_capture_argv(
    sysdig_bin: Path | str,
    mode: str,
    capture_path: Path | str,
    target_comm: str,
) -> List[str]:
    """Build Sysdig argv with exactly one positional userspace filter."""
    if mode not in {"sysdig-kmod-filtered", "sysdig-modern-bpf-filtered"}:
        raise ValueError(f"unsupported controlled Sysdig mode: {mode}")
    command = [str(sysdig_bin)]
    if mode == "sysdig-modern-bpf-filtered":
        command.append("--modern-bpf")
    command.extend(("-v", "-s", str(SNAPLEN), "-w", str(capture_path)))
    command.append(f"proc.name={target_comm}")
    positional = [item for item in command[1:] if not item.startswith("-") and item != str(SNAPLEN)]
    if positional.count(f"proc.name={target_comm}") != 1:
        raise AssertionError("Sysdig command must contain exactly one positional comm filter")
    return command


def validate_targeted_state(state: Mapping[str, object], target_comm: str) -> None:
    """Require the persisted comm selector state (mode 3) before workload."""
    try:
        mode = int(state.get("mode", -1))
    except (TypeError, ValueError) as exc:
        raise RuntimeError("NoDrop targeted state mode is malformed") from exc
    if mode != TARGETED_STATE_MODE:
        raise RuntimeError(f"NoDrop targeted state mode={mode}, expected {TARGETED_STATE_MODE}")
    if str(state.get("target_comm", "")) != target_comm:
        raise RuntimeError("NoDrop targeted state comm does not match oracle basename")


def validate_contract(args: object) -> None:
    """Validate the bounded suite contract without touching runtime state."""
    if getattr(args, "case_retries", 0) != 0:
        raise RuntimeError("controlled-targeted requires --case-retries=0")
    repeats = int(getattr(args, "repeats", 0))
    if getattr(args, "smoke", False):
        if repeats != SMOKE_REPEATS:
            raise RuntimeError("controlled-targeted smoke requires exactly one repeat")
    elif repeats < FORMAL_MIN_REPEATS:
        raise RuntimeError("controlled-targeted formal runs require --repeats >= 10")
    modes = tuple(MODES)
    selected_modes = tuple(item.strip() for item in str(getattr(args, "modes", "") or "").split(",") if item.strip())
    if selected_modes and tuple(selected_modes) != modes:
        raise RuntimeError("controlled-targeted uses the fixed four-mode matrix")
    workloads = tuple(item.strip() for item in str(getattr(args, "workloads", "") or "").split(",") if item.strip())
    if workloads and workloads != WORKLOADS:
        raise RuntimeError("controlled-targeted uses only common_event_oracle")
    if int(getattr(args, "oracle_threads", 0) or 0) < 0:
        raise RuntimeError("oracle thread count must be non-negative")


def _read_json_status(ctl: Path, state_file: Path) -> Tuple[Dict[str, object], str]:
    result = run_command([str(ctl), "status", "--state-file", str(state_file), "--json"], timeout=10)
    text = (result.stdout or "") + (("\n" + result.stderr) if result.stderr else "")
    for line in text.splitlines():
        if not line.lstrip().startswith("{"):
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value, text
    return {}, text


def _wait_targeted_ready(ctl: Path, state_file: Path, target_comm: str, timeout: float) -> Dict[str, object]:
    deadline = time.monotonic() + timeout
    last: Dict[str, object] = {}
    while time.monotonic() < deadline:
        last, _ = _read_json_status(ctl, state_file)
        if last:
            validate_targeted_state(last, target_comm)
            if (
                int(last.get("nodrop_bpf_gate", 0)) == 1
                and int(last.get("collector_alive", 0)) == 1
                and int(last.get("runtime_state", 0)) != 0
                and int(last.get("invariant_violation", 0)) == 0
            ):
                return last
        time.sleep(0.1)
    raise RuntimeError("NoDrop targeted collector did not reach a healthy gate")


def _line_count(path: Path) -> int:
    with path.open("rb") as stream:
        return sum(block.count(b"\n") for block in iter(lambda: stream.read(1024 * 1024), b""))


def _file_settle(path: Path) -> Dict[str, object]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("rb") as stream:
        os.fsync(stream.fileno())
    first = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
    second = {"bytes": path.stat().st_size, "sha256": sha256_file(path)}
    if first != second or first["bytes"] <= 0:
        raise RuntimeError(f"capture changed during verification: {path}")
    return {"first": first, "second": second}


def _capture_snapshot(root: Path) -> set[Path]:
    if not root.exists():
        return set()
    return {path for path in root.glob("*.buf") if path.is_file()}


def _collect_nodrop_captures(before: set[Path], case_dir: Path, root: Path) -> List[Path]:
    created = sorted(_capture_snapshot(root) - before)
    destination = case_dir / "captures"
    destination.mkdir()
    captures: List[Path] = []
    for source in created:
        target = destination / source.name
        os.replace(source, target)
        captures.append(target)
    if not captures:
        raise RuntimeError("NoDrop produced no targeted raw capture")
    return captures


def _parse_sysdig_oracle(
    sysdig_bin: Path, capture: Path, case_dir: Path, target_comm: str
) -> List[Dict[str, object]]:
    command = [
        str(sysdig_bin), "-r", str(capture), "-p", SYSDIG_ORACLE_FORMAT,
        f"proc.name={target_comm} and evt.type=pwrite and evt.dir=<",
    ]
    result = run_command(command, timeout=120)
    write_text(case_dir / "oracle.sysdig.stdout.log", result.stdout)
    write_text(case_dir / "oracle.sysdig.stderr.log", result.stderr)
    failure = sysdig_offline_parse_failure(
        result.returncode, result.stdout, result.stderr
    )
    if failure is not None:
        raise RuntimeError(f"Sysdig offline oracle parse failed: {failure}")
    return parse_sysdig_oracle_lines((result.stdout or "").replace("\\t", "\t"))


def double_parse_oracle(
    *,
    expected_path: Path,
    mode: str,
    captures: Sequence[Path],
    sysdig_bin: Optional[Path] = None,
    case_dir: Optional[Path] = None,
    target_comm: Optional[str] = None,
) -> Dict[str, object]:
    """Parse expected and observed data twice, rejecting parser drift."""
    expected = read_expected_oracle(expected_path)
    expected_again = read_expected_oracle(expected_path)
    if [oracle_key(item) for item in expected] != [oracle_key(item) for item in expected_again]:
        raise RuntimeError("expected oracle double parse did not agree")
    if mode == "baseline":
        observed: List[Dict[str, object]] = []
    elif mode == "nodrop-targeted":
        observed = parse_nodrop_oracle_lines(captures)
        repeated = parse_nodrop_oracle_lines(captures)
        if [oracle_key(item) for item in observed] != [oracle_key(item) for item in repeated]:
            raise RuntimeError("NoDrop oracle double parse did not agree")
    elif mode.startswith("sysdig-"):
        if sysdig_bin is None or not captures or case_dir is None:
            raise RuntimeError("Sysdig oracle parser lacks capture context")
        if not target_comm:
            raise RuntimeError("Sysdig oracle parser lacks target comm")
        observed = _parse_sysdig_oracle(sysdig_bin, captures[0], case_dir, target_comm)
        repeated = _parse_sysdig_oracle(sysdig_bin, captures[0], case_dir, target_comm)
        if [oracle_key(item) for item in observed] != [oracle_key(item) for item in repeated]:
            raise RuntimeError("Sysdig oracle double parse did not agree")
    else:
        raise RuntimeError(f"unsupported oracle mode {mode}")
    result = compare_oracle(expected, observed)
    canonical = (case_dir or expected_path.parent) / "oracle.observed.canonical.jsonl"
    result["canonical_sha256"] = canonical_oracle_jsonl(canonical, observed)
    result["expected_sha256"] = sha256_file(expected_path)
    return result


def _metric_prefix(prefix: str, metrics: Mapping[str, int]) -> Dict[str, object]:
    return {
        f"{prefix}_{key}": value
        for key, value in metrics.items()
        if key in {
            "cpu_usec", "user_usec", "system_usec", "memory_peak_bytes",
            "io_rbytes", "io_wbytes", "io_rios", "io_wios",
        }
    }


def validate_nodrop_completion(
    receipt: Mapping[str, object], final_stats: Mapping[str, str]
) -> None:
    """Require the complete targeted lossless and disabled-runtime receipt."""
    for key in NODROP_RECEIPT_ZERO_FIELDS:
        if int(receipt.get(key, -1)) != 0:
            raise RuntimeError(f"NoDrop completion receipt requires {key}=0")
    if int(receipt.get("ebpf_seen", 0)) <= 0:
        raise RuntimeError("NoDrop completion receipt contains no admitted events")
    if not (
        int(receipt["ebpf_seen"])
        == int(receipt["ebpf_emitted"])
        == int(receipt["threadlet_seen"])
        == int(receipt["threadlet_emitted"])
    ):
        raise RuntimeError("NoDrop completion receipt violates exact event conservation")
    if int(receipt.get("threadlet_flush_stop", 0)) != 1:
        raise RuntimeError("NoDrop completion receipt requires exactly one stop flush")
    if final_stats.get("tag") != "nodrop-final":
        raise RuntimeError("NoDrop final stats tag is invalid")
    for key in FINAL_STATS_KEYS:
        if not final_stats.get(key, "").isdigit():
            raise RuntimeError(f"NoDrop final stats field is incomplete: {key}")
    for key in NODROP_STATS_ZERO_FIELDS:
        if int(final_stats[key]) != 0:
            raise RuntimeError(f"NoDrop final stats requires {key}=0")
    for stats_key, receipt_key in (
        ("seen", "ebpf_seen"),
        ("emitted", "ebpf_emitted"),
        ("dropped", "ebpf_dropped"),
        ("skipped", "ebpf_skipped"),
        ("filtered", "ebpf_filtered"),
        ("attach_fail", "ebpf_attach_fail"),
    ):
        if int(final_stats[stats_key]) != int(receipt[receipt_key]):
            raise RuntimeError(
                f"NoDrop final stats disagree with receipt: {stats_key}"
            )


def build_summary(rows: Sequence[Mapping[str, object]], repeats: int, smoke: bool) -> List[Dict[str, object]]:
    grouped: Dict[Tuple[str, str], List[Mapping[str, object]]] = {}
    for row in rows:
        if row.get("phase") == "measured":
            grouped.setdefault((str(row.get("workload")), str(row.get("mode"))), []).append(row)
    summaries: List[Dict[str, object]] = []
    for (workload, mode), group in sorted(grouped.items()):
        ok = [row for row in group if row.get("status") == "ok"]
        summary: Dict[str, object] = {
            "suite": SUITE, "workload": workload, "mode": mode,
            "comparability": COMPARABILITY,
            "target_comm": str(group[0].get("target_comm", "")),
            "runs_requested": repeats, "attempts": len(group),
            "runs_ok": len(ok), "runs_failed": len(group) - len(ok),
            "conclusion": "smoke" if smoke and len(ok) == len(group) else "conclusive",
            "throughput_metric": str(next((r.get("throughput_metric") for r in ok if r.get("throughput_metric")), "")),
        }
        if len(ok) != repeats or len(group) != repeats:
            summary["conclusion"] = "failed"
        for metric in SUMMARY_METRICS:
            values = [_number(row.get(metric)) for row in ok]
            numbers = [value for value in values if value is not None]
            if metric == "throughput_value" and len(numbers) != repeats:
                summary["conclusion"] = "failed"
            for q, label in ((0.50, "p50"), (0.95, "p95"), (0.99, "p99")):
                summary[f"{metric}_{label}"] = "" if not numbers else f"{percentile(numbers, q):.6f}"
            summary[f"{metric}_cv"] = "" if not numbers else f"{coefficient_of_variation(numbers):.6f}"
            if (
                metric == "throughput_value"
                and numbers
                and not smoke
                and coefficient_of_variation(numbers) > 0.05
            ):
                summary["conclusion"] = "inconclusive"
        summaries.append(summary)
    return summaries


def validate_completed_result(
    out_dir: Path | str, *, repeats: int, smoke: bool
) -> None:
    """Validate the copied controlled-targeted result before reporting it."""
    root = Path(out_dir)
    manifest_path = root / "manifest.json"
    summary_path = root / "summary.tsv"
    raw_path = root / "raw_runs.tsv"
    violations_path = root / "invariant_violations.tsv"
    for path in (manifest_path, summary_path, raw_path, violations_path):
        if not path.is_file():
            raise RuntimeError(f"controlled-targeted result is missing {path.name}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("schema") != SCHEMA or manifest.get("status") != "complete":
        raise RuntimeError("controlled-targeted manifest is not complete")
    if manifest.get("final_module_loaded"):
        raise RuntimeError("controlled-targeted manifest reports a loaded module")
    filter_contract = manifest.get("sysdig_filter", {})
    if (
        filter_contract.get("placement") != "userspace-output-filter"
        or filter_contract.get("driver_ingestion_scope") != "global"
    ):
        raise RuntimeError("controlled-targeted Sysdig filter boundary is not recorded")
    if manifest.get("repeats") != repeats or manifest.get("modes") != list(MODES):
        raise RuntimeError("controlled-targeted manifest contract does not match")
    expected_rows = len(MODES) * (1 + repeats)
    raw_lines = raw_path.read_text(encoding="utf-8").splitlines()
    if len(raw_lines) != expected_rows + 1:
        raise RuntimeError(
            f"controlled-targeted raw row count {len(raw_lines) - 1} != {expected_rows}"
        )
    raw_header = raw_lines[0].split("\t")
    raw_values = [dict(zip(raw_header, line.split("\t"))) for line in raw_lines[1:]]
    if any(row.get("status") != "ok" for row in raw_values):
        raise RuntimeError("controlled-targeted result contains a failed row")
    summary_lines = summary_path.read_text(encoding="utf-8").splitlines()
    if len(summary_lines) != len(MODES) + 1:
        raise RuntimeError("controlled-targeted summary does not contain four modes")
    summary_header = summary_lines[0].split("\t")
    summaries = [dict(zip(summary_header, line.split("\t"))) for line in summary_lines[1:]]
    if {row.get("mode") for row in summaries} != set(MODES):
        raise RuntimeError("controlled-targeted summary mode set is invalid")
    expected_conclusion = "smoke" if smoke else "conclusive"
    for row in summaries:
        if row.get("runs_requested") != str(repeats) or row.get("runs_ok") != str(repeats):
            raise RuntimeError("controlled-targeted summary is incomplete")
        if row.get("conclusion") != expected_conclusion:
            raise RuntimeError(
                f"controlled-targeted summary is not {expected_conclusion}: {row.get('mode')}"
            )
        if not smoke and float(row.get("throughput_value_cv", "inf")) > 0.05:
            raise RuntimeError(f"controlled-targeted throughput CV exceeds 5%: {row.get('mode')}")
    if len(violations_path.read_text(encoding="utf-8").splitlines()) != 1:
        raise RuntimeError("controlled-targeted invariant violations are non-empty")


def build_comparisons(summary: Sequence[Mapping[str, object]]) -> List[Dict[str, object]]:
    by_mode = {str(row.get("mode")): row for row in summary}
    baseline = by_mode.get("baseline")
    if baseline is None:
        return []
    rows: List[Dict[str, object]] = []
    for mode in MODES[1:]:
        current = by_mode.get(mode)
        if current is None:
            continue
        for metric in ("throughput_value", "workload_cpu_usec", "collector_cpu_usec", "capture_bytes"):
            reference = _number(baseline.get(f"{metric}_p50"))
            value = _number(current.get(f"{metric}_p50"))
            if reference is None or value is None:
                continue
            delta = value - reference
            conclusions = {str(baseline.get("conclusion")), str(current.get("conclusion"))}
            if "failed" in conclusions:
                status = "failed"
            elif "inconclusive" in conclusions:
                status = "inconclusive"
            else:
                status = str(current.get("conclusion", ""))
            rows.append({
                "comparison": "versus-baseline", "workload": str(current.get("workload")),
                "mode": mode, "reference_mode": "baseline", "metric": metric,
                "reference_value": f"{reference:.6f}", "current_value": f"{value:.6f}",
                "delta": f"{delta:.6f}", "delta_ratio": "" if reference == 0 else f"{delta / reference:.6f}",
                "result": status,
                "notes": "controlled targeted workload; Sysdig filter is userspace output filtering and driver ingestion remains global",
            })
    return rows


class ControlledTargetedComparison:
    """Guest-side runner for the bounded four-mode matrix."""

    def __init__(self, args):
        self.args = args
        validate_contract(args)
        self.repo = Path(args.repo_root).resolve()
        self.out_dir = Path(args.out_dir).resolve()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.nodrop_bin = Path(args.nodrop_ebpf_bin).resolve()
        self.nodrop_ctl = Path(args.nodrop_bpf_ctl).resolve()
        self.nodrop_ko = Path(args.nodrop_bpf_ko).resolve()
        self.oracle_bin = Path(args.common_event_oracle_bin).resolve()
        self.sysdig_bin = Path(args.sysdig_bin).resolve()
        self.sysdig_kmod_ko = Path(args.sysdig_kmod_ko).resolve()
        self.monitor_dir = Path(args.nodrop_monitor_dir).resolve()
        self.monitor_dir.mkdir(parents=True, exist_ok=True)
        self.target_comm = derive_target_comm(self.oracle_bin)
        self.repeats = int(args.repeats)
        self.oracle_threads = int(args.oracle_threads or (SMOKE_ORACLE_THREADS if args.smoke else FORMAL_ORACLE_THREADS))
        self.oracle_events = int(args.oracle_events_per_thread or (SMOKE_ORACLE_EVENTS_PER_THREAD if args.smoke else FORMAL_ORACLE_EVENTS_PER_THREAD))
        self.orders = {
            workload: balanced_mode_orders(MODES, self.repeats, args.seed, salt=f"{SUITE}:{workload}")
            for workload in WORKLOADS
        }
        self.rows: List[Dict[str, object]] = []
        self.violations: List[Dict[str, object]] = []
        self.raw_captures_removed = 0
        self.manifest: Dict[str, object] = {}
        self.abort_reason = ""

    def _preflight(self) -> Dict[str, object]:
        required_files = {
            "nodrop_bin": (self.nodrop_bin, True),
            "nodrop_ctl": (self.nodrop_ctl, True),
            "nodrop_ko": (self.nodrop_ko, False),
            "oracle_bin": (self.oracle_bin, True),
            "sysdig_bin": (self.sysdig_bin, True),
            "sysdig_kmod_ko": (self.sysdig_kmod_ko, False),
            "sysdig_manifest": (Path(self.args.sysdig_artifact_manifest).resolve(), False),
        }
        identities: Dict[str, object] = {}
        for name, (path, executable) in required_files.items():
            if not path.is_file() or (executable and not os.access(path, os.X_OK)):
                raise RuntimeError(f"controlled-targeted preflight missing usable {name}: {path}")
            identities[name] = {
                "path": str(path),
                "sha256": sha256_file(path),
                "bytes": path.stat().st_size,
            }
        if self.args.performance_vm_name != "nodrop-compare-68":
            raise RuntimeError("controlled-targeted requires performance VM nodrop-compare-68")
        if not self.args.smoke and self.args.source_dirty != "0":
            raise RuntimeError("controlled-targeted measured run requires clean source")
        if not re.fullmatch(r"[0-9a-f]{7,64}", str(self.args.source_commit).lower()):
            raise RuntimeError("controlled-targeted source commit is invalid")
        if os.stat(self.out_dir).st_dev != os.stat(self.monitor_dir).st_dev:
            raise RuntimeError("controlled-targeted native outputs must share one filesystem")
        if Path("/sys/module/nodrop_bpf").exists() or Path("/sys/module/scap").exists():
            raise RuntimeError("controlled-targeted preflight found a capture module loaded")
        if not cleanup_cgroup_root():
            raise RuntimeError("controlled-targeted preflight could not clear stale cgroup root")
        provision = json.loads(
            Path(self.args.sysdig_artifact_manifest).read_text(encoding="utf-8")
        )
        host_environment: Dict[str, object] = {"path": "", "sha256": ""}
        if str(self.args.host_environment or ""):
            host_environment_path = Path(self.args.host_environment).resolve()
            if not host_environment_path.is_file():
                raise RuntimeError("controlled-targeted Host environment evidence is missing")
            host_environment = {
                "path": str(host_environment_path),
                "sha256": sha256_file(host_environment_path),
            }
        return {
            "files": identities,
            "source": {
                "commit": str(self.args.source_commit).lower(),
                "dirty": self.args.source_dirty == "1",
                "snapshot_sha256": str(self.args.source_snapshot_sha256 or ""),
            },
            "sysdig_provision": {
                "version": provision.get("version", ""),
                "source_commit": provision.get("source_commit", ""),
                "manifest_sha256": identities["sysdig_manifest"]["sha256"],
            },
            "host_environment": host_environment,
            "filesystem_device": os.stat(self.out_dir).st_dev,
        }

    def _cleanup_suite_cgroups(self) -> None:
        if not cleanup_cgroup_root():
            raise RuntimeError("controlled-targeted final cgroup root cleanup failed")

    def _base_row(self, phase: str, mode: str, run_idx: int, position: int, case_dir: Path) -> Dict[str, object]:
        row = {column: "" for column in RAW_COLUMNS}
        row.update({
            "run_ts": dt.datetime.now(dt.timezone.utc).isoformat(), "phase": phase,
            "suite": SUITE, "workload": WORKLOADS[0], "mode": mode,
            "run_idx": run_idx, "attempt": 1, "order_position": position,
            "status": "failed", "conclusion": "failed", "comparability": COMPARABILITY,
            "target_comm": self.target_comm, "capture_scope": COMPARABILITY,
            "case_dir": str(case_dir.relative_to(self.out_dir)),
        })
        return row

    def _run_oracle(self, case_dir: Path, cgroups: CaseCgroups) -> Tuple[Dict[str, str], subprocess.CompletedProcess[str]]:
        command = [
            str(self.oracle_bin), "--threads", str(self.oracle_threads),
            "--events-per-thread", str(self.oracle_events),
            "--expected", str(case_dir / "oracle.expected.jsonl"),
            "--data-file", str(case_dir / "oracle.data"),
        ]
        write_text(case_dir / "workload.command.txt", shlex.join(command) + "\n")
        result = run_command(command, timeout=180, preexec_fn=cgroups.preexec("workload"))
        write_text(case_dir / "workload.stdout.log", result.stdout)
        write_text(case_dir / "workload.stderr.log", result.stderr)
        if result.returncode != 0:
            raise RuntimeError(f"common_event_oracle failed ({result.returncode})")
        values = parse_key_values((result.stdout or "") + "\n" + (result.stderr or ""))
        if int(values.get("oracle_failures", "-1")) != 0:
            raise RuntimeError("common_event_oracle reported failures")
        expected = self.oracle_threads * self.oracle_events
        if int(values.get("oracle_expected", "-1")) != expected:
            raise RuntimeError("common_event_oracle completed an unexpected event budget")
        if int(values.get("oracle_elapsed_ns", "0")) <= 0:
            raise RuntimeError("common_event_oracle reported a non-positive elapsed time")
        throughput = _number(values.get("oracle_events_per_sec"))
        if throughput is None or throughput <= 0:
            raise RuntimeError("common_event_oracle reported invalid throughput")
        return values, result

    def _start_nodrop(self, case_dir: Path, cgroups: CaseCgroups) -> Tuple[Path, Dict[str, object], set[Path]]:
        loaded = run_command(["insmod", str(self.nodrop_ko)], timeout=20)
        write_text(case_dir / "nodrop.insmod.stdout.log", loaded.stdout)
        write_text(case_dir / "nodrop.insmod.stderr.log", loaded.stderr)
        if loaded.returncode != 0:
            raise RuntimeError(f"NoDrop module load failed ({loaded.returncode})")
        before = _capture_snapshot(self.monitor_dir)
        state_file = case_dir / "nodrop.state"
        stats_file = case_dir / "nodrop.stats.env"
        log_file = case_dir / "nodrop.collector.log"
        # Keep the native output on the shared monitor filesystem so the
        # before/after snapshot and the exact raw-line oracle cover the same
        # files.  Per-case evidence still receives moved copies after stop.
        output_dir = self.monitor_dir
        command = nodrop_start_argv(
            self.nodrop_ctl, target_comm=self.target_comm,
            state_file=state_file, stats_file=stats_file, log_file=log_file,
            output_dir=output_dir, nodrop_bin=self.nodrop_bin,
            ring_size_mb=int(self.args.thread_ring_size_mb),
        )
        write_text(case_dir / "collector.command.txt", shlex.join(command) + "\n")
        result = run_command(command, timeout=30, preexec_fn=cgroups.preexec("collector"))
        write_text(case_dir / "collector.start.stdout.log", result.stdout)
        write_text(case_dir / "collector.start.stderr.log", result.stderr)
        if result.returncode != 0:
            raise RuntimeError(f"NoDrop start failed ({result.returncode})")
        state = parse_key_values(state_file.read_text(encoding="utf-8"))
        validate_targeted_state(state, self.target_comm)
        status = _wait_targeted_ready(self.nodrop_ctl, state_file, self.target_comm, float(self.args.nodrop_ready_timeout_sec))
        validate_targeted_state(status, self.target_comm)
        return state_file, state, before

    def _wait_targeted_settled(
        self, state_file: Path, stats_file: Path, case_dir: Path
    ) -> Dict[str, str]:
        """Require two identical healthy status/stat snapshots before STOP."""
        deadline = time.monotonic() + float(self.args.nodrop_ready_timeout_sec)
        previous = ""
        consecutive = 0
        last_reason = "no complete snapshot"
        while time.monotonic() < deadline:
            status, status_text = _read_json_status(self.nodrop_ctl, state_file)
            stats_text = stats_file.read_text(encoding="utf-8", errors="replace") if stats_file.is_file() else ""
            stats = parse_key_values(stats_text)
            complete = bool(status)
            try:
                validate_targeted_state(status, self.target_comm)
            except Exception as exc:
                complete = False
                last_reason = str(exc)
            required_status = ("nodrop_bpf_gate", "collector_alive", "invariant_violation")
            required_stats = tuple(FINAL_STATS_KEYS)
            if any(key not in status for key in required_status):
                complete = False
                last_reason = "settled status fields are incomplete"
            if any(stats.get(key, "") == "" or not stats.get(key, "").isdigit() for key in required_stats):
                complete = False
                last_reason = "settled stats fields are incomplete"
            if stats.get("tag") != "nodrop":
                complete = False
                last_reason = "settled stats tag is not nodrop"
            if complete:
                if int(status.get("nodrop_bpf_gate", 0)) != 1 or int(status.get("collector_alive", 0)) != 1:
                    complete = False
                    last_reason = "targeted collector is not alive at settled boundary"
                if int(status.get("invariant_violation", 0)) != 0:
                    complete = False
                    last_reason = "targeted status reports an invariant violation"
                if int(status.get("active_threads", 0)) != 0 or int(status.get("threadlet_active_threads", 0)) != 0:
                    complete = False
                    last_reason = "targeted collector still owns active threads at settled boundary"
            for status_key, stats_key in (("ebpf_seen", "seen"), ("ebpf_emitted", "emitted"), ("ebpf_dropped", "dropped")):
                if complete and str(status.get(status_key, "")) not in ("", str(stats.get(stats_key, ""))):
                    complete = False
                    last_reason = f"status {status_key} disagrees with stats {stats_key}"
            canonical = json.dumps({"status": status, "stats": stats}, sort_keys=True, separators=(",", ":"))
            if complete and canonical == previous:
                consecutive += 1
            elif complete:
                consecutive = 1
            else:
                consecutive = 0
            previous = canonical if complete else ""
            write_text(case_dir / "status.settled.raw.log", status_text)
            write_text(case_dir / "stats.settled.env", stats_text)
            if complete and consecutive >= 2:
                write_json_atomic(case_dir / "status.settled.json", status)
                return stats
            time.sleep(0.1)
        raise RuntimeError(f"targeted status/stats did not settle: {last_reason}")

    def _stop_nodrop_once(self, case_dir: Path, state_file: Path, state: Mapping[str, str]) -> Dict[str, object]:
        """Stop exactly once; pending/nonzero is terminal and fail-closed."""
        result = run_command([str(self.nodrop_ctl), "stop", "--state-file", str(state_file)], timeout=float(self.args.nodrop_stop_timeout_sec))
        write_text(case_dir / "collector.stop.stdout.log", result.stdout)
        write_text(case_dir / "collector.stop.stderr.log", result.stderr)
        if result.returncode != 0:
            if result.returncode == STOP_PENDING:
                raise RuntimeError("NoDrop stop returned STOP_PENDING; fail-closed without a second stop")
            raise RuntimeError(f"NoDrop stop failed ({result.returncode})")
        receipt_path = Path(str(state.get("completion_receipt", "")))
        if not receipt_path.is_file():
            # The control state normally points at this deterministic path.
            run_id = str(state.get("run_id", ""))
            receipt_path = Path(f"/tmp/nodrop_bpf/collector-{run_id}.completion.env")
        if not receipt_path.is_file():
            raise RuntimeError("NoDrop completion receipt is missing after stop")
        receipt = parse_completion_receipt(receipt_path, str(state.get("run_id", "")))
        shutil.copy2(receipt_path, case_dir / "collector.completion.env")
        stats_path = Path(str(state.get("stats_file", "")))
        deadline = time.monotonic() + float(self.args.nodrop_ready_timeout_sec)
        final_stats: Dict[str, str] = {}
        while time.monotonic() < deadline:
            if stats_path.is_file():
                candidate = parse_key_values(stats_path.read_text(encoding="utf-8", errors="replace"))
                if candidate.get("tag") == "nodrop-final" and all(candidate.get(key, "").isdigit() for key in FINAL_STATS_KEYS):
                    final_stats = candidate
                    break
            time.sleep(0.1)
        if not final_stats:
            raise RuntimeError("NoDrop final stats did not settle after one-shot stop")
        validate_nodrop_completion(receipt, final_stats)
        write_text(case_dir / "stats.final.env", "\n".join(f"{key}={value}" for key, value in sorted(final_stats.items())) + "\n")
        try:
            receipt_path.unlink()
        except OSError:
            pass
        return receipt

    def _start_sysdig(self, mode: str, capture: Path, case_dir: Path, cgroups: CaseCgroups) -> subprocess.Popen[str]:
        if mode == "sysdig-kmod-filtered":
            result = run_command(["insmod", str(self.sysdig_kmod_ko)], timeout=20)
            write_text(case_dir / "sysdig.insmod.stdout.log", result.stdout)
            write_text(case_dir / "sysdig.insmod.stderr.log", result.stderr)
            if result.returncode != 0:
                raise RuntimeError(f"Sysdig kmod load failed ({result.returncode})")
        command = sysdig_capture_argv(self.sysdig_bin, mode, capture, self.target_comm)
        write_text(case_dir / "collector.command.txt", shlex.join(command) + "\n")
        proc = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env=sysdig_capture_environment(), preexec_fn=cgroups.preexec("collector"),
        )
        time.sleep(1.0)
        if proc.poll() is not None:
            out, err = proc.communicate()
            write_text(case_dir / "collector.stdout.log", out)
            write_text(case_dir / "collector.stderr.log", err)
            raise RuntimeError("Sysdig exited before workload")
        return proc

    @staticmethod
    def _stop_process(proc: subprocess.Popen[str], case_dir: Path) -> Tuple[str, str]:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
        try:
            out, err = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            out, err = proc.communicate()
            raise RuntimeError("Sysdig did not stop after SIGINT") from exc
        write_text(case_dir / "collector.stdout.log", out or "")
        write_text(case_dir / "collector.stderr.log", err or "")
        if proc.returncode != 0:
            raise RuntimeError(
                f"Sysdig exited with rc={proc.returncode}: {(err or out).strip()}"
            )
        return out or "", err or ""

    def _unload(self, module: str, case_dir: Path) -> None:
        result = run_command(["rmmod", module], timeout=30)
        write_text(case_dir / f"{module}.rmmod.stdout.log", result.stdout)
        write_text(case_dir / f"{module}.rmmod.stderr.log", result.stderr)
        if Path(f"/sys/module/{module}").exists():
            raise RuntimeError(f"{module} remained loaded after cleanup")

    def _execute_case(self, phase: str, mode: str, run_idx: int, position: int) -> Dict[str, object]:
        case_name = f"{phase}-run{run_idx:02d}-pos{position:02d}-{mode}"
        case_dir = self.out_dir / "cases" / case_name
        case_dir.mkdir(parents=True, exist_ok=False)
        row = self._base_row(phase, mode, run_idx, position, case_dir)
        cgroups: Optional[CaseCgroups] = None
        state_file: Optional[Path] = None
        state: Dict[str, str] = {}
        nodrop_receipt: Optional[Dict[str, object]] = None
        sysdig_proc: Optional[subprocess.Popen[str]] = None
        captures: List[Path] = []
        before_capture: set[Path] = set()
        cleanup_errors: List[str] = []
        module_started = ""
        nodrop_stop_pending = False
        nodrop_stop_attempted = False
        before_dmesg: List[str] = []
        try:
            before_result = run_command(["dmesg"], timeout=15)
            if before_result.returncode == 0:
                before_dmesg = before_result.stdout.splitlines()
            cgroups = CaseCgroups(case_name, required=not self.args.smoke)
            row["capture_scope"] = COMPARABILITY
            if mode == "nodrop-targeted":
                module_started = "nodrop_bpf"
                state_file, state, before_capture = self._start_nodrop(case_dir, cgroups)
                row["targeted_state_mode"] = state.get("mode", "")
                row["targeted_state_comm"] = state.get("target_comm", "")
            elif mode.startswith("sysdig-"):
                module_started = "scap" if mode == "sysdig-kmod-filtered" else ""
                capture = case_dir / "capture.scap"
                sysdig_proc = self._start_sysdig(mode, capture, case_dir, cgroups)
                captures = [capture]
            if (case_dir / "collector.command.txt").is_file():
                row["collector_command"] = (case_dir / "collector.command.txt").read_text(encoding="utf-8").strip()
            values, _ = self._run_oracle(case_dir, cgroups)
            row["workload_command"] = (case_dir / "workload.command.txt").read_text(encoding="utf-8").strip() if (case_dir / "workload.command.txt").is_file() else ""
            row["throughput_metric"] = "events_per_sec"
            row["throughput_value"] = values.get("oracle_events_per_sec", "")

            if mode == "nodrop-targeted":
                assert state_file is not None
                self._wait_targeted_settled(
                    state_file, Path(state.get("stats_file", "")), case_dir
                )
                nodrop_stop_attempted = True
                nodrop_receipt = self._stop_nodrop_once(case_dir, state_file, state)
                captures = _collect_nodrop_captures(before_capture, case_dir, self.monitor_dir)
                row.update({
                    "nodrop_seen": nodrop_receipt.get("ebpf_seen", ""),
                    "nodrop_emitted": nodrop_receipt.get("ebpf_emitted", ""),
                    "nodrop_dropped": nodrop_receipt.get("ebpf_dropped", ""),
                    "nodrop_skipped": nodrop_receipt.get("ebpf_skipped", ""),
                    "nodrop_filtered": nodrop_receipt.get("ebpf_filtered", ""),
                    "nodrop_attach_fail": nodrop_receipt.get("ebpf_attach_fail", ""),
                    "nodrop_threadlet_skipped": nodrop_receipt.get("threadlet_skipped", ""),
                    "nodrop_threadlet_filtered": nodrop_receipt.get("threadlet_filtered", ""),
                    "nodrop_invariant_violation": nodrop_receipt.get("threadlet_invariant_violation", ""),
                    "capture_seen": nodrop_receipt.get("ebpf_seen", ""),
                    "capture_success": nodrop_receipt.get("ebpf_emitted", ""),
                    "capture_drops": nodrop_receipt.get("ebpf_dropped", ""),
                    "nodrop_loss_conservation": int(
                        nodrop_receipt.get("ebpf_seen") == nodrop_receipt.get("ebpf_emitted")
                        and nodrop_receipt.get("ebpf_dropped") == 0
                        and nodrop_receipt.get("ebpf_skipped") == 0
                        and nodrop_receipt.get("ebpf_filtered") == 0
                        and nodrop_receipt.get("ebpf_attach_fail") == 0
                        and nodrop_receipt.get("threadlet_seen") == nodrop_receipt.get("threadlet_emitted")
                        and nodrop_receipt.get("threadlet_dropped") == 0
                        and nodrop_receipt.get("threadlet_skipped") == 0
                        and nodrop_receipt.get("threadlet_filtered") == 0
                        and nodrop_receipt.get("threadlet_invariant_violation") == 0
                    ),
                })
                if not int(row["nodrop_loss_conservation"]):
                    self.violations.append({
                        "rule": "nodrop_lossless_conservation", "phase": phase,
                        "workload": WORKLOADS[0], "mode": mode,
                        "run_idx": run_idx, "attempt": 1,
                        "evidence": "collector.completion.env",
                        "case_dir": str(case_dir.relative_to(self.out_dir)),
                    })
                    raise RuntimeError("NoDrop completion receipt violates lossless conservation")
                row["capture_events"] = sum(_line_count(path) for path in captures)
                if int(row["capture_events"]) != int(row["nodrop_emitted"]):
                    self.violations.append({
                        "rule": "nodrop_raw_line_threadlet_conservation", "phase": phase,
                        "workload": WORKLOADS[0], "mode": mode,
                        "run_idx": run_idx, "attempt": 1,
                        "evidence": "capture.verification.json",
                        "case_dir": str(case_dir.relative_to(self.out_dir)),
                    })
                    raise RuntimeError("NoDrop raw line count differs from emitted events")
                if module_started:
                    self._unload(module_started, case_dir)
                    module_started = ""
            elif mode.startswith("sysdig-"):
                assert sysdig_proc is not None
                out, err = self._stop_process(sysdig_proc, case_dir)
                sysdig_proc = None
                stats = parse_sysdig_stats(out + "\n" + err)
                row.update({
                    "driver_events": "" if stats.get("driver_events") is None else stats.get("driver_events"),
                    "driver_drops": stats.get("driver_drops", ""),
                    "capture_seen": "" if stats.get("driver_events") is None else stats.get("driver_events"),
                    "capture_success": stats.get("captured_events", ""),
                    "capture_drops": stats.get("driver_drops", ""),
                })
                if module_started:
                    self._unload(module_started, case_dir)
                    module_started = ""

            if mode == "baseline":
                row.update({
                    "capture_bytes": 0,
                    "capture_events": 0,
                    "capture_seen": 0,
                    "capture_success": 0,
                    "capture_drops": 0,
                    "raw_capture_cleanup": "not-applicable",
                })

            if captures:
                settle = [_file_settle(path) for path in captures]
                row["capture_bytes"] = sum(int(path.stat().st_size) for path in captures)
                row["capture_events"] = sum(_line_count(path) for path in captures) if mode == "nodrop-targeted" else ""
                write_json_atomic(case_dir / "capture.verification.json", {"files": settle})
            oracle = double_parse_oracle(
                expected_path=case_dir / "oracle.expected.jsonl", mode=mode,
                captures=captures, sysdig_bin=self.sysdig_bin if mode.startswith("sysdig-") else None,
                case_dir=case_dir, target_comm=self.target_comm,
            )
            row.update({f"oracle_{key}": oracle.get(key, "") for key in ("expected", "observed", "matched", "duplicates", "missing", "unexpected", "success_ratio")})
            row["oracle_sha256"] = oracle.get("canonical_sha256", "")
            if mode == "nodrop-targeted" and float(oracle.get("success_ratio", 0.0)) != 1.0:
                self.violations.append({
                    "rule": "nodrop_common_event_oracle_ratio_one", "phase": phase,
                    "workload": WORKLOADS[0], "mode": mode,
                    "run_idx": run_idx, "attempt": 1,
                    "evidence": "oracle.observed.canonical.jsonl",
                    "case_dir": str(case_dir.relative_to(self.out_dir)),
                })
                raise RuntimeError("NoDrop targeted common-event oracle ratio is not 1.0")
            if mode != "baseline" and mode.startswith("sysdig-"):
                # Sysdig missing events and driver drops remain visible results;
                # only parser/start/cleanup failures above fail the row.
                pass
            row["status"] = "ok"
            row["conclusion"] = "smoke" if self.args.smoke else "conclusive"
        except Exception as exc:
            row["error"] = str(exc).replace("\n", " ")[:4000]
            if "STOP_PENDING" in str(exc):
                nodrop_stop_pending = True
                self.abort_reason = str(exc)
        finally:
            if sysdig_proc is not None:
                try:
                    self._stop_process(sysdig_proc, case_dir)
                except Exception as exc:
                    cleanup_errors.append(f"Sysdig cleanup failed: {exc}")
            if module_started == "nodrop_bpf" and not nodrop_stop_attempted and not nodrop_stop_pending:
                candidate_state = state_file or (case_dir / "nodrop.state")
                if candidate_state.is_file():
                    try:
                        state_file = candidate_state
                        state = parse_key_values(candidate_state.read_text(encoding="utf-8"))
                        nodrop_stop_attempted = True
                        self._stop_nodrop_once(case_dir, candidate_state, state)
                    except Exception as exc:
                        if "STOP_PENDING" in str(exc):
                            nodrop_stop_pending = True
                            self.abort_reason = str(exc)
                        cleanup_errors.append(f"NoDrop error cleanup stop failed: {exc}")
                else:
                    cleanup_errors.append("NoDrop state file missing during error cleanup")
            if module_started and not nodrop_stop_pending:
                try:
                    self._unload(module_started, case_dir)
                    module_started = ""
                except Exception as exc:
                    cleanup_errors.append(str(exc))
            elif module_started == "nodrop_bpf" and nodrop_stop_pending:
                cleanup_errors.append(
                    "NoDrop module retained after one-shot STOP_PENDING for Guest snapshot recovery"
                )
            if module_started == "scap":
                # Defensive fallback if a preceding cleanup branch changed.
                if Path("/sys/module/scap").exists():
                    try:
                        self._unload(module_started, case_dir)
                    except Exception as exc:
                        cleanup_errors.append(str(exc))
            if cgroups is not None:
                try:
                    metrics = cgroups.metrics("workload", strict=not self.args.smoke)
                    row.update(_metric_prefix("workload", metrics))
                    metrics = cgroups.metrics("collector", strict=not self.args.smoke)
                    row.update(_metric_prefix("collector", metrics))
                    row["total_cpu_usec"] = (
                        int(row.get("workload_cpu_usec") or 0)
                        + int(row.get("collector_cpu_usec") or 0)
                    )
                except Exception as exc:
                    cleanup_errors.append(f"cgroup metrics failed: {exc}")
                try:
                    if not cgroups.cleanup() or cgroups.forced_kills:
                        cleanup_errors.append("cgroup cleanup failed")
                except Exception as exc:
                    cleanup_errors.append(f"cgroup cleanup raised: {exc}")
            row["module_loaded_after"] = int(Path("/sys/module/nodrop_bpf").exists() or Path("/sys/module/scap").exists())
            after_result = run_command(["dmesg"], timeout=15)
            if after_result.returncode == 0:
                after_dmesg = after_result.stdout.splitlines()
                delta = after_dmesg[len(before_dmesg):] if before_dmesg and after_dmesg[:len(before_dmesg)] == before_dmesg else after_dmesg
                bad = [line for line in delta if BAD_DMESG.search(line)]
                write_text(case_dir / "dmesg.delta.log", "\n".join(delta) + ("\n" if delta else ""))
                row["dmesg_bad_count"] = len(bad)
                if bad:
                    self.violations.append({
                        "rule": "kernel_diagnostics_clean", "phase": phase,
                        "workload": WORKLOADS[0], "mode": mode,
                        "run_idx": run_idx, "attempt": 1,
                        "evidence": "dmesg.delta.log",
                        "case_dir": str(case_dir.relative_to(self.out_dir)),
                    })
                    cleanup_errors.append("unexpected kernel diagnostics")
            else:
                cleanup_errors.append("dmesg evidence unavailable")
            if cleanup_errors:
                row["status"] = "failed"
                row["conclusion"] = "failed"
                row["error"] = (str(row.get("error", "")) + "; " + "; ".join(cleanup_errors)).strip("; ")
            row["cleanup_status"] = "ok" if not cleanup_errors else "failed: " + "; ".join(cleanup_errors)
            if row.get("status") == "ok" and captures and not (self.args.smoke and self.args.retain_raw_captures):
                try:
                    for path in captures:
                        path.unlink()
                        self.raw_captures_removed += 1
                    row["raw_capture_cleanup"] = "removed-after-double-parse"
                except Exception as exc:
                    row["status"] = "failed"
                    row["conclusion"] = "failed"
                    row["error"] = (str(row.get("error", "")) + "; raw capture removal failed: " + str(exc)).strip("; ")
                    row["cleanup_status"] = "failed: raw capture removal failed"
            elif captures:
                row["raw_capture_cleanup"] = (
                    "retained-by-request"
                    if row.get("status") == "ok"
                    else "retained-failure"
                )
            if row.get("status") != "ok" and not self.abort_reason:
                self.abort_reason = str(
                    row.get("error") or "controlled-targeted case failed"
                )
        return row

    def _write_outputs(self) -> List[Dict[str, object]]:
        summary = build_summary(self.rows, self.repeats, self.args.smoke)
        comparisons = build_comparisons(summary)
        write_tsv(self.out_dir / "raw_runs.tsv", RAW_COLUMNS, self.rows)
        write_tsv(self.out_dir / "summary.tsv", SUMMARY_COLUMNS, summary)
        write_tsv(self.out_dir / "comparisons.tsv", COMPARISON_COLUMNS, comparisons)
        write_tsv(self.out_dir / "invariant_violations.tsv", VIOLATION_COLUMNS, self.violations)
        expected_conclusion = "smoke" if self.args.smoke else "conclusive"
        summary_conclusions = {str(row.get("conclusion")) for row in summary}
        if len(summary) != len(MODES) or "failed" in summary_conclusions:
            manifest_status = "failed"
            manifest_conclusion = "failed"
        elif "inconclusive" in summary_conclusions:
            manifest_status = "failed"
            manifest_conclusion = "inconclusive"
        elif not all(row.get("status") == "ok" for row in self.rows):
            manifest_status = "failed"
            manifest_conclusion = "failed"
        else:
            manifest_status = "complete"
            manifest_conclusion = expected_conclusion
        self.manifest.update({
            "status": manifest_status,
            "conclusion": manifest_conclusion,
            "rows": len(self.rows), "raw_captures_removed": self.raw_captures_removed,
            "abort_reason": self.abort_reason,
            "final_module_loaded": bool(Path("/sys/module/nodrop_bpf").exists() or Path("/sys/module/scap").exists()),
            "raw_capture_cleanup": {
                "removed_successful_files": self.raw_captures_removed,
                "successful_case_policy": "remove only after fsync/hash and oracle double-parse",
                "failure_case_policy": "retain for diagnosis",
            },
        })
        write_json_atomic(self.out_dir / "manifest.json", self.manifest)
        return summary

    def run(self) -> None:
        if os.geteuid() != 0:
            raise RuntimeError("controlled-targeted must run as root in the disposable Guest")
        if not os.environ.get("NODROP_BPF_GUEST_MARKER"):
            raise RuntimeError("controlled-targeted must run inside the disposable Guest")
        preflight = self._preflight()
        self.manifest = {
            "schema": SCHEMA, "suite": SUITE, "capture_scope": COMPARABILITY,
            "workloads": list(WORKLOADS), "modes": list(MODES), "repeats": self.repeats,
            "seed": int(self.args.seed), "case_retries": 0, "snaplen": SNAPLEN,
            "target_comm": self.target_comm,
            "targeted_state_mode": TARGETED_STATE_MODE,
            "oracle": {"threads": self.oracle_threads, "events_per_thread": self.oracle_events},
            "mode_orders": self.orders,
            "preflight": preflight,
            "sysdig_filter": {
                "expression": f"proc.name={self.target_comm}",
                "placement": "userspace-output-filter",
                "driver_ingestion_scope": "global",
                "exactly_one_positional_filter": True,
            },
            "comparison_contract": "same workload, comm scope, snaplen, VM, output filesystem, warm-up, balanced order, and repeats",
            "environment_control": {
                "scope": "targeted workload selector; unrelated workload execution is not intentionally changed",
                "noise_mutation": "none in this runner",
                "restoration_owner": "disposable-Guest VM runner and clean snapshot",
                "module_state_contract": "NoDrop/Sysdig modules must be absent after every successful case and at suite end",
                "evidence_class": "smoke/debug" if self.args.smoke else "controlled-targeted-measured",
            },
            "environment": {
                "kernel": os.uname().release,
                "machine": os.uname().machine,
                "logical_cpus": os.cpu_count(),
                "affinity_cpus": sorted(os.sched_getaffinity(0)),
                "guest_marker": bool(os.environ.get("NODROP_BPF_GUEST_MARKER")),
            },
            "native_capture_formats": {"nodrop-targeted": "formatted-text-buf", "sysdig-kmod-filtered": "binary-scap", "sysdig-modern-bpf-filtered": "binary-scap", "bytes_are_not_encoding_efficiency": True},
            "commands": {
                "oracle": [str(self.oracle_bin), "--threads", str(self.oracle_threads), "--events-per-thread", str(self.oracle_events)],
                "nodrop_start_template": nodrop_start_argv(self.nodrop_ctl, target_comm=self.target_comm, state_file="<case>/nodrop.state", stats_file="<case>/nodrop.stats.env", log_file="<case>/nodrop.collector.log", output_dir=self.monitor_dir, nodrop_bin=self.nodrop_bin, ring_size_mb=int(self.args.thread_ring_size_mb)),
                "sysdig_kmod_template": sysdig_capture_argv(self.sysdig_bin, "sysdig-kmod-filtered", "<case>/capture.scap", self.target_comm),
                "sysdig_modern_bpf_template": sysdig_capture_argv(self.sysdig_bin, "sysdig-modern-bpf-filtered", "<case>/capture.scap", self.target_comm),
            },
        }
        warmup_orders = balanced_mode_orders(MODES, 1, int(self.args.seed), salt=f"{SUITE}:warmup")
        for position, mode in enumerate(warmup_orders[0]):
            self.rows.append(self._execute_case("warmup", mode, 0, position))
            self._write_outputs()
            if self.abort_reason:
                self._cleanup_suite_cgroups()
                self._write_outputs()
                raise RuntimeError(self.abort_reason)
            time.sleep(float(self.args.cooldown_sec))
        for run_idx, order in enumerate(self.orders[WORKLOADS[0]], start=1):
            for position, mode in enumerate(order):
                self.rows.append(self._execute_case("measured", mode, run_idx, position))
                self._write_outputs()
                if self.abort_reason:
                    self._cleanup_suite_cgroups()
                    self._write_outputs()
                    raise RuntimeError(self.abort_reason)
                time.sleep(float(self.args.cooldown_sec))
        self._cleanup_suite_cgroups()
        summary = self._write_outputs()
        if self.abort_reason:
            raise RuntimeError(self.abort_reason)
        if self.manifest.get("final_module_loaded"):
            raise RuntimeError("capture module remained loaded after controlled-targeted suite")
        if any(row.get("status") != "ok" for row in self.rows):
            raise RuntimeError(
                f"{sum(row.get('status') != 'ok' for row in self.rows)} controlled-targeted case(s) failed; inspect {self.out_dir / 'raw_runs.tsv'}"
            )
        if len(summary) != len(MODES) or any(
            row.get("conclusion") != ("smoke" if self.args.smoke else "conclusive")
            for row in summary
        ):
            raise RuntimeError(
                "controlled-targeted result is failed or inconclusive; inspect summary.tsv"
            )
        print("PASS: controlled-targeted comparison completed", flush=True)
        for name in ("manifest.json", "raw_runs.tsv", "summary.tsv", "comparisons.tsv", "invariant_violations.tsv"):
            print(f"{name.removesuffix('.json').removesuffix('.tsv')}={self.out_dir / name}", flush=True)


def run_controlled_targeted_comparison(args) -> None:
    ControlledTargetedComparison(args).run()


__all__ = [
    "SUITE", "SCHEMA", "COMPARABILITY", "MODES", "WORKLOADS", "SNAPLEN",
    "TARGETED_STATE_MODE", "derive_target_comm", "nodrop_start_argv",
    "sysdig_capture_argv", "validate_targeted_state", "validate_contract",
    "double_parse_oracle", "build_summary", "build_comparisons",
    "ControlledTargetedComparison", "run_controlled_targeted_comparison",
    "validate_nodrop_completion", "validate_completed_result",
]


def _cli() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate-result")
    validate.add_argument("--out-dir", type=Path, required=True)
    validate.add_argument("--repeats", type=int, required=True)
    validate.add_argument("--smoke", action="store_true")
    args = parser.parse_args()
    if args.command == "validate-result":
        validate_completed_result(args.out_dir, repeats=args.repeats, smoke=args.smoke)
        print("PASS: controlled-targeted result validation", flush=True)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(_cli())
