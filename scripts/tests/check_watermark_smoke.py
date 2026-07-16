#!/usr/bin/env python3
"""Validate the multi-handoff watermark append regression evidence."""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import stat
import sys


ARTIFACT_FIELDS = (
    "phase",
    "tid",
    "path",
    "device",
    "inode",
    "bytes",
    "lines",
    "sha256",
)
LIVENESS_FIELDS = (
    "phase",
    "target_pid",
    "tid",
    "proc_path",
    "stat_snapshot",
    "status_snapshot",
    "stat_sha256",
    "status_sha256",
)
PHASE_ALIASES = {
    "phase1": {"phase1", "1"},
    "phase2": {"phase2", "2"},
    "final": {"final"},
}
ZERO_STATUS_FIELDS = (
    "dropped",
    "ebpf_dropped",
    "threadlet_dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "skipped",
    "filtered",
    "attach_fail",
    "invariant_violation",
    "last_error_code",
)
OPTIONAL_ZERO_STATUS_FIELDS = (
    "skip_tail_call_miss",
    "skip_filler_internal",
    "drop_build_fail",
    "drop_submit_enospc",
    "drop_submit_not_ready",
    "drop_output_full",
    "lua_load_errors",
    "lua_init_errors",
    "lua_runtime_errors",
    "lua_unknown_fields",
    "lua_result_errors",
)
LUA_ERROR_FIELDS = (
    "lua_load_errors",
    "lua_init_errors",
    "lua_runtime_errors",
    "lua_unknown_fields",
    "lua_result_errors",
)
LUA_COUNTER_FIELDS = (
    "lua_loads_ok",
    "lua_events_seen",
    "lua_events_processed",
    "lua_results_emitted",
    *LUA_ERROR_FIELDS,
)
NON_WATERMARK_FLUSH_FIELDS = (
    "flush_event_exit",
    "flush_process_exit",
    "flush_stop",
)
FAILURE_PATTERNS = (
    "cannot open log file",
    "cannot create log stream",
    "cannot persist log file",
    "invalid event length in monitor",
    "monitor output handoff was not acknowledged",
    "restore context ioctl failed",
    "segmentation fault",
    "core dumped",
)


class ValidationError(RuntimeError):
    """Watermark regression evidence does not satisfy the contract."""


@dataclass(frozen=True)
class TargetRun:
    pid: int
    threads: int
    tids: tuple[int, ...]
    buffer_size: int
    write_event_bytes: int
    payload_bytes: int
    writes_per_phase: int
    total_writes: int


@dataclass(frozen=True)
class ArtifactRow:
    phase: str
    tid: int
    path: Path
    device: int
    inode: int
    size: int
    lines: int
    sha256: str


@dataclass(frozen=True)
class LivenessRow:
    phase: str
    target_pid: int
    tid: int
    proc_path: Path
    stat_snapshot: Path
    status_snapshot: Path
    state: str
    start_ticks: int
    stat_sha256: str
    status_sha256: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-log", required=True)
    parser.add_argument("--status-ready", required=True)
    parser.add_argument("--status-phase1", required=True)
    parser.add_argument("--status-phase2", required=True)
    parser.add_argument("--status-settled", required=True)
    parser.add_argument("--liveness-phase1", required=True)
    parser.add_argument("--liveness-phase2", required=True)
    parser.add_argument("--artifacts-phase1", required=True)
    parser.add_argument("--artifacts-phase2", required=True)
    parser.add_argument("--artifacts-final", required=True)
    parser.add_argument("--nodrop-log", required=True)
    parser.add_argument("--proof-output", required=True)
    parser.add_argument("--expect-lua", action="store_true")
    return parser.parse_args()


def require_path(value: str, option: str) -> Path:
    path = Path(value)
    if not path.is_file():
        raise ValidationError(f"{option} is not a file: {path}")
    return path


def parse_kv_line(line: str, prefix: str) -> dict[str, str]:
    if not line.startswith(prefix):
        raise ValidationError(f"expected {prefix!r} line, saw {line!r}")
    values: dict[str, str] = {}
    for token in line.removeprefix(prefix).split():
        key, separator, value = token.partition("=")
        if not separator or not key or not value:
            raise ValidationError(f"malformed key/value token in {line!r}: {token!r}")
        if key in values:
            raise ValidationError(f"duplicate key {key!r} in {line!r}")
        values[key] = value
    return values


def kv_int(values: dict[str, str], key: str, *, minimum: int = 0) -> int:
    raw = values.get(key)
    if raw is None or not raw.isdigit():
        raise ValidationError(f"expected integer {key}, saw {raw!r}")
    parsed = int(raw)
    if parsed < minimum:
        raise ValidationError(f"expected {key}>={minimum}, saw {parsed}")
    return parsed


def parse_target_log(path: Path) -> TargetRun:
    lines = [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    ready_lines = [line for line in lines if line.startswith("ready ")]
    checkpoint_lines = [line for line in lines if line.startswith("checkpoint ")]
    complete_lines = [line for line in lines if line.startswith("complete ")]
    if len(ready_lines) != 1 or len(checkpoint_lines) != 2 or len(complete_lines) != 1:
        raise ValidationError(
            "target lifecycle markers are incomplete: "
            f"ready={len(ready_lines)} checkpoints={len(checkpoint_lines)} "
            f"complete={len(complete_lines)}"
        )

    ready = parse_kv_line(ready_lines[0], "ready ")
    pid = kv_int(ready, "pid", minimum=1)
    threads = kv_int(ready, "threads", minimum=1)
    if threads not in (1, 2):
        raise ValidationError(f"target threads must be 1 or 2, saw {threads}")
    if kv_int(ready, "phases") != 2:
        raise ValidationError(f"target must report exactly two phases: {ready}")
    buffer_size = kv_int(ready, "buffer_size", minimum=1)
    write_event_bytes = kv_int(ready, "write_event_bytes", minimum=1)
    if write_event_bytes != 136:
        raise ValidationError(
            f"write event ABI size changed: expected=136 observed={write_event_bytes}"
        )
    writes_per_phase = kv_int(ready, "writes_per_phase", minimum=1)
    payload_bytes = kv_int(ready, "payload_bytes", minimum=1) if "payload_bytes" in ready else 80
    if payload_bytes != 80:
        raise ValidationError(
            f"producer payload size changed: expected=80 observed={payload_bytes}"
        )
    if writes_per_phase * write_event_bytes <= buffer_size:
        raise ValidationError(
            "each producer phase must exceed one complete buffer: "
            f"writes={writes_per_phase} event_bytes={write_event_bytes} "
            f"buffer={buffer_size}"
        )

    if "tids" in ready:
        if any(key.startswith("tid_") for key in ready):
            raise ValidationError("ready line mixes tids= with tid_N fields")
        raw_tids = ready["tids"].split(",")
        if len(raw_tids) != threads or any(not value.isdigit() for value in raw_tids):
            raise ValidationError(f"invalid producer TID list: {ready['tids']!r}")
        tids = tuple(int(value) for value in raw_tids)
    else:
        expected_keys = tuple(f"tid_{index}" for index in range(threads))
        extra_tid_keys = sorted(
            key for key in ready if key.startswith("tid_") and key not in expected_keys
        )
        if extra_tid_keys:
            raise ValidationError(f"unexpected producer TID fields: {extra_tid_keys}")
        tids = tuple(kv_int(ready, key, minimum=1) for key in expected_keys)
    if len(set(tids)) != threads:
        raise ValidationError(f"producer TIDs are not unique: {tids}")

    checkpoints: dict[int, dict[str, str]] = {}
    for line in checkpoint_lines:
        values = parse_kv_line(line, "checkpoint ")
        phase = kv_int(values, "phase", minimum=1)
        if phase not in (1, 2) or phase in checkpoints:
            raise ValidationError(f"invalid or duplicate checkpoint phase: {phase}")
        if kv_int(values, "completed") != threads:
            raise ValidationError(f"checkpoint did not complete every producer: {values}")
        if kv_int(values, "writes_per_thread") != writes_per_phase:
            raise ValidationError(f"checkpoint write budget mismatch: {values}")
        if "pid" in values and kv_int(values, "pid") != pid:
            raise ValidationError(f"checkpoint PID mismatch: {values}")
        if "threads" in values and kv_int(values, "threads") != threads:
            raise ValidationError(f"checkpoint thread count mismatch: {values}")
        if (
            "total_phase_writes" in values
            and kv_int(values, "total_phase_writes") != threads * writes_per_phase
        ):
            raise ValidationError(f"checkpoint total write count mismatch: {values}")
        checkpoints[phase] = values
    if set(checkpoints) != {1, 2}:
        raise ValidationError(f"target checkpoint phases are incomplete: {checkpoints}")

    complete = parse_kv_line(complete_lines[0], "complete ")
    if kv_int(complete, "pid", minimum=1) != pid:
        raise ValidationError(f"target completion PID mismatch: {complete}")
    if kv_int(complete, "threads", minimum=1) != threads:
        raise ValidationError(f"target completion thread count mismatch: {complete}")
    if kv_int(complete, "phases") != 2:
        raise ValidationError(f"target completion phase count mismatch: {complete}")
    if (
        "writes_per_phase" in complete
        and kv_int(complete, "writes_per_phase") != writes_per_phase
    ):
        raise ValidationError(f"target completion write budget mismatch: {complete}")
    total_writes = kv_int(complete, "total_writes", minimum=1)
    expected_total = 2 * threads * writes_per_phase
    if total_writes != expected_total:
        raise ValidationError(
            f"target total writes mismatch: expected={expected_total} observed={total_writes}"
        )
    return TargetRun(
        pid=pid,
        threads=threads,
        tids=tids,
        buffer_size=buffer_size,
        write_event_bytes=write_event_bytes,
        payload_bytes=payload_bytes,
        writes_per_phase=writes_per_phase,
        total_writes=total_writes,
    )


def require_int(values: dict[str, object], key: str) -> int:
    value = values.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"expected integer {key}, saw {value!r}")
    return value


def load_status(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"cannot parse status JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"status JSON is not an object: {path}")
    return value


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def status_candidate_path(status_path: Path, index: int) -> Path:
    if status_path.suffix != ".json":
        raise ValidationError(f"status evidence path must end in .json: {status_path}")
    return status_path.with_name(
        f"{status_path.name.removesuffix('.json')}.candidate-{index}.json"
    )


def validate_status_stability(label: str, status_path: Path) -> dict[str, object]:
    candidates = tuple(status_candidate_path(status_path, index) for index in (1, 2))
    paths = (status_path, *candidates)
    payloads: list[bytes] = []
    for path in paths:
        try:
            payloads.append(path.read_bytes())
        except OSError as exc:
            raise ValidationError(
                f"cannot read {label} stable status evidence {path}: {exc}"
            ) from exc
    if not payloads[0] or payloads[0] != payloads[1] or payloads[0] != payloads[2]:
        raise ValidationError(
            f"{label} stable status candidates do not exactly match the retained status"
        )
    digest = sha256_bytes(payloads[0])
    return {
        "status_path": str(status_path),
        "status_sha256": digest,
        "status_bytes": len(payloads[0]),
        "candidate_paths": [str(path) for path in candidates],
        "candidate_sha256": [sha256_bytes(data) for data in payloads[1:]],
        "observations": 2,
        "byte_identical": True,
    }


def parse_proc_stat(path: Path, expected_tid: int) -> tuple[str, int]:
    try:
        line = path.read_text(encoding="utf-8", errors="strict").strip()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot read proc stat snapshot {path}: {exc}") from exc
    open_paren = line.find(" (")
    close_paren = line.rfind(") ")
    if open_paren <= 0 or close_paren <= open_paren:
        raise ValidationError(f"malformed proc stat snapshot: {path}")
    raw_tid = line[:open_paren]
    if not raw_tid.isdigit() or int(raw_tid) != expected_tid:
        raise ValidationError(
            f"proc stat TID mismatch: expected={expected_tid} observed={raw_tid!r}"
        )
    fields = line[close_paren + 2 :].split()
    if len(fields) < 20 or len(fields[0]) != 1:
        raise ValidationError(f"proc stat snapshot is incomplete: {path}")
    if not fields[19].isdigit() or int(fields[19]) <= 0:
        raise ValidationError(f"proc stat start ticks are invalid: {path}")
    return fields[0], int(fields[19])


def parse_proc_status(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot read proc status snapshot {path}: {exc}") from exc
    values: dict[str, str] = {}
    for line in lines:
        key, separator, value = line.partition(":")
        if separator:
            values[key] = value.strip()
    return values


def parse_liveness(
    path: Path, expected_phase: str, target: TargetRun
) -> dict[int, LivenessRow]:
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if tuple(reader.fieldnames or ()) != LIVENESS_FIELDS:
                raise ValidationError(
                    f"unexpected liveness header in {path}: {reader.fieldnames!r}"
                )
            rows = list(reader)
    except OSError as exc:
        raise ValidationError(f"cannot read liveness table {path}: {exc}") from exc

    parsed: dict[int, LivenessRow] = {}
    for raw in rows:
        if raw["phase"] not in PHASE_ALIASES[expected_phase]:
            raise ValidationError(
                f"liveness phase mismatch in {path}: {raw['phase']!r}"
            )
        for key in ("target_pid", "tid"):
            if not raw[key].isdigit() or int(raw[key]) <= 0:
                raise ValidationError(f"invalid liveness {key}={raw[key]!r} in {path}")
        target_pid = int(raw["target_pid"])
        tid = int(raw["tid"])
        if target_pid != target.pid:
            raise ValidationError(
                f"liveness target PID mismatch: expected={target.pid} observed={target_pid}"
            )
        if tid in parsed:
            raise ValidationError(f"duplicate liveness TID {tid} in {path}")
        proc_path = Path(raw["proc_path"])
        expected_proc_path = Path(f"/proc/{target.pid}/task/{tid}")
        if proc_path != expected_proc_path:
            raise ValidationError(
                f"unexpected liveness proc path for TID {tid}: {proc_path}"
            )
        stat_snapshot = Path(raw["stat_snapshot"])
        status_snapshot = Path(raw["status_snapshot"])
        if not stat_snapshot.is_absolute() or not status_snapshot.is_absolute():
            raise ValidationError(f"liveness snapshots must use absolute paths: {path}")
        digests: dict[str, str] = {}
        for label, snapshot in (
            ("stat", stat_snapshot),
            ("status", status_snapshot),
        ):
            try:
                data = snapshot.read_bytes()
            except OSError as exc:
                raise ValidationError(
                    f"cannot read {label} liveness snapshot {snapshot}: {exc}"
                ) from exc
            digest = sha256_bytes(data)
            recorded = raw[f"{label}_sha256"].lower()
            if re.fullmatch(r"[0-9a-f]{64}", recorded) is None or digest != recorded:
                raise ValidationError(
                    f"{label} liveness SHA256 mismatch for TID {tid}: "
                    f"expected={recorded} observed={digest}"
                )
            digests[label] = digest

        state, start_ticks = parse_proc_stat(stat_snapshot, tid)
        status = parse_proc_status(status_snapshot)
        status_state = status.get("State", "").split(maxsplit=1)[0]
        status_pid = status.get("Pid", "").split(maxsplit=1)[0]
        status_tgid = status.get("Tgid", "").split(maxsplit=1)[0]
        if status_pid != str(tid) or status_tgid != str(target.pid):
            raise ValidationError(
                f"proc status identity mismatch for TID {tid}: "
                f"Pid={status_pid!r} Tgid={status_tgid!r}"
            )
        if state not in {"T", "t"} or status_state != state:
            raise ValidationError(
                f"producer TID {tid} was not stopped/alive at {expected_phase}: "
                f"stat={state!r} status={status_state!r}"
            )
        parsed[tid] = LivenessRow(
            phase=expected_phase,
            target_pid=target_pid,
            tid=tid,
            proc_path=proc_path,
            stat_snapshot=stat_snapshot,
            status_snapshot=status_snapshot,
            state=state,
            start_ticks=start_ticks,
            stat_sha256=digests["stat"],
            status_sha256=digests["status"],
        )

    if set(parsed) != set(target.tids):
        raise ValidationError(
            f"{expected_phase} liveness TIDs mismatch: expected={sorted(target.tids)} "
            f"observed={sorted(parsed)}"
        )
    return parsed


def validate_liveness(
    target: TargetRun,
    phase1: dict[int, LivenessRow],
    phase2: dict[int, LivenessRow],
) -> dict[str, list[dict[str, object]]]:
    proof: dict[str, list[dict[str, object]]] = {"phase1": [], "phase2": []}
    for tid in target.tids:
        first = phase1[tid]
        second = phase2[tid]
        if first.start_ticks != second.start_ticks:
            raise ValidationError(
                f"producer TID {tid} changed identity between phases: "
                f"start_ticks={first.start_ticks}/{second.start_ticks}"
            )
        for label, row in (("phase1", first), ("phase2", second)):
            proof[label].append(
                {
                    "target_pid": row.target_pid,
                    "tid": row.tid,
                    "proc_path": str(row.proc_path),
                    "state": row.state,
                    "start_ticks": row.start_ticks,
                    "stat_snapshot": str(row.stat_snapshot),
                    "status_snapshot": str(row.status_snapshot),
                    "stat_sha256": row.stat_sha256,
                    "status_sha256": row.status_sha256,
                    "alive_and_stopped": True,
                }
            )
    return proof


def status_counts(status: dict[str, object]) -> tuple[int, int, int]:
    runtime = tuple(require_int(status, key) for key in ("seen", "emitted", "dropped"))
    ebpf = tuple(
        require_int(status, key)
        for key in ("ebpf_seen", "ebpf_emitted", "ebpf_dropped")
    )
    threadlet = tuple(
        require_int(status, key)
        for key in ("threadlet_seen", "threadlet_emitted", "threadlet_dropped")
    )
    if runtime != ebpf or runtime != threadlet:
        raise ValidationError(
            "runtime/eBPF/threadlet counters do not conserve exactly: "
            f"runtime={runtime} ebpf={ebpf} threadlet={threadlet}"
        )
    if runtime[0] != runtime[1] or runtime[2] != 0:
        raise ValidationError(f"lossless status counters do not conserve: {runtime}")
    return runtime


def validate_lua_status(
    name: str, status: dict[str, object], *, expect_lua: bool
) -> None:
    if not expect_lua:
        if "lua_enabled" in status and require_int(status, "lua_enabled") != 0:
            raise ValidationError(f"{name} unexpectedly enabled Lua: {status}")
        if status.get("lua_state") not in (None, "disabled"):
            raise ValidationError(f"{name} has unexpected Lua state: {status}")
        return

    if require_int(status, "lua_enabled") != 1:
        raise ValidationError(f"{name} expected lua_enabled=1: {status}")
    if require_int(status, "lua_status_available") != 1:
        raise ValidationError(f"{name} expected Lua status ABI availability: {status}")
    for key in LUA_ERROR_FIELDS:
        if require_int(status, key) != 0:
            raise ValidationError(f"{name} expected {key}=0: {status}")

    if name == "ready":
        if status.get("lua_state") != "pending" or require_int(status, "lua_ready") != 0:
            raise ValidationError(f"ready expected Lua pending before first monitor: {status}")
        for key in LUA_COUNTER_FIELDS:
            if require_int(status, key) != 0:
                raise ValidationError(f"ready expected {key}=0: {status}")
        return

    if status.get("lua_state") != "ready" or require_int(status, "lua_ready") != 1:
        raise ValidationError(f"{name} expected Lua ready after monitor handoff: {status}")
    if require_int(status, "lua_loads_ok") <= 0:
        raise ValidationError(f"{name} expected at least one successful Lua load: {status}")
    seen = require_int(status, "lua_events_seen")
    processed = require_int(status, "lua_events_processed")
    if seen <= 0 or seen != processed:
        raise ValidationError(
            f"{name} Lua seen/processed counters do not conserve: "
            f"seen={seen} processed={processed}"
        )
    if require_int(status, "lua_results_emitted") < 0:
        raise ValidationError(f"{name} has negative Lua result count: {status}")


def validate_status(
    name: str,
    status: dict[str, object],
    *,
    settled: bool = False,
    expect_lua: bool = False,
) -> None:
    if status.get("status") not in (None, "running"):
        raise ValidationError(f"{name} status is not running: {status.get('status')!r}")
    for key in ("enabled", "kfunc_ready", "threadlet_ready", "nodrop_bpf_gate"):
        if require_int(status, key) != 1:
            raise ValidationError(f"{name} expected {key}=1: {status}")
    for key in ZERO_STATUS_FIELDS:
        if require_int(status, key) != 0:
            raise ValidationError(f"{name} expected {key}=0: {status}")
    for key in OPTIONAL_ZERO_STATUS_FIELDS:
        if key in status and require_int(status, key) != 0:
            raise ValidationError(f"{name} expected {key}=0: {status}")
    validate_lua_status(name, status, expect_lua=expect_lua)
    for key in ("flush_watermark", *NON_WATERMARK_FLUSH_FIELDS):
        if require_int(status, key) < 0:
            raise ValidationError(f"{name} has negative {key}: {status}")
    status_counts(status)
    if settled:
        for key in ("active_threads", "threadlet_active_threads"):
            if require_int(status, key) != 0:
                raise ValidationError(f"settled expected {key}=0: {status}")


def validate_status_progression(
    target: TargetRun,
    ready: dict[str, object],
    phase1: dict[str, object],
    phase2: dict[str, object],
    settled: dict[str, object],
    *,
    expect_lua: bool = False,
) -> None:
    validate_status("ready", ready, expect_lua=expect_lua)
    validate_status("phase1", phase1, expect_lua=expect_lua)
    validate_status("phase2", phase2, expect_lua=expect_lua)
    validate_status("settled", settled, settled=True, expect_lua=expect_lua)
    if status_counts(ready)[1] != 0:
        raise ValidationError(f"ready capture counters are not zero: {ready}")

    required_phase_events = target.threads * target.writes_per_phase
    emitted = [status_counts(value)[1] for value in (ready, phase1, phase2, settled)]
    if emitted[1] - emitted[0] < required_phase_events:
        raise ValidationError(
            "phase1 emitted too few events: "
            f"delta={emitted[1] - emitted[0]} required={required_phase_events}"
        )
    if emitted[2] - emitted[1] < required_phase_events:
        raise ValidationError(
            "phase2 emitted too few events: "
            f"delta={emitted[2] - emitted[1]} required={required_phase_events}"
        )
    if emitted[3] < emitted[2]:
        raise ValidationError(f"settled emitted counter regressed: {emitted}")

    if expect_lua:
        lua_seen = [
            require_int(value, "lua_events_seen")
            for value in (ready, phase1, phase2, settled)
        ]
        lua_loads = [
            require_int(value, "lua_loads_ok")
            for value in (ready, phase1, phase2, settled)
        ]
        lua_results = [
            require_int(value, "lua_results_emitted")
            for value in (ready, phase1, phase2, settled)
        ]
        for label, values in (
            ("lua_events_seen", lua_seen),
            ("lua_loads_ok", lua_loads),
            ("lua_results_emitted", lua_results),
        ):
            if values != sorted(values):
                raise ValidationError(f"{label} regressed across handoffs: {values}")

    watermarks = [
        require_int(value, "flush_watermark")
        for value in (ready, phase1, phase2, settled)
    ]
    if watermarks[1] - watermarks[0] < target.threads:
        raise ValidationError(
            "phase1 did not flush every producer at a watermark: "
            f"delta={watermarks[1] - watermarks[0]} threads={target.threads}"
        )
    if watermarks[2] - watermarks[1] < target.threads:
        raise ValidationError(
            "phase2 did not flush every producer at a watermark: "
            f"delta={watermarks[2] - watermarks[1]} threads={target.threads}"
        )
    if watermarks[3] < watermarks[2]:
        raise ValidationError(f"settled watermark counter regressed: {watermarks}")

    for key in NON_WATERMARK_FLUSH_FIELDS:
        values = [require_int(value, key) for value in (ready, phase1, phase2)]
        if len(set(values)) != 1:
            raise ValidationError(f"{key} changed during producer phases: {values}")
    if require_int(settled, "flush_process_exit") != require_int(
        phase2, "flush_process_exit"
    ):
        raise ValidationError("flush_process_exit changed during final drain")
    if require_int(settled, "flush_stop") != require_int(phase2, "flush_stop"):
        raise ValidationError("flush_stop changed before collector stop")
    if require_int(settled, "flush_event_exit") <= require_int(
        phase2, "flush_event_exit"
    ):
        raise ValidationError("settled status did not observe target exit flushes")


def parse_artifacts(path: Path, expected_phase: str) -> dict[int, ArtifactRow]:
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if tuple(reader.fieldnames or ()) != ARTIFACT_FIELDS:
                raise ValidationError(
                    f"unexpected artifact header in {path}: {reader.fieldnames!r}"
                )
            rows = list(reader)
    except OSError as exc:
        raise ValidationError(f"cannot read artifact table {path}: {exc}") from exc
    if not rows:
        raise ValidationError(f"artifact table is empty: {path}")

    parsed: dict[int, ArtifactRow] = {}
    seen_paths: set[Path] = set()
    for raw in rows:
        phase = raw["phase"]
        if phase not in PHASE_ALIASES[expected_phase]:
            raise ValidationError(
                f"artifact phase mismatch in {path}: expected={expected_phase} saw={phase!r}"
            )
        numeric: dict[str, int] = {}
        for key, minimum in (
            ("tid", 1),
            ("device", 0),
            ("inode", 1),
            ("bytes", 1),
            ("lines", 1),
        ):
            value = raw[key]
            if not value.isdigit() or int(value) < minimum:
                raise ValidationError(f"invalid artifact {key}={value!r} in {path}")
            numeric[key] = int(value)
        artifact_path = Path(raw["path"])
        if not artifact_path.is_absolute():
            raise ValidationError(f"artifact path is not absolute: {artifact_path}")
        name_match = re.fullmatch(r"(\d+)-\d+\.buf", artifact_path.name)
        if name_match is None or int(name_match.group(1)) != numeric["tid"]:
            raise ValidationError(
                f"artifact filename does not match TID {numeric['tid']}: {artifact_path}"
            )
        digest = raw["sha256"].lower()
        if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ValidationError(f"invalid artifact SHA256 in {path}: {raw['sha256']!r}")
        if numeric["tid"] in parsed:
            raise ValidationError(f"duplicate artifact TID {numeric['tid']} in {path}")
        if artifact_path in seen_paths:
            raise ValidationError(f"duplicate artifact path {artifact_path} in {path}")
        seen_paths.add(artifact_path)
        parsed[numeric["tid"]] = ArtifactRow(
            phase=expected_phase,
            tid=numeric["tid"],
            path=artifact_path,
            device=numeric["device"],
            inode=numeric["inode"],
            size=numeric["bytes"],
            lines=numeric["lines"],
            sha256=digest,
        )
    return parsed


def hash_prefix(path: Path, length: int) -> tuple[str, int, bytes]:
    digest = hashlib.sha256()
    remaining = length
    lines = 0
    last = b""
    try:
        with path.open("rb") as stream:
            while remaining:
                chunk = stream.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise ValidationError(
                        f"artifact is shorter than historical prefix {length}: {path}"
                    )
                digest.update(chunk)
                lines += chunk.count(b"\n")
                last = chunk[-1:]
                remaining -= len(chunk)
    except OSError as exc:
        raise ValidationError(f"cannot hash artifact {path}: {exc}") from exc
    return digest.hexdigest(), lines, last


def validate_prefix(current: ArtifactRow, historical: ArtifactRow) -> dict[str, object]:
    digest, lines, last = hash_prefix(current.path, historical.size)
    if digest != historical.sha256:
        raise ValidationError(
            f"historical prefix changed for TID {historical.tid} at "
            f"{historical.phase}: expected={historical.sha256} observed={digest}"
        )
    if lines != historical.lines or last != b"\n":
        raise ValidationError(
            f"historical line boundary changed for TID {historical.tid} at "
            f"{historical.phase}: lines={lines}/{historical.lines} last={last!r}"
        )
    return {
        "tid": historical.tid,
        "phase": historical.phase,
        "bytes": historical.size,
        "lines": historical.lines,
        "expected_sha256": historical.sha256,
        "observed_sha256": digest,
        "prefix_verified": True,
    }


def validate_final_file(row: ArtifactRow) -> None:
    try:
        status = row.path.stat()
    except OSError as exc:
        raise ValidationError(f"cannot stat final artifact {row.path}: {exc}") from exc
    if not stat.S_ISREG(status.st_mode):
        raise ValidationError(f"final artifact is not a regular file: {row.path}")
    observed = (status.st_dev, status.st_ino, status.st_size)
    expected = (row.device, row.inode, row.size)
    if observed != expected:
        raise ValidationError(
            f"final artifact identity/size mismatch for TID {row.tid}: "
            f"expected={expected} observed={observed}"
        )
    digest, lines, last = hash_prefix(row.path, row.size)
    if digest != row.sha256 or lines != row.lines or last != b"\n":
        raise ValidationError(
            f"final artifact digest/lines mismatch for TID {row.tid}: "
            f"sha={digest}/{row.sha256} lines={lines}/{row.lines} last={last!r}"
        )


def count_producer_writes(row: ArtifactRow, target: TargetRun) -> int:
    pattern = re.compile(
        rf"^\d+ {row.tid} \(\d+\): write\(fd=\d+, size={target.payload_bytes}, "
        rf"res={target.payload_bytes}, data=w{{{target.payload_bytes}}}\)$"
    )
    count = 0
    try:
        with row.path.open("r", encoding="utf-8", errors="strict") as stream:
            for line in stream:
                if pattern.fullmatch(line.rstrip("\n")):
                    count += 1
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot inspect producer artifact {row.path}: {exc}") from exc
    return count


def validate_raw_stream(row: ArtifactRow) -> dict[str, object]:
    prefix = re.compile(rb"^(\d+) (\d+) \(\d+\): ")
    previous_timestamp: int | None = None
    first_timestamp: int | None = None
    last_timestamp: int | None = None
    line_count = 0
    seen_lines: set[bytes] = set()
    try:
        with row.path.open("rb") as stream:
            for line_number, line in enumerate(stream, start=1):
                match = prefix.match(line)
                if match is None or not line.endswith(b"\n"):
                    raise ValidationError(
                        f"malformed raw line for TID {row.tid} at line {line_number}"
                    )
                timestamp = int(match.group(1))
                observed_tid = int(match.group(2))
                if observed_tid != row.tid:
                    raise ValidationError(
                        f"raw line TID mismatch in {row.path} at line {line_number}: "
                        f"expected={row.tid} observed={observed_tid}"
                    )
                if previous_timestamp is not None and timestamp < previous_timestamp:
                    raise ValidationError(
                        f"raw timestamp regressed for TID {row.tid} at line {line_number}: "
                        f"previous={previous_timestamp} observed={timestamp}"
                    )
                if line in seen_lines:
                    raise ValidationError(
                        f"exact duplicate raw line for TID {row.tid} at line {line_number}"
                    )
                seen_lines.add(line)
                if first_timestamp is None:
                    first_timestamp = timestamp
                previous_timestamp = timestamp
                last_timestamp = timestamp
                line_count += 1
    except OSError as exc:
        raise ValidationError(f"cannot inspect raw stream {row.path}: {exc}") from exc
    if line_count != row.lines or first_timestamp is None or last_timestamp is None:
        raise ValidationError(
            f"raw stream line count mismatch for TID {row.tid}: "
            f"expected={row.lines} observed={line_count}"
        )
    return {
        "tid": row.tid,
        "lines": line_count,
        "first_timestamp": first_timestamp,
        "last_timestamp": last_timestamp,
        "timestamps_nondecreasing": True,
        "exact_duplicate_lines": 0,
    }


def validate_artifacts(
    target: TargetRun,
    phase1: dict[int, ArtifactRow],
    phase2: dict[int, ArtifactRow],
    final: dict[int, ArtifactRow],
) -> tuple[int, dict[str, object]]:
    producer_tids = set(target.tids)
    final_tids = producer_tids | {target.pid}
    if set(phase1) != producer_tids:
        raise ValidationError(
            f"phase1 artifact TIDs mismatch: expected={sorted(producer_tids)} "
            f"observed={sorted(phase1)}"
        )
    if set(phase2) != producer_tids:
        raise ValidationError(
            f"phase2 artifact TIDs mismatch: expected={sorted(producer_tids)} "
            f"observed={sorted(phase2)}"
        )
    if set(final) != final_tids:
        raise ValidationError(
            f"final artifact TIDs mismatch: expected={sorted(final_tids)} "
            f"observed={sorted(final)}"
        )

    for row in final.values():
        validate_final_file(row)
    prefix_proof: list[dict[str, object]] = []
    for tid in target.tids:
        first = phase1[tid]
        second = phase2[tid]
        current = final[tid]
        identities = {
            (row.path, row.device, row.inode) for row in (first, second, current)
        }
        if len(identities) != 1:
            raise ValidationError(
                f"artifact path/device/inode changed for TID {tid}: {identities}"
            )
        if second.size <= first.size or second.lines <= first.lines:
            raise ValidationError(
                f"phase2 artifact did not grow for TID {tid}: "
                f"phase1={first.size}/{first.lines} phase2={second.size}/{second.lines}"
            )
        if current.size <= second.size or current.lines <= second.lines:
            raise ValidationError(
                f"final artifact did not grow after phase2 for TID {tid}: "
                f"phase2={second.size}/{second.lines} final={current.size}/{current.lines}"
            )
        prefix_proof.append(validate_prefix(current, first))
        prefix_proof.append(validate_prefix(current, second))

    raw_streams = [validate_raw_stream(final[tid]) for tid in sorted(final)]

    producer_writes = 0
    expected_per_tid = 2 * target.writes_per_phase
    write_proof: list[dict[str, object]] = []
    for tid in target.tids:
        observed = count_producer_writes(final[tid], target)
        if observed != expected_per_tid:
            raise ValidationError(
                f"producer write count mismatch for TID {tid}: "
                f"expected={expected_per_tid} observed={observed}"
            )
        producer_writes += observed
        write_proof.append(
            {
                "tid": tid,
                "expected": expected_per_tid,
                "observed": observed,
                "exact_count_verified": True,
            }
        )
    if producer_writes != target.total_writes:
        raise ValidationError(
            f"target producer write conservation failed: "
            f"expected={target.total_writes} observed={producer_writes}"
        )
    raw_lines = sum(row.lines for row in final.values())
    return raw_lines, {
        "final_artifacts": [
            {
                "tid": row.tid,
                "path": str(row.path),
                "device": row.device,
                "inode": row.inode,
                "bytes": row.size,
                "lines": row.lines,
                "sha256": row.sha256,
                "verified_before_deletion": True,
            }
            for row in (final[tid] for tid in sorted(final))
        ],
        "prefix_sha256": prefix_proof,
        "producer_writes": write_proof,
        "target_total_writes": target.total_writes,
        "observed_total_producer_writes": producer_writes,
        "producer_write_conservation": True,
        "raw_streams": raw_streams,
    }


def parse_final_counter_line(path: Path, prefix: str) -> dict[str, int]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    matches = [line for line in lines if line.startswith(prefix)]
    if len(matches) != 1:
        raise ValidationError(
            f"expected exactly one {prefix.strip()!r} line in {path}, saw {len(matches)}"
        )
    parsed: dict[str, int] = {}
    for token in matches[0].removeprefix(prefix).split():
        key, separator, value = token.partition("=")
        if separator and value.lstrip("-").isdigit():
            parsed[key] = int(value)
    return parsed


def require_final_zero(stats: dict[str, int], keys: tuple[str, ...], label: str) -> None:
    for key in keys:
        if stats.get(key) != 0:
            raise ValidationError(f"expected final {label} {key}=0, saw {stats.get(key)!r}")


def validate_final_log(
    path: Path, settled: dict[str, object], raw_lines: int
) -> dict[str, object]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lowered = text.lower()
    for pattern in FAILURE_PATTERNS:
        if pattern in lowered:
            raise ValidationError(f"collector log contains failure marker {pattern!r}: {path}")

    threadlet = parse_final_counter_line(path, "nodrop-final threadlet ")
    require_final_zero(
        threadlet,
        (
            "dropped",
            "dropped_ring_full",
            "dropped_not_ready",
            "skipped",
            "filtered",
            "active_threads",
            "invariant_violation",
            "last_error_code",
        ),
        "threadlet",
    )
    if threadlet.get("seen") != raw_lines or threadlet.get("emitted") != raw_lines:
        raise ValidationError(
            f"final threadlet/raw conservation failed: raw={raw_lines} stats={threadlet}"
        )

    stats = parse_final_counter_line(path, "nodrop-final stats ")
    require_final_zero(
        stats,
        (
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
        ),
        "eBPF",
    )
    if stats.get("seen") != raw_lines or stats.get("emitted") != raw_lines:
        raise ValidationError(
            f"final eBPF/raw conservation failed: raw={raw_lines} stats={stats}"
        )

    settled_runtime = status_counts(settled)
    if settled_runtime[0] != raw_lines or settled_runtime[1] != raw_lines:
        raise ValidationError(
            f"settled status/raw conservation failed: raw={raw_lines} "
            f"status={settled_runtime}"
        )
    if require_int(settled, "threadlet_seen") != threadlet["seen"]:
        raise ValidationError("settled and final threadlet counters differ")
    if require_int(settled, "ebpf_seen") != stats["seen"]:
        raise ValidationError("settled and final eBPF counters differ")
    return {
        "raw_lines": raw_lines,
        "settled_seen": settled_runtime[0],
        "settled_emitted": settled_runtime[1],
        "threadlet_seen": threadlet["seen"],
        "threadlet_emitted": threadlet["emitted"],
        "ebpf_seen": stats["seen"],
        "ebpf_emitted": stats["emitted"],
        "drops": 0,
        "invariant_violations": 0,
        "all_layers_equal": True,
    }


def validate_full(args: argparse.Namespace) -> dict[str, object]:
    target = parse_target_log(require_path(args.target_log, "--target-log"))
    status_paths = {
        "ready": require_path(args.status_ready, "--status-ready"),
        "phase1": require_path(args.status_phase1, "--status-phase1"),
        "phase2": require_path(args.status_phase2, "--status-phase2"),
        "settled": require_path(args.status_settled, "--status-settled"),
    }
    status_stability = {
        label: validate_status_stability(label, path)
        for label, path in status_paths.items()
    }
    ready = load_status(status_paths["ready"])
    phase1_status = load_status(status_paths["phase1"])
    phase2_status = load_status(status_paths["phase2"])
    settled = load_status(status_paths["settled"])
    expect_lua = bool(getattr(args, "expect_lua", False))
    validate_status_progression(
        target,
        ready,
        phase1_status,
        phase2_status,
        settled,
        expect_lua=expect_lua,
    )

    liveness_phase1 = parse_liveness(
        require_path(args.liveness_phase1, "--liveness-phase1"), "phase1", target
    )
    liveness_phase2 = parse_liveness(
        require_path(args.liveness_phase2, "--liveness-phase2"), "phase2", target
    )
    liveness_proof = validate_liveness(target, liveness_phase1, liveness_phase2)

    phase1 = parse_artifacts(
        require_path(args.artifacts_phase1, "--artifacts-phase1"), "phase1"
    )
    phase2 = parse_artifacts(
        require_path(args.artifacts_phase2, "--artifacts-phase2"), "phase2"
    )
    final = parse_artifacts(
        require_path(args.artifacts_final, "--artifacts-final"), "final"
    )
    raw_lines, artifact_proof = validate_artifacts(target, phase1, phase2, final)
    conservation = validate_final_log(
        require_path(args.nodrop_log, "--nodrop-log"), settled, raw_lines
    )
    return {
        "schema": "nodrop.watermark.verification/v1",
        "result": "pass",
        "lua_expected": expect_lua,
        "target": {
            "pid": target.pid,
            "threads": target.threads,
            "tids": list(target.tids),
            "buffer_size": target.buffer_size,
            "write_event_bytes": target.write_event_bytes,
            "payload_bytes": target.payload_bytes,
            "writes_per_phase": target.writes_per_phase,
            "total_writes": target.total_writes,
        },
        "status_stability": status_stability,
        "liveness": liveness_proof,
        **artifact_proof,
        "conservation": conservation,
    }


def write_verification_proof(path: Path, proof: dict[str, object]) -> None:
    if not path.is_absolute():
        raise ValidationError(f"proof output path must be absolute: {path}")
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary.write_text(
            json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        temporary.replace(path)
    except OSError as exc:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise ValidationError(f"cannot write verification proof {path}: {exc}") from exc


def main() -> int:
    args = parse_args()
    try:
        proof = validate_full(args)
        write_verification_proof(Path(args.proof_output), proof)
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("PASS: multi-handoff watermark append evidence verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
