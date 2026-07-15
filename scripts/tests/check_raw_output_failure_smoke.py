#!/usr/bin/env python3
"""Validate deterministic raw-output reopen-failure VM evidence."""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass
import errno
import hashlib
import json
from pathlib import Path
import re
import stat
import sys
from typing import Any


ARTIFACT_FIELDS = (
    "phase",
    "tid",
    "path",
    "device",
    "inode",
    "uid",
    "mode",
    "bytes",
    "lines",
    "sha256",
)
PROCESS_SCHEMA = "nodrop.raw-output-failure.process/v1"
PROOF_SCHEMA = "nodrop.raw-output-failure.proof/v1"
ZERO_STATUS_FIELDS = (
    "dropped",
    "ebpf_dropped",
    "threadlet_dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "skipped",
    "filtered",
    "attach_fail",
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
NON_WATERMARK_FLUSH_FIELDS = (
    "flush_event_exit",
    "flush_process_exit",
    "flush_stop",
)
HANDOFF_RE = re.compile(
    r"nodrop_bpf: monitor output handoff was not acknowledged "
    r"pid=(?P<pid>\d+) tail=(?P<tail>\d+) nevents=(?P<nevents>\d+)"
)
DMESG_FATAL_RE = re.compile(
    r"Oops|BUG:|WARNING:|invalid opcode|general protection fault|KASAN:|"
    r"KFENCE:|lockdep|RCU stall|segfault|Segmentation fault|invalid access|"
    r"verifier",
    re.IGNORECASE,
)


class ValidationError(RuntimeError):
    """Evidence does not satisfy the failure-path contract."""


@dataclass(frozen=True)
class TargetRun:
    pid: int
    tid: int
    comm: str
    buffer_size: int
    event_bytes: int
    writes_per_phase: int


@dataclass(frozen=True)
class ArtifactRow:
    phase: str
    tid: int
    path: Path
    device: int
    inode: int
    uid: int
    mode: str
    size: int
    lines: int
    sha256: str


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target-log", required=True)
    parser.add_argument("--target-comm", required=True)
    parser.add_argument("--target-uid", required=True, type=int)
    parser.add_argument("--status-ready", required=True)
    parser.add_argument("--status-phase1", required=True)
    parser.add_argument("--status-phase2", required=True)
    parser.add_argument("--status-settled", required=True)
    parser.add_argument("--status-disabled", required=True)
    parser.add_argument("--process-phase1", required=True)
    parser.add_argument("--process-restricted", required=True)
    parser.add_argument("--process-phase2", required=True)
    parser.add_argument("--process-restored", required=True)
    parser.add_argument("--artifact-phase1", required=True)
    parser.add_argument("--artifact-phase2", required=True)
    parser.add_argument("--artifact-final", required=True)
    parser.add_argument("--nodrop-log", required=True)
    parser.add_argument("--dmesg-delta", required=True)
    parser.add_argument("--lifecycle", required=True)
    parser.add_argument("--proof-output", required=True)
    return parser.parse_args(argv)


def require_file(value: str | Path, label: str) -> Path:
    path = Path(value)
    if not path.is_file():
        raise ValidationError(f"{label} is not a file: {path}")
    return path


def read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"cannot read {label} JSON {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{label} JSON is not an object: {path}")
    return value


def require_int(
    mapping: dict[str, Any], key: str, *, minimum: int | None = None
) -> int:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"expected integer {key}, saw {value!r}")
    if minimum is not None and value < minimum:
        raise ValidationError(f"expected {key}>={minimum}, saw {value}")
    return value


def parse_kv_line(line: str, prefix: str) -> dict[str, str]:
    if not line.startswith(prefix):
        raise ValidationError(f"expected {prefix!r} line, saw {line!r}")
    values: dict[str, str] = {}
    for token in line.removeprefix(prefix).split():
        key, separator, value = token.partition("=")
        if not separator or not key or not value:
            raise ValidationError(f"malformed token in {line!r}: {token!r}")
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


def parse_target_log(path: Path, expected_comm: str) -> TargetRun:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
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
    if kv_int(ready, "threads") != 1 or kv_int(ready, "phases") != 2:
        raise ValidationError(f"failure target must use one producer and two phases: {ready}")
    tids = ready.get("tids", "").split(",")
    if len(tids) != 1 or not tids[0].isdigit():
        raise ValidationError(f"ready marker has invalid producer TID: {ready}")
    target = TargetRun(
        pid=kv_int(ready, "pid", minimum=1),
        tid=int(tids[0]),
        comm=expected_comm,
        buffer_size=kv_int(ready, "buffer_size", minimum=1),
        event_bytes=kv_int(ready, "write_event_bytes", minimum=1),
        writes_per_phase=kv_int(ready, "writes_per_phase", minimum=1),
    )
    if target.event_bytes != 136:
        raise ValidationError(
            f"write event ABI size changed: expected=136 observed={target.event_bytes}"
        )
    if target.writes_per_phase * target.event_bytes <= target.buffer_size:
        raise ValidationError("producer phase does not exceed one complete buffer")

    phases: list[int] = []
    for line in checkpoint_lines:
        values = parse_kv_line(line, "checkpoint ")
        phases.append(kv_int(values, "phase", minimum=1))
        if kv_int(values, "pid", minimum=1) != target.pid:
            raise ValidationError(f"checkpoint PID changed: {line}")
        if kv_int(values, "threads") != 1 or kv_int(values, "completed") != 1:
            raise ValidationError(f"checkpoint producer count is invalid: {line}")
        if kv_int(values, "writes_per_thread") != target.writes_per_phase:
            raise ValidationError(f"checkpoint write count changed: {line}")
    if phases != [1, 2]:
        raise ValidationError(f"checkpoint phase order is invalid: {phases}")

    complete = parse_kv_line(complete_lines[0], "complete ")
    if kv_int(complete, "pid", minimum=1) != target.pid:
        raise ValidationError("complete marker PID changed")
    if kv_int(complete, "threads") != 1 or kv_int(complete, "phases") != 2:
        raise ValidationError(f"complete marker topology changed: {complete}")
    if kv_int(complete, "writes_per_phase") != target.writes_per_phase:
        raise ValidationError(f"complete marker write count changed: {complete}")

    open_failures = re.findall(
        r"^Cannot open log file: (?:Permission denied|Operation not permitted)$",
        text,
        re.MULTILINE,
    )
    if len(open_failures) != 1:
        raise ValidationError(
            f"expected exactly one permission-denied raw reopen, saw {len(open_failures)}"
        )
    for marker in (
        "Cannot create log stream",
        "Cannot persist log file",
        "invalid event length in monitor",
        "truncated event header in monitor",
        "restore context ioctl failed",
        "Segmentation fault",
        "core dumped",
    ):
        if marker.lower() in text.lower():
            raise ValidationError(f"target log contains unexpected failure marker: {marker}")
    return target


def status_counts(status: dict[str, Any]) -> tuple[int, int, int]:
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
        raise ValidationError(f"capture counters do not conserve: {runtime}")
    return runtime


def validate_running_status(
    name: str,
    status: dict[str, Any],
    target: TargetRun,
    *,
    failed: bool,
    settled: bool = False,
) -> None:
    if status.get("status") not in (None, "running"):
        raise ValidationError(f"{name} status is not running: {status.get('status')!r}")
    for key in ("enabled", "kfunc_ready", "threadlet_ready", "nodrop_bpf_gate"):
        if require_int(status, key) != 1:
            raise ValidationError(f"{name} expected {key}=1")
    if require_int(status, "mode") != 3 or require_int(status, "target_pid") != 0:
        raise ValidationError(f"{name} is not comm-filter capture mode")
    if status.get("target_comm") != target.comm:
        raise ValidationError(
            f"{name} target comm mismatch: {status.get('target_comm')!r}/{target.comm!r}"
        )
    for key in ZERO_STATUS_FIELDS:
        if require_int(status, key) != 0:
            raise ValidationError(f"{name} expected {key}=0")
    for key in OPTIONAL_ZERO_STATUS_FIELDS:
        if key in status and require_int(status, key) != 0:
            raise ValidationError(f"{name} expected optional {key}=0")
    expected_error = -errno.EIO if failed else 0
    expected_invariant = 1 if failed else 0
    if require_int(status, "last_error_code") != expected_error:
        raise ValidationError(
            f"{name} expected last_error_code={expected_error}: {status}"
        )
    if require_int(status, "invariant_violation") != expected_invariant:
        raise ValidationError(
            f"{name} expected invariant_violation={expected_invariant}: {status}"
        )
    if "lua_enabled" in status and require_int(status, "lua_enabled") != 0:
        raise ValidationError(f"{name} unexpectedly enabled Lua")
    if status.get("lua_state") not in (None, "disabled"):
        raise ValidationError(f"{name} has unexpected Lua state")
    status_counts(status)
    if settled:
        for key in ("active_threads", "threadlet_active_threads"):
            if require_int(status, key) != 0:
                raise ValidationError(f"{name} expected {key}=0")


def validate_disabled_status(status: dict[str, Any]) -> None:
    for key in (
        "enabled",
        "runtime_state",
        "kfunc_ready",
        "threadlet_ready",
        "nodrop_bpf_gate",
        "active_threads",
        "threadlet_active_threads",
        "last_error_code",
        "invariant_violation",
    ):
        if require_int(status, key) != 0:
            raise ValidationError(f"disabled status expected {key}=0: {status}")
    if "collector_alive" in status and require_int(status, "collector_alive") != 0:
        raise ValidationError("disabled status still reports a live collector")


def validate_status_progression(
    target: TargetRun,
    ready: dict[str, Any],
    phase1: dict[str, Any],
    phase2: dict[str, Any],
    settled: dict[str, Any],
    disabled: dict[str, Any],
) -> dict[str, Any]:
    validate_running_status("ready", ready, target, failed=False)
    validate_running_status("phase1", phase1, target, failed=False)
    validate_running_status("phase2", phase2, target, failed=True)
    validate_running_status("settled", settled, target, failed=True, settled=True)
    validate_disabled_status(disabled)

    counts = [status_counts(value)[1] for value in (ready, phase1, phase2, settled)]
    if counts[0] != 0:
        raise ValidationError(f"ready capture counters are not zero: {counts[0]}")
    if counts[1] - counts[0] < target.writes_per_phase:
        raise ValidationError(f"phase1 emitted too few events: {counts}")
    if counts[2] - counts[1] < target.writes_per_phase:
        raise ValidationError(f"phase2 emitted too few events: {counts}")
    if counts[3] < counts[2]:
        raise ValidationError(f"settled emitted counter regressed: {counts}")

    watermarks = [
        require_int(value, "flush_watermark")
        for value in (ready, phase1, phase2, settled)
    ]
    if watermarks[1] <= watermarks[0]:
        raise ValidationError(f"phase1 did not complete a watermark flush: {watermarks}")
    if watermarks[2] <= watermarks[1]:
        raise ValidationError(f"phase2 did not attempt a second watermark flush: {watermarks}")
    if watermarks[3] < watermarks[2]:
        raise ValidationError(f"settled watermark counter regressed: {watermarks}")
    for key in NON_WATERMARK_FLUSH_FIELDS:
        values = [require_int(value, key) for value in (ready, phase1, phase2)]
        if len(set(values)) != 1:
            raise ValidationError(f"{key} changed before target exit: {values}")
    if require_int(settled, "flush_event_exit") <= require_int(
        phase2, "flush_event_exit"
    ):
        raise ValidationError("restored target exit did not produce an exit flush")
    if require_int(settled, "flush_process_exit") != require_int(
        phase2, "flush_process_exit"
    ):
        raise ValidationError("unexpected process-exit flush change")
    if require_int(settled, "flush_stop") != require_int(phase2, "flush_stop"):
        raise ValidationError("stop flush changed before collector teardown")
    return {"emitted": counts, "watermarks": watermarks}


def parse_artifact(path: Path, expected_phase: str) -> ArtifactRow:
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
    if len(rows) != 1:
        raise ValidationError(f"expected one producer artifact in {path}, saw {len(rows)}")
    raw = rows[0]
    if raw["phase"] != expected_phase:
        raise ValidationError(
            f"artifact phase mismatch: expected={expected_phase} saw={raw['phase']!r}"
        )
    numeric: dict[str, int] = {}
    for key, minimum in (
        ("tid", 1),
        ("device", 0),
        ("inode", 1),
        ("uid", 0),
        ("bytes", 1),
        ("lines", 1),
    ):
        value = raw[key]
        if not value.isdigit() or int(value) < minimum:
            raise ValidationError(f"invalid artifact {key}={value!r} in {path}")
        numeric[key] = int(value)
    mode = raw["mode"]
    if re.fullmatch(r"0[0-7]{3}", mode) is None:
        raise ValidationError(f"invalid artifact mode={mode!r} in {path}")
    artifact_path = Path(raw["path"])
    if not artifact_path.is_absolute():
        raise ValidationError(f"artifact path is not absolute: {artifact_path}")
    filename = re.fullmatch(r"(\d+)-\d+\.buf", artifact_path.name)
    if filename is None or int(filename.group(1)) != numeric["tid"]:
        raise ValidationError(
            f"artifact filename does not match producer TID {numeric['tid']}: {artifact_path}"
        )
    digest = raw["sha256"].lower()
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValidationError(f"invalid artifact SHA256: {digest!r}")
    return ArtifactRow(
        phase=expected_phase,
        tid=numeric["tid"],
        path=artifact_path,
        device=numeric["device"],
        inode=numeric["inode"],
        uid=numeric["uid"],
        mode=mode,
        size=numeric["bytes"],
        lines=numeric["lines"],
        sha256=digest,
    )


def file_digest(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    lines = 0
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
                lines += chunk.count(b"\n")
    except OSError as exc:
        raise ValidationError(f"cannot hash final raw file {path}: {exc}") from exc
    return digest.hexdigest(), lines


def artifact_identity(row: ArtifactRow) -> tuple[Any, ...]:
    return (row.tid, row.path, row.device, row.inode, row.uid)


def artifact_content(row: ArtifactRow) -> tuple[Any, ...]:
    return (row.size, row.lines, row.sha256)


def validate_artifacts(
    target: TargetRun,
    phase1: ArtifactRow,
    phase2: ArtifactRow,
    final: ArtifactRow,
    target_uid: int,
) -> dict[str, Any]:
    if any(row.tid != target.tid for row in (phase1, phase2, final)):
        raise ValidationError("artifact TID does not match producer TID")
    if any(row.uid != target_uid for row in (phase1, phase2, final)):
        raise ValidationError("raw file owner does not match target UID")
    if phase1.mode != "0600" or phase2.mode != "0400" or final.mode != "0600":
        raise ValidationError(
            "raw file mode sequence is not 0600->0400->0600: "
            f"{phase1.mode}/{phase2.mode}/{final.mode}"
        )
    if artifact_identity(phase1) != artifact_identity(phase2):
        raise ValidationError("phase2 raw file identity changed during EACCES injection")
    if artifact_content(phase1) != artifact_content(phase2):
        raise ValidationError("phase2 raw file changed despite failed O_WRONLY reopen")
    if artifact_identity(phase2) != artifact_identity(final):
        raise ValidationError("restored exit flush changed the bound raw file identity")
    if final.size <= phase2.size or final.lines <= phase2.lines:
        raise ValidationError(
            "restored target exit did not grow the raw file: "
            f"bytes={phase2.size}->{final.size} lines={phase2.lines}->{final.lines}"
        )

    try:
        status_value = final.path.stat()
    except OSError as exc:
        raise ValidationError(f"cannot stat final raw file {final.path}: {exc}") from exc
    actual = (
        status_value.st_dev,
        status_value.st_ino,
        status_value.st_uid,
        f"0{stat.S_IMODE(status_value.st_mode):03o}",
        status_value.st_size,
    )
    expected = (final.device, final.inode, final.uid, final.mode, final.size)
    if actual != expected:
        raise ValidationError(f"final raw file metadata changed: {actual}/{expected}")
    digest, lines = file_digest(final.path)
    if digest != final.sha256 or lines != final.lines:
        raise ValidationError(
            f"final raw file content changed: sha={digest}/{final.sha256} "
            f"lines={lines}/{final.lines}"
        )
    return {
        "path": str(final.path),
        "device": final.device,
        "inode": final.inode,
        "phase1_bytes": phase1.size,
        "phase2_bytes": phase2.size,
        "final_bytes": final.size,
        "final_sha256": final.sha256,
    }


def file_snapshot(value: dict[str, Any], label: str) -> dict[str, Any]:
    file_value = value.get("file")
    if not isinstance(file_value, dict):
        raise ValidationError(f"{label} process snapshot has no file object")
    for key in ("device", "inode", "uid", "bytes", "lines"):
        require_int(file_value, key, minimum=0 if key in ("device", "uid") else 1)
    for key in ("path", "mode", "sha256"):
        if not isinstance(file_value.get(key), str):
            raise ValidationError(f"{label} file snapshot has invalid {key}")
    if re.fullmatch(r"0[0-7]{3}", file_value["mode"]) is None:
        raise ValidationError(f"{label} file snapshot has invalid mode")
    if re.fullmatch(r"[0-9a-f]{64}", file_value["sha256"]) is None:
        raise ValidationError(f"{label} file snapshot has invalid SHA256")
    return file_value


def validate_process_snapshots(
    paths: list[tuple[str, Path]],
    target: TargetRun,
    target_uid: int,
    artifacts: dict[str, ArtifactRow],
) -> dict[str, Any]:
    expected_modes = {
        "phase1": "0600",
        "restricted": "0400",
        "phase2": "0400",
        "restored": "0600",
    }
    snapshots: dict[str, dict[str, Any]] = {}
    start_ticks: set[str] = set()
    baseline_identity: tuple[Any, ...] | None = None
    baseline_content: tuple[Any, ...] | None = None

    for label, path in paths:
        value = read_json(path, f"process-{label}")
        snapshots[label] = value
        if value.get("schema") != PROCESS_SCHEMA or value.get("phase") != label:
            raise ValidationError(f"{label} process snapshot identity is invalid")
        if require_int(value, "target_pid", minimum=1) != target.pid:
            raise ValidationError(f"{label} process snapshot target PID changed")
        if require_int(value, "tid", minimum=1) != target.tid:
            raise ValidationError(f"{label} process snapshot producer TID changed")
        if value.get("state") != "T":
            raise ValidationError(f"{label} producer was not stopped: {value.get('state')!r}")
        ticks = value.get("start_ticks")
        if not isinstance(ticks, str) or not ticks.isdigit() or int(ticks) <= 0:
            raise ValidationError(f"{label} has invalid start_ticks={ticks!r}")
        start_ticks.add(ticks)

        uids = value.get("uids")
        if not isinstance(uids, dict):
            raise ValidationError(f"{label} process snapshot has no UID object")
        for key in ("real", "effective", "saved", "fs"):
            if require_int(uids, key) != target_uid:
                raise ValidationError(
                    f"{label} expected {key} UID={target_uid}: {uids}"
                )
        cap_eff = value.get("cap_eff")
        if (
            not isinstance(cap_eff, str)
            or re.fullmatch(r"[0-9a-fA-F]{16}", cap_eff) is None
            or int(cap_eff, 16) != 0
        ):
            raise ValidationError(f"{label} producer retained CapEff={cap_eff!r}")
        matching_fds = value.get("matching_output_fds")
        if not isinstance(matching_fds, list) or matching_fds:
            raise ValidationError(f"{label} producer still has the raw file open: {matching_fds}")

        file_value = file_snapshot(value, label)
        if file_value["mode"] != expected_modes[label]:
            raise ValidationError(
                f"{label} expected file mode {expected_modes[label]}, "
                f"saw {file_value['mode']}"
            )
        if require_int(file_value, "uid") != target_uid:
            raise ValidationError(f"{label} raw file owner is not target UID")
        identity = (
            Path(file_value["path"]),
            require_int(file_value, "device"),
            require_int(file_value, "inode", minimum=1),
            require_int(file_value, "uid"),
        )
        content = (
            require_int(file_value, "bytes", minimum=1),
            require_int(file_value, "lines", minimum=1),
            file_value["sha256"],
        )
        if baseline_identity is None:
            baseline_identity = identity
            baseline_content = content
        elif identity != baseline_identity or content != baseline_content:
            raise ValidationError(
                f"{label} raw file changed before restored exit flush: "
                f"identity={identity}/{baseline_identity} "
                f"content={content}/{baseline_content}"
            )

    if len(start_ticks) != 1:
        raise ValidationError(f"producer start_ticks changed across failure: {start_ticks}")

    for label in ("phase1", "phase2"):
        artifact = artifacts[label]
        file_value = snapshots[label]["file"]
        observed = (
            artifact.path,
            artifact.device,
            artifact.inode,
            artifact.uid,
            artifact.mode,
            artifact.size,
            artifact.lines,
            artifact.sha256,
        )
        expected = (
            Path(file_value["path"]),
            require_int(file_value, "device"),
            require_int(file_value, "inode"),
            require_int(file_value, "uid"),
            file_value["mode"],
            require_int(file_value, "bytes"),
            require_int(file_value, "lines"),
            file_value["sha256"],
        )
        if observed != expected:
            raise ValidationError(f"{label} artifact/process snapshots disagree")
    return {"start_ticks": next(iter(start_ticks))}


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line:
            continue
        key, separator, value = line.partition("=")
        if not separator or not key or key in values:
            raise ValidationError(f"invalid lifecycle line: {raw!r}")
        values[key] = value
    return values


def validate_lifecycle(path: Path) -> dict[str, int]:
    values = parse_env_file(path)
    expected = {
        "initial_module": "absent",
        "initial_collector_pids": "none",
        "target_rc": "0",
        "collector_stop_requested": "1",
        "collector_rc": "0",
        "status_disabled_captured": "1",
        "file_mode_restored": "1",
        "rmmod_rc": "0",
        "final_module": "absent",
        "final_collector_pids": "none",
        "control_present_final": "0",
    }
    for key, wanted in expected.items():
        if values.get(key) != wanted:
            raise ValidationError(
                f"lifecycle expected {key}={wanted}, saw {values.get(key)!r}"
            )
    try:
        initial_taint = int(values["initial_taint"])
        final_taint = int(values["final_taint"])
    except (KeyError, ValueError) as exc:
        raise ValidationError("lifecycle has invalid taint evidence") from exc
    if initial_taint & ~final_taint:
        raise ValidationError("final taint cleared an initial taint bit")
    if (final_taint & ~initial_taint) & ~12288:
        raise ValidationError(
            f"unexpected taint growth: initial={initial_taint} final={final_taint}"
        )
    return {"initial_taint": initial_taint, "final_taint": final_taint}


def line_values(text: str, prefix: str) -> dict[str, str]:
    matches = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(matches) != 1:
        raise ValidationError(f"expected one {prefix!r} line, saw {len(matches)}")
    return parse_kv_line(matches[0], prefix)


def line_int(values: dict[str, str], key: str) -> int:
    raw = values.get(key)
    if raw is None or re.fullmatch(r"-?\d+", raw) is None:
        raise ValidationError(f"invalid collector field {key}={raw!r}")
    return int(raw)


def validate_collector_log(path: Path) -> dict[str, int]:
    text = path.read_text(encoding="utf-8", errors="replace")
    markers = (
        "nodrop-bpf-drain=admission-closed",
        "nodrop-bpf-drain=enter-critical-zero",
        "nodrop-bpf-drain=sys-enter-detached",
        "nodrop-bpf-drain=sys-exit-detached",
        "nodrop-bpf-drain=kernel-stop-complete",
        "nodrop-final threadlet ",
        "nodrop-final stats ",
        "nodrop-bpf-drain=runtime-disabled",
    )
    positions: list[int] = []
    for marker in markers:
        position = text.find(marker)
        if position < 0:
            raise ValidationError(f"collector log is missing {marker!r}")
        positions.append(position)
    if positions != sorted(positions):
        raise ValidationError(f"collector teardown markers are out of order: {positions}")
    if "nodrop-bpf-teardown phase=" in text:
        raise ValidationError("collector teardown required a retry")

    threadlet = line_values(text, "nodrop-final threadlet ")
    if line_int(threadlet, "seen") != line_int(threadlet, "emitted"):
        raise ValidationError("final threadlet counters do not conserve")
    for key in (
        "dropped",
        "dropped_ring_full",
        "dropped_not_ready",
        "skipped",
        "filtered",
        "active_threads",
    ):
        if line_int(threadlet, key) != 0:
            raise ValidationError(f"final threadlet expected {key}=0")
    if line_int(threadlet, "invariant_violation") != 1:
        raise ValidationError("final threadlet did not retain invariant evidence")
    if line_int(threadlet, "last_error_code") != -errno.EIO:
        raise ValidationError("final threadlet did not retain -EIO evidence")

    ebpf = line_values(text, "nodrop-final stats ")
    if line_int(ebpf, "seen") != line_int(ebpf, "emitted"):
        raise ValidationError("final eBPF counters do not conserve")
    for key in (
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
    ):
        if line_int(ebpf, key) != 0:
            raise ValidationError(f"final eBPF expected {key}=0")
    if line_int(ebpf, "emitted") != line_int(threadlet, "seen"):
        raise ValidationError("final eBPF/threadlet counters do not hand off exactly")
    return {
        "threadlet_emitted": line_int(threadlet, "emitted"),
        "ebpf_emitted": line_int(ebpf, "emitted"),
    }


def validate_dmesg(path: Path, target: TargetRun) -> dict[str, int]:
    text = path.read_text(encoding="utf-8", errors="replace")
    matches = list(HANDOFF_RE.finditer(text))
    if len(matches) != 1:
        raise ValidationError(
            f"expected exactly one unacknowledged handoff warning, saw {len(matches)}"
        )
    match = matches[0]
    pid = int(match.group("pid"))
    tail = int(match.group("tail"))
    nevents = int(match.group("nevents"))
    if pid != target.tid or tail <= 0 or nevents <= 0:
        raise ValidationError(
            f"invalid handoff warning pid/tail/nevents={pid}/{tail}/{nevents}"
        )
    for line in text.splitlines():
        if DMESG_FATAL_RE.search(line):
            raise ValidationError(f"dmesg contains an unexpected kernel failure: {line}")
    return {"pid": pid, "tail": tail, "nevents": nevents}


def validate_evidence(args: argparse.Namespace) -> dict[str, Any]:
    target = parse_target_log(
        require_file(args.target_log, "target log"), args.target_comm
    )
    status_proof = validate_status_progression(
        target,
        read_json(require_file(args.status_ready, "ready status"), "ready status"),
        read_json(require_file(args.status_phase1, "phase1 status"), "phase1 status"),
        read_json(require_file(args.status_phase2, "phase2 status"), "phase2 status"),
        read_json(require_file(args.status_settled, "settled status"), "settled status"),
        read_json(require_file(args.status_disabled, "disabled status"), "disabled status"),
    )
    artifacts = {
        "phase1": parse_artifact(
            require_file(args.artifact_phase1, "phase1 artifact"), "phase1"
        ),
        "phase2": parse_artifact(
            require_file(args.artifact_phase2, "phase2 artifact"), "phase2"
        ),
        "final": parse_artifact(
            require_file(args.artifact_final, "final artifact"), "final"
        ),
    }
    artifact_proof = validate_artifacts(
        target,
        artifacts["phase1"],
        artifacts["phase2"],
        artifacts["final"],
        args.target_uid,
    )
    process_proof = validate_process_snapshots(
        [
            ("phase1", require_file(args.process_phase1, "phase1 process snapshot")),
            (
                "restricted",
                require_file(args.process_restricted, "restricted process snapshot"),
            ),
            ("phase2", require_file(args.process_phase2, "phase2 process snapshot")),
            (
                "restored",
                require_file(args.process_restored, "restored process snapshot"),
            ),
        ],
        target,
        args.target_uid,
        artifacts,
    )
    collector_proof = validate_collector_log(
        require_file(args.nodrop_log, "collector log")
    )
    dmesg_proof = validate_dmesg(
        require_file(args.dmesg_delta, "dmesg delta"), target
    )
    lifecycle_proof = validate_lifecycle(
        require_file(args.lifecycle, "lifecycle evidence")
    )
    return {
        "schema": PROOF_SCHEMA,
        "target_pid": target.pid,
        "producer_tid": target.tid,
        "target_comm": target.comm,
        "target_uid": args.target_uid,
        "writes_per_phase": target.writes_per_phase,
        "status": status_proof,
        "process": {
            "start_ticks": process_proof["start_ticks"],
            "modes": ["0600", "0400", "0400", "0600"],
            "matching_output_fds": 0,
        },
        "artifact": artifact_proof,
        "handoff": dmesg_proof,
        "collector": collector_proof,
        "lifecycle": lifecycle_proof,
        "verified": True,
    }


def write_proof(path: Path, proof: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.write_text(
        json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    temporary.replace(path)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        proof = validate_evidence(args)
        write_proof(Path(args.proof_output), proof)
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("PASS: raw-output EACCES handoff failure evidence verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
