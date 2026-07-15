#!/usr/bin/env python3
"""Validate deterministic armed-syscall shutdown evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys


class ValidationError(RuntimeError):
    """Evidence does not satisfy the armed-stop contract."""


READY_RE = re.compile(
    r"^ready pid=(\d+) blocker_tid=(\d+) probe_tid=(\d+) "
    r"blocker_gate_fd=(\d+) blocker_release_fd=(\d+) probe_gate_fd=(\d+) "
    r"read_syscall=(\d+) probe_calls=(\d+) comm=(\S+)$",
    re.MULTILINE,
)
EBPF_FINAL_RE = re.compile(r"^nodrop-final stats (?P<body>.+)$", re.MULTILINE)
THREADLET_FINAL_RE = re.compile(
    r"^nodrop-final threadlet seen=(\d+) emitted=(\d+) dropped=(\d+) "
    r"dropped_ring_full=(\d+) dropped_not_ready=(\d+) skipped=(\d+) "
    r"filtered=(\d+) active_threads=(\d+) invariant_violation=(\d+) "
    r"last_error_code=(-?\d+)$",
    re.MULTILINE,
)
BAD_DMESG_RE = re.compile(
    r"Oops|BUG:|WARNING:|invalid opcode|kernel panic|RCU stall|"
    r"general protection fault|KASAN:|KFENCE:|lockdep|segfault|"
    r"verifier|invalid access|stack bounds|unbounded loop|invalid mem size",
    re.IGNORECASE,
)
NODROP_FAILURE_RE = re.compile(r"nodrop_bpf:.*(?:failed|did not complete)", re.IGNORECASE)
EXPECTED_UNSIGNED_MODULE_LINE = (
    "nodrop_bpf: module verification failed: signature and/or required key missing - "
    "tainting kernel"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--map-only", action="store_true")
    parser.add_argument("--status-only", action="store_true")
    parser.add_argument("--map-file")
    parser.add_argument("--expect-tid", type=int)
    parser.add_argument("--status-file")
    parser.add_argument("--expected-comm")
    parser.add_argument("--target-log")
    parser.add_argument("--collector-log")
    parser.add_argument("--first-stop-stdout")
    parser.add_argument("--first-stop-stderr")
    parser.add_argument("--stop-stdout")
    parser.add_argument("--stop-stderr")
    parser.add_argument("--status-ready")
    parser.add_argument("--status-armed")
    parser.add_argument("--status-pending")
    parser.add_argument("--status-pending-stable")
    parser.add_argument("--status-after-probe")
    parser.add_argument("--status-disabled")
    parser.add_argument("--completion-receipt")
    parser.add_argument("--armed-before-stop")
    parser.add_argument("--armed-pending")
    parser.add_argument("--armed-after-probe")
    parser.add_argument("--buf-files-from")
    parser.add_argument("--lifecycle")
    parser.add_argument("--dmesg-delta")
    return parser.parse_args()


def require_path(value: str | None, name: str) -> Path:
    if not value:
        raise ValidationError(f"missing {name}")
    path = Path(value)
    if not path.is_file():
        raise ValidationError(f"missing evidence file for {name}: {path}")
    return path


def require_int(values: dict[str, object], key: str) -> int:
    value = values.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"expected integer {key}, saw {value!r}")
    return value


def parse_key_bytes(value: object) -> bytes:
    if isinstance(value, list):
        parsed = bytearray()
        for item in value:
            if isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255:
                parsed.append(item)
            elif isinstance(item, str) and re.fullmatch(r"0x[0-9a-fA-F]{2}", item):
                parsed.append(int(item, 16))
            else:
                raise ValidationError(f"unsupported bpftool key byte: {item!r}")
        return bytes(parsed)
    if isinstance(value, str):
        compact = value.replace("0x", "").replace(" ", "").replace(":", "")
        try:
            return bytes.fromhex(compact)
        except ValueError as exc:
            raise ValidationError(f"invalid bpftool key string: {value!r}") from exc
    if isinstance(value, dict):
        for key in ("tid", "key"):
            item = value.get(key)
            if isinstance(item, int):
                return item.to_bytes(4, byteorder=sys.byteorder, signed=False)
    raise ValidationError(f"unsupported bpftool key encoding: {value!r}")


def parse_armed_tids(path: Path) -> tuple[int, ...]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid armed map dump: {path}: {exc}") from exc
    if not isinstance(payload, list):
        raise ValidationError(f"armed map dump is not a JSON array: {path}")
    tids: list[int] = []
    for row in payload:
        if not isinstance(row, dict) or "key" not in row:
            raise ValidationError(f"invalid armed map row: {row!r}")
        raw = parse_key_bytes(row["key"])
        if len(raw) != 4:
            raise ValidationError(f"armed map key is not four bytes: {row!r}")
        tids.append(int.from_bytes(raw, byteorder=sys.byteorder, signed=False))
    return tuple(sorted(tids))


def validate_map(path: Path, expected_tid: int) -> None:
    tids = parse_armed_tids(path)
    if tids != (expected_tid,):
        raise ValidationError(
            f"expected exactly armed TID {expected_tid}, saw {list(tids)} in {path}"
        )


def parse_target(path: Path) -> dict[str, int | str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    ready = READY_RE.search(text)
    if ready is None:
        raise ValidationError(f"target ready marker missing: {path}")
    keys = (
        "pid",
        "blocker_tid",
        "probe_tid",
        "blocker_gate_fd",
        "blocker_release_fd",
        "probe_gate_fd",
        "read_syscall",
        "probe_calls",
    )
    values: dict[str, int | str] = {
        key: int(value) for key, value in zip(keys, ready.groups()[:8])
    }
    values["comm"] = ready.group(9)
    if values["pid"] <= 0 or values["blocker_tid"] <= 0 or values["probe_tid"] <= 0:
        raise ValidationError(f"invalid target identities: {values}")
    if values["blocker_tid"] == values["probe_tid"]:
        raise ValidationError(f"target worker TIDs are not distinct: {values}")
    if values["probe_calls"] < 32:
        raise ValidationError(f"probe workload is too small: {values['probe_calls']}")

    blocker = re.findall(r"^blocker-started tid=(\d+)$", text, re.MULTILINE)
    probe = re.findall(
        r"^probe-complete tid=(\d+) calls=(\d+) failures=(\d+)$",
        text,
        re.MULTILINE,
    )
    complete = re.findall(
        r"^blocker-complete tid=(\d+) read_rc=(-?\d+) byte=(.)$",
        text,
        re.MULTILINE,
    )
    if blocker != [str(values["blocker_tid"])]:
        raise ValidationError(f"invalid blocker-started marker: {blocker}")
    if probe != [
        (str(values["probe_tid"]), str(values["probe_calls"]), "0")
    ]:
        raise ValidationError(f"invalid probe completion marker: {probe}")
    if complete != [(str(values["blocker_tid"]), "1", "R")]:
        raise ValidationError(f"invalid blocker completion marker: {complete}")
    if text.count(f"complete probe_calls={values['probe_calls']}") != 1:
        raise ValidationError("target final completion marker missing or duplicated")
    return values


def parse_status(path: Path) -> dict[str, object]:
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"invalid status JSON {path}: {exc}") from exc
    if not isinstance(status, dict):
        raise ValidationError(f"status JSON is not an object: {path}")
    return status


def validate_open_status(
    status: dict[str, object], *, comm: str, expected_zero_events: bool = True
) -> None:
    for key in (
        "enabled",
        "kfunc_ready",
        "threadlet_ready",
        "collector_alive",
        "nodrop_bpf_gate",
    ):
        if require_int(status, key) != 1:
            raise ValidationError(f"expected {key}=1 while drain is pending: {status}")
    if require_int(status, "mode") != 3 or status.get("target_comm") != comm:
        raise ValidationError(f"capture filter does not match target comm {comm!r}: {status}")
    for key in (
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
    ):
        if require_int(status, key) != 0:
            raise ValidationError(f"expected {key}=0: {status}")
    if expected_zero_events:
        for key in (
            "seen",
            "emitted",
            "ebpf_seen",
            "ebpf_emitted",
            "threadlet_seen",
            "threadlet_emitted",
        ):
            if require_int(status, key) != 0:
                raise ValidationError(f"probe or pre-exit event advanced {key}: {status}")


def parse_stats_line(body: str) -> dict[str, int]:
    values: dict[str, int] = {}
    for item in body.split():
        key, separator, raw = item.partition("=")
        if not separator:
            continue
        try:
            values[key] = int(raw)
        except ValueError as exc:
            raise ValidationError(f"invalid final stats token: {item}") from exc
    return values


def validate_collector(path: Path, blocker_tid: int) -> tuple[dict[str, int], tuple[int, ...]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    markers = (
        "nodrop-bpf-drain=admission-closed",
        "nodrop-bpf-drain=enter-critical-zero",
        "nodrop-bpf-drain=sys-enter-detached",
        f"nodrop-bpf-drain=armed-wait tid={blocker_tid}",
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
            raise ValidationError(f"collector marker missing: {marker}")
        positions.append(position)
    if positions != sorted(positions):
        raise ValidationError(f"collector shutdown markers are out of order: {positions}")

    waits = tuple(
        int(value)
        for value in re.findall(r"^nodrop-bpf-drain=armed-wait tid=(\d+)$", text, re.MULTILINE)
    )
    if not waits or any(tid != blocker_tid for tid in waits):
        raise ValidationError(f"armed-wait markers do not identify blocker {blocker_tid}: {waits}")

    ebpf_matches = list(EBPF_FINAL_RE.finditer(text))
    threadlet_matches = list(THREADLET_FINAL_RE.finditer(text))
    if len(ebpf_matches) != 1 or len(threadlet_matches) != 1:
        raise ValidationError(
            "expected exactly one eBPF and one threadlet final stats line"
        )
    ebpf = parse_stats_line(ebpf_matches[0].group("body"))
    required_zero = (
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
    )
    for key in required_zero:
        if ebpf.get(key) != 0:
            raise ValidationError(f"expected final eBPF {key}=0: {ebpf}")
    if (ebpf.get("seen"), ebpf.get("emitted")) != (1, 1):
        raise ValidationError(f"final eBPF counters do not conserve one event: {ebpf}")

    threadlet = tuple(int(value) for value in threadlet_matches[0].groups())
    if threadlet != (1, 1, 0, 0, 0, 0, 0, 0, 0, 0):
        raise ValidationError(
            "final threadlet counters are not lossless and settled: "
            f"seen={threadlet[0]} emitted={threadlet[1]} dropped={threadlet[2]} "
            f"ring_full={threadlet[3]} not_ready={threadlet[4]} "
            f"skipped={threadlet[5]} filtered={threadlet[6]} "
            f"active_threads={threadlet[7]} invariant={threadlet[8]} "
            f"last_error={threadlet[9]}"
        )
    return ebpf, waits


def parse_file_list(path: Path) -> list[Path]:
    return [
        Path(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def validate_raw(paths: list[Path], target: dict[str, int | str]) -> None:
    if len(paths) != 1:
        raise ValidationError(f"expected one raw artifact, saw {paths}")
    path = paths[0]
    if not path.is_file():
        raise ValidationError(f"raw artifact is missing: {path}")
    lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    if len(lines) != 1:
        raise ValidationError(f"expected exactly one raw event, saw {len(lines)} in {path}")
    blocker_tid = int(target["blocker_tid"])
    event = re.fullmatch(
        rf"\d+ {blocker_tid} \(\d+\): "
        r"read\(fd=\d+, size=1, res=1, data=R\)",
        lines[0],
    )
    if event is None:
        raise ValidationError(f"unexpected raw event: {lines[0]!r}")
    if not path.name.startswith(f"{blocker_tid}-") or not path.name.endswith(".buf"):
        raise ValidationError(f"raw artifact identity does not match blocker TID: {path}")


def parse_env(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value
    return values


def validate_lifecycle(path: Path) -> None:
    values = parse_env(path)
    required = {
        "stop_alive_pending": "1",
        "stop_alive_pending_stable": "1",
        "collector_alive_pending": "1",
        "collector_alive_after_probe": "1",
        "collector_alive_after_first_stop": "1",
        "state_present_after_first_stop": "1",
        "completion_receipt_present": "1",
        "first_stop_rc": "75",
        "stop_rc": "0",
        "target_rc": "0",
        "initial_module": "absent",
        "final_module": "absent",
        "initial_collectors": "none",
        "final_collectors": "none",
        "control_present_final": "0",
        "state_file_present_final": "0",
        "rmmod_rc": "0",
    }
    for key, expected in required.items():
        if values.get(key) != expected:
            raise ValidationError(
                f"lifecycle evidence mismatch for {key}: {values.get(key)!r}"
            )
    try:
        initial_taint = int(values.get("initial_taint", ""))
        final_taint = int(values.get("final_taint", ""))
    except ValueError as exc:
        raise ValidationError(f"invalid Guest taint evidence: {values}") from exc
    allowed_module_bits = 12288
    if (final_taint & initial_taint) != initial_taint or (
        final_taint & ~(initial_taint | allowed_module_bits)
    ) != 0:
        raise ValidationError(
            f"Guest taint gained unexpected bits: initial={initial_taint} "
            f"final={final_taint}"
        )


def validate_disabled_status(path: Path) -> None:
    status = parse_status(path)
    expected_zero = (
        "enabled",
        "runtime_state",
        "nodrop_bpf_gate",
        "active_threads",
        "threadlet_active_threads",
        "collector_alive",
        "dropped",
        "ebpf_dropped",
        "threadlet_dropped",
        "attach_fail",
        "invariant_violation",
    )
    for key in expected_zero:
        if require_int(status, key) != 0:
            raise ValidationError(f"disabled status requires {key}=0: {status}")


def validate_completion_receipt(path: Path) -> None:
    values = parse_env(path)
    required = {
        "schema": "nodrop.collector.completion/v1",
        "status": "success",
        "ebpf_dropped": "0",
        "ebpf_skipped": "0",
        "ebpf_attach_fail": "0",
        "threadlet_dropped": "0",
        "threadlet_skipped": "0",
        "threadlet_active_threads": "0",
        "threadlet_invariant_violation": "0",
        "threadlet_flush_stop": "1",
        "enabled": "0",
        "runtime_state": "0",
        "nodrop_bpf_gate": "0",
        "active_threads": "0",
    }
    for key, expected in required.items():
        if values.get(key) != expected:
            raise ValidationError(
                f"completion receipt mismatch for {key}: {values.get(key)!r}"
            )
    run_id = values.get("run_id", "")
    if not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise ValidationError(f"completion receipt run_id is invalid: {run_id!r}")
    numeric = {}
    for key in (
        "ebpf_seen",
        "ebpf_emitted",
        "threadlet_seen",
        "threadlet_emitted",
    ):
        try:
            numeric[key] = int(values[key])
        except (KeyError, ValueError) as exc:
            raise ValidationError(f"completion receipt has invalid {key}") from exc
    if numeric["ebpf_seen"] != numeric["ebpf_emitted"]:
        raise ValidationError(f"eBPF receipt counters do not conserve: {numeric}")
    if numeric["threadlet_seen"] != numeric["threadlet_emitted"]:
        raise ValidationError(f"threadlet receipt counters do not conserve: {numeric}")
    if numeric["ebpf_emitted"] != numeric["threadlet_seen"]:
        raise ValidationError(f"receipt layers do not conserve: {numeric}")


def validate_text_logs(
    first_stop_stdout: Path,
    first_stop_stderr: Path,
    stop_stdout: Path,
    stop_stderr: Path,
    dmesg_delta: Path,
) -> None:
    first_stdout = first_stop_stdout.read_text(encoding="utf-8", errors="replace")
    first_stderr = first_stop_stderr.read_text(encoding="utf-8", errors="replace")
    if first_stdout.strip():
        raise ValidationError(f"first pending stop wrote unexpected stdout: {first_stdout!r}")
    if "pending" not in first_stderr or "collector" not in first_stderr:
        raise ValidationError(
            f"first stop does not report collector drain pending: {first_stderr!r}"
        )
    if re.search(r"failed|SIGKILL", first_stderr, re.IGNORECASE):
        raise ValidationError(f"first pending stop reports failure: {first_stderr!r}")
    stdout = stop_stdout.read_text(encoding="utf-8", errors="replace")
    stderr = stop_stderr.read_text(encoding="utf-8", errors="replace")
    if "nodrop_bpf_ctl stopped" not in stdout:
        raise ValidationError(f"control stop success marker missing: {stdout!r}")
    if re.search(r"failed|error|timeout|timed out|SIGKILL", stderr, re.IGNORECASE):
        raise ValidationError(f"control stop stderr reports failure: {stderr!r}")
    dmesg = dmesg_delta.read_text(encoding="utf-8", errors="replace")
    bad = BAD_DMESG_RE.search(dmesg)
    if bad:
        raise ValidationError(f"dmesg contains failure marker {bad.group(0)!r}")
    for line in dmesg.splitlines():
        if EXPECTED_UNSIGNED_MODULE_LINE in line:
            continue
        bad = NODROP_FAILURE_RE.search(line)
        if bad:
            raise ValidationError(f"dmesg contains project failure {bad.group(0)!r}")


def validate_full(args: argparse.Namespace) -> None:
    target_log = require_path(args.target_log, "--target-log")
    collector_log = require_path(args.collector_log, "--collector-log")
    target = parse_target(target_log)
    comm = str(target["comm"])
    blocker_tid = int(target["blocker_tid"])

    statuses = [
        parse_status(require_path(args.status_ready, "--status-ready")),
        parse_status(require_path(args.status_armed, "--status-armed")),
        parse_status(require_path(args.status_pending, "--status-pending")),
        parse_status(
            require_path(args.status_pending_stable, "--status-pending-stable")
        ),
        parse_status(require_path(args.status_after_probe, "--status-after-probe")),
    ]
    for status in statuses:
        validate_open_status(status, comm=comm)
    collector_pids = {require_int(status, "collector_pid") for status in statuses}
    if len(collector_pids) != 1:
        raise ValidationError(f"collector identity changed during drain: {collector_pids}")

    for value, name in (
        (args.armed_before_stop, "--armed-before-stop"),
        (args.armed_pending, "--armed-pending"),
        (args.armed_after_probe, "--armed-after-probe"),
    ):
        validate_map(require_path(value, name), blocker_tid)

    validate_collector(collector_log, blocker_tid)
    validate_raw(
        parse_file_list(require_path(args.buf_files_from, "--buf-files-from")),
        target,
    )
    validate_disabled_status(
        require_path(args.status_disabled, "--status-disabled")
    )
    validate_completion_receipt(
        require_path(args.completion_receipt, "--completion-receipt")
    )
    validate_lifecycle(require_path(args.lifecycle, "--lifecycle"))
    validate_text_logs(
        require_path(args.first_stop_stdout, "--first-stop-stdout"),
        require_path(args.first_stop_stderr, "--first-stop-stderr"),
        require_path(args.stop_stdout, "--stop-stdout"),
        require_path(args.stop_stderr, "--stop-stderr"),
        require_path(args.dmesg_delta, "--dmesg-delta"),
    )


def main() -> int:
    args = parse_args()
    try:
        if args.map_only:
            path = require_path(args.map_file, "--map-file")
            if args.expect_tid is None or args.expect_tid <= 0:
                raise ValidationError("--map-only requires a positive --expect-tid")
            validate_map(path, args.expect_tid)
        elif args.status_only:
            path = require_path(args.status_file, "--status-file")
            if not args.expected_comm:
                raise ValidationError("--status-only requires --expected-comm")
            validate_open_status(parse_status(path), comm=args.expected_comm)
        else:
            validate_full(args)
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("PASS: armed syscall stop/drain evidence verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
