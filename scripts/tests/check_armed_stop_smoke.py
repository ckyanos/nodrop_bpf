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


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--map-only", action="store_true")
    parser.add_argument("--status-only", action="store_true")
    parser.add_argument("--lua-post-status-only", action="store_true")
    parser.add_argument("--expect-lua", action="store_true")
    parser.add_argument("--map-file")
    parser.add_argument("--expect-tid", type=int, action="append")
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
    parser.add_argument("--status-post-monitor")
    parser.add_argument("--status-disabled")
    parser.add_argument("--completion-receipt")
    parser.add_argument("--armed-before-stop")
    parser.add_argument("--armed-pending")
    parser.add_argument("--armed-after-probe")
    parser.add_argument("--armed-post-monitor")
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


def validate_map_tids(path: Path, expected_tids: tuple[int, ...]) -> None:
    tids = parse_armed_tids(path)
    expected = tuple(sorted(expected_tids))
    if tids != expected:
        raise ValidationError(
            f"expected exactly armed TIDs {list(expected)}, saw {list(tids)} in {path}"
        )


def validate_map(path: Path, expected_tid: int) -> None:
    validate_map_tids(path, (expected_tid,))


def parse_target(path: Path, *, expect_lua: bool = False) -> dict[str, int | str]:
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

    guard_ready = re.findall(
        r"^lua-guard-ready tid=(\d+) gate_fd=(\d+) release_fd=(\d+)$",
        text,
        re.MULTILINE,
    )
    guard_started = re.findall(
        r"^lua-guard-started tid=(\d+)$", text, re.MULTILINE
    )
    guard_complete = re.findall(
        r"^lua-guard-complete tid=(\d+) read_rc=(-?\d+) byte=(.)$",
        text,
        re.MULTILINE,
    )
    if not expect_lua:
        if guard_ready or guard_started or guard_complete:
            raise ValidationError("raw target unexpectedly contains Lua guard markers")
        return values

    if len(guard_ready) != 1:
        raise ValidationError(f"invalid lua-guard-ready marker: {guard_ready}")
    guard_tid, guard_gate_fd, guard_release_fd = map(int, guard_ready[0])
    if guard_tid <= 0 or guard_gate_fd < 0 or guard_release_fd < 0:
        raise ValidationError(f"invalid Lua guard identity: {guard_ready[0]}")
    if guard_tid in {
        int(values["pid"]),
        int(values["blocker_tid"]),
        int(values["probe_tid"]),
    }:
        raise ValidationError(f"Lua guard TID is not distinct: {guard_tid}")
    if guard_started != [str(guard_tid)]:
        raise ValidationError(f"invalid lua-guard-started marker: {guard_started}")
    if guard_complete != [(str(guard_tid), "1", "G")]:
        raise ValidationError(f"invalid lua-guard-complete marker: {guard_complete}")
    marker_order = (
        text.find("lua-guard-ready "),
        ready.start(),
        text.find("blocker-started "),
        text.find("lua-guard-started "),
        text.find("blocker-complete "),
        text.find("lua-guard-complete "),
        text.find(f"complete probe_calls={values['probe_calls']}"),
    )
    if marker_order != tuple(sorted(marker_order)):
        raise ValidationError(f"Lua guard markers are out of order: {marker_order}")
    values.update(
        {
            "guard_tid": guard_tid,
            "guard_gate_fd": guard_gate_fd,
            "guard_release_fd": guard_release_fd,
        }
    )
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
                raise ValidationError(
                    f"probe or pre-exit event advanced {key}: {status}"
                )


def validate_core_event_count(status: dict[str, object], expected_events: int) -> None:
    layers = {
        "runtime": tuple(require_int(status, key) for key in ("seen", "emitted")),
        "ebpf": tuple(
            require_int(status, key) for key in ("ebpf_seen", "ebpf_emitted")
        ),
        "threadlet": tuple(
            require_int(status, key)
            for key in ("threadlet_seen", "threadlet_emitted")
        ),
    }
    expected = (expected_events, expected_events)
    if any(value != expected for value in layers.values()):
        raise ValidationError(
            f"expected exactly {expected_events} completed lossless events: {layers}"
        )


def validate_lua_pending_status(status: dict[str, object], *, name: str) -> None:
    if require_int(status, "lua_enabled") != 1:
        raise ValidationError(f"{name} expected lua_enabled=1: {status}")
    if require_int(status, "lua_status_available") != 1:
        raise ValidationError(f"{name} expected Lua status ABI availability: {status}")
    if status.get("lua_state") != "pending" or require_int(status, "lua_ready") != 0:
        raise ValidationError(f"{name} expected Lua pending before handoff: {status}")
    for key in LUA_COUNTER_FIELDS:
        if require_int(status, key) != 0:
            raise ValidationError(f"{name} expected {key}=0 before handoff: {status}")


def validate_lua_post_status(status: dict[str, object], *, comm: str) -> None:
    validate_open_status(status, comm=comm, expected_zero_events=False)
    validate_core_event_count(status, 1)
    if require_int(status, "lua_enabled") != 1:
        raise ValidationError(f"post-monitor expected lua_enabled=1: {status}")
    if require_int(status, "lua_status_available") != 1:
        raise ValidationError(f"post-monitor expected Lua status ABI availability: {status}")
    if status.get("lua_state") != "ready" or require_int(status, "lua_ready") != 1:
        raise ValidationError(f"post-monitor expected Lua ready state: {status}")
    if require_int(status, "lua_loads_ok") <= 0:
        raise ValidationError(f"post-monitor expected lua_loads_ok>0: {status}")
    seen = require_int(status, "lua_events_seen")
    processed = require_int(status, "lua_events_processed")
    if (seen, processed) != (1, 1):
        raise ValidationError(
            "post-monitor expected exactly one Lua event to be processed: "
            f"seen={seen} processed={processed}"
        )
    for key in LUA_ERROR_FIELDS:
        if require_int(status, key) != 0:
            raise ValidationError(f"post-monitor expected {key}=0: {status}")
    if require_int(status, "lua_results_emitted") < 0:
        raise ValidationError(f"post-monitor has negative Lua result count: {status}")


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


def validate_collector(
    path: Path,
    blocker_tid: int,
    *,
    allowed_wait_tids: tuple[int, ...] | None = None,
    expected_events: int = 1,
) -> tuple[dict[str, int], tuple[int, ...]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    waits = tuple(
        int(value)
        for value in re.findall(
            r"^nodrop-bpf-drain=armed-wait tid=(\d+)$", text, re.MULTILINE
        )
    )
    allowed_waits = set(allowed_wait_tids or (blocker_tid,))
    if not waits or any(tid not in allowed_waits for tid in waits):
        raise ValidationError(
            f"armed-wait markers contain unrelated TIDs; allowed={sorted(allowed_waits)} "
            f"saw={waits}"
        )
    first_wait = re.search(
        r"^nodrop-bpf-drain=armed-wait tid=\d+$", text, re.MULTILINE
    )
    if first_wait is None:
        raise ValidationError("collector armed-wait marker missing")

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
            raise ValidationError(f"collector marker missing: {marker}")
        positions.append(position)
    positions.insert(3, first_wait.start())
    if positions != sorted(positions):
        raise ValidationError(f"collector shutdown markers are out of order: {positions}")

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
    if (ebpf.get("seen"), ebpf.get("emitted")) != (
        expected_events,
        expected_events,
    ):
        raise ValidationError(
            f"final eBPF counters do not conserve {expected_events} events: {ebpf}"
        )

    threadlet = tuple(int(value) for value in threadlet_matches[0].groups())
    if threadlet != (
        expected_events,
        expected_events,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ):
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


def validate_raw_file(
    path: Path, *, tid: int, expected_byte: str, expected_fd: int | None = None
) -> None:
    if not path.is_file():
        raise ValidationError(f"raw artifact is missing: {path}")
    lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    if len(lines) != 1:
        raise ValidationError(f"expected exactly one raw event, saw {len(lines)} in {path}")
    fd_pattern = str(expected_fd) if expected_fd is not None else r"\d+"
    event = re.fullmatch(
        rf"\d+ {tid} \(\d+\): "
        rf"read\(fd={fd_pattern}, size=1, res=1, data={re.escape(expected_byte)}\)",
        lines[0],
    )
    if event is None:
        raise ValidationError(f"unexpected raw event: {lines[0]!r}")
    if not path.name.startswith(f"{tid}-") or not path.name.endswith(".buf"):
        raise ValidationError(f"raw artifact identity does not match TID {tid}: {path}")


def validate_raw(
    paths: list[Path], target: dict[str, int | str], *, expect_lua: bool = False
) -> None:
    expected_count = 2 if expect_lua else 1
    if len(paths) != expected_count:
        raise ValidationError(
            f"expected {expected_count} raw artifact(s), saw {paths}"
        )
    blocker_tid = int(target["blocker_tid"])
    by_tid: dict[int, Path] = {}
    for path in paths:
        matched = re.fullmatch(r"(\d+)-.+\.buf", path.name)
        if matched is None:
            raise ValidationError(f"raw artifact name has no TID identity: {path}")
        tid = int(matched.group(1))
        if tid in by_tid:
            raise ValidationError(f"duplicate raw artifact for TID {tid}: {paths}")
        by_tid[tid] = path
    expected_tids = {blocker_tid}
    if expect_lua:
        expected_tids.add(int(target["guard_tid"]))
    if set(by_tid) != expected_tids:
        raise ValidationError(
            f"raw artifact TIDs do not match target: expected={sorted(expected_tids)} "
            f"saw={sorted(by_tid)}"
        )
    validate_raw_file(by_tid[blocker_tid], tid=blocker_tid, expected_byte="R")
    if expect_lua:
        guard_tid = int(target["guard_tid"])
        validate_raw_file(
            by_tid[guard_tid],
            tid=guard_tid,
            expected_byte="G",
            expected_fd=int(target["guard_release_fd"]),
        )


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


def validate_completion_receipt(path: Path, *, expected_events: int = 1) -> None:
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
    if numeric["ebpf_seen"] != expected_events:
        raise ValidationError(
            f"completion receipt expected {expected_events} events: {numeric}"
        )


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
    expect_lua = bool(getattr(args, "expect_lua", False))
    target_log = require_path(args.target_log, "--target-log")
    collector_log = require_path(args.collector_log, "--collector-log")
    target = parse_target(target_log, expect_lua=expect_lua)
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
    for index, status in enumerate(statuses):
        validate_open_status(status, comm=comm)
        if expect_lua:
            validate_lua_pending_status(status, name=f"pre-handoff status {index}")

    post_monitor_status: dict[str, object] | None = None
    if expect_lua:
        post_monitor_status = parse_status(
            require_path(
                getattr(args, "status_post_monitor", None),
                "--status-post-monitor",
            )
        )
        validate_lua_post_status(post_monitor_status, comm=comm)

    collector_pids = {require_int(status, "collector_pid") for status in statuses}
    if post_monitor_status is not None:
        collector_pids.add(require_int(post_monitor_status, "collector_pid"))
    if len(collector_pids) != 1:
        raise ValidationError(f"collector identity changed during drain: {collector_pids}")

    expected_pre_map_tids = (blocker_tid,)
    if expect_lua:
        expected_pre_map_tids = (blocker_tid, int(target["guard_tid"]))
    for value, name in (
        (args.armed_before_stop, "--armed-before-stop"),
        (args.armed_pending, "--armed-pending"),
        (args.armed_after_probe, "--armed-after-probe"),
    ):
        validate_map_tids(require_path(value, name), expected_pre_map_tids)

    if expect_lua:
        validate_map(
            require_path(
                getattr(args, "armed_post_monitor", None),
                "--armed-post-monitor",
            ),
            int(target["guard_tid"]),
        )

    expected_events = 2 if expect_lua else 1
    allowed_wait_tids = (
        (blocker_tid, int(target["guard_tid"]))
        if expect_lua
        else (blocker_tid,)
    )
    validate_collector(
        collector_log,
        blocker_tid,
        allowed_wait_tids=allowed_wait_tids,
        expected_events=expected_events,
    )
    validate_raw(
        parse_file_list(require_path(args.buf_files_from, "--buf-files-from")),
        target,
        expect_lua=expect_lua,
    )
    validate_disabled_status(
        require_path(args.status_disabled, "--status-disabled")
    )
    validate_completion_receipt(
        require_path(args.completion_receipt, "--completion-receipt"),
        expected_events=expected_events,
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
        focused_modes = sum(
            int(enabled)
            for enabled in (args.map_only, args.status_only, args.lua_post_status_only)
        )
        if focused_modes > 1:
            raise ValidationError("focused checker modes are mutually exclusive")
        if args.map_only:
            path = require_path(args.map_file, "--map-file")
            if not args.expect_tid or any(tid <= 0 for tid in args.expect_tid):
                raise ValidationError(
                    "--map-only requires one or more positive --expect-tid values"
                )
            validate_map_tids(path, tuple(args.expect_tid))
        elif args.lua_post_status_only:
            path = require_path(args.status_file, "--status-file")
            if not args.expected_comm:
                raise ValidationError(
                    "--lua-post-status-only requires --expected-comm"
                )
            validate_lua_post_status(parse_status(path), comm=args.expected_comm)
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
