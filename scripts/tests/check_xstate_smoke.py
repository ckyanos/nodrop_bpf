#!/usr/bin/env python3
"""Validate runtime XSTATE preservation across monitor handoff boundaries."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
from typing import Iterable


class ValidationError(RuntimeError):
    """XSTATE sentinel evidence does not satisfy the runtime contract."""


CAPABILITY_RE = re.compile(
    r"^xstate-capability fxsave=(supported|unsupported) "
    r"avx=(supported|unsupported)$",
    re.MULTILINE,
)
READY_WATERMARK_RE = re.compile(
    r"^ready pid=(\d+) threads=(1|2) phases=2 buffer_size=\d+ "
    r"write_event_bytes=136 writes_per_phase=(\d+) payload_bytes=80 "
    r"tids=([0-9]+(?:,[0-9]+)?)$",
    re.MULTILINE,
)
READY_STOP_RE = re.compile(
    r"^ready pid=(\d+) blocker_tid=(\d+) probe_tid=(\d+) .* comm=(\S+)$",
    re.MULTILINE,
)
HEX_LENGTHS = {
    "fcw": 4,
    "fsw": 4,
    "ftw": 2,
    "mxcsr": 8,
    "x87_env": 46,
    "x87_regs": 160,
    "xmm": 512,
    "ymm": 512,
}
STATE_COMPONENTS = ("x87_env", "x87_regs", "mxcsr", "xmm", "ymm")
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
DMESG_BAD_RE = re.compile(
    r"Oops|BUG|WARNING|WARN|invalid opcode|segfault|general protection|"
    r"kernel panic|RCU stall|verifier|invalid access|stack bounds|"
    r"unbounded loop|invalid mem size",
    re.IGNORECASE,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-root", required=True)
    parser.add_argument("--proof-output", required=True)
    return parser.parse_args()


def require_file(path: Path, label: str) -> Path:
    if not path.is_file():
        raise ValidationError(f"missing {label}: {path}")
    return path


def parse_tokens(line: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for token in line.split()[1:]:
        key, separator, value = token.partition("=")
        if not separator or not key or not value:
            raise ValidationError(f"malformed XSTATE token: {token!r}")
        if key in values:
            raise ValidationError(f"duplicate XSTATE field {key!r}")
        values[key] = value
    return values


def positive_integer(values: dict[str, str], key: str) -> int:
    value = values.get(key, "")
    if not value.isdigit() or int(value) <= 0:
        raise ValidationError(f"expected positive integer {key}, saw {value!r}")
    return int(value)


def nonnegative_integer(values: dict[str, str], key: str) -> int:
    value = values.get(key, "")
    if not value.isdigit():
        raise ValidationError(f"expected non-negative integer {key}, saw {value!r}")
    return int(value)


def signed_integer(values: dict[str, str], key: str) -> int:
    value = values.get(key, "")
    if not re.fullmatch(r"-?[0-9]+", value):
        raise ValidationError(f"expected integer {key}, saw {value!r}")
    return int(value)


def require_hex(value: str, length: int, label: str) -> None:
    if len(value) != length or re.fullmatch(r"[0-9a-f]+", value) is None:
        raise ValidationError(
            f"invalid {label}: expected {length} lowercase hex characters"
        )


def validate_record(values: dict[str, str], *, avx: str) -> dict[str, object]:
    required = {
        "phase",
        "worker",
        "tid",
        "pattern",
        "avx",
        "result",
        "calls",
        "completed",
        "stack_guard_bytes",
        "stack_guard_mismatches",
        "status",
    }
    required.update(f"{component}_{side}" for component in HEX_LENGTHS for side in ("before", "after"))
    missing = sorted(required - values.keys())
    extra = sorted(values.keys() - required)
    if missing or extra:
        raise ValidationError(f"XSTATE fields mismatch: missing={missing} extra={extra}")

    worker = nonnegative_integer(values, "worker")
    pattern = nonnegative_integer(values, "pattern")
    tid = positive_integer(values, "tid")
    calls = positive_integer(values, "calls")
    completed = nonnegative_integer(values, "completed")
    stack_guard_bytes = positive_integer(values, "stack_guard_bytes")
    stack_guard_mismatches = nonnegative_integer(
        values, "stack_guard_mismatches"
    )
    result = signed_integer(values, "result")
    if worker not in (0, 1) or pattern != worker:
        raise ValidationError(
            f"worker/pattern mismatch: worker={worker} pattern={pattern}"
        )
    if (
        values["status"] != "pass"
        or completed != calls
        or result <= 0
        or stack_guard_bytes != 128
        or stack_guard_mismatches != 0
    ):
        raise ValidationError(
            "sentinel execution failed: "
            f"status={values['status']} calls={calls} completed={completed} "
            f"result={result} stack_guard_bytes={stack_guard_bytes} "
            f"stack_guard_mismatches={stack_guard_mismatches}"
        )
    if values["avx"] != avx:
        raise ValidationError(
            f"record AVX state {values['avx']!r} differs from capability {avx!r}"
        )

    for component, length in HEX_LENGTHS.items():
        before = values[f"{component}_before"]
        after = values[f"{component}_after"]
        if component == "ymm" and avx == "unsupported":
            if before != "unsupported" or after != "unsupported":
                raise ValidationError("unsupported AVX must report YMM as unsupported")
            continue
        require_hex(before, length, f"{component}_before")
        require_hex(after, length, f"{component}_after")
        if before != after:
            raise ValidationError(
                f"{values['phase']} worker={worker} changed {component}"
            )

    expected_fcw = ("027f", "037f")[pattern]
    expected_mxcsr = ("00001f80", "00005f80")[pattern]
    if values["fcw_before"] != expected_fcw:
        raise ValidationError(
            f"pattern {pattern} FCW mismatch: {values['fcw_before']}"
        )
    if values["mxcsr_before"] != expected_mxcsr:
        raise ValidationError(
            f"pattern {pattern} MXCSR mismatch: {values['mxcsr_before']}"
        )
    if values["ftw_before"] != "ff":
        raise ValidationError(
            f"pattern {pattern} did not populate all x87 registers: {values['ftw_before']}"
        )
    if set(values["x87_regs_before"]) == {"0"} or set(values["xmm_before"]) == {"0"}:
        raise ValidationError("sentinel register patterns must not be all zero")
    if avx == "supported" and set(values["ymm_before"]) == {"0"}:
        raise ValidationError("AVX sentinel YMM upper pattern must not be all zero")

    return {
        "phase": values["phase"],
        "worker": worker,
        "tid": tid,
        "pattern": pattern,
        "calls": calls,
        "result": result,
        "fingerprint": state_fingerprint(values),
        "values": values,
    }


def state_fingerprint(values: dict[str, str]) -> str:
    payload = "|".join(values[f"{name}_before"] for name in STATE_COMPONENTS)
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def parse_target_log(path: Path) -> tuple[str, list[dict[str, object]], str]:
    text = require_file(path, "target log").read_text(
        encoding="utf-8", errors="replace"
    )
    capabilities = CAPABILITY_RE.findall(text)
    if len(capabilities) != 1 or capabilities[0][0] != "supported":
        raise ValidationError(f"invalid XSTATE capability evidence in {path}")
    avx = capabilities[0][1]
    records = [
        validate_record(parse_tokens(line), avx=avx)
        for line in text.splitlines()
        if line.startswith("xstate ")
    ]
    if not records:
        raise ValidationError(f"no XSTATE sentinel records in {path}")
    return avx, records, text


def require_cross_thread_isolation(
    records: Iterable[dict[str, object]], *, avx: str, label: str
) -> None:
    by_worker = {int(record["worker"]): record for record in records}
    if set(by_worker) != {0, 1}:
        raise ValidationError(f"{label} must contain workers 0 and 1")
    if by_worker[0]["tid"] == by_worker[1]["tid"]:
        raise ValidationError(f"{label} worker TIDs are not distinct")
    left = by_worker[0]["values"]
    right = by_worker[1]["values"]
    assert isinstance(left, dict) and isinstance(right, dict)
    for component in ("x87_env", "x87_regs", "mxcsr", "xmm"):
        if left[f"{component}_before"] == right[f"{component}_before"]:
            raise ValidationError(
                f"{label} workers share the same {component} sentinel pattern"
            )
    if avx == "supported" and left["ymm_before"] == right["ymm_before"]:
        raise ValidationError(f"{label} workers share the same YMM upper pattern")


def validate_watermark(path: Path) -> dict[str, object]:
    avx, records, text = parse_target_log(path)
    ready = READY_WATERMARK_RE.search(text)
    if ready is None:
        raise ValidationError(f"watermark ready marker missing: {path}")
    threads = int(ready.group(2))
    writes_per_phase = int(ready.group(3))
    tids = tuple(int(value) for value in ready.group(4).split(","))
    if len(tids) != threads:
        raise ValidationError(
            f"watermark ready TID count mismatch: threads={threads} tids={tids}"
        )
    by_key = {(str(record["phase"]), int(record["worker"])): record for record in records}
    expected = {
        (f"watermark-{phase}", worker)
        for phase in (1, 2)
        for worker in range(threads)
    }
    if set(by_key) != expected or len(records) != len(expected):
        raise ValidationError(
            f"watermark sentinel matrix mismatch: expected={sorted(expected)} saw={sorted(by_key)}"
        )
    for phase in (1, 2):
        phase_records = [
            by_key[(f"watermark-{phase}", worker)]
            for worker in range(threads)
        ]
        if threads == 2:
            require_cross_thread_isolation(
                phase_records, avx=avx, label=f"watermark-{phase}"
            )
        for worker, record in enumerate(phase_records):
            if record["tid"] != tids[worker]:
                raise ValidationError(
                    f"watermark worker {worker} TID mismatch: {record['tid']} != {tids[worker]}"
                )
            if record["calls"] != writes_per_phase or record["result"] != 80:
                raise ValidationError(
                    f"watermark worker {worker} syscall result/count mismatch: {record}"
                )
    for worker in range(threads):
        if by_key[("watermark-1", worker)]["fingerprint"] != by_key[("watermark-2", worker)]["fingerprint"]:
            raise ValidationError(
                f"watermark worker {worker} pattern changed between handoffs"
            )
    return {
        "avx": avx,
        "threads": threads,
        "records": len(records),
        "tids": list(tids),
    }


def validate_stop(path: Path) -> dict[str, object]:
    avx, records, text = parse_target_log(path)
    ready = READY_STOP_RE.search(text)
    if ready is None:
        raise ValidationError(f"armed-stop ready marker missing: {path}")
    blocker_tid = int(ready.group(2))
    probe_tid = int(ready.group(3))
    by_phase = {str(record["phase"]): record for record in records}
    if set(by_phase) != {"stop-blocker", "stop-probe"} or len(records) != 2:
        raise ValidationError(f"STOP sentinel matrix mismatch: {sorted(by_phase)}")
    blocker = by_phase["stop-blocker"]
    probe = by_phase["stop-probe"]
    if blocker["worker"] != 0 or blocker["tid"] != blocker_tid or blocker["calls"] != 1:
        raise ValidationError(f"invalid STOP blocker evidence: {blocker}")
    if probe["worker"] != 1 or probe["tid"] != probe_tid or probe["calls"] < 32:
        raise ValidationError(f"invalid STOP probe evidence: {probe}")
    if blocker["result"] != 1 or probe["result"] != 1:
        raise ValidationError("STOP sentinel syscalls did not return one byte")
    require_cross_thread_isolation(records, avx=avx, label="armed-stop")
    return {
        "avx": avx,
        "records": len(records),
        "blocker_tid": blocker_tid,
        "probe_tid": probe_tid,
    }


def integer(status: dict[str, object], key: str) -> int:
    value = status.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"expected integer status field {key}, saw {value!r}")
    return value


def load_status(path: Path) -> dict[str, object]:
    try:
        status = json.loads(require_file(path, "status JSON").read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValidationError(f"invalid status JSON {path}: {exc}") from exc
    if not isinstance(status, dict):
        raise ValidationError(f"status is not an object: {path}")
    return status


def validate_dmesg(path: Path) -> None:
    text = require_file(path, "dmesg delta").read_text(
        encoding="utf-8", errors="replace"
    )
    match = DMESG_BAD_RE.search(text)
    if match is not None:
        raise ValidationError(
            f"dmesg contains disallowed runtime evidence {match.group(0)!r}: {path}"
        )


def validate_watermark_proof(path: Path) -> None:
    try:
        proof = json.loads(
            require_file(path, "watermark conservation proof").read_text(
                encoding="utf-8"
            )
        )
    except json.JSONDecodeError as exc:
        raise ValidationError(f"invalid watermark proof {path}: {exc}") from exc
    conservation = proof.get("conservation") if isinstance(proof, dict) else None
    if (
        not isinstance(proof, dict)
        or proof.get("schema") != "nodrop.watermark.verification/v1"
        or proof.get("result") != "pass"
        or proof.get("producer_write_conservation") is not True
        or not isinstance(conservation, dict)
        or conservation.get("all_layers_equal") is not True
        or conservation.get("drops") != 0
        or conservation.get("invariant_violations") != 0
    ):
        raise ValidationError(f"watermark conservation proof failed: {path}")


def validate_mode_status(path: Path, mode: str) -> None:
    status = load_status(path)
    if mode == "raw":
        if integer(status, "lua_enabled") != 0:
            raise ValidationError(f"raw case unexpectedly enabled Lua: {path}")
        return
    if (
        integer(status, "lua_enabled") != 1
        or integer(status, "lua_status_available") != 1
        or integer(status, "lua_ready") != 1
    ):
        raise ValidationError(f"Lua case did not reach ready state: {path}")
    if status.get("lua_state") != "ready":
        raise ValidationError(f"Lua state is not ready: {path}")
    for key in LUA_ERROR_FIELDS:
        if integer(status, key) != 0:
            raise ValidationError(f"Lua case reported {key}: {path}")
    seen = integer(status, "lua_events_seen") if "lua_events_seen" in status else 0
    processed = (
        integer(status, "lua_events_processed")
        if "lua_events_processed" in status
        else 0
    )
    if seen != processed:
        raise ValidationError(f"Lua seen/processed conservation failed: {path}")


def validate_lua_armed_transition(armed_path: Path, post_monitor_path: Path) -> None:
    armed = load_status(armed_path)
    if (
        integer(armed, "lua_enabled") != 1
        or integer(armed, "lua_status_available") != 1
        or integer(armed, "lua_ready") != 0
        or armed.get("lua_state") != "pending"
    ):
        raise ValidationError(
            f"Lua armed state is not pending before the first monitor: {armed_path}"
        )
    for key in LUA_COUNTER_FIELDS:
        if integer(armed, key) != 0:
            raise ValidationError(
                f"Lua armed state advanced {key} before the first monitor: {armed_path}"
            )

    post_monitor = load_status(post_monitor_path)
    if (
        integer(post_monitor, "lua_enabled") != 1
        or integer(post_monitor, "lua_status_available") != 1
        or integer(post_monitor, "lua_ready") != 1
        or post_monitor.get("lua_state") != "ready"
    ):
        raise ValidationError(
            f"Lua post-monitor state did not become ready: {post_monitor_path}"
        )
    if integer(post_monitor, "lua_loads_ok") <= 0:
        raise ValidationError(
            f"Lua post-monitor state has no successful load: {post_monitor_path}"
        )
    seen = integer(post_monitor, "lua_events_seen")
    processed = integer(post_monitor, "lua_events_processed")
    if seen <= 0 or seen != processed:
        raise ValidationError(
            "Lua post-monitor seen/processed conservation failed: "
            f"seen={seen} processed={processed} path={post_monitor_path}"
        )
    if integer(post_monitor, "lua_results_emitted") < 0:
        raise ValidationError(
            f"Lua post-monitor result count is negative: {post_monitor_path}"
        )
    for key in LUA_ERROR_FIELDS:
        if integer(post_monitor, key) != 0:
            raise ValidationError(
                f"Lua post-monitor state reported {key}: {post_monitor_path}"
            )


def parse_lifecycle(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in require_file(path, "lifecycle evidence").read_text(
        encoding="utf-8", errors="replace"
    ).splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key] = value
    if values.get("final_module") != "absent":
        raise ValidationError(f"module was not restored to absent state: {path}")
    initial_collectors = values.get("initial_collectors", values.get("initial_collector_pids"))
    final_collectors = values.get("final_collectors", values.get("final_collector_pids"))
    if initial_collectors is None or final_collectors != initial_collectors:
        raise ValidationError(f"collector state was not restored: {path}")
    if "rmmod_rc" in values and values["rmmod_rc"] != "0":
        raise ValidationError(f"module unload failed: {path}")
    return values


def validate_evidence(evidence_root: Path) -> dict[str, object]:
    cases: dict[str, object] = {}
    observed_avx: set[str] = set()
    for mode in ("raw", "lua"):
        mode_root = evidence_root / mode
        watermark_root = mode_root / "watermark"
        stop_root = mode_root / "armed-stop"
        stop = validate_stop(stop_root / "target.log")
        observed_avx.add(str(stop["avx"]))
        for threads in (1, 2):
            thread_root = watermark_root / f"threads-{threads}"
            watermark = validate_watermark(thread_root / "target.log")
            observed_avx.add(str(watermark["avx"]))
            validate_mode_status(thread_root / "status.phase1.json", mode)
            validate_watermark_proof(thread_root / "verification.json")
            cases[f"{mode}-watermark-{threads}"] = watermark
        if mode == "raw":
            validate_mode_status(stop_root / "status.armed.json", mode)
        else:
            validate_lua_armed_transition(
                stop_root / "status.armed.json",
                stop_root / "status.post-monitor.json",
            )
        parse_lifecycle(watermark_root / "lifecycle.txt")
        parse_lifecycle(stop_root / "lifecycle.env")
        validate_dmesg(watermark_root / "dmesg.delta.log")
        validate_dmesg(stop_root / "dmesg.delta.log")
        cases[f"{mode}-stop"] = stop
    if len(observed_avx) != 1:
        raise ValidationError(f"AVX capability changed across cases: {observed_avx}")
    return {
        "schema": "nodrop.xstate.sentinel/v2",
        "status": "pass",
        "avx": next(iter(observed_avx)),
        "cases": cases,
    }


def main() -> int:
    args = parse_args()
    try:
        proof = validate_evidence(Path(args.evidence_root))
        output = Path(args.proof_output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(proof, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except (OSError, ValidationError) as exc:
        print(f"FAIL: {exc}")
        return 1
    print(
        "PASS: original-stack guard and x87/MXCSR/XMM"
        + ("/YMM" if proof["avx"] == "supported" else " (YMM unsupported)")
        + " preserved across raw/Lua watermark and STOP handoffs"
    )
    print(f"proof={args.proof_output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
