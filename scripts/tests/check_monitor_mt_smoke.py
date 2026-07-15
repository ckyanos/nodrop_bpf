#!/usr/bin/env python3
"""Validate the same-process multi-thread monitor regression evidence."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re


FAILURE_PATTERNS = (
    "cannot allocate policy state",
    "cannot open log file",
    "segfault",
    "segmentation fault",
    "core dumped",
)
MONITOR_PROC_PATH = "/proc/nodrop"
CONTROL_PROC_PATH = "/proc/nodrop_bpf"


class ValidationError(RuntimeError):
    """Evidence does not satisfy the monitor regression contract."""


@dataclass(frozen=True)
class TargetRun:
    pid: int
    cpu_a: int
    cpu_b: int
    tids: tuple[int, ...]
    paired_worker_threads: int
    churn_worker_threads: int


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("raw", "lua"), required=True)
    parser.add_argument("--rounds", type=positive_int, required=True)
    parser.add_argument("--writes", type=positive_int, required=True)
    parser.add_argument("--pkey-slots", type=positive_int, default=16)
    parser.add_argument("--status", required=True)
    parser.add_argument("--target-comm")
    parser.add_argument("--status-only", action="store_true")
    parser.add_argument("--settled", action="store_true")
    parser.add_argument("--target-log")
    parser.add_argument("--nodrop-log")
    parser.add_argument("--buf-files-from")
    parser.add_argument("--analysis-files-from")
    parser.add_argument("--initial-maps")
    parser.add_argument("--post-maps")
    parser.add_argument("--post-fds")
    parser.add_argument("--post-status")
    parser.add_argument("--monitor-path")
    return parser.parse_args()


def require_int(values: dict[str, object], key: str) -> int:
    value = values.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"expected integer {key}, saw {value!r}")
    return value


def expected_worker_threads(rounds: int, pkey_slots: int) -> int:
    return max(rounds * 2, pkey_slots + 1)


def parse_target_log(
    path: Path, rounds: int, writes: int, pkey_slots: int
) -> TargetRun:
    text = path.read_text(encoding="utf-8", errors="replace")
    ready_re = re.compile(
        r"^ready pid=(\d+) cpu_a=(\d+) cpu_b=(\d+) "
        r"rounds=(\d+) writes=(\d+) pkey_slots=(\d+) worker_threads=(\d+)$",
        re.MULTILINE,
    )
    round_re = re.compile(
        r"^round=(\d+) tid_a=(\d+) cpu_a=(\d+) "
        r"tid_b=(\d+) cpu_b=(\d+) writes=(\d+)$",
        re.MULTILINE,
    )
    churn_re = re.compile(
        r"^churn=(\d+) tid=(\d+) cpu=(\d+) writes=(\d+)$", re.MULTILINE
    )
    complete_re = re.compile(
        r"^complete rounds=(\d+) paired_worker_threads=(\d+) "
        r"churn_worker_threads=(\d+) worker_threads=(\d+) "
        r"writes_per_thread=(\d+) pkey_slots=(\d+)$",
        re.MULTILINE,
    )

    ready = ready_re.search(text)
    complete = complete_re.search(text)
    if ready is None or complete is None:
        raise ValidationError(f"target lifecycle markers are incomplete: {path}")
    (
        pid,
        cpu_a,
        cpu_b,
        reported_rounds,
        reported_writes,
        reported_pkey_slots,
        reported_workers,
    ) = map(int, ready.groups())
    if cpu_a == cpu_b:
        raise ValidationError(f"target workers used the same CPU: {cpu_a}")
    if (reported_rounds, reported_writes) != (rounds, writes):
        raise ValidationError(
            f"target configuration mismatch: rounds={reported_rounds} "
            f"writes={reported_writes}"
        )
    wanted_workers = expected_worker_threads(rounds, pkey_slots)
    if reported_pkey_slots != pkey_slots or reported_workers != wanted_workers:
        raise ValidationError(
            "target PKEY churn configuration mismatch: "
            f"slots={reported_pkey_slots} workers={reported_workers}"
        )

    rows = [tuple(map(int, match.groups())) for match in round_re.finditer(text)]
    if len(rows) != rounds:
        raise ValidationError(f"expected {rounds} target rounds, saw {len(rows)}")
    tids: list[int] = []
    for expected_round, row in enumerate(rows, 1):
        round_number, tid_a, observed_a, tid_b, observed_b, row_writes = row
        if round_number != expected_round:
            raise ValidationError(f"non-contiguous target round: {row}")
        if observed_a != cpu_a or observed_b != cpu_b or observed_a == observed_b:
            raise ValidationError(f"worker CPU placement mismatch: {row}")
        if tid_a <= 0 or tid_b <= 0 or tid_a == tid_b:
            raise ValidationError(f"invalid worker TIDs: {row}")
        if row_writes != writes:
            raise ValidationError(f"worker write count mismatch: {row}")
        tids.extend((tid_a, tid_b))

    churn_rows = [tuple(map(int, match.groups())) for match in churn_re.finditer(text)]
    wanted_churn = wanted_workers - rounds * 2
    if len(churn_rows) != wanted_churn:
        raise ValidationError(f"expected {wanted_churn} churn workers, saw {len(churn_rows)}")
    for expected_churn, row in enumerate(churn_rows, 1):
        churn_number, tid, observed_cpu, row_writes = row
        wanted_cpu = cpu_a if churn_number % 2 else cpu_b
        if churn_number != expected_churn or observed_cpu != wanted_cpu:
            raise ValidationError(f"invalid churn worker placement: {row}")
        if tid <= 0 or row_writes != writes:
            raise ValidationError(f"invalid churn worker result: {row}")
        tids.append(tid)
    if len(set(tids)) != wanted_workers:
        raise ValidationError(f"worker TIDs were reused: {tids}")

    complete_values = tuple(map(int, complete.groups()))
    if complete_values != (
        rounds,
        rounds * 2,
        wanted_churn,
        wanted_workers,
        writes,
        pkey_slots,
    ):
        raise ValidationError(f"target completion summary mismatch: {complete.groups()}")
    if wanted_workers <= pkey_slots:
        raise ValidationError("worker churn did not exceed the PKEY slot count")
    return TargetRun(
        pid=pid,
        cpu_a=cpu_a,
        cpu_b=cpu_b,
        tids=tuple(tids),
        paired_worker_threads=rounds * 2,
        churn_worker_threads=wanted_churn,
    )


def validate_status(
    status: dict[str, object],
    mode: str,
    expected_threads: int,
    writes: int,
    *,
    settled: bool = False,
    target_comm: str | None = None,
) -> None:
    if target_comm is not None:
        if require_int(status, "mode") != 3:
            raise ValidationError(f"expected comm capture mode: {status}")
        if require_int(status, "target_pid") != 0:
            raise ValidationError(f"comm capture retained target_pid: {status}")
        if status.get("target_comm") != target_comm:
            raise ValidationError(
                f"target comm mismatch: expected={target_comm!r} "
                f"observed={status.get('target_comm')!r}"
            )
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
    for key in ("enabled", "kfunc_ready", "threadlet_ready", "nodrop_bpf_gate"):
        if require_int(status, key) != 1:
            raise ValidationError(f"expected {key}=1: {status}")
    if require_int(status, "seen") <= 0 or require_int(status, "threadlet_seen") <= 0:
        raise ValidationError(f"capture counters did not advance: {status}")
    if settled:
        for key in ("active_threads", "threadlet_active_threads"):
            if require_int(status, key) != 0:
                raise ValidationError(f"settled {key} is not zero: {status}")
        runtime_counts = tuple(
            require_int(status, key) for key in ("seen", "emitted", "dropped")
        )
        ebpf_counts = tuple(
            require_int(status, key)
            for key in ("ebpf_seen", "ebpf_emitted", "ebpf_dropped")
        )
        threadlet_counts = tuple(
            require_int(status, key)
            for key in ("threadlet_seen", "threadlet_emitted", "threadlet_dropped")
        )
        if runtime_counts != ebpf_counts or runtime_counts != threadlet_counts:
            raise ValidationError(
                "settled runtime/eBPF/threadlet counters do not conserve exactly: "
                f"runtime={runtime_counts} ebpf={ebpf_counts} "
                f"threadlet={threadlet_counts}"
            )
        if runtime_counts[0] != runtime_counts[1] or (
            ebpf_counts[0] != ebpf_counts[1]
        ) or (
            threadlet_counts[0] != threadlet_counts[1]
        ):
            raise ValidationError(
                "settled lossless counters do not conserve exactly: "
                f"runtime={runtime_counts} ebpf={ebpf_counts} "
                f"threadlet={threadlet_counts}"
            )

    if mode == "raw":
        if require_int(status, "lua_enabled") != 0:
            raise ValidationError(f"raw case unexpectedly enabled Lua: {status}")
        if status.get("lua_state") not in (None, "disabled"):
            raise ValidationError(f"raw case has unexpected Lua state: {status}")
        return

    for key in ("lua_enabled", "lua_status_available", "lua_ready"):
        if require_int(status, key) != 1:
            raise ValidationError(f"expected {key}=1: {status}")
    if status.get("lua_state") != "ready":
        raise ValidationError(f"Lua case is not ready: {status}")
    for key in (
        "lua_load_errors",
        "lua_init_errors",
        "lua_runtime_errors",
        "lua_unknown_fields",
        "lua_result_errors",
    ):
        if require_int(status, key) != 0:
            raise ValidationError(f"expected {key}=0: {status}")
    seen = require_int(status, "lua_events_seen")
    processed = require_int(status, "lua_events_processed")
    workload_threads = expected_threads - (1 if settled else 0)
    if seen != processed or seen < workload_threads * writes:
        raise ValidationError(
            f"Lua event accounting mismatch: seen={seen} processed={processed}"
        )
    if settled and seen != require_int(status, "threadlet_emitted"):
        raise ValidationError(
            "settled threadlet/Lua counters do not conserve exactly: "
            f"threadlet_emitted={status.get('threadlet_emitted')} lua_seen={seen}"
        )
    if require_int(status, "lua_loads_ok") < expected_threads:
        raise ValidationError(f"not every worker initialized Lua: {status}")
    if require_int(status, "lua_results_emitted") < expected_threads * 2:
        raise ValidationError(f"not every worker emitted Lua results: {status}")


def parse_file_list(path: Path | None) -> list[Path]:
    if path is None:
        return []
    return [Path(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def validate_no_monitor_failure(*paths: Path) -> None:
    for path in paths:
        lowered = path.read_text(encoding="utf-8", errors="replace").lower()
        for pattern in FAILURE_PATTERNS:
            if pattern in lowered:
                raise ValidationError(f"monitor failure marker {pattern!r} in {path}")


def parse_final_stats(path: Path) -> dict[str, int]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    matches = [line for line in lines if line.startswith("nodrop-final stats ")]
    if len(matches) != 1:
        raise ValidationError(f"expected one nodrop-final stats line in {path}")
    stats: dict[str, int] = {}
    for item in matches[0].removeprefix("nodrop-final stats ").split():
        key, separator, value = item.partition("=")
        if separator and value.lstrip("-").isdigit():
            stats[key] = int(value)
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
        "active_threads",
    )
    for key in required_zero:
        if stats.get(key) != 0:
            raise ValidationError(f"expected final {key}=0, saw {stats.get(key)!r}")
    if stats.get("seen", 0) <= 0 or stats.get("seen") != stats.get("emitted"):
        raise ValidationError(f"final seen/emitted mismatch: {stats}")
    return stats


def validate_process_cleanup(
    initial_maps: Path,
    post_maps: Path,
    post_fds: Path,
    post_status: Path,
    monitor_path: str,
) -> None:
    initial_text = initial_maps.read_text(encoding="utf-8", errors="replace")
    post_text = post_maps.read_text(encoding="utf-8", errors="replace")

    def mapped_paths(text: str) -> set[str]:
        paths: set[str] = set()
        for line in text.splitlines():
            fields = line.split(maxsplit=5)
            if len(fields) == 6:
                paths.add(fields[5].removesuffix(" (deleted)"))
        return paths

    initial_paths = mapped_paths(initial_text)
    post_paths = mapped_paths(post_text)
    if monitor_path in initial_text or MONITOR_PROC_PATH in initial_paths:
        raise ValidationError("initial target state already contains monitor mappings")
    if CONTROL_PROC_PATH in initial_paths:
        raise ValidationError("initial target state already contains control mappings")
    if monitor_path in post_text:
        raise ValidationError("monitor image VMA remained after all workers exited")
    if MONITOR_PROC_PATH in post_paths:
        raise ValidationError(
            "monitor data-plane VMA remained after all workers exited"
        )
    if CONTROL_PROC_PATH in post_paths:
        raise ValidationError(
            "monitor control-plane VMA remained after all workers exited"
        )

    status_text = post_status.read_text(encoding="utf-8", errors="replace")
    state = re.search(r"^State:\s+(\S+)", status_text, re.MULTILINE)
    threads = re.search(r"^Threads:\s+(\d+)", status_text, re.MULTILINE)
    if state is None or state.group(1) != "T" or threads is None:
        raise ValidationError("post-worker target status is incomplete")
    if int(threads.group(1)) != 1:
        raise ValidationError(
            f"workers remained after completion: Threads={threads.group(1)}"
        )

    for line in post_fds.read_text(encoding="utf-8", errors="replace").splitlines():
        _, separator, target = line.partition("\t")
        if not separator:
            continue
        target = target.removesuffix(" (deleted)")
        if target == MONITOR_PROC_PATH:
            raise ValidationError(
                f"monitor data-plane fd remained after worker exit: {line}"
            )
        if target == CONTROL_PROC_PATH:
            raise ValidationError(
                f"monitor control-plane fd remained after worker exit: {line}"
            )


def tid_from_artifact(path: Path, suffix: str) -> int:
    match = re.fullmatch(rf"(\d+)-\d+{re.escape(suffix)}", path.name)
    if match is None:
        raise ValidationError(f"unexpected monitor artifact name: {path}")
    return int(match.group(1))


def validate_buf_files(
    paths: list[Path],
    target: TargetRun,
    writes: int,
    expected_events: int,
) -> None:
    by_tid: dict[int, list[Path]] = {}
    for path in paths:
        if not path.is_file() or path.stat().st_size == 0:
            raise ValidationError(f"missing or empty .buf artifact: {path}")
        by_tid.setdefault(tid_from_artifact(path, ".buf"), []).append(path)
    expected_tids = set(target.tids) | {target.pid}
    if set(by_tid) != expected_tids:
        raise ValidationError(
            f".buf TIDs do not match target threads: files={sorted(by_tid)} "
            f"threads={sorted(expected_tids)}"
        )
    total_lines = 0
    for tid in expected_tids:
        if len(by_tid[tid]) != 1:
            raise ValidationError(f"expected one .buf for TID {tid}: {by_tid[tid]}")
        text = by_tid[tid][0].read_text(encoding="utf-8", errors="strict")
        total_lines += len(text.splitlines())
        if tid == target.pid:
            exits = re.findall(
                rf"^\d+ {tid} \(\d+\): exit_group\(code=-?\d+\)$",
                text,
                re.MULTILINE,
            )
            if len(exits) != 1:
                raise ValidationError(
                    f"expected one main-thread exit_group for TID {tid}, "
                    f"saw {len(exits)}"
                )
            continue
        write_re = re.compile(
            rf"^\d+ {tid} \(\d+\): write\(fd=\d+, size=1, res=1, data=m\)$",
            re.MULTILINE,
        )
        observed = len(write_re.findall(text))
        if observed != writes:
            raise ValidationError(
                f"expected {writes} writes for TID {tid}, saw {observed}"
            )
        exits = re.findall(
            rf"^\d+ {tid} \(\d+\): exit\(code=-?\d+\)$",
            text,
            re.MULTILINE,
        )
        if len(exits) != 1:
            raise ValidationError(
                f"expected one worker exit for TID {tid}, saw {len(exits)}"
            )
    if total_lines != expected_events:
        raise ValidationError(
            f"raw .buf lines do not conserve emitted events: "
            f"lines={total_lines} emitted={expected_events}"
        )


def validate_analysis_files(
    paths: list[Path],
    target: TargetRun,
    writes: int,
    expected_events: int,
    expected_results: int,
) -> None:
    by_tid: dict[int, list[Path]] = {}
    generations: set[str] = set()
    for path in paths:
        if not path.is_file() or path.stat().st_size == 0:
            raise ValidationError(f"missing or empty analysis artifact: {path}")
        by_tid.setdefault(tid_from_artifact(path, ".analysis.jsonl"), []).append(path)
    expected_tids = set(target.tids) | {target.pid}
    if set(by_tid) != expected_tids:
        raise ValidationError(
            f"analysis TIDs do not match target threads: files={sorted(by_tid)} "
            f"threads={sorted(expected_tids)}"
        )
    total_events = 0
    total_results = 0
    for tid in expected_tids:
        if len(by_tid[tid]) != 1:
            raise ValidationError(
                f"expected one analysis file for TID {tid}: {by_tid[tid]}"
            )
        rows: list[dict[str, object]] = []
        for line in by_tid[tid][0].read_text(encoding="utf-8").splitlines():
            if len(line.encode("utf-8")) + 1 > 4096:
                raise ValidationError(f"analysis line exceeds 4096 bytes: {by_tid[tid][0]}")
            row = json.loads(line)
            if row.get("schema") != "nodrop.lua.result/v2":
                raise ValidationError(f"unexpected Lua schema: {row}")
            if row.get("policy") != "syscall_count.lua" or row.get("tid") != tid:
                raise ValidationError(f"analysis identity mismatch: {row}")
            if row.get("tgid") != target.pid:
                raise ValidationError(f"analysis TGID mismatch: {row}")
            generation = row.get("capture_generation")
            if not isinstance(generation, str) or not generation.isdigit() or generation == "0":
                raise ValidationError(f"invalid capture generation: {row}")
            generations.add(generation)
            rows.append(row)
        total_results += len(rows)
        summaries = [row for row in rows if row.get("type") == "syscall_summary"]
        writes_rows = [
            row
            for row in rows
            if row.get("type") == "syscall_count"
            and isinstance(row.get("fields"), dict)
            and row["fields"].get("syscall") == "write"
        ]
        if len(summaries) != 1:
            raise ValidationError(f"missing syscall_count result for TID {tid}: {rows}")
        summary_fields = summaries[0].get("fields")
        if not isinstance(summary_fields, dict):
            raise ValidationError(f"invalid syscall_count fields for TID {tid}")
        total_events += require_int(summary_fields, "total")
        if tid != target.pid:
            if len(writes_rows) != 1:
                raise ValidationError(
                    f"missing worker write result for TID {tid}: {rows}"
                )
            write_fields = writes_rows[0].get("fields")
            if not isinstance(write_fields, dict):
                raise ValidationError(f"invalid syscall_count fields for TID {tid}")
            if require_int(summary_fields, "total") < writes:
                raise ValidationError(f"syscall summary is incomplete for TID {tid}")
            if require_int(write_fields, "count") != writes:
                raise ValidationError(f"write result is incomplete for TID {tid}")
    if len(generations) != 1:
        raise ValidationError(f"worker results crossed capture generations: {generations}")
    if total_events != expected_events:
        raise ValidationError(
            f"Lua summaries do not conserve processed events: "
            f"summaries={total_events} processed={expected_events}"
        )
    if total_results != expected_results:
        raise ValidationError(
            f"analysis JSONL lines do not conserve emitted results: "
            f"lines={total_results} results={expected_results}"
        )


def validate_case(
    *,
    mode: str,
    rounds: int,
    writes: int,
    status_path: Path,
    target_log: Path,
    nodrop_log: Path,
    buf_list: Path,
    analysis_list: Path | None = None,
    initial_maps: Path,
    post_maps: Path,
    post_fds: Path,
    post_status: Path,
    monitor_path: str,
    target_comm: str,
    pkey_slots: int = 16,
) -> None:
    target = parse_target_log(target_log, rounds, writes, pkey_slots)
    status = json.loads(status_path.read_text(encoding="utf-8"))
    validate_status(
        status,
        mode,
        len(target.tids) + 1,
        writes,
        settled=True,
        target_comm=target_comm,
    )
    validate_no_monitor_failure(target_log, nodrop_log)
    final_stats = parse_final_stats(nodrop_log)
    status_ebpf = tuple(
        require_int(status, key)
        for key in ("ebpf_seen", "ebpf_emitted", "ebpf_dropped")
    )
    log_ebpf = tuple(final_stats[key] for key in ("seen", "emitted", "dropped"))
    if status_ebpf != log_ebpf:
        raise ValidationError(
            "settled status/final collector counters differ: "
            f"status={status_ebpf} final={log_ebpf}"
        )
    validate_process_cleanup(
        initial_maps, post_maps, post_fds, post_status, monitor_path
    )
    validate_buf_files(
        parse_file_list(buf_list),
        target,
        writes,
        require_int(status, "threadlet_emitted"),
    )
    analysis_paths = parse_file_list(analysis_list)
    if mode == "lua":
        validate_analysis_files(
            analysis_paths,
            target,
            writes,
            require_int(status, "lua_events_processed"),
            require_int(status, "lua_results_emitted"),
        )
    elif analysis_paths:
        raise ValidationError(f"raw case unexpectedly emitted analysis: {analysis_paths}")


def main() -> int:
    args = parse_args()
    status_path = Path(args.status)
    status = json.loads(status_path.read_text(encoding="utf-8"))
    workers = expected_worker_threads(args.rounds, args.pkey_slots)
    expected_threads = workers + (1 if args.settled or not args.status_only else 0)
    validate_status(
        status,
        args.mode,
        expected_threads,
        args.writes,
        settled=args.settled or not args.status_only,
        target_comm=args.target_comm,
    )
    if args.status_only:
        print(f"PASS: monitor multi-thread {args.mode} status is ready")
        return 0
    required = {
        "--target-log": args.target_log,
        "--nodrop-log": args.nodrop_log,
        "--buf-files-from": args.buf_files_from,
        "--initial-maps": args.initial_maps,
        "--post-maps": args.post_maps,
        "--post-fds": args.post_fds,
        "--post-status": args.post_status,
        "--monitor-path": args.monitor_path,
        "--target-comm": args.target_comm,
    }
    missing = [name for name, value in required.items() if not value]
    if args.mode == "lua" and not args.analysis_files_from:
        missing.append("--analysis-files-from")
    if missing:
        raise SystemExit(f"full validation requires: {', '.join(missing)}")
    validate_case(
        mode=args.mode,
        rounds=args.rounds,
        writes=args.writes,
        status_path=status_path,
        target_log=Path(args.target_log),
        nodrop_log=Path(args.nodrop_log),
        buf_list=Path(args.buf_files_from),
        analysis_list=(
            Path(args.analysis_files_from) if args.analysis_files_from else None
        ),
        initial_maps=Path(args.initial_maps),
        post_maps=Path(args.post_maps),
        post_fds=Path(args.post_fds),
        post_status=Path(args.post_status),
        monitor_path=args.monitor_path,
        target_comm=args.target_comm,
        pkey_slots=args.pkey_slots,
    )
    print(
        f"PASS: monitor multi-thread {args.mode} regression "
        f"rounds={args.rounds} workers={workers} writes={args.writes}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValidationError, json.JSONDecodeError, OSError) as error:
        raise SystemExit(f"FAIL: {error}") from error
