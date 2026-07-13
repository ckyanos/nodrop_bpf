#!/usr/bin/env python3
"""Validate NoDrop Lua analysis JSONL and optional runtime health status."""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument("--files-from", required=True)
    parser.add_argument("--expect-type", action="append", default=[])
    parser.add_argument("--expect-stage", action="append", default=[])
    parser.add_argument("--min-tids", type=int, default=1)
    parser.add_argument("--allow-empty", action="store_true")
    parser.add_argument("--status")
    parser.add_argument("--state")
    parser.add_argument("--min-counter", action="append", default=[])
    parser.add_argument(
        "--policy-check",
        choices=("syscall_count", "error_rate", "high_rate"),
    )
    return parser.parse_args()


def parse_min_counters(items: list[str]) -> dict[str, int]:
    counters: dict[str, int] = {}
    for item in items:
        key, separator, value = item.partition("=")
        if not separator or not key:
            raise SystemExit(f"invalid --min-counter value: {item}")
        counters[key] = int(value)
    return counters


def require_int(fields: dict[str, object], key: str) -> int:
    value = fields.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemExit(f"expected integer field {key}, saw {value!r}")
    return value


def require_number(fields: dict[str, object], key: str) -> float:
    value = fields.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SystemExit(f"expected numeric field {key}, saw {value!r}")
    value = float(value)
    if not math.isfinite(value):
        raise SystemExit(f"expected finite field {key}, saw {value!r}")
    return value


def check_syscall_count(rows_by_file: dict[Path, list[dict[str, object]]]) -> None:
    for path, rows in rows_by_file.items():
        summaries = [row for row in rows if row["type"] == "syscall_summary"]
        ranked = [row for row in rows if row["type"] == "syscall_count"]
        if len(summaries) != 1:
            raise SystemExit(f"expected one syscall_summary in {path}, saw {len(summaries)}")
        summary = summaries[0]["fields"]
        total = require_int(summary, "total")
        distinct = require_int(summary, "distinct")
        top_n = require_int(summary, "top_n")
        if top_n != 10 or distinct < len(ranked):
            raise SystemExit(f"invalid syscall summary in {path}: {summary}")
        ordered: list[tuple[int, str]] = []
        for expected_rank, row in enumerate(ranked, 1):
            fields = row["fields"]
            if require_int(fields, "rank") != expected_rank:
                raise SystemExit(f"non-contiguous syscall rank in {path}: {fields}")
            count = require_int(fields, "count")
            syscall = fields.get("syscall")
            if count <= 0 or not isinstance(syscall, str) or not syscall:
                raise SystemExit(f"invalid syscall row in {path}: {fields}")
            ordered.append((count, syscall))
        if ordered != sorted(ordered, key=lambda item: (-item[0], item[1])):
            raise SystemExit(f"non-deterministic syscall ordering in {path}: {ordered}")
        if total < sum(count for count, _ in ordered):
            raise SystemExit(f"syscall summary total is smaller than Top N in {path}: {summary}")


def check_error_rate(rows_by_file: dict[Path, list[dict[str, object]]]) -> None:
    for path, rows in rows_by_file.items():
        summaries = [row for row in rows if row["type"] == "error_rate_summary"]
        details = [row for row in rows if row["type"] == "error_rate"]
        if len(summaries) != 1:
            raise SystemExit(f"expected one error_rate_summary in {path}, saw {len(summaries)}")
        names: list[str] = []
        calls_sum = 0
        errors_sum = 0
        for row in details:
            fields = row["fields"]
            name = fields.get("syscall")
            calls = require_int(fields, "calls")
            errors = require_int(fields, "errors")
            rate = require_number(fields, "rate")
            if not isinstance(name, str) or not name or calls <= 0 or not 0 <= errors <= calls:
                raise SystemExit(f"invalid error-rate row in {path}: {fields}")
            if not math.isclose(rate, errors / calls, rel_tol=1e-12, abs_tol=1e-12):
                raise SystemExit(f"incorrect per-syscall error rate in {path}: {fields}")
            names.append(name)
            calls_sum += calls
            errors_sum += errors
        if names != sorted(names):
            raise SystemExit(f"non-deterministic error-rate ordering in {path}: {names}")
        summary = summaries[0]["fields"]
        calls = require_int(summary, "calls")
        errors = require_int(summary, "errors")
        rate = require_number(summary, "rate")
        if calls != calls_sum or errors != errors_sum:
            raise SystemExit(f"error-rate summary mismatch in {path}: {summary}")
        expected_rate = 0.0 if calls == 0 else errors / calls
        if not math.isclose(rate, expected_rate, rel_tol=1e-12, abs_tol=1e-12):
            raise SystemExit(f"incorrect global error rate in {path}: {summary}")


def check_high_rate(rows_by_file: dict[Path, list[dict[str, object]]]) -> None:
    alerts = 0
    for path, rows in rows_by_file.items():
        for row in rows:
            if row["type"] != "high_rate_alert":
                continue
            fields = row["fields"]
            start = int(str(fields.get("window_start_ns", "")))
            end = int(str(fields.get("window_end_ns", "")))
            count = require_int(fields, "count")
            threshold = require_int(fields, "threshold")
            rate = require_number(fields, "rate_per_sec")
            if end - start != 1_000_000_000 or count < threshold or rate != count:
                raise SystemExit(f"invalid high-rate alert in {path}: {fields}")
            alerts += 1
    if alerts == 0:
        raise SystemExit("high-rate policy emitted no validated alerts")


def main() -> int:
    args = parse_args()
    files = [Path(line) for line in Path(args.files_from).read_text().splitlines() if line]
    if not files and not args.allow_empty:
        raise SystemExit("analysis file list is empty")

    types: set[str] = set()
    stages: set[str] = set()
    tids: set[int] = set()
    rows_by_file: dict[Path, list[dict[str, object]]] = {}
    rows = 0
    for path in files:
        if not path.is_file():
            raise SystemExit(f"missing analysis file: {path}")
        parsed_rows: list[dict[str, object]] = []
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            if len(raw_line.encode("utf-8")) + 1 > 4096:
                raise SystemExit(f"analysis line exceeds 4096 bytes: {path}")
            row = json.loads(raw_line)
            if row.get("schema") != "nodrop.lua.result/v1":
                raise SystemExit(f"invalid result schema in {path}: {row}")
            if not isinstance(row.get("policy"), str) or not row["policy"]:
                raise SystemExit(f"invalid policy in {path}: {row}")
            if not isinstance(row.get("type"), str) or not row["type"]:
                raise SystemExit(f"invalid result type in {path}: {row}")
            if not isinstance(row.get("timestamp_ns"), str) or not row["timestamp_ns"].isdigit():
                raise SystemExit(f"invalid timestamp in {path}: {row}")
            if not isinstance(row.get("tid"), int) or row["tid"] <= 0:
                raise SystemExit(f"invalid tid in {path}: {row}")
            fields = row.get("fields")
            if not isinstance(fields, dict) or len(fields) > 32:
                raise SystemExit(f"invalid fields in {path}: {row}")
            for key, value in fields.items():
                if not isinstance(key, str) or not key or len(key.encode("utf-8")) > 64:
                    raise SystemExit(f"invalid field key in {path}: {key!r}")
                if not isinstance(value, (str, int, float, bool)):
                    raise SystemExit(f"invalid field value in {path}: {key}={value!r}")
            rows += 1
            parsed_rows.append(row)
            types.add(row["type"])
            tids.add(row["tid"])
            if isinstance(fields.get("stage"), str):
                stages.add(fields["stage"])
        rows_by_file[path] = parsed_rows

    missing_types = sorted(set(args.expect_type) - types)
    missing_stages = sorted(set(args.expect_stage) - stages)
    if missing_types:
        raise SystemExit(f"missing result types: {missing_types}; saw {sorted(types)}")
    if missing_stages:
        raise SystemExit(f"missing lifecycle stages: {missing_stages}; saw {sorted(stages)}")
    if files and len(tids) < args.min_tids:
        raise SystemExit(f"expected at least {args.min_tids} tids, saw {sorted(tids)}")

    if args.policy_check == "syscall_count":
        check_syscall_count(rows_by_file)
    elif args.policy_check == "error_rate":
        check_error_rate(rows_by_file)
    elif args.policy_check == "high_rate":
        check_high_rate(rows_by_file)

    if args.status:
        status = json.loads(Path(args.status).read_text(encoding="utf-8"))
        if args.state and status.get("lua_state") != args.state:
            raise SystemExit(
                f"expected lua_state={args.state}, saw {status.get('lua_state')}: {status}"
            )
        for key, minimum in parse_min_counters(args.min_counter).items():
            actual = int(status.get(key, 0))
            if actual < minimum:
                raise SystemExit(f"expected {key}>={minimum}, saw {actual}: {status}")

    print(
        f"PASS: Lua analysis rows={rows} files={len(files)} tids={len(tids)} "
        f"types={','.join(sorted(types))}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
