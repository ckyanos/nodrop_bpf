#!/usr/bin/env python3
"""Record and validate Host filesystem capacity for formal benchmarks."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Iterable, Sequence


SCHEMA = "nodrop.benchmark.host-disk-budget/v1"
VALID_PHASES = ("initial", "pre-rsync", "completion")


class DiskBudgetError(RuntimeError):
    """Raised when disk-budget evidence or input is invalid."""


def guest_formal_disk_plan(
    suite_source: Path, *, repeats: int, case_retries: int = 0
) -> dict[str, object]:
    """Reuse the Guest suite's formal disk constants and case estimator."""
    if repeats < 0 or case_retries < 0:
        raise DiskBudgetError("Guest plan repeats and retries cannot be negative")
    spec = importlib.util.spec_from_file_location(
        "nodrop_lua_overhead_disk_contract", suite_source
    )
    if spec is None or spec.loader is None:
        raise DiskBudgetError(f"cannot load Guest disk contract: {suite_source}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise DiskBudgetError(
            f"cannot load Guest disk contract {suite_source}: {exc}"
        ) from exc

    attempts_per_pair = 1 + repeats * (case_retries + 1)
    remaining = 0
    largest = 0
    for workload in module.LUA_WORKLOADS:
        for mode in module.LUA_MODES:
            estimate = module.raw_case_estimate_bytes(
                workload,
                mode,
                producer_workers=4,
                io_operations_per_worker=module.FORMAL_IO_OPERATIONS_PER_WORKER,
                latency_samples=20000,
                latency_interval_us=1000,
            )
            remaining += attempts_per_pair * estimate
            largest = max(largest, estimate)
    margin = (
        remaining * module.FORMAL_DISK_MARGIN_PERCENT + 99
    ) // 100
    auxiliary = int(module.FORMAL_DISK_AUXILIARY_BYTES)
    reserve = int(module.FORMAL_DISK_RESERVE_BYTES)
    payload = remaining + margin + largest + auxiliary
    return {
        "schema": "nodrop.benchmark.guest-disk-plan/v1",
        "contract_source_sha256": hashlib.sha256(suite_source.read_bytes()).hexdigest(),
        "repeats": repeats,
        "case_retries": case_retries,
        "attempts_per_workload_mode": attempts_per_pair,
        "producer_workers": 4,
        "io_operations_per_worker": module.FORMAL_IO_OPERATIONS_PER_WORKER,
        "latency_samples": 20000,
        "latency_interval_us": 1000,
        "remaining_raw_estimate_bytes": remaining,
        "margin_bytes": margin,
        "largest_case_bytes": largest,
        "auxiliary_bytes": auxiliary,
        "reserve_bytes": reserve,
        "payload_budget_bytes": payload,
        "required_bytes": payload + reserve,
    }


def _existing_anchor(path: Path) -> Path:
    candidate = path.expanduser().absolute()
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            raise DiskBudgetError(f"no existing ancestor for {path}")
        candidate = parent
    return candidate


def _filesystem_details(anchor: Path) -> dict[str, object]:
    stat_result = anchor.stat()
    statvfs = os.statvfs(anchor)
    details: dict[str, object] = {
        "filesystem_id": f"{os.major(stat_result.st_dev)}:{os.minor(stat_result.st_dev)}",
        "free_bytes": statvfs.f_bavail * statvfs.f_frsize,
        "total_bytes": statvfs.f_blocks * statvfs.f_frsize,
    }
    try:
        proc = subprocess.run(
            ["findmnt", "-J", "-T", str(anchor), "-o", "TARGET,FSTYPE"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError:
        return details
    if proc.returncode == 0:
        try:
            filesystems = json.loads(proc.stdout).get("filesystems", [])
        except json.JSONDecodeError:
            filesystems = []
        if filesystems:
            details["mountpoint"] = filesystems[0].get("target", "")
            details["fstype"] = filesystems[0].get("fstype", "")
    return details


def build_phase(
    phase: str,
    allocations: Iterable[tuple[str, int, Path]],
    *,
    reserve_bytes: int,
    enforce: bool,
    facts: dict[str, object] | None = None,
) -> dict[str, object]:
    if phase not in VALID_PHASES:
        raise DiskBudgetError(f"unsupported disk-budget phase: {phase}")
    if reserve_bytes < 0:
        raise DiskBudgetError("reserve bytes cannot be negative")

    allocation_rows: list[dict[str, object]] = []
    filesystems: dict[str, dict[str, object]] = {}
    seen_roles: set[str] = set()
    for role, requested_bytes, path in allocations:
        if not role or role in seen_roles:
            raise DiskBudgetError(f"duplicate or empty disk-budget role: {role!r}")
        if requested_bytes < 0:
            raise DiskBudgetError(f"negative disk budget for role {role}")
        seen_roles.add(role)
        details = _filesystem_details(_existing_anchor(path))
        filesystem_id = str(details["filesystem_id"])
        allocation_rows.append(
            {
                "role": role,
                "requested_bytes": requested_bytes,
                "filesystem_id": filesystem_id,
            }
        )
        group = filesystems.setdefault(
            filesystem_id,
            {
                **details,
                "allocation_bytes": 0,
                "reserve_bytes": reserve_bytes,
                "roles": [],
            },
        )
        group["allocation_bytes"] = int(group["allocation_bytes"]) + requested_bytes
        cast_roles = group["roles"]
        assert isinstance(cast_roles, list)
        cast_roles.append(role)

    if not allocation_rows:
        raise DiskBudgetError("at least one disk-budget allocation is required")

    filesystem_rows: list[dict[str, object]] = []
    sufficient = True
    for filesystem_id in sorted(filesystems):
        group = filesystems[filesystem_id]
        required_bytes = int(group["allocation_bytes"]) + reserve_bytes
        free_bytes = int(group["free_bytes"])
        group["required_bytes"] = required_bytes
        group["sufficient"] = free_bytes >= required_bytes
        group["roles"] = sorted(str(role) for role in group["roles"])
        sufficient = sufficient and bool(group["sufficient"])
        filesystem_rows.append(group)

    return {
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "phase": phase,
        "enforced": enforce,
        "status": "passed" if enforce and sufficient else (
            "insufficient" if enforce else "observed"
        ),
        "reserve_bytes_per_filesystem": reserve_bytes,
        "allocations": allocation_rows,
        "filesystems": filesystem_rows,
        "facts": dict(sorted((facts or {}).items())),
    }


def record_phase(
    evidence_path: Path,
    phase: str,
    allocations: Iterable[tuple[str, int, Path]],
    *,
    reserve_bytes: int,
    enforce: bool,
    facts: dict[str, object] | None = None,
) -> dict[str, object]:
    phase_evidence = build_phase(
        phase,
        allocations,
        reserve_bytes=reserve_bytes,
        enforce=enforce,
        facts=facts,
    )
    if evidence_path.exists():
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        if evidence.get("schema") != SCHEMA or not isinstance(
            evidence.get("phases"), dict
        ):
            raise DiskBudgetError(f"invalid existing disk evidence: {evidence_path}")
    else:
        evidence = {"schema": SCHEMA, "phases": {}}
    evidence["updated_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    evidence["phases"][phase] = phase_evidence
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = evidence_path.with_name(f".{evidence_path.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, evidence_path)
    return phase_evidence


def validate_evidence(
    evidence_path: Path,
    *,
    required_phases: Sequence[str],
    passed_phases: Sequence[str],
) -> dict[str, object]:
    try:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise DiskBudgetError(f"cannot read disk evidence {evidence_path}: {exc}") from exc
    if evidence.get("schema") != SCHEMA or not isinstance(evidence.get("phases"), dict):
        raise DiskBudgetError(f"invalid disk evidence schema: {evidence_path}")
    phases = evidence["phases"]
    for phase in required_phases:
        if phase not in VALID_PHASES or phase not in phases:
            raise DiskBudgetError(f"disk evidence is missing phase {phase}")
        value = phases[phase]
        if (
            not isinstance(value, dict)
            or value.get("phase") != phase
            or value.get("status") not in ("passed", "insufficient", "observed")
            or not isinstance(value.get("allocations"), list)
            or not isinstance(value.get("filesystems"), list)
            or not value["filesystems"]
        ):
            raise DiskBudgetError(f"disk evidence phase {phase} is malformed")
        for filesystem in value["filesystems"]:
            if (
                not isinstance(filesystem, dict)
                or not isinstance(filesystem.get("filesystem_id"), str)
                or not isinstance(filesystem.get("free_bytes"), int)
                or not isinstance(filesystem.get("required_bytes"), int)
                or not isinstance(filesystem.get("sufficient"), bool)
                or not isinstance(filesystem.get("roles"), list)
            ):
                raise DiskBudgetError(
                    f"disk evidence phase {phase} has malformed filesystem data"
                )
    for phase in passed_phases:
        if (
            phase not in phases
            or phases[phase].get("status") != "passed"
            or phases[phase].get("enforced") is not True
            or not all(
                filesystem.get("sufficient") is True
                for filesystem in phases[phase].get("filesystems", [])
            )
        ):
            raise DiskBudgetError(f"disk evidence phase {phase} did not pass")
    return evidence


def _parse_facts(values: Sequence[Sequence[str]]) -> dict[str, object]:
    facts: dict[str, object] = {}
    for key, raw_value in values:
        if not key or key in facts:
            raise DiskBudgetError(f"duplicate or empty disk-budget fact: {key!r}")
        if raw_value.isdecimal():
            facts[key] = int(raw_value)
        else:
            facts[key] = raw_value
    return facts


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    record = subparsers.add_parser("record", help="record one capacity phase")
    record.add_argument("--evidence", type=Path, required=True)
    record.add_argument("--phase", choices=VALID_PHASES, required=True)
    record.add_argument("--reserve-bytes", type=int, default=0)
    record.add_argument("--enforce", action="store_true")
    record.add_argument(
        "--allocation",
        nargs=3,
        metavar=("ROLE", "BYTES", "PATH"),
        action="append",
        default=[],
        required=True,
    )
    record.add_argument(
        "--fact",
        nargs=2,
        metavar=("NAME", "VALUE"),
        action="append",
        default=[],
    )

    validate = subparsers.add_parser("validate", help="validate recorded evidence")
    validate.add_argument("--evidence", type=Path, required=True)
    validate.add_argument(
        "--require-phase", choices=VALID_PHASES, action="append", default=[]
    )
    validate.add_argument(
        "--require-passed", choices=VALID_PHASES, action="append", default=[]
    )

    guest_plan = subparsers.add_parser(
        "guest-plan", help="calculate the formal Guest disk contract"
    )
    guest_plan.add_argument("--suite-source", type=Path, required=True)
    guest_plan.add_argument("--repeats", type=int, required=True)
    guest_plan.add_argument("--case-retries", type=int, default=0)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        if args.command == "guest-plan":
            print(
                json.dumps(
                    guest_formal_disk_plan(
                        args.suite_source,
                        repeats=args.repeats,
                        case_retries=args.case_retries,
                    ),
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        if args.command == "record":
            allocations = []
            for role, raw_bytes, raw_path in args.allocation:
                try:
                    requested_bytes = int(raw_bytes)
                except ValueError as exc:
                    raise DiskBudgetError(
                        f"invalid byte budget for role {role}: {raw_bytes}"
                    ) from exc
                allocations.append((role, requested_bytes, Path(raw_path)))
            phase = record_phase(
                args.evidence,
                args.phase,
                allocations,
                reserve_bytes=args.reserve_bytes,
                enforce=args.enforce,
                facts=_parse_facts(args.fact),
            )
            print(json.dumps(phase, sort_keys=True))
            return 0 if phase["status"] != "insufficient" else 1
        validate_evidence(
            args.evidence,
            required_phases=args.require_phase,
            passed_phases=args.require_passed,
        )
        print(f"PASS: valid Host disk evidence {args.evidence}")
        return 0
    except (DiskBudgetError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
