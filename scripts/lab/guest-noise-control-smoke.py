#!/usr/bin/env python3
"""Exercise and verify Host-owned Guest noise-control restoration.

The ``run`` command is intentionally thin: it discovers the selected systemd
units, activates the noise guard, and seals a deferred handoff.  The Host then
uses ``verify-deferred`` as its final Guest SSH command before destroying and
reverting the VM to the clean snapshot.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
SUITE_PATH = ROOT / "scripts/tests/lua_overhead_suite.py"
SUITE_SPEC = importlib.util.spec_from_file_location(
    "nodrop_lua_overhead_suite_for_noise_smoke", SUITE_PATH
)
if SUITE_SPEC is None or SUITE_SPEC.loader is None:
    raise RuntimeError(f"cannot load Guest noise-control implementation: {SUITE_PATH}")
suite = importlib.util.module_from_spec(SUITE_SPEC)
sys.modules[SUITE_SPEC.name] = suite
SUITE_SPEC.loader.exec_module(suite)


RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
FORMAL_VM = "nodrop-perf-68"
FORMAL_SNAPSHOT = "clean"
NOISE_SCHEMA = "nodrop.benchmark.guest-noise-control/v2"
VERIFICATION_SCHEMA = "nodrop.benchmark.guest-handoff-verification/v1"
RESTORATION_SCHEMA = "nodrop.benchmark.guest-restoration/v1"
SMOKE_ATTESTATION_SCHEMA = (
    "nodrop.benchmark.noise-control-smoke-attestation/v1"
)
SEAL_ALGORITHM = "sha256(canonical-json(handoff excluding seal_sha256))"
GATE_FIELDS = {
    "selected_units": {"passed", "missing", "extra"},
    "inactive": {"passed", "failures"},
    "masked": {"passed", "failures"},
    "jobs": {"passed", "pending"},
    "reload": {"passed", "required"},
    "package_triggers": {"passed", "active"},
    "package_locks": {"passed", "holders"},
    "package_processes": {"passed", "processes"},
}
HANDOFF_FIELDS = {
    "status",
    "sealed",
    "run_id",
    "owner",
    "vm",
    "snapshot",
    "guest_marker",
    "selected_units",
    "created_runtime_masks",
    "quiesced_full_projection",
    "quiesced_full_projection_sha256",
    "gates",
    "package_activity",
    "verification_elapsed_ms",
    "sealed_at",
    "seal_algorithm",
    "seal_sha256",
}
RESTORE_FIELDS = {
    "mode",
    "status",
    "live_restore_attempted",
    "host_revert_required",
    "units_unmasked",
    "units_restarted",
    "errors",
}
VERIFICATION_FIELDS = {
    "schema",
    "status",
    "verified_at",
    "run_id",
    "owner",
    "vm",
    "snapshot",
    "guest_marker",
    "guest_marker_sha256",
    "guest_noise_control_sha256",
    "handoff_seal_sha256",
    "selected_units",
    "created_runtime_masks",
    "sealed_full_projection_sha256",
    "observed_full_projection_sha256",
    "observed_full_projection",
    "package_activity",
    "gates",
}


class ContractError(RuntimeError):
    """Deferred restoration evidence does not satisfy the strict contract."""


def canonical_bytes(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def canonical_sha256(value: object) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_guest_marker(path_value: str, run_id: str) -> str:
    if path_value != "/run/nodrop-bpf-lab-guest":
        raise ContractError("Guest ownership marker path changed")
    path = Path(path_value)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ContractError(
            f"cannot open Guest ownership marker as a non-symlink file: {exc}"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ContractError("Guest ownership marker is not a regular file")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            actual = stream.read(4096)
    except OSError as exc:
        raise ContractError(f"cannot read Guest ownership marker: {exc}") from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    expected = f"nodrop-bpf-lab:{run_id}\n".encode("utf-8")
    if actual != expected:
        raise ContractError("Guest ownership marker content does not match RUN_ID")
    return hashlib.sha256(actual).hexdigest()


def read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractError(f"cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ContractError(f"{label} is not a JSON object: {path}")
    return value


def require_sha256(value: object, label: str) -> str:
    text = str(value or "")
    if SHA256_RE.fullmatch(text) is None:
        raise ContractError(f"{label} is not a SHA256 digest")
    return text


def require_run_id(value: object, label: str = "run ID") -> str:
    text = str(value or "")
    if RUN_ID_RE.fullmatch(text) is None:
        raise ContractError(f"{label} is invalid: {text!r}")
    try:
        dt.datetime.strptime(text[:16], "%Y%m%dT%H%M%SZ")
    except ValueError as exc:
        raise ContractError(f"{label} timestamp is invalid: {text!r}") from exc
    return text


def require_sorted_unique_strings(value: object, label: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise ContractError(f"{label} is not a list of non-empty strings")
    if value != sorted(set(value)):
        raise ContractError(f"{label} is not sorted and unique")
    return list(value)


def validate_selected_units(
    value: object, *, label: str
) -> dict[str, list[str]]:
    base_fields = {"timers", "trigger_services", "schedulers", "all"}
    if not isinstance(value, dict) or set(value) not in (
        base_fields,
        base_fields | {"quiesce_services"},
    ):
        raise ContractError(f"{label} selected-unit inventory is malformed")
    selected = {
        "timers": require_sorted_unique_strings(
            value["timers"], f"{label} timers"
        ),
        "trigger_services": require_sorted_unique_strings(
            value["trigger_services"], f"{label} trigger services"
        ),
        "schedulers": require_sorted_unique_strings(
            value["schedulers"], f"{label} schedulers"
        ),
        "all": require_sorted_unique_strings(
            value["all"], f"all {label} units"
        ),
    }
    if "quiesce_services" in value:
        selected["quiesce_services"] = require_sorted_unique_strings(
            value["quiesce_services"], f"{label} quiesce services"
        )
    categories = (
        selected["timers"],
        selected["trigger_services"],
        selected["schedulers"],
        selected.get("quiesce_services", []),
    )
    if selected["all"] != sorted(
        set().union(*(set(category) for category in categories))
    ):
        raise ContractError(f"{label} selected-unit union is stale")
    return selected


def validate_gates(value: object) -> dict[str, dict[str, object]]:
    if not isinstance(value, dict) or set(value) != set(GATE_FIELDS):
        raise ContractError("deferred handoff has an unexpected gate set")
    validated: dict[str, dict[str, object]] = {}
    for name, fields in GATE_FIELDS.items():
        gate = value.get(name)
        if not isinstance(gate, dict) or set(gate) != fields:
            raise ContractError(f"deferred handoff gate {name} is malformed")
        if gate.get("passed") is not True:
            raise ContractError(f"deferred handoff gate {name} did not pass")
        details = [item for key, item in gate.items() if key != "passed"]
        if any(item != [] for item in details):
            raise ContractError(f"deferred handoff gate {name} retained failures")
        validated[name] = dict(gate)
    return validated


def validate_deferred_noise_evidence(
    value: dict[str, Any],
    *,
    expected_sha256: str | None = None,
    evidence_path: Path | None = None,
    expected_run_id: str | None = None,
    expected_owner: str | None = None,
    expected_guest_marker: str | None = None,
    expected_vm: str = FORMAL_VM,
    expected_snapshot: str = FORMAL_SNAPSHOT,
) -> dict[str, Any]:
    if value.get("schema") != NOISE_SCHEMA:
        raise ContractError("unexpected Guest noise-control schema")
    if value.get("required") is not True:
        raise ContractError("deferred Guest noise control was not required")
    if value.get("configured_restore_mode") != "host-clean-snapshot":
        raise ContractError("Guest noise-control restore mode is not Host-owned")
    if value.get("status") != "handoff-ready":
        raise ContractError("Guest noise-control status is not handoff-ready")
    if "error" in value:
        raise ContractError("Guest noise-control evidence retains a top-level error")

    contract = value.get("handoff_contract")
    expected_contract_fields = {
        "status",
        "run_id",
        "owner",
        "vm",
        "snapshot",
        "guest_marker",
    }
    if not isinstance(contract, dict) or set(contract) != expected_contract_fields:
        raise ContractError("Guest deferred handoff contract is malformed")
    if contract.get("status") != "validated":
        raise ContractError("Guest deferred handoff contract was not validated")

    restore = value.get("restore")
    if not isinstance(restore, dict) or set(restore) != RESTORE_FIELDS:
        raise ContractError("Guest deferred restore evidence is malformed")
    expected_restore = {
        "mode": "deferred-clean-snapshot",
        "status": "awaiting-host-revert",
        "live_restore_attempted": False,
        "host_revert_required": True,
        "units_unmasked": [],
        "units_restarted": [],
        "errors": [],
    }
    if restore != expected_restore:
        raise ContractError("Guest deferred restore evidence changed or is incomplete")

    handoff = value.get("handoff")
    if not isinstance(handoff, dict) or set(handoff) != HANDOFF_FIELDS:
        raise ContractError("Guest deferred handoff has an unexpected field set")
    if handoff.get("status") != "sealed" or handoff.get("sealed") is not True:
        raise ContractError("Guest deferred handoff is not sealed")
    run_id = require_run_id(handoff.get("run_id"), "Guest handoff run ID")
    owner = str(handoff.get("owner", ""))
    vm = str(handoff.get("vm", ""))
    snapshot = str(handoff.get("snapshot", ""))
    guest_marker = str(handoff.get("guest_marker", ""))
    if owner != run_id:
        raise ContractError("Guest deferred handoff owner does not equal run ID")
    if vm != expected_vm or snapshot != expected_snapshot:
        raise ContractError("Guest deferred handoff VM/snapshot identity changed")
    if not guest_marker:
        raise ContractError("Guest deferred handoff marker is empty")
    if expected_run_id is not None and run_id != expected_run_id:
        raise ContractError("Guest deferred handoff run ID does not match the Host")
    if expected_owner is not None and owner != expected_owner:
        raise ContractError("Guest deferred handoff owner does not match the Host")
    if (
        expected_guest_marker is not None
        and guest_marker != expected_guest_marker
    ):
        raise ContractError("Guest deferred handoff marker does not match the Host")
    for field, expected in (
        ("run_id", run_id),
        ("owner", owner),
        ("vm", vm),
        ("snapshot", snapshot),
        ("guest_marker", guest_marker),
    ):
        if contract.get(field) != expected:
            raise ContractError(f"Guest handoff contract {field} is stale")

    selected = validate_selected_units(
        handoff.get("selected_units"), label="Guest deferred"
    )
    all_units = selected["all"]
    if not all_units:
        raise ContractError("Guest deferred selected-unit inventory is empty")
    created_masks = require_sorted_unique_strings(
        handoff.get("created_runtime_masks"), "created runtime masks"
    )
    if not set(created_masks).issubset(all_units):
        raise ContractError("Guest deferred runtime masks escape selected units")

    projection = handoff.get("quiesced_full_projection")
    if not isinstance(projection, dict) or list(projection) != all_units:
        raise ContractError("Guest deferred full projection unit set is stale")
    for unit, state in projection.items():
        if not isinstance(state, dict) or state.get("name") != unit:
            raise ContractError(f"Guest deferred full projection is malformed for {unit}")
        if (
            state.get("active_state") != "inactive"
            or not suite.GuestNoiseControl._mask_is_effective(state)
            or str(state.get("job", "")).strip()
            or state.get("need_daemon_reload") not in ("", "no")
        ):
            raise ContractError(
                f"Guest deferred full projection is not quiet for {unit}"
            )
    projection_sha = require_sha256(
        handoff.get("quiesced_full_projection_sha256"),
        "Guest deferred full projection digest",
    )
    if canonical_sha256(projection) != projection_sha:
        raise ContractError("Guest deferred full projection digest is stale")

    validate_gates(handoff.get("gates"))
    package_activity = handoff.get("package_activity")
    if not isinstance(package_activity, dict) or set(package_activity) != {
        "active_trigger_services",
        "trigger_service_states",
        "lock_holders",
        "matching_processes",
    }:
        raise ContractError("Guest deferred package activity is malformed")
    if (
        package_activity["active_trigger_services"] != []
        or package_activity["lock_holders"] != []
        or package_activity["matching_processes"] != []
    ):
        raise ContractError("Guest deferred package activity is not quiet")

    elapsed = handoff.get("verification_elapsed_ms")
    if (
        isinstance(elapsed, bool)
        or not isinstance(elapsed, (int, float))
        or not math.isfinite(float(elapsed))
        or float(elapsed) < 0.0
    ):
        raise ContractError("Guest deferred handoff elapsed time is invalid")
    sealed_at = str(handoff.get("sealed_at", ""))
    try:
        parsed_sealed_at = dt.datetime.fromisoformat(sealed_at)
    except ValueError as exc:
        raise ContractError("Guest deferred handoff sealed_at is invalid") from exc
    if parsed_sealed_at.tzinfo is None:
        raise ContractError("Guest deferred handoff sealed_at has no timezone")
    if handoff.get("seal_algorithm") != SEAL_ALGORITHM:
        raise ContractError("Guest deferred handoff seal algorithm changed")
    seal_sha = require_sha256(handoff.get("seal_sha256"), "Guest handoff seal")
    seal_payload = {key: item for key, item in handoff.items() if key != "seal_sha256"}
    if canonical_sha256(seal_payload) != seal_sha:
        raise ContractError("Guest deferred handoff seal is stale")

    active = value.get("active")
    quiesce = value.get("package_quiesce")
    inactive_settle = value.get("inactive_settle")
    if (
        not isinstance(active, dict)
        or active.get("status") != "verified"
        or active.get("all_quiet") is not True
    ):
        raise ContractError("Guest active quiet-state evidence is incomplete")
    if not isinstance(quiesce, dict) or quiesce.get("status") != "settled":
        raise ContractError("Guest package quiescence evidence is incomplete")
    if (
        not isinstance(inactive_settle, dict)
        or inactive_settle.get("status") != "settled"
    ):
        raise ContractError("Guest inactive-settle evidence is incomplete")

    if expected_sha256 is not None:
        expected_sha256 = require_sha256(
            expected_sha256, "expected Guest noise-control digest"
        )
        if evidence_path is None or file_sha256(evidence_path) != expected_sha256:
            raise ContractError("Guest noise-control file digest differs from Host copy")
    return value


def observed_gates(
    control: Any,
    states: dict[str, dict[str, object]],
    activity: dict[str, object],
    selected: dict[str, list[str]],
) -> dict[str, dict[str, object]]:
    all_units = selected["all"]
    observed_units = set(states)
    missing = sorted(set(all_units) - observed_units)
    extra = sorted(observed_units - set(all_units))
    inactive = [
        control._state_description(unit, states[unit])
        for unit in all_units
        if unit in states and states[unit].get("active_state") != "inactive"
    ]
    masked = [
        control._state_description(unit, states[unit])
        for unit in all_units
        if unit in states and not control._mask_is_effective(states[unit])
    ]
    pending = [
        control._state_description(unit, states[unit])
        for unit in all_units
        if unit in states and str(states[unit].get("job", "")).strip()
    ]
    reload_required = [
        control._state_description(unit, states[unit])
        for unit in all_units
        if unit in states
        and states[unit].get("need_daemon_reload") not in ("", "no")
    ]
    active_triggers = list(activity.get("active_trigger_services", []))
    lock_holders = list(activity.get("lock_holders", []))
    matching_processes = list(activity.get("matching_processes", []))
    return {
        "selected_units": {
            "passed": not missing and not extra,
            "missing": missing,
            "extra": extra,
        },
        "inactive": {"passed": not inactive, "failures": inactive},
        "masked": {"passed": not masked, "failures": masked},
        "jobs": {"passed": not pending, "pending": pending},
        "reload": {"passed": not reload_required, "required": reload_required},
        "package_triggers": {
            "passed": not active_triggers,
            "active": active_triggers,
        },
        "package_locks": {"passed": not lock_holders, "holders": lock_holders},
        "package_processes": {
            "passed": not matching_processes,
            "processes": matching_processes,
        },
    }


def verify_live_handoff(
    evidence_path: Path,
    expected_sha256: str,
    run_id: str,
    owner: str,
    guest_marker: str,
    vm: str,
    snapshot: str,
) -> dict[str, object]:
    evidence = read_json(evidence_path, "Guest noise-control evidence")
    validate_deferred_noise_evidence(
        evidence,
        expected_sha256=expected_sha256,
        evidence_path=evidence_path,
        expected_run_id=run_id,
        expected_owner=owner,
        expected_guest_marker=guest_marker,
        expected_vm=vm,
        expected_snapshot=snapshot,
    )
    handoff = evidence["handoff"]
    guest_marker_sha256 = verify_guest_marker(guest_marker, run_id)
    selected = handoff["selected_units"]
    control = suite.GuestNoiseControl(
        evidence_path,
        required=True,
        restore_mode=suite.NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
    )
    control.timer_units = list(selected["timers"])
    control.trigger_service_units = list(selected["trigger_services"])
    control.scheduler_units = list(selected["schedulers"])
    control.quiesce_service_units = list(
        selected.get("quiesce_services", [])
    )
    started = time.monotonic()
    deadline = started + suite.GUEST_NOISE_INACTIVE_TIMEOUT_SEC
    states = control._capture_units(deadline=deadline)
    activity = control._package_activity(deadline=deadline)
    observed_at = time.monotonic()
    if observed_at >= deadline:
        raise ContractError(
            "live deferred handoff verification exceeded its absolute deadline"
        )
    projection = control._full_projection(states)
    projection_sha = canonical_sha256(projection)
    gates = observed_gates(control, states, activity, selected)
    validate_gates(gates)
    if gates != handoff["gates"]:
        raise ContractError("live Guest handoff gates differ from the sealed handoff")
    if projection != handoff["quiesced_full_projection"]:
        raise ContractError("live Guest full projection differs from the sealed handoff")
    if projection_sha != handoff["quiesced_full_projection_sha256"]:
        raise ContractError("live Guest full projection digest differs from the handoff")
    sealed_activity = handoff["package_activity"]
    observed_activity = {
        "active_trigger_services": list(
            activity.get("active_trigger_services", [])
        ),
        "trigger_service_states": list(
            activity.get("trigger_service_states", [])
        ),
        "lock_holders": list(activity.get("lock_holders", [])),
        "matching_processes": list(activity.get("matching_processes", [])),
    }
    if observed_activity != sealed_activity:
        raise ContractError("live Guest package activity differs from the sealed handoff")
    return {
        "schema": VERIFICATION_SCHEMA,
        "status": "verified",
        "verified_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_id": run_id,
        "owner": owner,
        "vm": vm,
        "snapshot": snapshot,
        "guest_marker": guest_marker,
        "guest_marker_sha256": guest_marker_sha256,
        "guest_noise_control_sha256": expected_sha256,
        "handoff_seal_sha256": handoff["seal_sha256"],
        "selected_units": selected,
        "created_runtime_masks": handoff["created_runtime_masks"],
        "sealed_full_projection_sha256": handoff[
            "quiesced_full_projection_sha256"
        ],
        "observed_full_projection_sha256": projection_sha,
        "observed_full_projection": projection,
        "package_activity": observed_activity,
        "gates": gates,
    }


def validate_verification(
    value: dict[str, Any],
    *,
    expected_sha256: str,
    run_id: str,
    owner: str,
    guest_marker: str,
    vm: str,
    snapshot: str,
) -> dict[str, Any]:
    if set(value) != VERIFICATION_FIELDS:
        raise ContractError("Guest handoff verification has an unexpected field set")
    if value.get("schema") != VERIFICATION_SCHEMA or value.get("status") != "verified":
        raise ContractError("Guest handoff verification is not verified")
    expected = {
        "run_id": require_run_id(run_id),
        "owner": owner,
        "vm": vm,
        "snapshot": snapshot,
        "guest_marker": guest_marker,
        "guest_marker_sha256": hashlib.sha256(
            f"nodrop-bpf-lab:{run_id}\n".encode("utf-8")
        ).hexdigest(),
        "guest_noise_control_sha256": require_sha256(
            expected_sha256, "expected Guest noise-control digest"
        ),
    }
    for field, expected_value in expected.items():
        if value.get(field) != expected_value:
            raise ContractError(f"Guest handoff verification {field} is stale")
    require_sha256(value.get("handoff_seal_sha256"), "handoff seal")
    sealed_sha = require_sha256(
        value.get("sealed_full_projection_sha256"), "sealed full projection"
    )
    observed_sha = require_sha256(
        value.get("observed_full_projection_sha256"), "observed full projection"
    )
    if sealed_sha != observed_sha:
        raise ContractError("sealed and observed full projection digests differ")
    projection = value.get("observed_full_projection")
    if not isinstance(projection, dict) or canonical_sha256(projection) != observed_sha:
        raise ContractError("observed full projection digest is stale")
    selected = validate_selected_units(
        value.get("selected_units"), label="verified"
    )
    all_units = selected["all"]
    if not all_units:
        raise ContractError("verified selected-unit inventory is empty")
    if list(projection) != all_units:
        raise ContractError("verified projection unit set is stale")
    for unit, state in projection.items():
        if (
            not isinstance(state, dict)
            or state.get("name") != unit
            or state.get("active_state") != "inactive"
            or not suite.GuestNoiseControl._mask_is_effective(state)
            or str(state.get("job", "")).strip()
            or state.get("need_daemon_reload") not in ("", "no")
        ):
            raise ContractError(f"verified projection is not quiet for {unit}")
    created_masks = require_sorted_unique_strings(
        value.get("created_runtime_masks"), "verified created runtime masks"
    )
    if not set(created_masks).issubset(all_units):
        raise ContractError("verified runtime masks escape selected units")
    package_activity = value.get("package_activity")
    if not isinstance(package_activity, dict) or set(package_activity) != {
        "active_trigger_services",
        "trigger_service_states",
        "lock_holders",
        "matching_processes",
    }:
        raise ContractError("verified package activity is malformed")
    if (
        package_activity["active_trigger_services"] != []
        or package_activity["lock_holders"] != []
        or package_activity["matching_processes"] != []
    ):
        raise ContractError("verified package activity is not quiet")
    validate_gates(value.get("gates"))
    try:
        verified_at = dt.datetime.fromisoformat(str(value.get("verified_at", "")))
    except ValueError as exc:
        raise ContractError("Guest handoff verified_at is invalid") from exc
    if verified_at.tzinfo is None:
        raise ContractError("Guest handoff verified_at has no timezone")
    return value


def validate_bound_verification(
    verification: dict[str, Any],
    *,
    noise_handoff: dict[str, Any],
    noise_sha: str,
    run_id: str,
    owner: str,
    guest_marker: str,
    vm: str,
    snapshot: str,
) -> None:
    validate_verification(
        verification,
        expected_sha256=noise_sha,
        run_id=run_id,
        owner=owner,
        guest_marker=guest_marker,
        vm=vm,
        snapshot=snapshot,
    )
    mappings = (
        ("handoff_seal_sha256", "seal_sha256"),
        ("selected_units", "selected_units"),
        ("created_runtime_masks", "created_runtime_masks"),
        ("sealed_full_projection_sha256", "quiesced_full_projection_sha256"),
        ("observed_full_projection_sha256", "quiesced_full_projection_sha256"),
        ("observed_full_projection", "quiesced_full_projection"),
        ("package_activity", "package_activity"),
        ("gates", "gates"),
    )
    if any(
        verification.get(verification_field) != noise_handoff.get(handoff_field)
        for verification_field, handoff_field in mappings
    ):
        raise ContractError(
            "Guest restoration verification differs from the sealed noise handoff"
        )
    try:
        verified_at = dt.datetime.fromisoformat(str(verification["verified_at"]))
        sealed_at = dt.datetime.fromisoformat(str(noise_handoff["sealed_at"]))
    except (KeyError, ValueError) as exc:
        raise ContractError("Guest handoff verification timestamps are invalid") from exc
    if (
        verified_at.tzinfo is None
        or sealed_at.tzinfo is None
        or verified_at < sealed_at
    ):
        raise ContractError("Guest handoff verification predates the sealed handoff")


def validate_restoration_for_smoke(
    value: dict[str, Any],
    *,
    run_id: str,
    owner: str,
    guest_marker: str,
    vm: str,
    snapshot: str,
    noise_sha: str,
    noise: dict[str, Any],
) -> None:
    if set(value) != {
        "schema",
        "status",
        "run_id",
        "vm",
        "snapshot",
        "guest_noise_control_sha256",
        "handoff",
        "destroy",
        "snapshot_revert",
        "final",
        "errors",
    }:
        raise ContractError("Guest restoration evidence has an unexpected field set")
    if value.get("schema") != RESTORATION_SCHEMA or value.get(
        "status"
    ) != "restored-by-clean-snapshot":
        raise ContractError("Guest restoration evidence is not restored by clean snapshot")
    if (
        value.get("run_id") != require_run_id(run_id)
        or value.get("errors") != []
        or value.get("guest_noise_control_sha256") != require_sha256(
            noise_sha, "Guest noise-control digest"
        )
    ):
        raise ContractError("Guest restoration identity/errors are invalid")
    vm_value = value.get("vm")
    snapshot_value = value.get("snapshot")
    handoff = value.get("handoff")
    destroy = value.get("destroy")
    revert = value.get("snapshot_revert")
    final = value.get("final")
    if (
        not isinstance(vm_value, dict)
        or set(vm_value) != {"name", "uuid_before", "uuid_after", "exact"}
        or vm_value.get("name") != vm
        or re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
            str(vm_value.get("uuid_before", "")),
        )
        is None
        or vm_value.get("uuid_before") != vm_value.get("uuid_after")
        or vm_value.get("exact") is not True
        or not isinstance(snapshot_value, dict)
        or set(snapshot_value)
        != {"name", "dumpxml_before_sha256", "dumpxml_after_sha256", "exact"}
        or snapshot_value.get("name") != snapshot
        or require_sha256(
            snapshot_value.get("dumpxml_before_sha256"),
            "clean snapshot before digest",
        )
        != require_sha256(
            snapshot_value.get("dumpxml_after_sha256"),
            "clean snapshot after digest",
        )
        or snapshot_value.get("exact") is not True
        or not isinstance(handoff, dict)
        or set(handoff) != {"verified", "pre_revert_state"}
        or handoff.get("verified") is not True
    ):
        raise ContractError("Guest restoration evidence is incomplete")
    verification = handoff.get("pre_revert_state")
    noise_handoff = noise.get("handoff")
    if not isinstance(verification, dict) or not isinstance(noise_handoff, dict):
        raise ContractError("Guest restoration handoff binding is missing")
    validate_bound_verification(
        verification,
        noise_handoff=noise_handoff,
        noise_sha=noise_sha,
        run_id=run_id,
        owner=owner,
        guest_marker=guest_marker,
        vm=vm,
        snapshot=snapshot,
    )
    if (
        not isinstance(destroy, dict)
        or set(destroy)
        != {
            "state_query_rc",
            "state_before",
            "attempted",
            "rc",
            "timeout_sec",
            "timed_out",
        }
        or destroy.get("state_query_rc") != 0
        or not isinstance(destroy.get("attempted"), bool)
        or not isinstance(destroy.get("state_before"), str)
        or (
            destroy["attempted"]
            and (
                destroy.get("state_before") == "shut off"
                or destroy.get("rc") != 0
            )
        )
        or (
            not destroy["attempted"]
            and (
                destroy.get("state_before") != "shut off"
                or destroy.get("rc") is not None
            )
        )
        or destroy.get("timed_out") is not False
        or not isinstance(destroy.get("timeout_sec"), int)
        or destroy.get("timeout_sec", 0) <= 0
    ):
        raise ContractError("Guest restoration bounded destroy did not succeed")
    if (
        not isinstance(revert, dict)
        or set(revert) != {"attempted", "rc", "timeout_sec", "timed_out"}
        or revert.get("attempted") is not True
        or revert.get("rc") != 0
        or revert.get("timed_out") is not False
        or not isinstance(revert.get("timeout_sec"), int)
        or revert.get("timeout_sec", 0) <= 0
    ):
        raise ContractError("Guest restoration bounded snapshot revert failed")
    if not isinstance(final, dict) or final != {
        "domain_state_query_rc": 0,
        "domain_state": "shut off",
        "current_snapshot_query_rc": 0,
        "current_snapshot": snapshot,
        "snapshot_dumpxml_query_rc": 0,
        "domain_uuid_query_rc": 0,
    }:
        raise ContractError("Guest restoration final VM state is not clean")


def command_run(args: argparse.Namespace) -> int:
    evidence = Path(args.evidence).resolve()
    evidence.parent.mkdir(parents=True, exist_ok=True)
    control = suite.GuestNoiseControl(
        evidence,
        required=True,
        restore_mode=suite.NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
    )
    control.discover()
    control.activate()
    errors = control.defer_restore()
    if errors:
        raise ContractError("; ".join(errors))
    validate_deferred_noise_evidence(
        read_json(evidence, "Guest noise-control smoke evidence"),
        evidence_path=evidence,
        expected_run_id=os.environ.get("NODROP_BPF_RUN_ID"),
        expected_owner=os.environ.get("NODROP_BPF_NOISE_RESTORE_OWNER"),
        expected_guest_marker=os.environ.get("NODROP_BPF_GUEST_MARKER"),
        expected_vm=os.environ.get("NODROP_BPF_VM_NAME", ""),
        expected_snapshot=os.environ.get("NODROP_BPF_VM_SNAPSHOT", ""),
    )
    print(evidence)
    return 0


def command_verify(args: argparse.Namespace) -> int:
    payload = verify_live_handoff(
        Path(args.evidence),
        args.expected_sha256,
        args.run_id,
        args.owner,
        args.guest_marker,
        args.vm,
        args.snapshot,
    )
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def command_validate_verification(args: argparse.Namespace) -> int:
    value = read_json(Path(args.verification), "Guest handoff verification")
    validate_verification(
        value,
        expected_sha256=args.expected_sha256,
        run_id=args.run_id,
        owner=args.owner,
        guest_marker=args.guest_marker,
        vm=args.vm,
        snapshot=args.snapshot,
    )
    return 0


def command_write_smoke_attestation(args: argparse.Namespace) -> int:
    noise_path = Path(args.noise)
    restoration_path = Path(args.restoration)
    output = Path(args.output)
    noise_sha = file_sha256(noise_path)
    noise = read_json(noise_path, "Guest noise-control smoke evidence")
    validate_deferred_noise_evidence(
        noise,
        expected_sha256=noise_sha,
        evidence_path=noise_path,
        expected_run_id=args.run_id,
        expected_owner=args.owner,
        expected_guest_marker=args.guest_marker,
        expected_vm=args.vm,
        expected_snapshot=args.snapshot,
    )
    restoration = read_json(restoration_path, "Guest restoration evidence")
    validate_restoration_for_smoke(
        restoration,
        run_id=args.run_id,
        owner=args.owner,
        guest_marker=args.guest_marker,
        vm=args.vm,
        snapshot=args.snapshot,
        noise_sha=noise_sha,
        noise=noise,
    )
    cleanup = {
        "guest_bpf": args.guest_bpf,
        "guest_module": args.guest_module,
        "handoff_verified": args.handoff_verified,
        "vm_reverted": args.vm_reverted,
        "host_safety": args.host_safety,
    }
    if set(cleanup.values()) != {True}:
        raise ContractError(f"noise-control smoke cleanup is incomplete: {cleanup}")
    payload = {
        "schema": SMOKE_ATTESTATION_SCHEMA,
        "status": "accepted",
        "run_id": args.run_id,
        "vm": args.vm,
        "snapshot": args.snapshot,
        "guest_noise_control_sha256": noise_sha,
        "guest_restoration_sha256": file_sha256(restoration_path),
        "handoff_seal_sha256": noise["handoff"]["seal_sha256"],
        "cleanup": cleanup,
    }
    temporary = output.with_name(f".{output.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, output)
    return 0


def add_identity_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--vm", required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--guest-marker", required=True)


def parse_boolean(value: str) -> bool:
    if value == "1":
        return True
    if value == "0":
        return False
    raise argparse.ArgumentTypeError("expected 0 or 1")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    commands = root.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run")
    run.add_argument("--evidence", required=True)
    run.set_defaults(function=command_run)

    verify = commands.add_parser("verify-deferred")
    verify.add_argument("--evidence", required=True)
    verify.add_argument("--expected-sha256", required=True)
    add_identity_arguments(verify)
    verify.set_defaults(function=command_verify)

    validate = commands.add_parser("validate-verification")
    validate.add_argument("--verification", required=True)
    validate.add_argument("--expected-sha256", required=True)
    add_identity_arguments(validate)
    validate.set_defaults(function=command_validate_verification)

    attest = commands.add_parser("write-smoke-attestation")
    attest.add_argument("--noise", required=True)
    attest.add_argument("--restoration", required=True)
    attest.add_argument("--output", required=True)
    add_identity_arguments(attest)
    attest.add_argument("--guest-bpf", required=True, type=parse_boolean)
    attest.add_argument("--guest-module", required=True, type=parse_boolean)
    attest.add_argument("--handoff-verified", required=True, type=parse_boolean)
    attest.add_argument("--vm-reverted", required=True, type=parse_boolean)
    attest.add_argument("--host-safety", required=True, type=parse_boolean)
    attest.set_defaults(function=command_write_smoke_attestation)
    return root


def main(argv: list[str]) -> int:
    args = parser().parse_args(argv)
    try:
        return int(args.function(args))
    except ContractError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
