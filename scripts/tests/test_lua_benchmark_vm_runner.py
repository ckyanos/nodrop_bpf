#!/usr/bin/env python3
"""Focused Host-side tests for the formal Lua benchmark VM runner."""

from __future__ import annotations

import copy
import csv
import importlib.util
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
VALIDATOR_PATH = ROOT / "scripts/lab/validate-benchmark-baseline.py"
SPEC = importlib.util.spec_from_file_location("benchmark_baseline_validator", VALIDATOR_PATH)
assert SPEC is not None and SPEC.loader is not None
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)
PROVENANCE_PATH = ROOT / "scripts/lab/benchmark-source-provenance.py"
PROVENANCE_SPEC = importlib.util.spec_from_file_location(
    "benchmark_source_provenance", PROVENANCE_PATH
)
assert PROVENANCE_SPEC is not None and PROVENANCE_SPEC.loader is not None
provenance = importlib.util.module_from_spec(PROVENANCE_SPEC)
PROVENANCE_SPEC.loader.exec_module(provenance)
HOST_DISK_PATH = ROOT / "scripts/lab/benchmark-host-disk.py"
HOST_DISK_SPEC = importlib.util.spec_from_file_location(
    "benchmark_host_disk", HOST_DISK_PATH
)
assert HOST_DISK_SPEC is not None and HOST_DISK_SPEC.loader is not None
host_disk = importlib.util.module_from_spec(HOST_DISK_SPEC)
HOST_DISK_SPEC.loader.exec_module(host_disk)
HOST_CPU_SHIELD_PATH = ROOT / "scripts/lab/benchmark-host-cpu-shield.py"
HOST_CPU_SHIELD_SPEC = importlib.util.spec_from_file_location(
    "benchmark_host_cpu_shield", HOST_CPU_SHIELD_PATH
)
assert HOST_CPU_SHIELD_SPEC is not None and HOST_CPU_SHIELD_SPEC.loader is not None
host_cpu_shield = importlib.util.module_from_spec(HOST_CPU_SHIELD_SPEC)
HOST_CPU_SHIELD_SPEC.loader.exec_module(host_cpu_shield)


def host_cpu_shield_plan() -> dict[str, object]:
    siblings = {
        str(cpu): [cpu if cpu % 2 == 0 else cpu - 1, cpu if cpu % 2 else cpu + 1]
        for cpu in range(12)
    }
    return {
        "schema": "nodrop.benchmark.host-cpu-shield-plan/v2",
        "target_units": ["init.scope", "system.slice", "user.slice"],
        "protected_unit": "machine.slice",
        "vm_name": "nodrop-perf-68",
        "online_cpus": list(range(12)),
        "vm_vcpu_pins": {"0": [4], "1": [6], "2": [8], "3": [10]},
        "vm_vcpu_cpus": [4, 6, 8, 10],
        "vm_emulator_cpus": [0, 1, 2, 3],
        "housekeeping_cpus": [0, 1, 2, 3, 5, 7, 9, 11],
        "housekeeping_cpus_text": "0-3,5,7,9,11",
        "thread_siblings": siblings,
        "topology_complete": True,
        "logical_vcpu_shielding": True,
        "physical_core_isolation": False,
    }


def missing_filesystem_entry() -> dict[str, object]:
    return {"exists": False, "kind": "missing"}


def runtime_control_state(*, active: bool, unit: str) -> dict[str, object]:
    directory = f"{unit}.d"
    dropin = f"{directory}/50-AllowedCPUs.conf"
    if not active:
        return {
            "directory_path": directory,
            "directory": missing_filesystem_entry(),
            "dropin_path": dropin,
            "dropin": missing_filesystem_entry(),
        }
    content = b"[Slice]\nAllowedCPUs=0-3,5,7,9,11\n"
    return {
        "directory_path": directory,
        "directory": {
            "exists": True,
            "kind": "directory",
            "mode": 0o755,
            "uid": 0,
            "gid": 0,
        },
        "dropin_path": dropin,
        "dropin": {
            "exists": True,
            "kind": "regular",
            "mode": 0o644,
            "uid": 0,
            "gid": 0,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
        },
    }


def machine_scope_inventory(paths: list[str]) -> dict[str, object]:
    canonical = sorted(paths)
    scopes = [
        path
        for path in canonical
        if Path(path).parent == Path("/machine.slice")
    ]
    return {
        "available": True,
        "scope_paths": scopes,
        "cgroup_paths": canonical,
        "cgroup_paths_sha256": host_cpu_shield.machine_scope_paths_sha256(
            canonical
        ),
    }


def host_cpu_shield_state(
    *, active: bool, machine_populated: int = 0
) -> dict[str, object]:
    online = list(range(12))
    housekeeping = [0, 1, 2, 3, 5, 7, 9, 11]
    units: dict[str, object] = {}
    for unit in ("init.scope", "system.slice", "user.slice"):
        allowed = housekeeping if active else []
        effective = housekeeping if active else online
        allowed_raw = "0-3,5,7,9,11" if active else ""
        effective_raw = "0-3,5,7,9,11" if active else "0-11"
        units[unit] = {
            "load_state": "loaded",
            "control_group": f"/{unit}",
            "cgroup_events": {"available": True, "populated": 1},
            "allowed_cpus_raw": allowed_raw,
            "allowed_cpus_unset": not active,
            "allowed_cpus": allowed,
            "effective_cpus_raw": effective_raw,
            "effective_cpus": effective,
            "cpuset_cpus_raw": allowed_raw,
            "cpuset_cpus": allowed,
            "cpuset_cpus_effective_raw": effective_raw,
            "cpuset_cpus_effective": effective,
            "runtime_control": runtime_control_state(active=active, unit=unit),
        }
    units["machine.slice"] = {
        "load_state": "loaded",
        "control_group": "/machine.slice",
        "cgroup_events": {"available": True, "populated": machine_populated},
        "allowed_cpus_raw": "",
        "allowed_cpus_unset": True,
        "allowed_cpus": [],
        "effective_cpus_raw": "0-11",
        "effective_cpus": online,
        "cpuset_cpus_raw": "",
        "cpuset_cpus": [],
        "cpuset_cpus_effective_raw": "0-11",
        "cpuset_cpus_effective": online,
        "runtime_control": runtime_control_state(
            active=False, unit="machine.slice"
        ),
    }
    non_default = []
    if active:
        non_default = [
            {
                "path": f"/{unit}",
                "cpus": "0-3,5,7,9,11",
                "mems": "",
                "exclusive": "",
                "partition": "member",
            }
            for unit in ("init.scope", "system.slice", "user.slice")
        ]
    checked_paths = ["/", "/init.scope", "/machine.slice", "/system.slice", "/user.slice"]
    return {
        "schema": "nodrop.benchmark.host-cpu-shield-state/v2",
        "target_units": ["init.scope", "system.slice", "user.slice"],
        "protected_unit": "machine.slice",
        "online_cpus": online,
        "machine_scope_inventory": machine_scope_inventory([]),
        "controller_topology": {
            "available": True,
            "cpuset_enabled_subtrees": ["/"],
            "cpuset_nodes_checked": len(checked_paths),
            "cpuset_node_paths_sha256": hashlib.sha256(
                ("\n".join(checked_paths) + "\n").encode("utf-8")
            ).hexdigest(),
            "incomplete_interface_paths": [],
            "non_default_cpuset": non_default,
        },
        "units": units,
    }


def formal_environment() -> dict[str, object]:
    return {
        "schema": "nodrop.benchmark.host-environment/v1",
        "host_kernel": "6.8.0-host",
        "host_machine": "x86_64",
        "host_cpu_model": "fixture",
        "host_online_cpus": 16,
        "governors_before": {
            "/sys/policy0/scaling_governor": "powersave",
            "/sys/policy1/scaling_governor": "schedutil",
        },
        "governors_active": {
            "/sys/policy0/scaling_governor": "performance",
            "/sys/policy1/scaling_governor": "performance",
        },
        "governor_requested": "performance",
        "vm": "nodrop-perf-68",
        "snapshot": "clean",
        "vm_uuid": "1e7da95a-3e87-4d31-9c9e-40ee42469651",
        "clean_snapshot_dumpxml_sha256": "9" * 64,
        "vm_vcpus": 4,
        "vm_vcpu_placement": "static",
        "vm_memory_kib": 8 * 1024 * 1024,
        "vm_current_memory_kib": 8 * 1024 * 1024,
        "vm_cpu_mode": "host-passthrough",
        "vm_vcpu_pins": {"0": [4], "1": [6], "2": [8], "3": [10]},
        "vm_emulator_cpus": [0, 1, 2, 3],
        "host_cpu_shield": {
            "required": True,
            "plan": host_cpu_shield_plan(),
            "before": host_cpu_shield_state(active=False),
            "active": host_cpu_shield_state(active=True),
        },
        "domain_xml_sha256": "d" * 64,
        "benchmark_runner_contract_sha256": "f" * 64,
        "live_topology_validated": True,
        "live_topology_sha256": "e" * 64,
        "other_active_vms": [],
        "lab_storage": {"source": "/dev/fixture", "fstype": "ext4"},
        "guest": {
            "kernel_release": "6.8.0-124-generic",
            "logical_cpus": 4,
            "mem_total_kib": 8_000_000,
        },
        "formal_validation": "passed",
    }


def completed_manifest(environment: dict[str, object]) -> dict[str, object]:
    noise = guest_noise_evidence()
    settle = suite_filesystem_settle_evidence()
    handoff = noise["handoff"]
    return {
        "schema": "nodrop.benchmark.manifest/v1",
        "suite": "lua-overhead",
        "status": "completed",
        "accepted_baseline_eligible": True,
        "environment_fingerprint": "a" * 64,
        "environment": {
            "kernel": environment["guest"]["kernel_release"],
            "vm": "nodrop-perf-68",
            "host": environment,
        },
        "final_module_loaded": False,
        "cleanup_errors": [],
        "runtime_evidence_disposition": "provisional-awaiting-host-revert",
        "guest_noise_control": {
            "evidence": "guest-noise-control.json",
            "sha256": json_sha256(noise),
            "status": "handoff-ready",
            "mode": "deferred-clean-snapshot",
            "timer_template_units": [],
            "restore_exact": False,
            "handoff_ready": True,
            "handoff": {
                "status": "sealed",
                "sealed": True,
                "seal_valid": True,
                "identity_valid": True,
                "selected_units_valid": True,
                "created_runtime_masks_valid": True,
                "projection_valid": True,
                "projection_gates_valid": True,
                "package_activity_valid": True,
                "gates_valid": True,
                "sealed_at_valid": True,
                "seal_sha256": handoff["seal_sha256"],
                "run_id": handoff["run_id"],
                "owner": handoff["owner"],
                "vm": handoff["vm"],
                "snapshot": handoff["snapshot"],
                "guest_marker": handoff["guest_marker"],
                "sealed_at": handoff["sealed_at"],
                "selected_units": handoff["selected_units"],
                "created_runtime_masks": handoff["created_runtime_masks"],
                "quiesced_full_projection_sha256": handoff[
                    "quiesced_full_projection_sha256"
                ],
                "gates": {
                    name: gate["passed"]
                    for name, gate in handoff["gates"].items()
                },
            },
        },
        "suite_filesystem_settle": {
            "evidence": "suite-filesystem-settle.json",
            "sha256": json_sha256(settle),
            "status": "settled",
        },
    }


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def json_sha256(value: object) -> str:
    return hashlib.sha256(
        (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    ).hexdigest()


def guest_noise_evidence() -> dict[str, object]:
    run_id = "20260715T000000Z-f0ff224"
    selected = {
        "timers": ["apt-daily.timer"],
        "trigger_services": ["apt-daily.service"],
        "schedulers": ["cron.service"],
        "all": ["apt-daily.service", "apt-daily.timer", "cron.service"],
    }
    projection = {
        unit: {
            "name": unit,
            "present": True,
            "load_state": "masked",
            "active_state": "inactive",
            "sub_state": "dead",
            "unit_file_state": "masked-runtime",
            "fragment_path": f"/usr/lib/systemd/system/{unit}",
            "triggers": [],
            "kill_mode": "control-group",
            "job": "",
            "job_type": "",
            "need_daemon_reload": "no",
            "active_enter_timestamp_monotonic": "1",
            "inactive_enter_timestamp_monotonic": "2",
            "last_trigger_usec": "",
            "next_elapse_usec_realtime": "",
            "runtime_mask": {
                "exists": True,
                "target": "/dev/null",
                "mode": 41471,
            },
        }
        for unit in selected["all"]
    }
    gates = {
        "selected_units": {"passed": True, "missing": [], "extra": []},
        "inactive": {"passed": True, "failures": []},
        "masked": {"passed": True, "failures": []},
        "jobs": {"passed": True, "pending": []},
        "reload": {"passed": True, "required": []},
        "package_triggers": {"passed": True, "active": []},
        "package_locks": {"passed": True, "holders": []},
        "package_processes": {"passed": True, "processes": []},
    }
    package_activity = {
        "active_trigger_services": [],
        "trigger_service_states": [],
        "lock_holders": [],
        "matching_processes": [],
    }
    handoff = {
        "status": "sealed",
        "sealed": True,
        "run_id": run_id,
        "owner": run_id,
        "vm": "nodrop-perf-68",
        "snapshot": "clean",
        "guest_marker": "/run/nodrop-bpf-lab-guest",
        "selected_units": selected,
        "created_runtime_masks": list(selected["all"]),
        "quiesced_full_projection": projection,
        "quiesced_full_projection_sha256": validator.canonical_sha256(projection),
        "gates": gates,
        "package_activity": package_activity,
        "verification_elapsed_ms": 1.0,
        "sealed_at": "2026-07-15T00:00:00+00:00",
        "seal_algorithm": (
            "sha256(canonical-json(handoff excluding seal_sha256))"
        ),
    }
    handoff["seal_sha256"] = validator.canonical_sha256(handoff)
    return {
        "schema": "nodrop.benchmark.guest-noise-control/v2",
        "required": True,
        "status": "handoff-ready",
        "configured_restore_mode": "host-clean-snapshot",
        "handoff_contract": {
            "status": "validated",
            "run_id": run_id,
            "owner": run_id,
            "vm": "nodrop-perf-68",
            "snapshot": "clean",
            "guest_marker": "/run/nodrop-bpf-lab-guest",
        },
        "inactive_settle": {"status": "settled"},
        "package_quiesce": {"status": "settled"},
        "active": {"status": "verified", "all_quiet": True},
        "handoff": handoff,
        "restore": {
            "mode": "deferred-clean-snapshot",
            "status": "awaiting-host-revert",
            "live_restore_attempted": False,
            "host_revert_required": True,
            "units_unmasked": [],
            "units_restarted": [],
            "errors": [],
        },
    }


def guest_restoration_evidence(noise_sha256: str) -> dict[str, object]:
    noise = guest_noise_evidence()
    handoff = noise["handoff"]
    projection = handoff["quiesced_full_projection"]
    verification = {
        "schema": "nodrop.benchmark.guest-handoff-verification/v1",
        "status": "verified",
        "verified_at": "2026-07-15T00:01:00+00:00",
        "run_id": handoff["run_id"],
        "owner": handoff["owner"],
        "vm": handoff["vm"],
        "snapshot": handoff["snapshot"],
        "guest_marker": handoff["guest_marker"],
        "guest_marker_sha256": hashlib.sha256(
            b"nodrop-bpf-lab:20260715T000000Z-f0ff224\n"
        ).hexdigest(),
        "guest_noise_control_sha256": noise_sha256,
        "handoff_seal_sha256": handoff["seal_sha256"],
        "selected_units": handoff["selected_units"],
        "created_runtime_masks": handoff["created_runtime_masks"],
        "sealed_full_projection_sha256": handoff[
            "quiesced_full_projection_sha256"
        ],
        "observed_full_projection_sha256": handoff[
            "quiesced_full_projection_sha256"
        ],
        "observed_full_projection": projection,
        "package_activity": handoff["package_activity"],
        "gates": handoff["gates"],
    }
    return {
        "schema": "nodrop.benchmark.guest-restoration/v1",
        "status": "restored-by-clean-snapshot",
        "run_id": handoff["run_id"],
        "vm": {
            "name": "nodrop-perf-68",
            "uuid_before": "1e7da95a-3e87-4d31-9c9e-40ee42469651",
            "uuid_after": "1e7da95a-3e87-4d31-9c9e-40ee42469651",
            "exact": True,
        },
        "snapshot": {
            "name": "clean",
            "dumpxml_before_sha256": "9" * 64,
            "dumpxml_after_sha256": "9" * 64,
            "exact": True,
        },
        "guest_noise_control_sha256": noise_sha256,
        "handoff": {"verified": True, "pre_revert_state": verification},
        "destroy": {
            "state_query_rc": 0,
            "state_before": "running",
            "attempted": True,
            "rc": 0,
            "timeout_sec": 10,
            "timed_out": False,
        },
        "snapshot_revert": {
            "attempted": True,
            "rc": 0,
            "timeout_sec": 10,
            "timed_out": False,
        },
        "final": {
            "domain_state_query_rc": 0,
            "domain_state": "shut off",
            "current_snapshot_query_rc": 0,
            "current_snapshot": "clean",
            "snapshot_dumpxml_query_rc": 0,
            "domain_uuid_query_rc": 0,
        },
        "errors": [],
    }


def suite_filesystem_settle_evidence() -> dict[str, object]:
    return {
        "schema": "nodrop.benchmark.suite-filesystem-settle/v1",
        "scope": "suite",
        "required": True,
        "status": "settled",
        "sync_called": True,
        "dirty_writeback_max_kib": 1024,
        "required_consecutive_samples": 8,
        "poll_interval_sec": 0.25,
        "timeout_sec": 180.0,
        "final": {
            "dirty_writeback_kib": 0,
            "consecutive_quiet_samples": 8,
        },
    }


def write_runtime_evidence(root: Path) -> None:
    write_json(root / "guest-noise-control.json", guest_noise_evidence())
    write_json(
        root / "suite-filesystem-settle.json",
        suite_filesystem_settle_evidence(),
    )


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_provenance_evidence(*, dirty: bool = False) -> dict[str, object]:
    repositories = [
        {
            "path": ".",
            "commit": "f" * 40,
            "status_sha256": "1" * 64,
            "diff_sha256": "2" * 64,
        }
    ]
    files: list[dict[str, object]] = []
    state = {
        "main_commit": "f" * 40,
        "dirty": dirty,
        "repositories": repositories,
        "files": files,
    }
    return {
        "schema": "nodrop.benchmark.source-provenance/v1",
        **state,
        "state_sha256": validator.canonical_sha256(state),
    }


def source_snapshot_evidence(provenance_evidence: dict[str, object]) -> dict[str, object]:
    source_digest = "b" * 64
    return {
        "schema": "nodrop.benchmark.source-snapshot/v1",
        "source_commit": provenance_evidence["main_commit"],
        "source_dirty": provenance_evidence["dirty"],
        "source_provenance_sha256": provenance_evidence["state_sha256"],
        "source_snapshot_sha256": source_digest,
        "guest_source_snapshot_sha256": source_digest,
        "transport_verified": True,
    }


def host_disk_phase(
    phase: str,
    requested: dict[str, int],
    *,
    reserve: int,
    enforced: bool,
) -> dict[str, object]:
    filesystem_id = "fixture-dev"
    allocation_bytes = sum(requested.values())
    required_bytes = allocation_bytes + reserve
    return {
        "phase": phase,
        "checked_at": "2026-07-15T00:00:00Z",
        "enforced": enforced,
        "status": "passed" if enforced else "observed",
        "reserve_bytes_per_filesystem": reserve,
        "facts": {"fixture": True, "phase": phase},
        "allocations": [
            {
                "role": role,
                "requested_bytes": requested_bytes,
                "filesystem_id": filesystem_id,
            }
            for role, requested_bytes in sorted(requested.items())
        ],
        "filesystems": [
            {
                "filesystem_id": filesystem_id,
                "free_bytes": 10_000_000,
                "total_bytes": 20_000_000,
                "allocation_bytes": allocation_bytes,
                "reserve_bytes": reserve,
                "required_bytes": required_bytes,
                "roles": sorted(requested),
                "sufficient": True,
            }
        ],
    }


def host_disk_evidence() -> dict[str, object]:
    return {
        "schema": "nodrop.benchmark.host-disk-budget/v1",
        "phases": {
            "initial": host_disk_phase(
                "initial",
                {
                    "baseline-pending": 50,
                    "host-result-copy": 200,
                    "vm-qcow2-vda": 100,
                },
                reserve=100,
                enforced=True,
            ),
            "pre-rsync": host_disk_phase(
                "pre-rsync",
                {
                    "baseline-pending": 50,
                    "host-result-copy": 200,
                    "vm-qcow2-vda": 0,
                },
                reserve=100,
                enforced=True,
            ),
            "completion": host_disk_phase(
                "completion",
                {
                    "baseline-pending": 0,
                    "host-result-copy": 0,
                    "vm-qcow2-vda": 0,
                },
                reserve=0,
                enforced=False,
            ),
        },
    }


def write_governor_evidence(path: Path, values: dict[str, str]) -> None:
    path.write_text(
        "".join(f"{name}\t{values[name]}\n" for name in sorted(values)),
        encoding="utf-8",
    )


def pre_restore_shield_state(environment: dict[str, object]) -> dict[str, object]:
    shield = environment["host_cpu_shield"]
    assert isinstance(shield, dict)
    plan = shield["plan"]
    active = shield["active"]
    assert isinstance(plan, dict) and isinstance(active, dict)
    return libvirt_pre_restore_state(active, plan)


def normalized_libvirt_scope(
    plan: dict[str, object], *, synthetic_instance: int = 104
) -> str:
    vm_name = str(plan["vm_name"])
    escaped = host_cpu_shield.systemd_escape_vm_name(vm_name)
    return (
        "/machine.slice/machine-qemu\\x2d"
        f"{synthetic_instance}\\x2d{escaped}.scope"
    )


def cpuset_entry(path: str, cpus: list[int]) -> dict[str, object]:
    return {
        "path": path,
        "cpus": host_cpu_shield.format_cpu_list(cpus),
        "mems": "",
        "exclusive": "",
        "partition": "member",
    }


def libvirt_pre_restore_state(
    active: dict[str, object],
    plan: dict[str, object],
    *,
    synthetic_instance: int = 104,
) -> dict[str, object]:
    state = copy.deepcopy(active)
    units = state["units"]
    topology = state["controller_topology"]
    assert isinstance(units, dict) and isinstance(topology, dict)
    machine = units["machine.slice"]
    assert isinstance(machine, dict)
    machine["cgroup_events"] = {"available": True, "populated": 1}
    scope = normalized_libvirt_scope(
        plan, synthetic_instance=synthetic_instance
    )
    libvirt = f"{scope}/libvirt"
    topology["cpuset_enabled_subtrees"] = sorted(
        [
            *topology["cpuset_enabled_subtrees"],
            "/machine.slice",
            scope,
            libvirt,
        ]
    )
    dynamic_entries = [
        cpuset_entry(f"{libvirt}/emulator", plan["vm_emulator_cpus"]),
        *[
            cpuset_entry(f"{libvirt}/vcpu{vcpu_id}", cpus)
            for vcpu_id, cpus in sorted(
                plan["vm_vcpu_pins"].items(), key=lambda item: int(item[0])
            )
        ],
    ]
    topology["non_default_cpuset"] = sorted(
        [*topology["non_default_cpuset"], *dynamic_entries],
        key=lambda item: item["path"],
    )
    topology["cpuset_nodes_checked"] = int(topology["cpuset_nodes_checked"]) + 7
    topology["cpuset_node_paths_sha256"] = "9" * 64
    state["machine_scope_inventory"] = machine_scope_inventory(
        host_cpu_shield.expected_vm_inventory_paths(plan, scope)
    )
    return state


def write_guest_baseline_files(
    root: Path, environment: dict[str, object], *, dirty: bool = False
) -> None:
    manifest = completed_manifest(environment)
    manifest["repository"] = {"commit": "f" * 40, "dirty": dirty}
    write_json(root / "manifest.json", manifest)
    (root / "summary.tsv").write_text(
        "suite\tstatus\nlua\tok\n", encoding="utf-8"
    )
    write_runtime_evidence(root)


def write_host_baseline_evidence(
    root: Path, environment: dict[str, object], *, dirty: bool = False
) -> None:
    provenance_evidence = source_provenance_evidence(dirty=dirty)
    write_json(root / "source-provenance.before.json", provenance_evidence)
    write_json(root / "source-provenance.after.json", provenance_evidence)
    write_json(
        root / "source-snapshot.json",
        source_snapshot_evidence(provenance_evidence),
    )
    write_json(root / "host-disk-budget.json", host_disk_evidence())

    before = environment["governors_before"]
    active = environment["governors_active"]
    assert isinstance(before, dict) and isinstance(active, dict)
    write_governor_evidence(root / "host-governors.before.tsv", before)
    write_governor_evidence(root / "host-governors.active.tsv", active)
    write_governor_evidence(root / "host-governors.pre-restore.tsv", active)
    write_governor_evidence(root / "host-governors.after.tsv", before)

    shield = environment["host_cpu_shield"]
    assert isinstance(shield, dict)
    write_json(
        root / "host-cpu-shield.pre-restore.json",
        pre_restore_shield_state(environment),
    )
    write_json(root / "host-cpu-shield.after.json", shield["before"])
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    write_json(
        root / "guest-restoration.json",
        guest_restoration_evidence(manifest["guest_noise_control"]["sha256"]),
    )


def runner_attestation(
    evidence_root: Path, environment: dict[str, object]
) -> dict[str, object]:
    snapshot = json.loads(
        (evidence_root / "source-snapshot.json").read_text(encoding="utf-8")
    )
    shield = environment["host_cpu_shield"]
    assert isinstance(shield, dict)
    manifest = json.loads(
        (evidence_root / "manifest.json").read_text(encoding="utf-8")
    )
    return {
        "schema": "nodrop.benchmark.runner-attestation/v2",
        "status": "accepted",
        "run_id": "20260715T000000Z-f0ff224",
        "environment_fingerprint": "a" * 64,
        "manifest_sha256": file_sha256(evidence_root / "manifest.json"),
        "summary_sha256": file_sha256(evidence_root / "summary.tsv"),
        "host_disk_budget_sha256": file_sha256(
            evidence_root / "host-disk-budget.json"
        ),
        "source_snapshot_evidence_sha256": file_sha256(
            evidence_root / "source-snapshot.json"
        ),
        "source_provenance_before_sha256": file_sha256(
            evidence_root / "source-provenance.before.json"
        ),
        "source_provenance_after_sha256": file_sha256(
            evidence_root / "source-provenance.after.json"
        ),
        "source_snapshot_sha256": snapshot["source_snapshot_sha256"],
        "guest_source_snapshot_sha256": snapshot[
            "guest_source_snapshot_sha256"
        ],
        "source_provenance_sha256": snapshot["source_provenance_sha256"],
        "host_environment_sha256": validator.canonical_sha256(environment),
        "artifact_validation": {
            "status": "validated",
            "run_id": "20260715T000000Z-f0ff224",
            "sha256": "0" * 64,
        },
        "guest_noise_control_sha256": manifest["guest_noise_control"]["sha256"],
        "guest_restoration_sha256": file_sha256(
            evidence_root / "guest-restoration.json"
        ),
        "suite_filesystem_settle_sha256": manifest[
            "suite_filesystem_settle"
        ]["sha256"],
        "host_governors": {
            "before_sha256": file_sha256(
                evidence_root / "host-governors.before.tsv"
            ),
            "active_sha256": file_sha256(
                evidence_root / "host-governors.active.tsv"
            ),
            "pre_restore_sha256": file_sha256(
                evidence_root / "host-governors.pre-restore.tsv"
            ),
            "after_sha256": file_sha256(
                evidence_root / "host-governors.after.tsv"
            ),
            "exact_restore": True,
            "active_unchanged": True,
        },
        "host_cpu_shield": {
            "before_sha256": json_sha256(shield["before"]),
            "active_sha256": json_sha256(shield["active"]),
            "pre_restore_sha256": file_sha256(
                evidence_root / "host-cpu-shield.pre-restore.json"
            ),
            "after_sha256": file_sha256(
                evidence_root / "host-cpu-shield.after.json"
            ),
            "exact_restore": True,
            "active_unchanged": True,
        },
        "cleanup": {
            "guest_results": True,
            "guest_bpf": True,
            "guest_module": True,
            "guest_noise_control": "deferred-clean-snapshot",
            "handoff_verified": True,
            "host_governor": True,
            "host_cpu_shield": True,
            "host_disk": True,
            "vm_reverted": True,
            "host_safety": True,
        },
    }


def write_pending_baseline_fixture(
    root: Path, *, dirty: bool = False
) -> tuple[Path, Path, dict[str, object]]:
    bundle = root / "pending"
    bundle.mkdir()
    environment = formal_environment()
    write_guest_baseline_files(bundle, environment, dirty=dirty)
    write_host_baseline_evidence(bundle, environment, dirty=dirty)
    attestation_path = root / "runner-attestation.external.json"
    write_json(attestation_path, runner_attestation(bundle, environment))
    return bundle, attestation_path, environment


def write_collected_result_fixture(
    root: Path, *, dirty: bool
) -> tuple[Path, Path]:
    result = root / "result"
    baseline = root / "baseline"
    case = result / "cases" / "case-001"
    case.mkdir(parents=True)
    baseline.mkdir()
    manifest = completed_manifest(formal_environment())
    manifest["repository"] = {"commit": "f" * 40, "dirty": dirty}
    write_json(result / "manifest.json", manifest)
    write_runtime_evidence(result)
    (result / "raw_runs.tsv").write_text(
        "phase\tworkload\tmode\tstatus\tcleanup_status\t"
        "filesystem_settle_status\tfilesystem_settle_evidence\t"
        "settled_snapshot_evidence\tstats_source\tcase_dir\n"
        "measured\tio_super_producer_6s\tlua-count\tok\tok\tsettled\t"
        "cases/case-001/filesystem-settle.json\t"
        "cases/case-001/status.settled.json\t"
        "/home/kmoddebug/nodrop_bpf/lab-results/fixture/bench/"
        "cases/case-001/stats.settled.env\tcases/case-001\n",
        encoding="utf-8",
    )
    (result / "summary.tsv").write_text(
        "suite\tstatus\nlua\tok\n", encoding="utf-8"
    )
    (result / "comparisons.tsv").write_text(
        "comparison\tresult\n", encoding="utf-8"
    )
    (result / "invariant_violations.tsv").write_text(
        "rule\tevidence\n", encoding="utf-8"
    )
    for name in (
        "workload.command.txt",
        "workload.stdout.log",
        "workload.stderr.log",
        "dmesg.delta.log",
        "dmesg.bad.log",
        "start.command.txt",
        "start.stdout.log",
        "start.stderr.log",
        "status.ready.json",
        "status.settled.json",
        "stats.settled.env",
        "stop.stdout.log",
        "stop.stderr.log",
        "stats.final.env",
        "rmmod.stdout.log",
        "rmmod.stderr.log",
    ):
        (case / name).write_text("fixture\n", encoding="utf-8")
    write_json(
        case / "filesystem-settle.json",
        {
            "schema": "nodrop.benchmark.filesystem-settle/v1",
            "required": True,
            "status": "settled",
            "sync_called": True,
        },
    )
    raw_content = b"raw fixture\n"
    analysis_content = b'{"type":"fixture"}\n'
    (case / "raw").mkdir()
    (case / "analysis").mkdir()
    (case / "raw" / "fixture.buf").write_bytes(raw_content)
    (case / "analysis" / "fixture.analysis.jsonl").write_bytes(
        analysis_content
    )
    (case / "artifacts.tsv").write_text(
        "kind\tsource\tbytes\tlines\tsha256\tretained\trelocation\t"
        "cleanup_error\n"
        f"raw\t/tmp/nodrop/fixture.buf\t{len(raw_content)}\t1\t"
        f"{hashlib.sha256(raw_content).hexdigest()}\t"
        "until-suite-acceptance\trename\t\n"
        f"analysis\t/tmp/nodrop/fixture.analysis.jsonl\t"
        f"{len(analysis_content)}\t1\t"
        f"{hashlib.sha256(analysis_content).hexdigest()}\t"
        "yes\trename\t\n",
        encoding="utf-8",
    )
    (baseline / "manifest.json").write_bytes(
        (result / "manifest.json").read_bytes()
    )
    (baseline / "summary.tsv").write_bytes(
        (result / "summary.tsv").read_bytes()
    )
    for name in ("guest-noise-control.json", "suite-filesystem-settle.json"):
        (baseline / name).write_bytes((result / name).read_bytes())
    return result, baseline


def rewrite_collected_raw_row(result: Path, **updates: str) -> None:
    path = result / "raw_runs.tsv"
    with path.open("r", encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        fieldnames = list(reader.fieldnames or ())
        rows = list(reader)
    if len(rows) != 1:
        raise AssertionError(f"fixture raw row count changed: {len(rows)}")
    rows[0].update(updates)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=fieldnames,
            delimiter="\t",
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(rows)


class LuaBenchmarkVmRunnerTests(unittest.TestCase):
    def test_host_cpu_shield_plan_uses_logical_complement_and_records_smt(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cpu_root = root / "cpu"
            cpu_root.mkdir()
            (cpu_root / "online").write_text("0-11\n", encoding="ascii")
            for cpu in range(12):
                topology = cpu_root / f"cpu{cpu}" / "topology"
                topology.mkdir(parents=True)
                first = cpu if cpu % 2 == 0 else cpu - 1
                (topology / "thread_siblings_list").write_text(
                    f"{first}-{first + 1}\n", encoding="ascii"
                )
            domain = root / "domain.xml"
            domain.write_text(
                """<domain>
  <name>nodrop-perf-68</name>
  <vcpu placement="static">4</vcpu>
  <cputune>
    <vcpupin vcpu="0" cpuset="4"/>
    <vcpupin vcpu="1" cpuset="6"/>
    <vcpupin vcpu="2" cpuset="8"/>
    <vcpupin vcpu="3" cpuset="10"/>
    <emulatorpin cpuset="0-3"/>
  </cputune>
</domain>
""",
                encoding="utf-8",
            )

            plan = host_cpu_shield.plan_state(
                domain, cpu_root, "0-3,5,7,9,11"
            )
            self.assertEqual(
                plan["schema"], "nodrop.benchmark.host-cpu-shield-plan/v2"
            )
            self.assertEqual(plan["vm_name"], "nodrop-perf-68")
            self.assertEqual(plan["vm_vcpu_cpus"], [4, 6, 8, 10])
            self.assertEqual(
                plan["housekeeping_cpus"], [0, 1, 2, 3, 5, 7, 9, 11]
            )
            self.assertTrue(plan["logical_vcpu_shielding"])
            self.assertFalse(plan["physical_core_isolation"])

    def test_host_cpu_shield_populated_inherited_state_recycles_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cpu_root = root / "cpu"
            cgroup_root = root / "cgroup"
            runtime_root = root / "system.control"
            backup = root / "backup"
            state_path = root / "systemctl-state.json"
            command_log = root / "systemctl-commands.jsonl"
            fake_systemctl = root / "systemctl"
            cpu_root.mkdir()
            runtime_root.mkdir()
            (cpu_root / "online").write_text("0-11\n", encoding="ascii")
            cgroup_root.mkdir()
            for relative in ("", "init.scope", "system.slice", "user.slice", "machine.slice"):
                cgroup = cgroup_root / relative
                cgroup.mkdir(exist_ok=True)
                (cgroup / "cgroup.subtree_control").write_text(
                    "cpuset\n" if not relative else "\n", encoding="ascii"
                )
                (cgroup / "cpuset.cpus").write_text("\n", encoding="ascii")
                (cgroup / "cpuset.cpus.effective").write_text(
                    "0-11\n", encoding="ascii"
                )
                (cgroup / "cpuset.mems").write_text("\n", encoding="ascii")
                (cgroup / "cpuset.cpus.exclusive").write_text(
                    "\n", encoding="ascii"
                )
                (cgroup / "cpuset.cpus.partition").write_text(
                    "member\n", encoding="ascii"
                )
            state = {}
            for unit in ("init.scope", "system.slice", "user.slice", "machine.slice"):
                cgroup = cgroup_root / unit
                (cgroup / "cgroup.events").write_text(
                    f"populated {0 if unit == 'machine.slice' else 1}\n",
                    encoding="ascii",
                )
                state[unit] = {"allowed": "", "effective": "0-11"}
            write_json(state_path, state)
            fake_systemctl.write_text(
                """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

state_path = Path(os.environ["FAKE_SYSTEMCTL_STATE"])
cgroup_root = Path(os.environ["FAKE_CGROUP_ROOT"])
runtime_root = Path(os.environ["FAKE_RUNTIME_ROOT"])
log_path = Path(os.environ["FAKE_SYSTEMCTL_LOG"])
args = sys.argv[1:]
with log_path.open("a", encoding="utf-8") as stream:
    stream.write(json.dumps(args) + "\\n")
state = json.loads(state_path.read_text(encoding="utf-8"))
if args[0] == "show":
    unit = args[-1]
    item = state[unit]
    print(f"AllowedCPUs={item['allowed']}")
    print(f"EffectiveCPUs={item['effective']}")
    print(f"ControlGroup=/{unit}")
    print("LoadState=loaded")
elif args[0] == "set-property":
    unit = args[2]
    value = args[3].split("=", 1)[1]
    item = state[unit]
    item["allowed"] = value
    group = cgroup_root / unit
    if value:
        item["effective"] = value
        (group / "cpuset.cpus").write_text(value + "\\n", encoding="ascii")
        (group / "cpuset.cpus.effective").write_text(
            value + "\\n", encoding="ascii"
        )
    # systemd 255 clears AllowedCPUs and its runtime property but can leave a
    # populated cgroup's live cpuset.cpus mask in place until the controller
    # is recycled.  Preserve that behavior in the fixture.
    dropin = runtime_root / f"{unit}.d" / "50-AllowedCPUs.conf"
    dropin.parent.mkdir(parents=True, exist_ok=True)
    dropin.write_text(f"[Slice]\\nAllowedCPUs={value}\\n", encoding="utf-8")
    state_path.write_text(json.dumps(state, sort_keys=True) + "\\n", encoding="utf-8")
elif args[0] == "daemon-reload":
    pass
else:
    raise SystemExit(2)
""",
                encoding="utf-8",
            )
            fake_systemctl.chmod(0o755)
            environment = {
                "FAKE_SYSTEMCTL_STATE": str(state_path),
                "FAKE_CGROUP_ROOT": str(cgroup_root),
                "FAKE_RUNTIME_ROOT": str(runtime_root),
                "FAKE_SYSTEMCTL_LOG": str(command_log),
            }
            with mock.patch.dict(os.environ, environment):
                before = host_cpu_shield.capture_state(
                    str(fake_systemctl), cgroup_root, runtime_root, cpu_root
                )
                host_cpu_shield.backup_runtime_control(
                    before, runtime_root, backup
                )
                plan = host_cpu_shield_plan()
                host_cpu_shield.apply_live(
                    plan,
                    str(fake_systemctl),
                    before,
                    require_no_machine_population=True,
                    cgroup_root=cgroup_root,
                )
                active = host_cpu_shield.capture_state(
                    str(fake_systemctl), cgroup_root, runtime_root, cpu_root
                )
                host_cpu_shield.validate_state("active", active, plan, before)

                with self.assertRaisesRegex(
                    host_cpu_shield.ShieldError, "restoring inherited"
                ):
                    host_cpu_shield.restore_live(
                        before, str(fake_systemctl), cgroup_root
                    )
                stuck = host_cpu_shield.capture_state(
                    str(fake_systemctl), cgroup_root, runtime_root, cpu_root
                )
                for target in ("init.scope", "system.slice", "user.slice"):
                    item = stuck["units"][target]
                    self.assertTrue(item["allowed_cpus_unset"])
                    self.assertEqual(item["cpuset_cpus"], plan["housekeeping_cpus"])

                def recycle_controller(
                    path: Path, controller: str, enabled: bool
                ) -> None:
                    self.assertEqual(controller, "cpuset")
                    path.write_text("cpuset\n" if enabled else "\n", encoding="ascii")
                    if enabled:
                        return
                    live_state = json.loads(state_path.read_text(encoding="utf-8"))
                    for target in ("init.scope", "system.slice", "user.slice"):
                        group = cgroup_root / target
                        (group / "cpuset.cpus").write_text("\n", encoding="ascii")
                        (group / "cpuset.cpus.effective").write_text(
                            "0-11\n", encoding="ascii"
                        )
                        live_state[target]["effective"] = "0-11"
                    write_json(state_path, live_state)

                with mock.patch.object(
                    host_cpu_shield,
                    "write_subtree_controller",
                    side_effect=recycle_controller,
                ):
                    host_cpu_shield.restore_cpuset_controller_topology(
                        before,
                        stuck,
                        cgroup_root,
                        require_no_machine_population=True,
                    )
                host_cpu_shield.restore_live(
                    before, str(fake_systemctl), cgroup_root
                )
                host_cpu_shield.restore_runtime_control(
                    before, runtime_root, backup
                )
                host_cpu_shield.run_systemctl(
                    str(fake_systemctl), ["daemon-reload"], "fixture reload"
                )
                after = host_cpu_shield.capture_state(
                    str(fake_systemctl), cgroup_root, runtime_root, cpu_root
                )
                host_cpu_shield.validate_state("after", after, plan, before)

            self.assertEqual(after, before)
            commands = [
                json.loads(line)
                for line in command_log.read_text(encoding="utf-8").splitlines()
            ]
            mutated_units = {
                command[2]
                for command in commands
                if command[:2] == ["set-property", "--runtime"]
            }
            self.assertEqual(
                mutated_units, {"init.scope", "system.slice", "user.slice"}
            )
            self.assertFalse(any(runtime_root.iterdir()))

    def test_host_cpu_shield_pre_restore_allows_runtime_population_and_default_nodes(
        self,
    ) -> None:
        plan = host_cpu_shield_plan()
        before = host_cpu_shield_state(active=False)
        active = host_cpu_shield_state(active=True)
        pre_restore = libvirt_pre_restore_state(active, plan)

        host_cpu_shield.validate_pre_restore_state(
            pre_restore,
            plan,
            before,
            active,
            require_no_machine_population=False,
        )

    def test_host_cpu_shield_pre_restore_enforces_runner_owned_libvirt_contract(
        self,
    ) -> None:
        plan = host_cpu_shield_plan()
        before = host_cpu_shield_state(active=False)
        active = host_cpu_shield_state(active=True)
        scope = normalized_libvirt_scope(plan)
        libvirt = f"{scope}/libvirt"

        for label in (
            "wrong-vm-name",
            "missing-emulator",
            "wrong-emulator-mask",
            "missing-vcpu",
            "extra-vcpu",
            "wrong-vcpu-mask",
            "extra-iothread",
            "extra-child",
            "second-scope",
            "second-default-scope",
            "external-nondefault",
        ):
            with self.subTest(label=label):
                candidate_plan = copy.deepcopy(plan)
                candidate = libvirt_pre_restore_state(active, plan)
                entries = candidate["controller_topology"]["non_default_cpuset"]
                enabled = candidate["controller_topology"][
                    "cpuset_enabled_subtrees"
                ]
                inventory_paths = list(
                    candidate["machine_scope_inventory"]["cgroup_paths"]
                )
                if label == "wrong-vm-name":
                    candidate_plan["vm_name"] = "different-perf-vm"
                elif label == "missing-emulator":
                    entries[:] = [
                        item
                        for item in entries
                        if item["path"] != f"{libvirt}/emulator"
                    ]
                    inventory_paths.remove(f"{libvirt}/emulator")
                elif label == "wrong-emulator-mask":
                    next(
                        item
                        for item in entries
                        if item["path"] == f"{libvirt}/emulator"
                    )["cpus"] = "0-2"
                elif label == "missing-vcpu":
                    entries[:] = [
                        item
                        for item in entries
                        if item["path"] != f"{libvirt}/vcpu3"
                    ]
                    inventory_paths.remove(f"{libvirt}/vcpu3")
                elif label == "extra-vcpu":
                    entries.append(cpuset_entry(f"{libvirt}/vcpu4", [11]))
                    inventory_paths.append(f"{libvirt}/vcpu4")
                elif label == "wrong-vcpu-mask":
                    next(
                        item
                        for item in entries
                        if item["path"] == f"{libvirt}/vcpu1"
                    )["cpus"] = "7"
                elif label == "extra-iothread":
                    entries.append(cpuset_entry(f"{libvirt}/iothread1", [5]))
                    inventory_paths.append(f"{libvirt}/iothread1")
                elif label == "extra-child":
                    entries.append(cpuset_entry(f"{libvirt}/helper", [3]))
                    inventory_paths.append(f"{libvirt}/helper")
                elif label == "second-scope":
                    second = normalized_libvirt_scope(
                        plan, synthetic_instance=205
                    )
                    second_libvirt = f"{second}/libvirt"
                    enabled.extend(
                        ["/machine.slice", second, second_libvirt]
                    )
                    entries.append(
                        cpuset_entry(f"{second_libvirt}/emulator", [0, 1, 2, 3])
                    )
                    inventory_paths.extend(
                        host_cpu_shield.expected_vm_inventory_paths(
                            plan, second
                        )
                    )
                elif label == "second-default-scope":
                    inventory_paths.append(
                        "/machine.slice/machine-unrelated.scope"
                    )
                else:
                    entries.append(
                        cpuset_entry("/system.slice/unrelated.scope", [5])
                    )
                candidate["controller_topology"][
                    "cpuset_enabled_subtrees"
                ] = sorted(set(enabled))
                entries.sort(key=lambda item: item["path"])
                candidate["machine_scope_inventory"] = machine_scope_inventory(
                    inventory_paths
                )

                with self.assertRaises(host_cpu_shield.ShieldError):
                    host_cpu_shield.validate_pre_restore_state(
                        candidate,
                        candidate_plan,
                        before,
                        active,
                        require_no_machine_population=False,
                    )

    def test_host_cpu_shield_restore_ready_settles_after_default_scope_disappears(
        self,
    ) -> None:
        plan = host_cpu_shield_plan()
        before = host_cpu_shield_state(active=False)
        active = host_cpu_shield_state(active=True)
        residual = copy.deepcopy(active)
        residual_topology = residual["controller_topology"]
        residual_topology["cpuset_nodes_checked"] += 1
        residual_topology["cpuset_node_paths_sha256"] = "7" * 64
        residual["machine_scope_inventory"] = machine_scope_inventory(
            ["/machine.slice/machine-stale.scope"]
        )

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "host-cpu-shield.restore-ready.json"
            with mock.patch.object(
                host_cpu_shield,
                "capture_state",
                side_effect=[residual, active],
            ) as capture, mock.patch.object(
                host_cpu_shield,
                "validate_live_controller_evidence",
            ), mock.patch.object(
                host_cpu_shield.time,
                "monotonic",
                side_effect=[0.0, 0.01, 0.02],
            ), mock.patch.object(host_cpu_shield.time, "sleep") as sleep:
                digest = host_cpu_shield.settle_restore_ready_state(
                    output,
                    plan,
                    before,
                    active,
                    "systemctl-fixture",
                    Path("/cgroup-fixture"),
                    Path("/runtime-fixture"),
                    Path("/cpu-fixture"),
                    timeout_sec=1.0,
                    interval_ms=50,
                )

            self.assertEqual(capture.call_count, 2)
            sleep.assert_called_once()
            self.assertEqual(
                digest,
                hashlib.sha256(host_cpu_shield.canonical_json(active)).hexdigest(),
            )
            self.assertEqual(
                json.loads(output.read_text(encoding="utf-8")), active
            )
            settle = json.loads(
                host_cpu_shield.settle_status_path(output).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(
                settle,
                {
                    "schema": "nodrop.benchmark.host-cpu-shield-settle/v1",
                    "mode": "restore-ready",
                    "status": "settled",
                    "attempts": 2,
                    "attempt_history": [
                        {
                            "attempt": 1,
                            "elapsed_ms": 10,
                            "error": (
                                "machine.slice contains an unexpected cgroup: "
                                "/machine.slice/machine-stale.scope"
                            ),
                            "state_sha256": hashlib.sha256(
                                host_cpu_shield.canonical_json(residual)
                            ).hexdigest(),
                        },
                        {
                            "attempt": 2,
                            "elapsed_ms": 20,
                            "error": None,
                            "state_sha256": hashlib.sha256(
                                host_cpu_shield.canonical_json(active)
                            ).hexdigest(),
                        },
                    ],
                    "last_error": None,
                    "state_file": output.name,
                    "state_sha256": hashlib.sha256(
                        host_cpu_shield.canonical_json(active)
                    ).hexdigest(),
                },
            )

    def test_host_cpu_shield_restore_ready_timeout_preserves_last_evidence(
        self,
    ) -> None:
        plan = host_cpu_shield_plan()
        before = host_cpu_shield_state(active=False)
        active = host_cpu_shield_state(active=True)
        first = copy.deepcopy(active)
        last = copy.deepcopy(active)
        first["controller_topology"]["cpuset_nodes_checked"] += 1
        first["controller_topology"]["cpuset_node_paths_sha256"] = "6" * 64
        first["machine_scope_inventory"] = machine_scope_inventory(
            ["/machine.slice/machine-first-stale.scope"]
        )
        last["controller_topology"]["cpuset_nodes_checked"] += 1
        last["controller_topology"]["cpuset_node_paths_sha256"] = "5" * 64
        last["machine_scope_inventory"] = machine_scope_inventory(
            ["/machine.slice/machine-last-stale.scope"]
        )

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "host-cpu-shield.restore-ready.json"
            with mock.patch.object(
                host_cpu_shield,
                "capture_state",
                side_effect=[first, last],
            ), mock.patch.object(
                host_cpu_shield,
                "validate_live_controller_evidence",
            ), mock.patch.object(
                host_cpu_shield.time,
                "monotonic",
                side_effect=[0.0, 0.05, 0.11],
            ), mock.patch.object(host_cpu_shield.time, "sleep"):
                with self.assertRaisesRegex(
                    host_cpu_shield.ShieldError,
                    r"after 2 attempts; .*evidence=",
                ):
                    host_cpu_shield.settle_restore_ready_state(
                        output,
                        plan,
                        before,
                        active,
                        "systemctl-fixture",
                        Path("/cgroup-fixture"),
                        Path("/runtime-fixture"),
                        Path("/cpu-fixture"),
                        timeout_sec=0.1,
                        interval_ms=50,
                    )

            self.assertEqual(
                json.loads(output.read_text(encoding="utf-8")), last
            )
            settle = json.loads(
                host_cpu_shield.settle_status_path(output).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(settle["status"], "timeout")
            self.assertEqual(settle["attempts"], 2)
            self.assertIn("machine-last-stale.scope", settle["last_error"])
            self.assertIn("absolute deadline", settle["last_error"])
            self.assertEqual(
                settle["attempt_history"],
                [
                    {
                        "attempt": 1,
                        "elapsed_ms": 50,
                        "error": (
                            "machine.slice contains an unexpected cgroup: "
                            "/machine.slice/machine-first-stale.scope"
                        ),
                        "state_sha256": hashlib.sha256(
                            host_cpu_shield.canonical_json(first)
                        ).hexdigest(),
                    },
                    {
                        "attempt": 2,
                        "elapsed_ms": 110,
                        "error": (
                            "machine.slice contains an unexpected cgroup: "
                            "/machine.slice/machine-last-stale.scope; "
                            "restore-ready state did not become valid before "
                            "the absolute deadline"
                        ),
                        "state_sha256": hashlib.sha256(
                            host_cpu_shield.canonical_json(last)
                        ).hexdigest(),
                    },
                ],
            )
            self.assertEqual(settle["state_file"], output.name)
            self.assertEqual(
                settle["state_sha256"],
                hashlib.sha256(host_cpu_shield.canonical_json(last)).hexdigest(),
            )

    def test_host_cpu_shield_restore_ready_rejects_late_success(self) -> None:
        plan = host_cpu_shield_plan()
        before = host_cpu_shield_state(active=False)
        active = host_cpu_shield_state(active=True)

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "host-cpu-shield.restore-ready.json"
            with mock.patch.object(
                host_cpu_shield, "capture_state", return_value=active
            ) as capture, mock.patch.object(
                host_cpu_shield, "validate_live_controller_evidence"
            ), mock.patch.object(
                host_cpu_shield.time,
                "monotonic",
                side_effect=[0.0, 0.1],
            ):
                with self.assertRaisesRegex(
                    host_cpu_shield.ShieldError, "absolute deadline"
                ):
                    host_cpu_shield.settle_restore_ready_state(
                        output,
                        plan,
                        before,
                        active,
                        "systemctl-fixture",
                        Path("/cgroup-fixture"),
                        Path("/runtime-fixture"),
                        Path("/cpu-fixture"),
                        timeout_sec=0.1,
                        interval_ms=50,
                    )

            capture.assert_called_once_with(
                "systemctl-fixture",
                Path("/cgroup-fixture"),
                Path("/runtime-fixture"),
                Path("/cpu-fixture"),
                systemctl_timeout_sec=5.0,
                deadline=0.1,
            )
            settle = json.loads(
                host_cpu_shield.settle_status_path(output).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(settle["status"], "timeout")
            self.assertEqual(settle["attempts"], 1)
            self.assertEqual(
                settle["attempt_history"][0]["error"],
                "restore-ready state did not become valid before the absolute deadline",
            )
            self.assertEqual(
                settle["state_sha256"],
                hashlib.sha256(host_cpu_shield.canonical_json(active)).hexdigest(),
            )

    def test_host_cpu_shield_systemctl_timeout_and_remaining_deadline(self) -> None:
        with mock.patch.object(
            host_cpu_shield.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(["systemctl"], 5.0),
        ) as run:
            with self.assertRaisesRegex(
                host_cpu_shield.ShieldError, "timed out after 5s"
            ):
                host_cpu_shield.run_systemctl_command(
                    "systemctl",
                    ["show", "system.slice"],
                    timeout_sec=5.0,
                    label="fixture systemctl",
                )
            self.assertEqual(run.call_args.kwargs["timeout"], 5.0)

        with mock.patch.object(
            host_cpu_shield.time, "monotonic", return_value=9.75
        ):
            self.assertEqual(
                host_cpu_shield.systemctl_timeout_for_deadline(
                    5.0, 10.0, label="fixture capture"
                ),
                0.25,
            )
        with mock.patch.object(
            host_cpu_shield.time, "monotonic", return_value=10.0
        ):
            with self.assertRaisesRegex(
                host_cpu_shield.ShieldError, "exceeded the settle deadline"
            ):
                host_cpu_shield.systemctl_timeout_for_deadline(
                    5.0, 10.0, label="fixture capture"
                )

    def test_host_cpu_shield_pre_restore_rejects_target_and_nondefault_drift(
        self,
    ) -> None:
        plan = host_cpu_shield_plan()
        before = host_cpu_shield_state(active=False)
        active = host_cpu_shield_state(active=True)

        target_drift = copy.deepcopy(active)
        target = target_drift["units"]["system.slice"]
        for field in ("allowed_cpus", "effective_cpus", "cpuset_cpus", "cpuset_cpus_effective"):
            target[field] = [0, 1, 2, 3]
        for field in (
            "allowed_cpus_raw",
            "effective_cpus_raw",
            "cpuset_cpus_raw",
            "cpuset_cpus_effective_raw",
        ):
            target[field] = "0-3"
        for item in target_drift["controller_topology"]["non_default_cpuset"]:
            if item["path"] == "/system.slice":
                item["cpus"] = "0-3"
        with self.assertRaises(host_cpu_shield.ShieldError):
            host_cpu_shield.validate_pre_restore_state(
                target_drift,
                plan,
                before,
                active,
                require_no_machine_population=False,
            )

        nondefault_drift = copy.deepcopy(active)
        nondefault_drift["controller_topology"]["non_default_cpuset"].append(
            {
                "path": "/machine.slice/vm-fixture.scope",
                "cpus": "4",
                "mems": "",
                "exclusive": "",
                "partition": "member",
            }
        )
        with self.assertRaises(host_cpu_shield.ShieldError):
            host_cpu_shield.validate_pre_restore_state(
                nondefault_drift,
                plan,
                before,
                active,
                require_no_machine_population=False,
            )

    def test_host_disk_plan_reuses_guest_formal_contract(self) -> None:
        plan = host_disk.guest_formal_disk_plan(
            ROOT / "scripts/tests/lua_overhead_suite.py", repeats=10
        )
        self.assertEqual(plan["required_bytes"], 25_123_841_536)
        self.assertEqual(plan["payload_budget_bytes"], 19_755_132_416)
        self.assertEqual(plan["reserve_bytes"], 5 * 1024**3)
        self.assertEqual(plan["attempts_per_workload_mode"], 11)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vm_disk = root / "vm.qcow2"
            vm_disk.write_bytes(b"fixture")
            phase = host_disk.build_phase(
                "initial",
                (
                    ("vm-qcow2-vda", plan["payload_budget_bytes"], vm_disk),
                    (
                        "host-result-copy",
                        plan["payload_budget_bytes"],
                        root / "guest-results",
                    ),
                    (
                        "baseline-pending",
                        64 * 1024**2,
                        root / "baseline-pending",
                    ),
                ),
                reserve_bytes=plan["reserve_bytes"],
                enforce=False,
            )
            self.assertEqual(len(phase["filesystems"]), 1)
            self.assertEqual(
                phase["filesystems"][0]["required_bytes"],
                44_946_082_816,
            )

    def test_host_disk_budget_deduplicates_filesystems_and_hides_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vm_disk = root / "vm.qcow2"
            vm_disk.write_bytes(b"fixture")
            result = root / "logs" / "run" / "guest-results"
            baseline = root / "baselines" / "series" / "pending"
            phase = host_disk.build_phase(
                "initial",
                (
                    ("vm-qcow2-vda", 12 * 1024**3, vm_disk),
                    ("host-result-copy", 12 * 1024**3, result),
                    ("baseline-pending", 64 * 1024**2, baseline),
                ),
                reserve_bytes=5 * 1024**3,
                enforce=True,
                facts={"budget_source": "fixture"},
            )

            self.assertEqual(len(phase["filesystems"]), 1)
            filesystem = phase["filesystems"][0]
            self.assertEqual(
                filesystem["required_bytes"],
                29 * 1024**3 + 64 * 1024**2,
            )
            self.assertEqual(
                filesystem["roles"],
                ["baseline-pending", "host-result-copy", "vm-qcow2-vda"],
            )
            serialized = json.dumps(phase, sort_keys=True)
            self.assertNotIn(str(root), serialized)
            self.assertNotIn("vm.qcow2", serialized)

    def test_host_disk_evidence_tracks_all_runner_phases(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "host-disk-budget.json"
            target = root / "future" / "result"
            host_disk.record_phase(
                evidence,
                "initial",
                (("host-result-copy", 1, target),),
                reserve_bytes=1,
                enforce=True,
            )
            host_disk.record_phase(
                evidence,
                "pre-rsync",
                (("host-result-copy", 2, target),),
                reserve_bytes=1,
                enforce=True,
                facts={"guest_result_bytes": 2},
            )
            host_disk.record_phase(
                evidence,
                "completion",
                (("host-result-copy", 0, target),),
                reserve_bytes=0,
                enforce=False,
            )

            value = host_disk.validate_evidence(
                evidence,
                required_phases=("initial", "pre-rsync", "completion"),
                passed_phases=("initial", "pre-rsync"),
            )
            self.assertEqual(value["phases"]["initial"]["status"], "passed")
            self.assertEqual(value["phases"]["pre-rsync"]["status"], "passed")
            self.assertEqual(value["phases"]["completion"]["status"], "observed")

    def test_host_disk_budget_records_insufficient_capacity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "host-disk-budget.json"
            phase = host_disk.record_phase(
                evidence,
                "initial",
                (("host-result-copy", 10**30, root),),
                reserve_bytes=0,
                enforce=True,
            )
            self.assertEqual(phase["status"], "insufficient")
            with self.assertRaisesRegex(host_disk.DiskBudgetError, "did not pass"):
                host_disk.validate_evidence(
                    evidence,
                    required_phases=("initial",),
                    passed_phases=("initial",),
                )

            cli_evidence = root / "host-disk-cli.json"
            proc = subprocess.run(
                [
                    "python3",
                    str(HOST_DISK_PATH),
                    "record",
                    "--evidence",
                    str(cli_evidence),
                    "--phase",
                    "initial",
                    "--enforce",
                    "--allocation",
                    "host-result-copy",
                    str(10**30),
                    str(root),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(
                json.loads(cli_evidence.read_text(encoding="utf-8"))["phases"][
                    "initial"
                ]["status"],
                "insufficient",
            )

    def test_source_provenance_tracks_commit_dirty_and_file_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            subprocess.run(["git", "init", "-q", repo], check=True)
            subprocess.run(
                ["git", "-C", repo, "config", "user.name", "Fixture"], check=True
            )
            subprocess.run(
                ["git", "-C", repo, "config", "user.email", "fixture@example.com"],
                check=True,
            )
            (repo / "tracked.txt").write_text("tracked\n", encoding="utf-8")
            subprocess.run(["git", "-C", repo, "add", "tracked.txt"], check=True)
            subprocess.run(
                ["git", "-C", repo, "commit", "-qm", "fixture"], check=True
            )
            (repo / "untracked.txt").write_text("one\n", encoding="utf-8")

            first = provenance.capture(repo)
            self.assertTrue(first["dirty"])
            self.assertEqual(len(first["main_commit"]), 40)
            self.assertEqual(
                [entry["path"] for entry in first["files"]],
                ["tracked.txt", "untracked.txt"],
            )
            (repo / "untracked.txt").write_text("two\n", encoding="utf-8")
            second = provenance.capture(repo)
            self.assertNotEqual(first["state_sha256"], second["state_sha256"])
            (repo / "tracked.txt").unlink()
            deleted = provenance.capture(repo)
            self.assertNotIn(
                "tracked.txt", [entry["path"] for entry in deleted["files"]]
            )
            self.assertTrue(deleted["dirty"])

    def test_formal_runner_rejects_wrong_identity_before_vm_access(self) -> None:
        cases = (
            ({"VM": "kmod-noble-68"}, "VM=nodrop-perf-68"),
            ({"VM": "nodrop-perf-68", "VM_SNAPSHOT": "dirty"}, "VM_SNAPSHOT=clean"),
            (
                {"VM": "nodrop-perf-68", "BENCH_GOVERNOR": "powersave"},
                "BENCH_GOVERNOR=performance",
            ),
        )
        for overrides, message in cases:
            with self.subTest(message=message), tempfile.TemporaryDirectory() as directory:
                environment = os.environ.copy()
                environment.update(
                    {
                        "VM": "nodrop-perf-68",
                        "VM_SNAPSHOT": "clean",
                        "BENCH_GOVERNOR": "performance",
                        "KEEP_VM_ON_FAILURE": "0",
                    }
                )
                environment.update(overrides)
                environment["LAB_ROOT"] = directory
                proc = subprocess.run(
                    [str(ROOT / "scripts/lab/run-vm.sh"), "lua-bench"],
                    cwd=ROOT,
                    env=environment,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn(message, proc.stderr)

    def test_formal_environment_contract(self) -> None:
        validator.validate_formal_environment(formal_environment())

        mutations = {
            "wrong VM": ("vm", "kmod-noble-68"),
            "wrong snapshot": ("snapshot", "dirty"),
            "wrong governor": ("governor_requested", "powersave"),
            "wrong vCPU count": ("vm_vcpus", 2),
            "wrong memory": ("vm_memory_kib", 4 * 1024 * 1024),
            "wrong CPU mode": ("vm_cpu_mode", "custom"),
        }
        for label, (key, value) in mutations.items():
            with self.subTest(label=label):
                evidence = formal_environment()
                evidence[key] = value
                with self.assertRaises(validator.ValidationError):
                    validator.validate_formal_environment(evidence)

    def test_formal_environment_rejects_state_v1_and_inventory_tamper(self) -> None:
        for label in (
            "state-v1",
            "missing-inventory",
            "unavailable-inventory",
            "duplicate-path",
            "unsorted-path",
            "missing-parent",
            "scope-mismatch",
            "stale-digest",
        ):
            with self.subTest(label=label):
                evidence = formal_environment()
                state = evidence["host_cpu_shield"]["active"]
                if label == "state-v1":
                    state["schema"] = "nodrop.benchmark.host-cpu-shield-state/v1"
                elif label == "missing-inventory":
                    state.pop("machine_scope_inventory")
                elif label == "unavailable-inventory":
                    state["machine_scope_inventory"] = {
                        "available": False,
                        "scope_paths": [],
                        "cgroup_paths": [],
                        "cgroup_paths_sha256": None,
                    }
                elif label == "duplicate-path":
                    duplicate = "/machine.slice/machine-duplicate.scope"
                    state["machine_scope_inventory"] = {
                        "available": True,
                        "scope_paths": [duplicate, duplicate],
                        "cgroup_paths": [duplicate, duplicate],
                        "cgroup_paths_sha256": validator.machine_scope_paths_sha256(
                            [duplicate, duplicate]
                        ),
                    }
                elif label == "unsorted-path":
                    paths = [
                        "/machine.slice/machine-z.scope",
                        "/machine.slice/machine-a.scope",
                    ]
                    state["machine_scope_inventory"] = {
                        "available": True,
                        "scope_paths": paths,
                        "cgroup_paths": paths,
                        "cgroup_paths_sha256": validator.machine_scope_paths_sha256(
                            paths
                        ),
                    }
                elif label == "missing-parent":
                    child = "/machine.slice/machine-a.scope/libvirt/emulator"
                    state["machine_scope_inventory"] = {
                        "available": True,
                        "scope_paths": [],
                        "cgroup_paths": [child],
                        "cgroup_paths_sha256": validator.machine_scope_paths_sha256(
                            [child]
                        ),
                    }
                elif label == "scope-mismatch":
                    scope = "/machine.slice/machine-a.scope"
                    state["machine_scope_inventory"] = {
                        "available": True,
                        "scope_paths": [],
                        "cgroup_paths": [scope],
                        "cgroup_paths_sha256": validator.machine_scope_paths_sha256(
                            [scope]
                        ),
                    }
                else:
                    state["machine_scope_inventory"][
                        "cgroup_paths_sha256"
                    ] = "0" * 64
                with self.assertRaises(validator.ValidationError):
                    validator.validate_formal_environment(evidence)

        evidence = formal_environment()
        evidence["vm_vcpu_pins"] = {"0": [4], "1": [4], "2": [8], "3": [10]}
        with self.assertRaisesRegex(validator.ValidationError, "overlap"):
            validator.validate_formal_environment(evidence)

        evidence = formal_environment()
        evidence["guest"]["kernel_release"] = "6.9.0-fixture"
        with self.assertRaisesRegex(validator.ValidationError, "Linux 6.8"):
            validator.validate_formal_environment(evidence)

        evidence = formal_environment()
        evidence["live_topology_validated"] = False
        with self.assertRaisesRegex(validator.ValidationError, "live VM topology"):
            validator.validate_formal_environment(evidence)

        evidence = formal_environment()
        evidence["host_cpu_shield"]["active"]["units"]["system.slice"][
            "effective_cpus"
        ] = [0, 1, 2, 3]
        with self.assertRaisesRegex(validator.ValidationError, "housekeeping"):
            validator.validate_formal_environment(evidence)

        evidence = formal_environment()
        evidence["host_cpu_shield"]["active"]["units"]["machine.slice"][
            "effective_cpus"
        ] = [0, 1, 2, 3]
        with self.assertRaisesRegex(validator.ValidationError, "machine.slice"):
            validator.validate_formal_environment(evidence)

        for label in (
            "v1-schema",
            "missing-vm-name",
            "invalid-vm-name",
            "mismatched-vm-name",
        ):
            with self.subTest(label=label):
                evidence = formal_environment()
                plan = evidence["host_cpu_shield"]["plan"]
                if label == "v1-schema":
                    plan["schema"] = "nodrop.benchmark.host-cpu-shield-plan/v1"
                elif label == "missing-vm-name":
                    plan.pop("vm_name")
                elif label == "invalid-vm-name":
                    plan["vm_name"] = "../not a VM"
                else:
                    plan["vm_name"] = "other-perf-vm"
                with self.assertRaises(validator.ValidationError):
                    validator.validate_formal_environment(evidence)

    def test_environment_marking_and_completed_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment_path = root / "host.json"
            environment = formal_environment()
            environment.pop("formal_validation")
            write_json(environment_path, environment)
            validator.mark_environment(environment_path, require_guest=True)
            marked = json.loads(environment_path.read_text(encoding="utf-8"))
            self.assertEqual(marked["formal_validation"], "passed")

            manifest_path = root / "manifest.json"
            write_json(manifest_path, completed_manifest(marked))
            write_runtime_evidence(root)
            self.assertEqual(
                validator.completed_manifest_fingerprint(manifest_path), "a" * 64
            )

    def test_completed_manifest_and_attestation_bind_noise_and_cpu_shield(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, attestation_path, environment = write_pending_baseline_fixture(
                root
            )
            manifest_path = bundle / "manifest.json"

            self.assertEqual(
                validator.validate_runner_attestation(
                    attestation_path, manifest_path
                ),
                "a" * 64,
            )

            attestation = runner_attestation(bundle, environment)
            attestation["cleanup"].pop("guest_noise_control")
            write_json(attestation_path, attestation)
            with self.assertRaisesRegex(
                validator.ValidationError, "cleanup attestation"
            ):
                validator.validate_runner_attestation(
                    attestation_path, manifest_path
                )

            write_json(attestation_path, runner_attestation(bundle, environment))
            settle_path = bundle / "suite-filesystem-settle.json"
            settle = json.loads(settle_path.read_text(encoding="utf-8"))
            settle["status"] = "failed"
            write_json(settle_path, settle)
            with self.assertRaisesRegex(validator.ValidationError, "digest"):
                validator.completed_manifest_fingerprint(manifest_path)

    def test_runner_attestation_uses_semantic_host_shield_restore(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, attestation_path, environment = write_pending_baseline_fixture(
                root
            )
            after_path = bundle / "host-cpu-shield.after.json"
            after = json.loads(after_path.read_text(encoding="utf-8"))
            topology = after["controller_topology"]
            topology["cpuset_nodes_checked"] += 1
            topology["cpuset_node_paths_sha256"] = "8" * 64
            write_json(after_path, after)
            attestation = runner_attestation(bundle, environment)
            self.assertNotEqual(
                attestation["host_cpu_shield"]["before_sha256"],
                attestation["host_cpu_shield"]["after_sha256"],
            )
            write_json(attestation_path, attestation)

            self.assertEqual(
                validator.validate_runner_attestation(
                    attestation_path, bundle / "manifest.json"
                ),
                "a" * 64,
            )

            after["controller_topology"]["cpuset_enabled_subtrees"].append(
                "/transient.scope"
            )
            write_json(after_path, after)
            write_json(
                attestation_path,
                runner_attestation(bundle, environment),
            )
            with self.assertRaisesRegex(
                validator.ValidationError,
                "Host CPU shield lifecycle evidence is invalid",
            ):
                validator.validate_runner_attestation(
                    attestation_path, bundle / "manifest.json"
                )

    def test_runner_attestation_rejects_invalid_vm_active_inventory(self) -> None:
        for label in (
            "state-v1",
            "missing-inventory",
            "stale-inventory-digest",
            "second-default-scope",
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bundle, attestation_path, environment = (
                    write_pending_baseline_fixture(root)
                )
                pre_restore_path = bundle / "host-cpu-shield.pre-restore.json"
                pre_restore = json.loads(
                    pre_restore_path.read_text(encoding="utf-8")
                )
                if label == "state-v1":
                    pre_restore["schema"] = (
                        "nodrop.benchmark.host-cpu-shield-state/v1"
                    )
                elif label == "missing-inventory":
                    pre_restore.pop("machine_scope_inventory")
                elif label == "stale-inventory-digest":
                    pre_restore["machine_scope_inventory"][
                        "cgroup_paths_sha256"
                    ] = "0" * 64
                else:
                    paths = list(
                        pre_restore["machine_scope_inventory"]["cgroup_paths"]
                    )
                    paths.append("/machine.slice/machine-unrelated.scope")
                    pre_restore["machine_scope_inventory"] = (
                        machine_scope_inventory(paths)
                    )
                write_json(pre_restore_path, pre_restore)
                write_json(
                    attestation_path,
                    runner_attestation(bundle, environment),
                )

                with self.assertRaises(validator.ValidationError):
                    validator.validate_runner_attestation(
                        attestation_path, bundle / "manifest.json"
                    )

    def test_baseline_stages_then_promotes_atomically(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "guest-output"
            source.mkdir()
            environment = formal_environment()
            write_guest_baseline_files(source, environment)
            target = root / "accepted" / ("a" * 64)

            pending = target.parent / f".{target.name}.pending-fixture"
            stage = validator.stage_baseline(source, target, pending)
            self.assertFalse(target.exists())
            self.assertTrue(stage.name.startswith(f".{target.name}.pending-"))
            write_host_baseline_evidence(stage, environment)

            attestation_path = root / "runner-attestation.json"
            write_json(attestation_path, runner_attestation(stage, environment))
            self.assertEqual(
                validator.promote_staged_baseline(stage, target, attestation_path),
                "a" * 64,
            )
            self.assertTrue(target.is_dir())
            self.assertFalse(stage.exists())
            self.assertEqual(
                validator.accepted_baseline_fingerprint(target / "manifest.json"),
                "a" * 64,
            )

    def test_runner_attestation_rejects_every_bound_evidence_tamper(self) -> None:
        tampered_files = (
            "summary.tsv",
            "manifest.json",
            "host-disk-budget.json",
            "source-provenance.before.json",
            "host-governors.active.tsv",
            "host-cpu-shield.pre-restore.json",
            "host-cpu-shield.after.json",
            "guest-restoration.json",
        )
        for name in tampered_files:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                bundle, attestation_path, _environment = write_pending_baseline_fixture(
                    Path(directory)
                )
                self.assertEqual(
                    validator.validate_runner_attestation(
                        attestation_path, bundle / "manifest.json"
                    ),
                    "a" * 64,
                )
                path = bundle / name
                path.write_bytes(path.read_bytes() + b" ")
                with self.assertRaises(validator.ValidationError):
                    validator.validate_runner_attestation(
                        attestation_path, bundle / "manifest.json"
                    )

    def test_deferred_handoff_and_restoration_reject_tamper_and_replay(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, attestation_path, environment = write_pending_baseline_fixture(
                root
            )
            manifest_path = bundle / "manifest.json"
            self.assertEqual(
                validator.validate_runner_attestation(
                    attestation_path, manifest_path
                ),
                "a" * 64,
            )

            noise_path = bundle / "guest-noise-control.json"
            noise = json.loads(noise_path.read_text(encoding="utf-8"))
            unit = noise["handoff"]["selected_units"]["all"][0]
            noise["handoff"]["quiesced_full_projection"][unit][
                "active_state"
            ] = "active"
            write_json(noise_path, noise)
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["guest_noise_control"]["sha256"] = file_sha256(noise_path)
            write_json(manifest_path, manifest)
            write_json(attestation_path, runner_attestation(bundle, environment))
            with self.assertRaisesRegex(
                validator.ValidationError, "projection digest|handoff"
            ):
                validator.validate_runner_attestation(
                    attestation_path, manifest_path
                )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, attestation_path, environment = write_pending_baseline_fixture(
                root
            )
            restoration_path = bundle / "guest-restoration.json"
            restoration = json.loads(
                restoration_path.read_text(encoding="utf-8")
            )
            restoration["run_id"] = "20260715T000001Z-deadbee"
            write_json(restoration_path, restoration)
            attestation = runner_attestation(bundle, environment)
            attestation["guest_restoration_sha256"] = file_sha256(
                restoration_path
            )
            write_json(attestation_path, attestation)
            with self.assertRaisesRegex(
                validator.ValidationError, "restoration evidence is not accepted"
            ):
                validator.validate_runner_attestation(
                    attestation_path, bundle / "manifest.json"
                )

    def test_live_handoff_verification_contract_rejects_projection_tamper(self) -> None:
        noise = guest_noise_evidence()
        noise_sha = json_sha256(noise)
        restoration = guest_restoration_evidence(noise_sha)
        verification = restoration["handoff"]["pre_revert_state"]
        contract = validator.guest_noise_control_module()
        contract.validate_verification(
            verification,
            expected_sha256=noise_sha,
            run_id="20260715T000000Z-f0ff224",
            owner="20260715T000000Z-f0ff224",
            guest_marker="/run/nodrop-bpf-lab-guest",
            vm="nodrop-perf-68",
            snapshot="clean",
        )
        tampered = copy.deepcopy(verification)
        unit = tampered["selected_units"]["all"][0]
        tampered["observed_full_projection"][unit]["active_state"] = "active"
        with self.assertRaisesRegex(
            contract.ContractError, "projection digest is stale"
        ):
            contract.validate_verification(
                tampered,
                expected_sha256=noise_sha,
                run_id="20260715T000000Z-f0ff224",
                owner="20260715T000000Z-f0ff224",
                guest_marker="/run/nodrop-bpf-lab-guest",
                vm="nodrop-perf-68",
                snapshot="clean",
            )

    def test_guest_marker_verifier_uses_nofollow_descriptor(self) -> None:
        contract = validator.guest_noise_control_module()
        run_id = "20260715T000000Z-f0ff224"
        expected = f"nodrop-bpf-lab:{run_id}\n".encode("utf-8")
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "marker"
            marker.write_bytes(expected)
            real_open = os.open
            observed: dict[str, object] = {}

            def open_marker(path: object, flags: int) -> int:
                observed["path"] = path
                observed["flags"] = flags
                return real_open(marker, flags)

            with mock.patch.object(
                contract.os, "open", side_effect=open_marker
            ):
                digest = contract.verify_guest_marker(
                    "/run/nodrop-bpf-lab-guest", run_id
                )

            self.assertEqual(
                observed["path"], Path("/run/nodrop-bpf-lab-guest")
            )
            if hasattr(os, "O_NOFOLLOW"):
                self.assertTrue(int(observed["flags"]) & os.O_NOFOLLOW)
            self.assertEqual(digest, hashlib.sha256(expected).hexdigest())

    def test_accepted_bundle_rejects_extra_symlink_and_special_restoration(self) -> None:
        for kind in ("extra", "symlink", "special"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                bundle, attestation_path, _environment = (
                    write_pending_baseline_fixture(root)
                )
                if kind == "extra":
                    (bundle / "unexpected.txt").write_text(
                        "unexpected\n", encoding="utf-8"
                    )
                else:
                    path = bundle / "guest-restoration.json"
                    original = path.read_bytes()
                    path.unlink()
                    if kind == "symlink":
                        external = root / "external-restoration.json"
                        external.write_bytes(original)
                        path.symlink_to(external)
                    else:
                        os.mkfifo(path)
                with self.assertRaises(validator.ValidationError):
                    validator.validate_runner_attestation(
                        attestation_path, bundle / "manifest.json"
                    )

    def test_baseline_stage_rejects_symlink_extra_and_special_entries(self) -> None:
        for kind in ("symlink", "extra", "special"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "guest-output"
                source.mkdir()
                write_guest_baseline_files(source, formal_environment())
                if kind == "symlink":
                    external = root / "external-summary.tsv"
                    external.write_text(
                        "suite\tstatus\nlua\tok\n", encoding="utf-8"
                    )
                    (source / "summary.tsv").unlink()
                    (source / "summary.tsv").symlink_to(external)
                elif kind == "extra":
                    (source / "unexpected.txt").write_text(
                        "unexpected\n", encoding="utf-8"
                    )
                else:
                    (source / "summary.tsv").unlink()
                    os.mkfifo(source / "summary.tsv")

                target = root / "accepted" / ("a" * 64)
                with self.assertRaises(validator.ValidationError):
                    validator.stage_baseline(source, target)
                self.assertFalse(
                    target.parent.exists()
                    and list(target.parent.glob(f".{target.name}.pending-*"))
                )

    def test_invalid_stage_leaves_no_pending_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "bad-output"
            source.mkdir()
            manifest = completed_manifest(formal_environment())
            manifest["status"] = "failed"
            write_json(source / "manifest.json", manifest)
            write_runtime_evidence(source)
            (source / "summary.tsv").write_text("invalid\n", encoding="utf-8")
            target = root / "accepted" / "bad"
            with self.assertRaises(validator.ValidationError):
                validator.stage_baseline(source, target)
            parent = target.parent
            self.assertFalse(parent.exists() and list(parent.glob(".*.pending-*")))

    def test_promotion_never_replaces_or_deletes_existing_target(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "guest-output"
            source.mkdir()
            environment = formal_environment()
            write_guest_baseline_files(source, environment)
            target = root / "accepted" / ("a" * 64)
            stage = validator.stage_baseline(source, target)
            write_host_baseline_evidence(stage, environment)
            target.mkdir()
            sentinel = target / "sentinel"
            sentinel.write_text("external\n", encoding="utf-8")
            attestation_path = root / "runner-attestation.json"
            write_json(
                attestation_path,
                runner_attestation(stage, environment),
            )
            with self.assertRaisesRegex(validator.ValidationError, "target"):
                validator.promote_staged_baseline(stage, target, attestation_path)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "external\n")
            self.assertTrue(stage.is_dir())

    def test_collected_formal_result_requires_complete_matching_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, baseline = write_collected_result_fixture(root, dirty=True)

            self.assertEqual(
                validator.collected_formal_result_fingerprint(
                    result, "f" * 40, True, baseline
                ),
                "a" * 64,
            )
            raw_runs = (result / "raw_runs.tsv").read_text(encoding="utf-8")
            (result / "raw_runs.tsv").unlink()
            with self.assertRaisesRegex(
                validator.ValidationError, "collected formal result is incomplete"
            ):
                validator.collected_formal_result_fingerprint(
                    result, "f" * 40, True, baseline
                )
            (result / "raw_runs.tsv").write_text(raw_runs, encoding="utf-8")
            (result / "cases" / "case-001" / "dmesg.delta.log").unlink()
            with self.assertRaisesRegex(
                validator.ValidationError, "case evidence .* is incomplete"
            ):
                validator.collected_formal_result_fingerprint(
                    result, "f" * 40, True, baseline
                )

    def test_guest_producer_handoff_and_summary_validate_as_collected_result(self) -> None:
        contract = validator.guest_noise_control_module()
        producer = contract.suite
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, baseline = write_collected_result_fixture(root, dirty=False)
            evidence_path = result / "guest-noise-control.json"
            fixture = guest_noise_evidence()
            marker = root / "nodrop-bpf-lab-guest"
            marker.write_text(
                "nodrop-bpf-lab:20260715T000000Z-f0ff224\n",
                encoding="utf-8",
            )
            fixture["handoff_contract"]["guest_marker"] = str(marker)
            handoff_fixture = fixture["handoff"]
            selected = handoff_fixture["selected_units"]
            projection = handoff_fixture["quiesced_full_projection"]
            package_activity = handoff_fixture["package_activity"]
            control = producer.GuestNoiseControl(
                evidence_path,
                required=True,
                restore_mode=producer.NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
            )
            control.timer_units = list(selected["timers"])
            control.trigger_service_units = list(selected["trigger_services"])
            control.scheduler_units = list(selected["schedulers"])
            control.created_runtime_masks = list(
                handoff_fixture["created_runtime_masks"]
            )
            control.activation_started = True
            control.evidence.update(
                {
                    "status": "active",
                    "handoff_contract": fixture["handoff_contract"],
                    "inactive_settle": {"status": "settled"},
                    "package_quiesce": {"status": "settled"},
                    "active": {"status": "verified", "all_quiet": True},
                }
            )
            environment = {
                "NODROP_BPF_NOISE_RESTORE_MODE": "host-clean-snapshot",
                "NODROP_BPF_RUN_ID": "20260715T000000Z-f0ff224",
                "NODROP_BPF_NOISE_RESTORE_OWNER": (
                    "20260715T000000Z-f0ff224"
                ),
                "NODROP_BPF_VM_NAME": "nodrop-perf-68",
                "NODROP_BPF_VM_SNAPSHOT": "clean",
                "NODROP_BPF_GUEST_MARKER": str(marker),
            }
            with mock.patch.dict(
                os.environ, environment, clear=True
            ), mock.patch.object(
                control, "_capture_units", return_value=copy.deepcopy(projection)
            ), mock.patch.object(
                control,
                "_package_activity",
                return_value=copy.deepcopy(package_activity),
            ):
                self.assertEqual(control.defer_restore(), [])

            produced = json.loads(evidence_path.read_text(encoding="utf-8"))
            manifest_path = result / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["guest_noise_control"] = control.manifest_summary()
            manifest["runtime_evidence_disposition"] = (
                "provisional-awaiting-host-revert"
            )
            write_json(manifest_path, manifest)
            (baseline / "guest-noise-control.json").write_bytes(
                evidence_path.read_bytes()
            )
            (baseline / "manifest.json").write_bytes(manifest_path.read_bytes())

            self.assertEqual(produced["status"], "handoff-ready")
            with mock.patch.object(
                validator, "FORMAL_GUEST_MARKER", str(marker)
            ):
                self.assertEqual(
                    validator.collected_formal_result_fingerprint(
                        result, "f" * 40, False, baseline
                    ),
                    "a" * 64,
                )

    def test_collected_formal_result_requires_settled_filesystem_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result, baseline = write_collected_result_fixture(
                Path(directory), dirty=True
            )
            settle_path = result / "cases/case-001/filesystem-settle.json"
            settle = json.loads(settle_path.read_text(encoding="utf-8"))
            settle["status"] = "failed"
            write_json(settle_path, settle)

            with self.assertRaisesRegex(
                validator.ValidationError,
                "invalid filesystem settle evidence",
            ):
                validator.collected_formal_result_fingerprint(
                    result, "f" * 40, True, baseline
                )

    def test_collected_case_paths_rebase_across_host_lab_alias(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            guest_lab = root / "srv/notamper-lab"
            host_lab = root / "srv/kernel-module-lab"
            guest_lab.mkdir(parents=True)
            host_lab.symlink_to(guest_lab, target_is_directory=True)
            result, baseline = write_collected_result_fixture(
                guest_lab / "logs/nodrop_bpf/nodrop-perf-68/run", dirty=False
            )
            case = result / "cases/case-001"
            rewrite_collected_raw_row(
                result,
                case_dir=str(case),
                filesystem_settle_evidence=str(case / "filesystem-settle.json"),
                settled_snapshot_evidence=str(case / "status.settled.json"),
                stats_source=str(case / "stats.settled.env"),
            )
            host_result = host_lab / result.relative_to(guest_lab)
            host_baseline = host_lab / baseline.relative_to(guest_lab)

            self.assertIn("/srv/notamper-lab/", str(case))
            self.assertIn("/srv/kernel-module-lab/", str(host_result))
            self.assertEqual(
                validator.collected_formal_result_fingerprint(
                    host_result, "f" * 40, False, host_baseline
                ),
                "a" * 64,
            )

    def test_collected_case_path_contract_rejects_escape_and_wrong_target(self) -> None:
        mutations = {
            "case escape": {"case_dir": "../cases/case-001"},
            "settle escape": {
                "filesystem_settle_evidence": (
                    "../cases/case-001/filesystem-settle.json"
                )
            },
            "settle basename": {
                "filesystem_settle_evidence": "cases/case-001/other.json"
            },
            "settle case": {
                "filesystem_settle_evidence": (
                    "cases/case-002/filesystem-settle.json"
                )
            },
            "snapshot case": {
                "settled_snapshot_evidence": (
                    "/srv/notamper-lab/result/cases/case-002/status.settled.json"
                )
            },
            "stats basename": {
                "stats_source": (
                    "/srv/notamper-lab/result/cases/case-001/stats.final.env"
                )
            },
        }
        for name, updates in mutations.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, baseline = write_collected_result_fixture(
                    root, dirty=False
                )
                rewrite_collected_raw_row(result, **updates)
                with self.assertRaisesRegex(
                    validator.ValidationError,
                    "unsafe path component|does not identify|result-relative",
                ):
                    validator.collected_formal_result_fingerprint(
                        result, "f" * 40, False, baseline
                    )

    def test_collected_case_evidence_rejects_symlink_and_missing_paths(self) -> None:
        for mutation in ("case-symlink", "file-symlink", "missing"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, baseline = write_collected_result_fixture(
                    root, dirty=False
                )
                case = result / "cases/case-001"
                if mutation == "case-symlink":
                    real_case = result / "cases/real-case"
                    case.rename(real_case)
                    case.symlink_to(real_case, target_is_directory=True)
                else:
                    settle = case / "filesystem-settle.json"
                    settle.unlink()
                    if mutation == "file-symlink":
                        external = root / "external-settle.json"
                        write_json(
                            external,
                            {
                                "schema": "nodrop.benchmark.filesystem-settle/v1",
                                "required": True,
                                "status": "settled",
                                "sync_called": True,
                            },
                        )
                        settle.symlink_to(external)
                with self.assertRaises(validator.ValidationError):
                    validator.collected_formal_result_fingerprint(
                        result, "f" * 40, False, baseline
                    )

    def test_collected_formal_result_rejects_stale_source_or_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, baseline = write_collected_result_fixture(root, dirty=False)
            (baseline / "summary.tsv").write_text(
                "suite\tstatus\nlua\tdifferent\n", encoding="utf-8"
            )

            with self.assertRaisesRegex(
                validator.ValidationError, "commit differs"
            ):
                validator.collected_formal_result_fingerprint(
                    result, "e" * 40, False, None
                )
            with self.assertRaisesRegex(
                validator.ValidationError, "summary.tsv differs"
            ):
                validator.collected_formal_result_fingerprint(
                    result, "f" * 40, False, baseline
                )

    def test_governor_set_and_restore_are_verified_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index, value in enumerate(("powersave", "schedutil")):
                path = root / "cpufreq" / f"policy{index}" / "scaling_governor"
                path.parent.mkdir(parents=True)
                path.write_text(value + "\n", encoding="utf-8")
            before = root / "before.tsv"
            active = root / "active.tsv"
            after = root / "after.tsv"
            script = f"""
set -euo pipefail
NODROP_BPF_CPU_SYSFS_ROOT={root!s}
HOST_GOVERNORS_BEFORE={before!s}
HOST_GOVERNORS_ACTIVE={active!s}
HOST_GOVERNORS_AFTER={after!s}
host_governor_changed=0
source {ROOT / 'scripts/lab/benchmark-host-governor.sh'}
set_host_governor performance
verify_host_governors \"$HOST_GOVERNORS_ACTIVE\" performance
restore_host_governors
restore_host_governors
"""
            subprocess.run(["bash", "-c", script], check=True, text=True)
            values = [
                (root / "cpufreq" / f"policy{index}" / "scaling_governor")
                .read_text(encoding="utf-8")
                .strip()
                for index in range(2)
            ]
            self.assertEqual(values, ["powersave", "schedutil"])
            self.assertEqual(after.read_bytes(), before.read_bytes())

    def test_governor_restore_rejects_nonidentical_after_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "cpufreq" / "policy0" / "scaling_governor"
            path.parent.mkdir(parents=True)
            path.write_text("powersave\n", encoding="utf-8")
            before = root / "before.tsv"
            active = root / "active.tsv"
            after = root / "after.tsv"
            script = f"""
set -euo pipefail
NODROP_BPF_CPU_SYSFS_ROOT={root!s}
HOST_GOVERNORS_BEFORE={before!s}
HOST_GOVERNORS_ACTIVE={active!s}
HOST_GOVERNORS_AFTER={after!s}
host_governor_changed=0
source {ROOT / 'scripts/lab/benchmark-host-governor.sh'}
set_host_governor performance
saved=\"$(cat \"$HOST_GOVERNORS_BEFORE\")\"
printf '%s\n' \"$saved\" >>\"$HOST_GOVERNORS_BEFORE\"
set +e
restore_host_governors
restore_rc=$?
set -e
[[ \"$restore_rc\" -ne 0 ]]
[[ \"$host_governor_changed\" == 1 ]]
[[ -s \"$HOST_GOVERNORS_AFTER\" ]]
[[ \"$(< {path!s})\" == powersave ]]
"""
            proc = subprocess.run(
                ["bash", "-c", script],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotEqual(after.read_bytes(), before.read_bytes())
            self.assertIn("differ from the saved state", proc.stderr)

    def test_host_cpu_shield_shell_recovery_order_preserves_settle_evidence(
        self,
    ) -> None:
        source = (
            ROOT / "scripts/lab/benchmark-host-cpu-shield.sh"
        ).read_text(encoding="utf-8")
        restore_at = source.index("\nrestore_host_cpu_shield()\n")
        initial_settle_at = source.index(
            'settle_host_cpu_shield_restore_ready "${restore_ready}"',
            restore_at,
        )
        first_controller_reset_at = source.index(
            "restore-controller-topology", initial_settle_at
        )
        initial_timeout_at = source.index(
            "Host CPU shield restore-ready state did not settle",
            first_controller_reset_at,
        )
        first_properties_restore_at = source.index(
            "restore_host_cpu_shield_properties", initial_timeout_at
        )
        recovery_settle_at = source.index(
            'settle_host_cpu_shield_restore_ready "${recovery_ready}"',
            first_properties_restore_at,
        )
        second_controller_reset_at = source.index(
            "restore-controller-topology", recovery_settle_at
        )
        second_properties_restore_at = source.index(
            "restore_host_cpu_shield_properties", second_controller_reset_at
        )
        final_capture_at = source.index(
            'capture_host_cpu_shield "${HOST_CPU_SHIELD_AFTER}"',
            second_properties_restore_at,
        )
        final_verify_at = source.index(
            'verify_host_cpu_shield after "${HOST_CPU_SHIELD_AFTER}"',
            final_capture_at,
        )

        self.assertLess(initial_settle_at, first_controller_reset_at)
        self.assertLess(first_controller_reset_at, initial_timeout_at)
        self.assertLess(initial_timeout_at, first_properties_restore_at)
        self.assertLess(first_properties_restore_at, recovery_settle_at)
        self.assertLess(recovery_settle_at, second_controller_reset_at)
        self.assertLess(second_controller_reset_at, second_properties_restore_at)
        self.assertLess(second_properties_restore_at, final_capture_at)
        self.assertLess(final_capture_at, final_verify_at)
        self.assertIn("recovery_needed=1", source[restore_at:final_verify_at])
        self.assertIn("HOST_CPU_SHIELD_RESTORE_READY", source)
        self.assertIn("HOST_CPU_SHIELD_RECOVERY_READY", source)
        self.assertGreaterEqual(
            source.count(
                '--systemctl-timeout-sec "${NODROP_BPF_SYSTEMCTL_TIMEOUT_SEC:-5}"'
            ),
            5,
        )

    def test_virsh_wrapper_static_contract_and_timeout_bounds(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        raw_virsh = re.findall(r"\bvirsh\s+-c\s+qemu:///system\b", source)
        self.assertEqual(raw_virsh, ["virsh -c qemu:///system"])
        self.assertIn("VIRSH_BASE=(virsh -c qemu:///system)", source)
        self.assertGreaterEqual(
            source.count("timeout --foreground --signal=TERM --kill-after=2s"),
            3,
        )
        self.assertIn(
            'run_managed_virsh snapshot-start snapshot-revert "${VM}" '
            '"${VM_SNAPSHOT}" --running',
            source,
        )
        self.assertIn("start_virsh_console", source)
        self.assertIn("virsh_phase=%q timeout_sec=%q result=%q command=", source)

        start = source.index("\nvalidate_virsh_timeout()\n") + 1
        end = source.index("\nlog_virsh_result()\n", start)
        function = source[start:end]
        script = function + r'''
check_timeout()
{
	local value="$1"
	local expected="$2"
	local actual=0
	validate_virsh_timeout "${value}" fixture 60 >/dev/null 2>&1 || actual=$?
	[[ "${actual}" -eq "${expected}" ]]
}
check_timeout 1 0
check_timeout 60 0
check_timeout 0 2
check_timeout 61 2
check_timeout abc 2
check_timeout 1.5 2
'''
        proc = subprocess.run(
            ["bash", "-c", script],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_cleanup_continues_after_virsh_timeout_fixture(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        start = source.index("\ncleanup()\n") + 1
        end = source.index("\ndiscard_pending_baseline()\n", start)
        cleanup_function = source[start:end]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log_dir = root / "logs"
            log_dir.mkdir()
            call_log = root / "calls.log"
            environment = os.environ.copy()
            environment.update(
                {
                    "HARNESS_ROOT": str(root),
                    "HARNESS_CALL_LOG": str(call_log),
                }
            )
            script = r'''
set -uo pipefail
ROOT="${HARNESS_ROOT}"
CALL_LOG="${HARNESS_CALL_LOG}"
LOG_DIR="${ROOT}/logs"
HOST_CPU_SHIELD_BEFORE="${ROOT}/shield.before.json"
HOST_CPU_SHIELD_PRE_RESTORE="${ROOT}/shield.pre-restore.json"
HOST_CPU_SHIELD_PLAN="${ROOT}/shield.plan.json"
HOST_CPU_SHIELD_ACTIVE="${ROOT}/shield.active.json"
HOST_CPU_SHIELD_AFTER="${ROOT}/shield.after.json"
HOST_GOVERNORS_BEFORE="${ROOT}/governors.before.tsv"
HOST_GOVERNORS_ACTIVE="${ROOT}/governors.active.tsv"
HOST_GOVERNORS_PRE_RESTORE="${ROOT}/governors.pre-restore.tsv"
HOST_GOVERNORS_AFTER="${ROOT}/governors.after.tsv"
ACTIVE_VMS_BEFORE_SHIELD_RESTORE="${ROOT}/active-vms.txt"
: >"${HOST_CPU_SHIELD_BEFORE}"
: >"${HOST_CPU_SHIELD_ACTIVE}"
: >"${HOST_GOVERNORS_BEFORE}"
: >"${HOST_GOVERNORS_ACTIVE}"
: >"${ACTIVE_VMS_BEFORE_SHIELD_RESTORE}"

cleanup_done=0
cleanup_result=0
cleanup_in_progress=0
formal_benchmark=1
host_cpu_shield_pre_restore_verified=0
host_governor_pre_restore_verified=0
run_rc=1
KEEP_VM_ON_FAILURE=0
host_governor_restored=0
exit_in_progress=1
vm_start_attempted=1
vm_started=1
vm_reverted=0
host_cpu_shield_changed=0
host_cpu_shield_restored=0
VM=nodrop-perf-68
VM_SNAPSHOT=clean
BENCH_GOVERNOR=performance
ACTION=lua-bench

block_cleanup_signals() { :; }
stop_serial_console() { :; }
arm_signal_traps() { :; }
capture_host_cpu_shield() { : >"$1"; }
verify_host_cpu_shield_pre_restore() { return 0; }
capture_host_governors() { : >"$1"; }
verify_host_governors() { return 0; }
run_virsh()
{
	printf '%s\n' "$1" >>"${CALL_LOG}"
	return 124
}
require_no_other_active_vms()
{
	printf '%s\n' active-vm-gate >>"${CALL_LOG}"
}
restore_host_cpu_shield()
{
	printf '%s\n' shield-restore >>"${CALL_LOG}"
}
restore_host_governors()
{
	printf '%s\n' governor-restore >>"${CALL_LOG}"
}
check_host_safety_after()
{
	printf '%s\n' host-safety >>"${CALL_LOG}"
}
''' + cleanup_function + r'''
cleanup
cleanup_rc=$?
[[ "${cleanup_rc}" -ne 0 ]]
'''
            proc = subprocess.run(
                ["bash", "-c", script],
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                call_log.read_text(encoding="utf-8").splitlines(),
                [
                    "cleanup-domain-state",
                    "cleanup-destroy",
                    "cleanup-snapshot-revert",
                    "cleanup-final-domain-state",
                    "cleanup-final-snapshot",
                    "active-vm-gate",
                    "shield-restore",
                    "governor-restore",
                    "host-safety",
                ],
            )

    def test_artifact_validation_and_post_accept_housekeeping(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _ = write_collected_result_fixture(root, dirty=False)
            validation_path = root / "host-artifact-validation.json"
            cleanup_path = root / "host-raw-capture-cleanup.json"
            run_id = "20260715T000000Z-f0ff224"
            payload = validator.validate_collected_artifacts(
                result, validation_path, cleanup_path, run_id
            )
            self.assertEqual(payload["status"], "validated")
            self.assertEqual(payload["totals"]["raw"]["files"], 1)
            self.assertEqual(payload["totals"]["analysis"]["files"], 1)
            pending = json.loads(cleanup_path.read_text(encoding="utf-8"))
            self.assertEqual(
                pending["status"], "pending-after-runner-acceptance"
            )
            raw = result / "cases/case-001/raw/fixture.buf"
            analysis = result / "cases/case-001/analysis/fixture.analysis.jsonl"
            cleanup = validator.housekeep_raw_captures(
                result, validation_path, cleanup_path, run_id
            )
            self.assertEqual(cleanup["status"], "removed-after-runner-acceptance")
            self.assertFalse(raw.exists())
            self.assertTrue(analysis.is_file())

    def test_housekeeping_rebases_symlinked_result_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical_lab = root / "notamper-lab"
            canonical_lab.mkdir()
            result, _ = write_collected_result_fixture(
                canonical_lab, dirty=False
            )
            alias_lab = root / "kernel-module-lab"
            alias_lab.symlink_to(canonical_lab, target_is_directory=True)
            aliased_result = alias_lab / result.relative_to(canonical_lab)
            validation = root / "validation.json"
            cleanup = root / "cleanup.json"
            run_id = "20260715T000000Z-f0ff224"
            validator.validate_collected_artifacts(
                aliased_result, validation, cleanup, run_id
            )
            payload = validator.housekeep_raw_captures(
                aliased_result, validation, cleanup, run_id
            )
            self.assertEqual(
                payload["status"], "removed-after-runner-acceptance"
            )
            self.assertEqual(payload["deleted_count"], 1)
            self.assertFalse(
                result.joinpath("cases/case-001/raw/fixture.buf").exists()
            )
            self.assertTrue(
                result.joinpath(
                    "cases/case-001/analysis/fixture.analysis.jsonl"
                ).is_file()
            )

    def test_artifact_validation_rejects_missing_extra_tamper_and_special(self) -> None:
        for mutation in ("missing", "extra", "tamper", "symlink", "fifo"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _ = write_collected_result_fixture(root, dirty=False)
                raw = result / "cases/case-001/raw/fixture.buf"
                analysis = result / "cases/case-001/analysis/fixture.analysis.jsonl"
                if mutation == "missing":
                    raw.unlink()
                elif mutation == "extra":
                    (analysis.parent / "extra.analysis.jsonl").write_text(
                        "{}\n", encoding="utf-8"
                    )
                elif mutation == "tamper":
                    content = analysis.read_bytes()
                    analysis.write_bytes(b"X" + content[1:])
                elif mutation == "symlink":
                    external = root / "external.buf"
                    external.write_bytes(raw.read_bytes())
                    raw.unlink()
                    raw.symlink_to(external)
                else:
                    analysis.unlink()
                    os.mkfifo(analysis)
                with self.assertRaises(validator.ValidationError):
                    validator.validate_collected_artifacts(
                        result,
                        root / "validation.json",
                        root / "cleanup.json",
                        "20260715T000000Z-f0ff224",
                    )

    def test_housekeeping_partial_and_final_write_failures_are_durable(self) -> None:
        run_id = "20260715T000000Z-f0ff224"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _ = write_collected_result_fixture(root, dirty=False)
            validation = root / "validation.json"
            cleanup = root / "cleanup.json"
            validator.validate_collected_artifacts(
                result, validation, cleanup, run_id
            )
            original_unlink = Path.unlink

            def fail_raw_unlink(path: Path, *args: object, **kwargs: object) -> None:
                if path.name.endswith(".buf"):
                    raise OSError("fixture unlink failure")
                original_unlink(path, *args, **kwargs)

            with mock.patch.object(Path, "unlink", fail_raw_unlink):
                payload = validator.housekeep_raw_captures(
                    result, validation, cleanup, run_id
                )
            self.assertEqual(payload["status"], "partial-cleanup-warning")
            self.assertTrue(result.joinpath("cases/case-001/raw/fixture.buf").is_file())
            self.assertIn("fixture unlink failure", payload["errors"][0]["error"])
            retry = validator.housekeep_raw_captures(
                result, validation, cleanup, run_id
            )
            self.assertEqual(
                retry["status"], "removed-after-runner-acceptance"
            )
            self.assertEqual(
                retry["attempt_history"][-1]["status"],
                "partial-cleanup-warning",
            )
            self.assertIn(
                "fixture unlink failure",
                retry["attempt_history"][-1]["errors"][0]["error"],
            )
            self.assertFalse(
                result.joinpath("cases/case-001/raw/fixture.buf").exists()
            )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _ = write_collected_result_fixture(root, dirty=False)
            validation = root / "validation.json"
            cleanup = root / "cleanup.json"
            validator.validate_collected_artifacts(
                result, validation, cleanup, run_id
            )
            original_write = validator.atomic_write_json
            calls = 0

            def fail_final_write(path: Path, value: object) -> None:
                nonlocal calls
                calls += 1
                if calls == 3:
                    raise OSError("fixture final JSON write failure")
                original_write(path, value)

            with mock.patch.object(
                validator, "atomic_write_json", side_effect=fail_final_write
            ):
                with self.assertRaisesRegex(OSError, "final JSON"):
                    validator.housekeep_raw_captures(
                        result, validation, cleanup, run_id
                    )
            durable = json.loads(cleanup.read_text(encoding="utf-8"))
            self.assertEqual(
                durable["status"], "in-progress-after-runner-acceptance"
            )
            self.assertEqual(durable["deleted_count"], 0)
            self.assertEqual(durable["deleting_count"], 1)
            self.assertEqual(durable["retained_count"], 0)
            self.assertFalse(
                result.joinpath("cases/case-001/raw/fixture.buf").exists()
            )
            retry = validator.housekeep_raw_captures(
                result, validation, cleanup, run_id
            )
            self.assertEqual(
                retry["status"], "removed-after-runner-acceptance"
            )
            self.assertEqual(
                retry["attempt_history"][-1]["status"],
                "in-progress-after-runner-acceptance",
            )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _ = write_collected_result_fixture(root, dirty=False)
            validation = root / "validation.json"
            cleanup = root / "cleanup.json"
            validator.validate_collected_artifacts(
                result, validation, cleanup, run_id
            )
            original_write = validator.atomic_write_json
            calls = 0

            def fail_delete_intent(path: Path, value: object) -> None:
                nonlocal calls
                calls += 1
                if calls == 2:
                    raise OSError("fixture delete-intent write failure")
                original_write(path, value)

            with mock.patch.object(
                validator, "atomic_write_json", side_effect=fail_delete_intent
            ):
                with self.assertRaisesRegex(OSError, "delete-intent"):
                    validator.housekeep_raw_captures(
                        result, validation, cleanup, run_id
                    )
            durable = json.loads(cleanup.read_text(encoding="utf-8"))
            self.assertEqual(
                durable["status"], "in-progress-after-runner-acceptance"
            )
            self.assertEqual(durable["deleted_count"], 0)
            self.assertEqual(durable["deleting_count"], 0)
            self.assertEqual(durable["retained_count"], 1)
            self.assertTrue(
                result.joinpath("cases/case-001/raw/fixture.buf").is_file()
            )
            retry = validator.housekeep_raw_captures(
                result, validation, cleanup, run_id
            )
            self.assertEqual(
                retry["status"], "removed-after-runner-acceptance"
            )

    def test_housekeeping_rejects_changed_retained_artifacts(self) -> None:
        run_id = "20260715T000000Z-f0ff224"
        for mutation in ("tamper", "replace", "symlink", "missing", "fifo"):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _ = write_collected_result_fixture(root, dirty=False)
                validation = root / "validation.json"
                cleanup = root / "cleanup.json"
                validator.validate_collected_artifacts(
                    result, validation, cleanup, run_id
                )
                raw = result / "cases/case-001/raw/fixture.buf"
                content = raw.read_bytes()
                if mutation == "tamper":
                    raw.write_bytes(b"tampered raw\n")
                elif mutation == "replace":
                    replacement = raw.with_name("replacement.buf")
                    replacement.write_bytes(content)
                    replacement.replace(raw)
                elif mutation == "symlink":
                    external = root / "external.buf"
                    external.write_bytes(content)
                    raw.unlink()
                    raw.symlink_to(external)
                elif mutation == "missing":
                    raw.unlink()
                else:
                    raw.unlink()
                    os.mkfifo(raw)
                payload = validator.housekeep_raw_captures(
                    result, validation, cleanup, run_id
                )
                self.assertEqual(payload["status"], "partial-cleanup-warning")
                self.assertEqual(payload["deleted_count"], 0)
                self.assertEqual(payload["retained_count"], 1)
                self.assertEqual(len(payload["errors"]), 1)

    def test_housekeeping_rejects_foreign_inventory_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _ = write_collected_result_fixture(root, dirty=False)
            validation_path = root / "validation.json"
            cleanup_path = root / "cleanup.json"
            run_id = "20260715T000000Z-f0ff224"
            validator.validate_collected_artifacts(
                result, validation_path, cleanup_path, run_id
            )
            validation = json.loads(
                validation_path.read_text(encoding="utf-8")
            )
            raw = next(
                item for item in validation["artifacts"] if item["kind"] == "raw"
            )
            raw["path"] = "../external.buf"
            write_json(validation_path, validation)
            cleanup = json.loads(cleanup_path.read_text(encoding="utf-8"))
            cleanup["artifact_validation_sha256"] = file_sha256(validation_path)
            write_json(cleanup_path, cleanup)
            with self.assertRaisesRegex(
                validator.ValidationError,
                "unsafe path component|raw artifact path",
            ):
                validator.housekeep_raw_captures(
                    result, validation_path, cleanup_path, run_id
                )

    def test_housekeeping_rejects_reappeared_deleted_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _ = write_collected_result_fixture(root, dirty=False)
            validation = root / "validation.json"
            cleanup = root / "cleanup.json"
            run_id = "20260715T000000Z-f0ff224"
            validator.validate_collected_artifacts(
                result, validation, cleanup, run_id
            )
            original_write = validator.atomic_write_json
            calls = 0

            def fail_final_write(path: Path, value: object) -> None:
                nonlocal calls
                calls += 1
                if calls == 4:
                    raise OSError("fixture final JSON write failure")
                original_write(path, value)

            with mock.patch.object(
                validator, "atomic_write_json", side_effect=fail_final_write
            ):
                with self.assertRaisesRegex(OSError, "final JSON"):
                    validator.housekeep_raw_captures(
                        result, validation, cleanup, run_id
                    )
            raw = result / "cases/case-001/raw/fixture.buf"
            raw.write_bytes(b"raw fixture\n")
            with self.assertRaisesRegex(
                validator.ValidationError, "previously deleted raw artifact reappeared"
            ):
                validator.housekeep_raw_captures(
                    result, validation, cleanup, run_id
                )

    def test_snapshot_identity_changes_fingerprint_and_is_cross_bound(self) -> None:
        suite = validator.guest_noise_control_module().suite
        environment = formal_environment()
        guest_environment = {"host": environment, "kernel": "6.8.0-124-generic"}
        first = suite.environment_fingerprint(guest_environment)
        changed_uuid = copy.deepcopy(guest_environment)
        changed_uuid["host"]["vm_uuid"] = (
            "2e7da95a-3e87-4d31-9c9e-40ee42469651"
        )
        changed_snapshot = copy.deepcopy(guest_environment)
        changed_snapshot["host"]["clean_snapshot_dumpxml_sha256"] = "8" * 64
        self.assertNotEqual(first, suite.environment_fingerprint(changed_uuid))
        self.assertNotEqual(first, suite.environment_fingerprint(changed_snapshot))

        with tempfile.TemporaryDirectory() as directory:
            bundle, attestation_path, environment = write_pending_baseline_fixture(
                Path(directory)
            )
            manifest_path = bundle / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            environment["vm_uuid"] = "2e7da95a-3e87-4d31-9c9e-40ee42469651"
            manifest["environment"]["host"] = environment
            write_json(manifest_path, manifest)
            write_json(attestation_path, runner_attestation(bundle, environment))
            with self.assertRaisesRegex(
                validator.ValidationError, "clean snapshot identity differ"
            ):
                validator.validate_runner_attestation(
                    attestation_path, manifest_path
                )

    def test_smoke_restoration_deeply_binds_handoff_and_revert(self) -> None:
        smoke = validator.guest_noise_control_module()
        noise = guest_noise_evidence()
        noise_sha = json_sha256(noise)
        restoration = guest_restoration_evidence(noise_sha)
        arguments = {
            "run_id": "20260715T000000Z-f0ff224",
            "owner": "20260715T000000Z-f0ff224",
            "guest_marker": "/run/nodrop-bpf-lab-guest",
            "vm": "nodrop-perf-68",
            "snapshot": "clean",
            "noise_sha": noise_sha,
            "noise": noise,
        }
        smoke.validate_restoration_for_smoke(restoration, **arguments)
        mutations = (
            ("handoff", "pre_revert_state"),
            ("destroy", "rc"),
            ("snapshot_revert", "rc"),
            ("final", "domain_state_query_rc"),
            ("snapshot", "dumpxml_after_sha256"),
        )
        for section, field in mutations:
            with self.subTest(section=section, field=field):
                value = copy.deepcopy(restoration)
                if (section, field) == ("handoff", "pre_revert_state"):
                    value[section][field] = {}
                elif (section, field) == ("snapshot", "dumpxml_after_sha256"):
                    value[section][field] = "8" * 64
                else:
                    value[section][field] = 99
                with self.assertRaises(smoke.ContractError):
                    smoke.validate_restoration_for_smoke(value, **arguments)

    def test_pending_ownership_and_log_directory_collision_are_fail_closed(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        claim_start = source.index("\nclaim_log_directory()\n") + 1
        claim_end = source.index("\ncase \"${ACTION}\" in", claim_start)
        claim_function = source[claim_start:claim_end]
        discard_start = source.index("\ndiscard_pending_baseline()\n") + 1
        discard_end = source.index("\nstage_baseline_runner_evidence()\n", discard_start)
        discard_function = source[discard_start:discard_end]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            occupied = root / "occupied"
            occupied.mkdir()
            sentinel = occupied / "sentinel"
            sentinel.write_text("keep\n", encoding="utf-8")
            foreign = root / "foreign.pending"
            foreign.mkdir()
            script = (
                "set -euo pipefail\n"
                + claim_function
                + discard_function
                + f"\nLOG_DIR={str(occupied)!r}\n"
                + "if claim_log_directory; then exit 10; fi\n"
                + f"baseline_stage_host={str(foreign)!r}\n"
                + "baseline_stage_owned_by_run=0\n"
                + "discard_pending_baseline\n"
                + f"test -d {str(foreign)!r}\n"
                + f"baseline_stage_host={str(foreign)!r}\n"
                + "baseline_stage_owned_by_run=1\n"
                + "discard_pending_baseline\n"
                + f"test ! -e {str(foreign)!r}\n"
            )
            proc = subprocess.run(
                ["bash", "-c", script],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep\n")

    def test_bounded_remote_timeout_returns_to_restoration_path(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        start = source.index("\nrun_managed_command()\n") + 1
        end = source.index("\nrun_managed_virsh()\n", start)
        functions = source[start:end]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            for name in ("ssh", "rsync"):
                path = fake_bin / name
                path.write_text(
                    "#!/usr/bin/env python3\nimport time\ntime.sleep(30)\n",
                    encoding="utf-8",
                )
                path.chmod(0o755)
            log_dir = root / "logs"
            log_dir.mkdir()
            calls = root / "calls"
            script = (
                "set -uo pipefail\n"
                + f"PATH={str(fake_bin)!r}:$PATH\n"
                + f"LOG_DIR={str(log_dir)!r}\n"
                + f"CALLS={str(calls)!r}\n"
                + "managed_pid= managed_label= managed_launching=0 signal_rc=0 signal_name=\n"
                + "REMOTE_TIMEOUT_MAX_SEC=10 RSYNC_IO_TIMEOUT_SEC=1\n"
                + "SSH=(ssh)\n"
                + functions
                + "\nrun_case() {\n"
                + "  set +e; \"$@\"; rc=$?; set -e\n"
                + "  test \"$rc\" -eq 124\n"
                + "  printf '%s\\n' destroy revert shield-restore governor-restore >>\"$CALLS\"\n"
                + "}\n"
                + "set -e\n"
                + "run_case run_bounded_ssh hung 1 true\n"
                + "run_case run_bounded_rsync hung 1 source destination\n"
            )
            proc = subprocess.run(
                ["bash", "-c", script],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                calls.read_text(encoding="utf-8").splitlines(),
                [
                    "destroy",
                    "revert",
                    "shield-restore",
                    "governor-restore",
                ]
                * 2,
            )

    def test_runner_static_ordering_contract(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        self.assertIn('formal lua benchmark requires VM=nodrop-perf-68', source)
        self.assertIn('formal lua benchmark requires VM_SNAPSHOT=clean', source)
        self.assertIn('formal lua benchmark requires BENCH_GOVERNOR=performance', source)
        self.assertIn('Guest noise-control smoke requires VM=nodrop-perf-68', source)
        self.assertIn('Guest noise-control smoke requires VM_SNAPSHOT=clean', source)
        self.assertIn(
            "NODROP_BPF_NOISE_RESTORE_MODE='host-clean-snapshot'", source
        )
        self.assertIn("NODROP_BPF_RUN_ID='${RUN_ID}'", source)
        self.assertIn("NODROP_BPF_NOISE_RESTORE_OWNER='${RUN_ID}'", source)
        self.assertIn("NODROP_BPF_VM_SNAPSHOT='${VM_SNAPSHOT}'", source)
        self.assertIn('--guest-marker "${MARKER}"', source)
        self.assertIn("trap 'on_signal 129 HUP' HUP", source)
        self.assertIn("trap 'on_signal 130 INT' INT", source)
        self.assertIn("trap 'on_signal 143 TERM' TERM", source)
        self.assertIn("trap on_exit EXIT", source)
        self.assertIn('setsid -- "$@" &', source)
        self.assertIn('kill -TERM -- "-${pid}"', source)
        self.assertIn('kill -KILL -- "-${pid}"', source)
        self.assertIn("SOURCE_SNAPSHOT_ARCHIVE", source)
        self.assertIn("guest_source_snapshot_sha256", source)
        self.assertIn("host_source_sha_before", source)
        self.assertIn("host_source_sha_after", source)
        self.assertIn("guest_result_rsync=failed", source)
        self.assertIn("--collected-run", source)
        self.assertIn("host-safety-after.log", source)
        self.assertIn("host-governors.after.tsv", source)
        self.assertIn("host-cpu-shield.after.json", source)
        self.assertIn("host_cpu_shield_restored=1", source)
        self.assertIn("formal runner attestation is incomplete", source)
        self.assertIn("vm-domain.live.xml", source)
        self.assertIn("live_topology_validated", source)
        self.assertIn("benchmark_runner_contract_sha256", source)
        self.assertIn("host-disk-budget.json", source)
        self.assertIn("vm-qcow2-", source)
        self.assertIn("guest_result_bytes", source)
        self.assertIn("guest-budget-source", source.replace("_", "-"))
        convenience_copy_at = source.index("copy_convenience_buf=1")
        convenience_copy_gate = source[
            convenience_copy_at : source.index("result_copy_allowed=1")
        ]
        self.assertIn('"${ACTION}" == "lua-bench"', convenience_copy_gate)
        self.assertIn(
            '"${ACTION}" == "lua-bench-noise-smoke"', convenience_copy_gate
        )
        self.assertIn(
            "if test ${copy_convenience_buf} -eq 1", convenience_copy_gate
        )

        expected_guest_files = frozenset(
            {
                "manifest.json",
                "summary.tsv",
                "guest-noise-control.json",
                "suite-filesystem-settle.json",
            }
        )
        expected_host_files = frozenset(
            {
                "host-disk-budget.json",
                "source-snapshot.json",
                "source-provenance.before.json",
                "source-provenance.after.json",
                "host-governors.before.tsv",
                "host-governors.active.tsv",
                "host-governors.pre-restore.tsv",
                "host-governors.after.tsv",
                "host-cpu-shield.pre-restore.json",
                "host-cpu-shield.after.json",
                "guest-restoration.json",
            }
        )
        self.assertEqual(validator.GUEST_BASELINE_FILES, expected_guest_files)
        self.assertEqual(validator.HOST_BASELINE_EVIDENCE_FILES, expected_host_files)
        self.assertEqual(
            validator.PRE_ATTESTATION_FILES,
            expected_guest_files | expected_host_files,
        )
        self.assertEqual(len(validator.PRE_ATTESTATION_FILES), 15)
        self.assertEqual(len(validator.ACCEPTED_BASELINE_FILES), 16)
        for name in sorted(expected_guest_files | expected_host_files):
            self.assertIn(f'"{name}"', source)

        validator_source = VALIDATOR_PATH.read_text(encoding="utf-8")
        self.assertIn("renameat2", validator_source)
        self.assertIn("validate_exact_file_set", validator_source)
        self.assertEqual(source.count('rm -rf -- "${baseline_promote_target}"'), 1)

        cleanup_function_at = source.index("\ncleanup()\n")
        pre_restore_at = source.index(
            'capture_host_cpu_shield "${HOST_CPU_SHIELD_PRE_RESTORE}"',
            cleanup_function_at,
        )
        governor_pre_restore_at = source.index(
            'capture_host_governors "${HOST_GOVERNORS_PRE_RESTORE}"',
            pre_restore_at,
        )
        handoff_verify_at = source.index(
            "verify_deferred_guest_handoff", governor_pre_restore_at
        )
        vm_stop_at = source.index(
            'run_virsh cleanup-destroy destroy "${VM}"', handoff_verify_at
        )
        vm_revert_at = source.index(
            'run_virsh cleanup-snapshot-revert snapshot-revert "${VM}"',
            vm_stop_at,
        )
        before_shield_restore_gate_at = source.index(
            "require_no_other_active_vms before-shield-restore", vm_revert_at
        )
        shield_restore_at = source.index(
            "restore_host_cpu_shield", before_shield_restore_gate_at
        )
        self.assertLess(pre_restore_at, vm_stop_at)
        self.assertLess(pre_restore_at, governor_pre_restore_at)
        self.assertLess(governor_pre_restore_at, handoff_verify_at)
        self.assertLess(handoff_verify_at, vm_stop_at)
        self.assertLess(vm_stop_at, vm_revert_at)
        self.assertLess(vm_revert_at, before_shield_restore_gate_at)
        self.assertLess(before_shield_restore_gate_at, shield_restore_at)
        restoration_at = source.index(
            "write_guest_restoration_evidence", vm_revert_at
        )
        self.assertLess(vm_revert_at, restoration_at)
        self.assertLess(restoration_at, before_shield_restore_gate_at)

        cleanup_end = source.index("\ndiscard_pending_baseline()\n", cleanup_function_at)
        cleanup_tail = source[handoff_verify_at:cleanup_end]
        self.assertEqual(cleanup_tail.count('"${SSH[@]}"'), 0)

        preflight_vm_gate_at = source.index(
            "require_no_other_active_vms preflight"
        )
        shield_apply_at = source.index(
            "run_managed_command host-cpu-shield-apply"
        )
        vm_start_at = source.index("run_managed_virsh snapshot-start")
        before_workload_gate_at = source.index(
            "require_no_other_active_vms before-workload", vm_start_at
        )
        guest_action_at = source.index(
            "run_bounded_ssh_run guest-action", before_workload_gate_at
        )
        after_workload_gate_at = source.index(
            "require_no_other_active_vms after-workload", guest_action_at
        )
        self.assertLess(preflight_vm_gate_at, shield_apply_at)
        self.assertLess(shield_apply_at, vm_start_at)
        self.assertLess(vm_start_at, before_workload_gate_at)
        self.assertLess(before_workload_gate_at, guest_action_at)
        self.assertLess(guest_action_at, after_workload_gate_at)

        collected_at = source.rindex("--collected-run")
        stage_at = source.rindex("--stage")
        cleanup_at = source.rindex("if ! cleanup; then")
        governor_after_at = source.index(
            'HOST_GOVERNORS_AFTER="${LOG_DIR}/host-governors.after.tsv"'
        )
        governor_restore_at = source.index(
            "restore_host_governors", cleanup_function_at
        )
        governor_restored_at = source.index(
            "host_governor_restored=1", governor_restore_at
        )
        governor_attested_at = source.index(
            '[[ "${host_governor_restored}" == "1" ]]', cleanup_at
        )
        shield_attested_at = source.index(
            '[[ "${host_cpu_shield_restored}" == "1" ]]', cleanup_at
        )
        bundle_at = source.index(
            'stage_baseline_runner_evidence "${attestation_bundle}"', cleanup_at
        )
        attestation_write_at = source.index(
            'python3 - "${RUNNER_ATTESTATION_JSON}"', governor_attested_at
        )
        attestation_validation_at = source.index(
            '--runner-attestation "${RUNNER_ATTESTATION_JSON}"',
            attestation_write_at,
        )
        attestation_source = source[
            attestation_write_at:attestation_validation_at
        ]
        shield_payload_at = attestation_source.index('"host_cpu_shield": {')
        shield_payload_end = attestation_source.index(
            '"cleanup": {', shield_payload_at
        )
        shield_payload = attestation_source[
            shield_payload_at:shield_payload_end
        ]
        self.assertIn('"exact_restore": True', shield_payload)
        self.assertNotIn(
            "shield_before_sha256 == shield_after_sha256", shield_payload
        )
        promote_at = source.rindex("--promote")
        raw_cleanup_at = source.index("--housekeep-raw", promote_at)
        initial_disk_at = source.index("\tif ! record_host_disk_phase initial")
        guest_size_at = source.index("du -sb -- '${remote_result}'")
        pre_rsync_disk_at = source.index("\tif ! record_host_disk_phase pre-rsync")
        result_rsync_at = source.index(
            'run_bounded_rsync guest-result "${REMOTE_TRANSFER_TIMEOUT_SEC}"'
        )
        completion_disk_at = source.index(
            "if ! record_host_disk_completion; then", cleanup_at
        )
        disk_validation_at = source.index(
            'benchmark-host-disk.py" validate', completion_disk_at
        )
        pass_at = source.rindex('echo "PASS: ${ACTION}')
        artifact_validation_at = source.index("--validate-artifacts", collected_at)
        final_provenance_at = source.index(
            '"${SOURCE_PROVENANCE_AFTER}"', cleanup_at
        )
        self.assertLess(collected_at, artifact_validation_at)
        self.assertLess(artifact_validation_at, cleanup_at)
        self.assertLess(cleanup_at, final_provenance_at)
        self.assertLess(final_provenance_at, stage_at)
        self.assertLess(governor_after_at, governor_restore_at)
        self.assertLess(governor_restore_at, governor_restored_at)
        self.assertLess(governor_restored_at, cleanup_at)
        self.assertLess(shield_restore_at, cleanup_at)
        self.assertLess(cleanup_at, governor_attested_at)
        self.assertLess(cleanup_at, shield_attested_at)
        self.assertLess(disk_validation_at, bundle_at)
        self.assertLess(bundle_at, attestation_write_at)
        self.assertLess(governor_attested_at, attestation_write_at)
        self.assertLess(shield_attested_at, attestation_write_at)
        self.assertLess(attestation_write_at, attestation_validation_at)
        self.assertLess(attestation_validation_at, promote_at)
        self.assertLess(attestation_write_at, promote_at)
        self.assertLess(governor_attested_at, promote_at)
        self.assertLess(cleanup_at, promote_at)
        self.assertLess(promote_at, pass_at)
        self.assertLess(promote_at, raw_cleanup_at)
        self.assertLess(raw_cleanup_at, pass_at)
        self.assertIn(
            '[[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" ]]',
            source[promote_at:raw_cleanup_at],
        )
        self.assertIn(
            "formal_acceptance_committed=1", source[promote_at:raw_cleanup_at]
        )
        self.assertNotIn("run_rc=", source[raw_cleanup_at:pass_at])
        self.assertLess(initial_disk_at, vm_start_at)
        self.assertLess(guest_size_at, pre_rsync_disk_at)
        self.assertLess(pre_rsync_disk_at, result_rsync_at)
        self.assertLess(cleanup_at, completion_disk_at)
        self.assertLess(completion_disk_at, disk_validation_at)
        self.assertLess(disk_validation_at, attestation_write_at)
        self.assertLess(disk_validation_at, promote_at)
        self.assertLess(disk_validation_at, pass_at)
        self.assertIn("cleanup_done", source)
        self.assertIn("discard_pending_baseline", source)
        on_exit_at = source.index("\non_exit()\n")
        self.assertLess(
            source.index("stop_managed_command", on_exit_at),
            source.index("cleanup || true", on_exit_at),
        )

        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        help_section = makefile[makefile.index("help:") : makefile.index("bootstrap:")]
        self.assertNotIn("lua-bench-noise-smoke", help_section)
        self.assertIn("lua-bench-noise-smoke:", makefile)
        self.assertIn("guest-lua-bench-noise-smoke:", makefile)
        smoke_script = (
            ROOT / "scripts/lab/guest-noise-control-smoke.py"
        ).read_text(encoding="utf-8")
        self.assertIn("guest_marker_sha256", smoke_script)
        run_start = smoke_script.index("def command_run(")
        run_end = smoke_script.index("\ndef command_verify(", run_start)
        run_source = smoke_script[run_start:run_end]
        self.assertLess(run_source.index("control.discover()"), run_source.index("control.activate()"))
        self.assertLess(run_source.index("control.activate()"), run_source.index("control.defer_restore()"))
        self.assertEqual(run_source.count("control.activate()"), 1)
        self.assertNotIn("control.restore()", run_source)


if __name__ == "__main__":
    unittest.main()
