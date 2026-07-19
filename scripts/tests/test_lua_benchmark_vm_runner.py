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
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
TEST_DIR = ROOT / "scripts/tests"
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))
import sysdig_comparison_suite as sysdig_suite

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


def refresh_sysdig_fixture_artifact(result: Path, path: Path) -> None:
    manifest_path = result / "artifact_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    relative = path.relative_to(result).as_posix()
    entries = [item for item in manifest["files"] if item["path"] == relative]
    if len(entries) != 1:
        raise AssertionError(f"fixture artifact is not unique: {relative}")
    entries[0]["bytes"] = path.stat().st_size
    entries[0]["sha256"] = file_sha256(path)
    write_json(manifest_path, manifest)


def append_sysdig_fixture_artifact(
    result: Path, path: Path, role: str, retained: str = "yes"
) -> None:
    manifest_path = result / "artifact_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    relative = path.relative_to(result).as_posix()
    if any(item["path"] == relative for item in manifest["files"]):
        raise AssertionError(f"fixture artifact already exists: {relative}")
    manifest["files"].append(
        {
            "role": role,
            "path": relative,
            "bytes": path.stat().st_size,
            "sha256": file_sha256(path),
            "retained": retained,
        }
    )
    write_json(manifest_path, manifest)


def install_sysdig_drain_settle_fixture(
    result: Path,
    case: Path,
    drain_path: Path,
    state: dict[str, str],
) -> Path:
    collector = case / "collector.log"
    collector_bytes = collector.read_bytes()
    chunks = collector_bytes.splitlines(keepends=True)
    marker_lines = [
        index
        for index, chunk in enumerate(chunks, start=1)
        if chunk.decode("utf-8").rstrip("\r\n")
        == "nodrop-bpf-drain=sys-exit-detached"
    ]
    if len(marker_lines) != 1:
        raise AssertionError("fixture collector log has no unique sys-exit marker")
    marker_line = marker_lines[0]
    marker_prefix = b"".join(chunks[:marker_line])
    settle_path = case / "collector.drain-settle.json"
    write_json(
        settle_path,
        {
            "schema": validator.SYSDIG_NODROP_DRAIN_SETTLE_SCHEMA,
            "status": "settled",
            "collector_pid": int(state["collector_pid"]),
            "collector_start_ticks": int(state["collector_start_ticks"]),
            "run_id": state["run_id"],
            "stop_attempt": 1,
            "drain_evidence": drain_path.relative_to(result).as_posix(),
            "collector_log": "collector.log",
            "phase_timeouts_sec": {
                "armed_pairing": 180.0,
                "stop_and_receipt": 180.0,
            },
            "phase_elapsed_ms": {
                "armed_pairing": 400,
                "stop_and_receipt": 800,
            },
            "sys_exit_detached_line": marker_line,
            "sys_exit_detached_prefix_bytes": len(marker_prefix),
            "sys_exit_detached_prefix_sha256": hashlib.sha256(
                marker_prefix
            ).hexdigest(),
            "timeout_phase": "",
            "elapsed_ms": 1200,
            "samples": [
                {
                    "phase": "armed_pairing",
                    "elapsed_ms": 0,
                    "phase_elapsed_ms": 0,
                    "collector_state": "D",
                    "receipt_ready": False,
                    "sys_exit_detached": False,
                },
                {
                    "phase": "armed_pairing",
                    "elapsed_ms": 400,
                    "phase_elapsed_ms": 400,
                    "collector_state": "D",
                    "receipt_ready": False,
                    "sys_exit_detached": True,
                },
                {
                    "phase": "stop_and_receipt",
                    "elapsed_ms": 400,
                    "phase_elapsed_ms": 0,
                    "collector_state": "D",
                    "receipt_ready": False,
                    "sys_exit_detached": True,
                },
                {
                    "phase": "stop_and_receipt",
                    "elapsed_ms": 1200,
                    "phase_elapsed_ms": 800,
                    "collector_state": "gone",
                    "receipt_ready": True,
                    "sys_exit_detached": True,
                },
            ],
        },
    )
    append_sysdig_fixture_artifact(
        result, settle_path, "nodrop-drain-settle"
    )
    return settle_path


def install_sysdig_passive_drain_fixture(
    result: Path,
    case: Path,
    *,
    passive_pending: bool = False,
    singleton_pending: bool = False,
) -> Path:
    if singleton_pending and not passive_pending:
        raise ValueError("singleton pending fixture requires passive_pending")
    stop_stderr = case / "collector.stop.01.stderr.log"
    stop_stderr.write_text(
        "nodrop_bpf_ctl stop pending: fixture passive drain\n",
        encoding="utf-8",
    )
    refresh_sysdig_fixture_artifact(result, stop_stderr)
    (case / "collector.stop.02.stdout.log").write_text("", encoding="utf-8")
    final_stderr = case / "collector.stop.02.stderr.log"
    final_stderr.write_text("", encoding="utf-8")
    append_sysdig_fixture_artifact(
        result, final_stderr, "nodrop-stop-stderr"
    )

    stop_path = case / "nodrop.stop-liveness.json"
    stop = json.loads(stop_path.read_text(encoding="utf-8"))
    stop["stop_attempts"] = 2
    stop["outer_stop_pending_logs"] = [stop_stderr.name]
    if passive_pending:
        collector = case / "collector.log"
        with collector.open("a", encoding="utf-8") as stream:
            stream.write("nodrop-bpf-drain=stop-pending\n")
        refresh_sysdig_fixture_artifact(result, collector)
        stop["collector_log_lines"] += 1
        stop["stop_pending_lines"] += 1
    write_json(stop_path, stop)
    refresh_sysdig_fixture_artifact(result, stop_path)

    def snapshot(tids: list[int]) -> dict[str, object]:
        return {
            "map_id": 101,
            "btf_id": 202,
            "armed_count": len(tids),
            "armed_tids": tids,
            "armed_tids_sha256": hashlib.sha256(
                ",".join(str(tid) for tid in tids).encode("ascii")
            ).hexdigest(),
            "owner_proof": "bpftool-pids",
        }

    singleton_candidate = {
        "tid": 426,
        "start_ticks": 278,
        "comm": "systemd-udevd",
        "exe": "/usr/bin/udevadm",
        "exe_dev": 64769,
        "exe_ino": 1890,
    }
    initial_tids = [426] if singleton_pending else [1, 365]
    one_tid = [365]
    if passive_pending:
        passive_poll = [
            {
                "sample": sample,
                "elapsed_ms": sample * 150,
                "armed_count": len(initial_tids),
                "armed_tids": initial_tids,
                "armed_tids_sha256": hashlib.sha256(
                    ",".join(str(tid) for tid in initial_tids).encode("ascii")
                ).hexdigest(),
                **(
                    {"task_candidates": [singleton_candidate]}
                    if singleton_pending
                    else {}
                ),
            }
            for sample in range(1, 20)
        ]
        passive_final = {
            **snapshot(initial_tids),
            "task_candidates": (
                [singleton_candidate]
                if singleton_pending
                else [{"tid": tid} for tid in initial_tids]
            ),
        }
        natural_tids: list[int] = []
    else:
        passive_poll = [
            {
                "sample": 1,
                "elapsed_ms": 100,
                "armed_count": 1,
                "armed_tids": one_tid,
                "armed_tids_sha256": hashlib.sha256(b"365").hexdigest(),
                "task_candidates": [{"tid": 365}],
            },
            {
                "sample": 2,
                "elapsed_ms": 200,
                "armed_count": 0,
                "armed_tids": [],
                "armed_tids_sha256": hashlib.sha256(b"").hexdigest(),
                "task_candidates": [],
            },
        ]
        passive_final = {**snapshot([]), "task_candidates": []}
        natural_tids = initial_tids
    drain = {
        "schema": validator.SYSDIG_NODROP_DRAIN_SCHEMA,
        "stop_attempt": 1,
        "status": "passive-pending" if passive_pending else "natural",
        "adapter": "journald-native-empty-dgram/v1",
        "wake_bytes": 0,
        "wake_sequence": [],
        "initial": snapshot(initial_tids),
        "initial_task_candidates": (
            [singleton_candidate]
            if singleton_pending
            else [{"tid": tid} for tid in initial_tids]
        ),
        "passive": snapshot(initial_tids),
        "passive_task_candidates": (
            [singleton_candidate]
            if singleton_pending
            else [{"tid": tid} for tid in initial_tids]
        ),
        "passive_policy": {
            "timeout_sec": 3.0,
            "poll_interval_sec": 0.1,
            "max_samples": 30,
        },
        "passive_poll": passive_poll,
        "passive_final": passive_final,
        "natural_tids": natural_tids,
    }
    if passive_pending:
        drain["pending_reason"] = (
            f"armed-map has {len(initial_tids)} unresolved tasks; continuing "
            "authenticated natural drain without broad wake"
        )
    if singleton_pending:
        authentication_error = (
            "armed task comm 'systemd-udevd' is not journald"
        )
        drain.update(
            {
                "initial_task_candidate": singleton_candidate,
                "task_pre_authentication_error": authentication_error,
                "task_candidate": singleton_candidate,
                "task_authentication_error": authentication_error,
            }
        )
    drain_path = case / "nodrop-drain-01.json"
    write_json(drain_path, drain)
    append_sysdig_fixture_artifact(result, drain_path, "nodrop-drain")
    state = {}
    for line in (case / "state.before-stop.env").read_text(
        encoding="utf-8"
    ).splitlines():
        key, value = line.split("=", 1)
        state[key] = value
    install_sysdig_drain_settle_fixture(result, case, drain_path, state)
    return drain_path


def sysdig_fixture_stop_queue_proof(
    collector_log: bytes,
    *,
    collector_pid: int,
    collector_start_ticks: int,
    stop_attempt: int,
    baseline_lines: int,
    sys_exit_detached_line: int,
    stop_pending_line: int,
) -> dict[str, object]:
    chunks = collector_log.splitlines(keepends=True)
    baseline = b"".join(chunks[:baseline_lines])
    prefix = b"".join(chunks[:stop_pending_line])
    return {
        "schema": validator.SYSDIG_NODROP_STOP_QUEUE_PROOF_SCHEMA,
        "collector_pid": collector_pid,
        "collector_start_ticks": collector_start_ticks,
        "stop_attempt": stop_attempt,
        "collector_log": "collector.log",
        "baseline_lines": baseline_lines,
        "baseline_bytes": len(baseline),
        "baseline_sha256": hashlib.sha256(baseline).hexdigest(),
        "sys_exit_detached_line": sys_exit_detached_line,
        "stop_pending_line": stop_pending_line,
        "prefix_lines": stop_pending_line,
        "prefix_bytes": len(prefix),
        "prefix_sha256": hashlib.sha256(prefix).hexdigest(),
        "proof": validator.SYSDIG_NODROP_STOP_QUEUE_PROOF,
    }


def install_sysdig_phase2_drain_fixture(
    result: Path, case: Path, *, multi_to_single: bool = False
) -> Path:
    stop_stderr = case / "collector.stop.01.stderr.log"
    stop_stderr.write_text(
        "nodrop_bpf_ctl stop pending: fixture phase-2 drain\n",
        encoding="utf-8",
    )
    refresh_sysdig_fixture_artifact(result, stop_stderr)
    (case / "collector.stop.02.stdout.log").write_text("", encoding="utf-8")
    final_stderr = case / "collector.stop.02.stderr.log"
    final_stderr.write_text("", encoding="utf-8")
    append_sysdig_fixture_artifact(result, final_stderr, "nodrop-stop-stderr")

    collector = case / "collector.log"
    collector_lines = [
        "nodrop-bpf-drain=admission-closed",
        "nodrop-bpf-drain=sys-enter-detached",
        "nodrop-bpf-drain=sys-exit-detached",
        "nodrop-bpf-drain=stop-pending",
        "nodrop-bpf-drain=kernel-stop-complete",
        "nodrop-bpf-drain=runtime-disabled",
    ]
    collector.write_text("\n".join(collector_lines) + "\n", encoding="utf-8")
    refresh_sysdig_fixture_artifact(result, collector)

    stop_path = case / "nodrop.stop-liveness.json"
    stop = json.loads(stop_path.read_text(encoding="utf-8"))
    stop.update(
        {
            "stop_attempts": 2,
            "outer_stop_pending_logs": [stop_stderr.name],
            "stop_pending_lines": 1,
            "collector_log_lines": len(collector_lines),
        }
    )
    write_json(stop_path, stop)
    refresh_sysdig_fixture_artifact(result, stop_path)

    state: dict[str, str] = {}
    for line in (case / "state.before-stop.env").read_text(
        encoding="utf-8"
    ).splitlines():
        key, value = line.split("=", 1)
        state[key] = value
    collector_pid = int(state["collector_pid"])
    collector_start_ticks = int(state["collector_start_ticks"])

    def snapshot(tids: list[int]) -> dict[str, object]:
        return {
            "map_id": 101,
            "btf_id": 202,
            "armed_count": len(tids),
            "armed_tids": tids,
            "armed_tids_sha256": hashlib.sha256(
                ",".join(str(tid) for tid in tids).encode("ascii")
            ).hexdigest(),
            "owner_proof": "bpftool-pids",
        }

    journald = {
        "tid": 365,
        "tgid": 365,
        "start_ticks": 276,
        "comm": "systemd-journal",
        "exe_dev": 64769,
        "exe_ino": 4922,
        "cgroup": "0::/system.slice/systemd-journald.service",
        "task_state": "S",
        "syscall_nr": 232,
        "syscall_name": "epoll_wait",
        "epoll_fd": 7,
        "wchan": "ep_poll",
        "journal_target_fd": 3,
        "journal_socket_inode": 2044,
        "adapter": "journald-native-empty-dgram/v1",
    }
    journald_candidate = {
        "tid": journald["tid"],
        "start_ticks": journald["start_ticks"],
        "comm": journald["comm"],
        "exe": validator.SYSDIG_JOURNALD_EXE,
        "exe_dev": journald["exe_dev"],
        "exe_ino": journald["exe_ino"],
    }
    stop_wait = {
        "pid": collector_pid,
        "start_ticks": collector_start_ticks,
        "task_state": "D",
        "exe_dev": 64769,
        "exe_ino": 560800,
        "syscall_nr": 16,
        "control_fd": 20,
        "request": (ord("n") << 8) | 5,
        "control_path": "/proc/nodrop_bpf",
        "wchan": "__synchronize_srcu",
        "proof": "x86-64-stop-recording-ioctl-wait/v1",
    }
    stop_wait_recheck = {
        **stop_wait,
        "wchan": "threadlet_stop_recording_poll",
    }
    drain = {
        "schema": validator.SYSDIG_NODROP_DRAIN_SCHEMA,
        "stop_attempt": 1,
        "status": "two-stage-woken",
        "adapter": "journald-native-empty-dgram/v1",
        "wake_bytes": 0,
        "wake_sequence": [
            {"phase": "armed-marker", "send_rc": 0},
            {"phase": "post-stop-task-work", "send_rc": 0},
        ],
        "initial": snapshot([365]),
        "initial_task_candidates": [{"tid": 365}],
        "passive": snapshot([365]),
        "passive_task_candidates": [{"tid": 365}],
        "natural_tids": [],
        "task": journald,
        "pre_send": snapshot([365]),
        "task_phase1_fresh_pre_send": journald,
        "wake_send_rc": 0,
        "poll": [
            {
                "armed_count": 0,
                "armed_tids_sha256": hashlib.sha256(b"").hexdigest(),
            }
        ],
        "target_identity_unchanged": True,
        "post_stop_wait": stop_wait,
        "post_stop_wait_recheck": stop_wait_recheck,
        "post_stop_wait_changed_fields": ["wchan"],
        "post_stop_queue_proof": sysdig_fixture_stop_queue_proof(
            collector.read_bytes(),
            collector_pid=collector_pid,
            collector_start_ticks=collector_start_ticks,
            stop_attempt=1,
            baseline_lines=3,
            sys_exit_detached_line=3,
            stop_pending_line=4,
        ),
        "task_revalidated": journald,
        "pre_second_nudge_armed": snapshot([]),
        "task_fresh_pre_send": journald,
        "second_wake_send_rc": 0,
        "post_stop_target_identity_unchanged": True,
    }
    if multi_to_single:
        drain.update(
            {
                "initial": snapshot([1, 365]),
                "initial_task_candidates": [
                    {"tid": 1},
                    journald_candidate,
                ],
                "passive": snapshot([1, 365]),
                "passive_task_candidates": [
                    {"tid": 1},
                    journald_candidate,
                ],
                "passive_policy": {
                    "timeout_sec": 3.0,
                    "poll_interval_sec": 0.1,
                    "max_samples": 30,
                },
                "passive_poll": [
                    {
                        "sample": 1,
                        "elapsed_ms": 100,
                        "armed_count": 1,
                        "armed_tids": [365],
                        "armed_tids_sha256": hashlib.sha256(
                            b"365"
                        ).hexdigest(),
                        "task_candidates": [journald_candidate],
                    }
                ],
                "passive_final": {
                    **snapshot([365]),
                    "task_candidates": [journald_candidate],
                },
                "natural_tids": [1],
                "task_candidate": journald_candidate,
            }
        )
    drain_path = case / "nodrop-drain-01.json"
    write_json(drain_path, drain)
    append_sysdig_fixture_artifact(result, drain_path, "nodrop-drain")

    install_sysdig_drain_settle_fixture(result, case, drain_path, state)
    return drain_path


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


def sysdig_formal_environment() -> dict[str, object]:
    environment = copy.deepcopy(formal_environment())
    environment["vm"] = "nodrop-compare-68"
    shield = environment["host_cpu_shield"]
    assert isinstance(shield, dict)
    plan = shield["plan"]
    assert isinstance(plan, dict)
    plan["vm_name"] = "nodrop-compare-68"
    return environment


def sysdig_guest_noise_evidence() -> dict[str, object]:
    noise = copy.deepcopy(guest_noise_evidence())
    units = list(validator.SYSDIG_QUIESCE_SERVICE_UNITS)
    before_states = []
    for index, unit in enumerate(units, start=1):
        before_states.append(
            {
                "name": unit,
                "present": True,
                "load_state": "loaded",
                "active_state": "active",
                "sub_state": "running",
                "unit_file_state": "enabled",
                "fragment_path": f"/usr/lib/systemd/system/{unit}",
                "triggers": [],
                "kill_mode": "control-group",
                "job": "",
                "job_type": "",
                "need_daemon_reload": "no",
                "active_enter_timestamp_monotonic": str(index + 2),
                "inactive_enter_timestamp_monotonic": "2",
                "last_trigger_usec": "",
                "next_elapse_usec_realtime": "",
                "runtime_mask": {"exists": False, "target": "", "mode": ""},
            }
        )
    noise["policy"] = {"quiesce_service_units": units}
    noise["before"] = {"quiesce_service_units": before_states}
    noise["handoff_contract"]["vm"] = "nodrop-compare-68"
    handoff = noise["handoff"]
    handoff["vm"] = "nodrop-compare-68"
    selected = handoff["selected_units"]
    selected["quiesce_services"] = units
    selected["all"] = sorted(set(selected["all"]) | set(units))
    handoff["created_runtime_masks"] = sorted(
        set(handoff["created_runtime_masks"]) | set(units)
    )
    projection = handoff["quiesced_full_projection"]
    for index, before_state in enumerate(before_states, start=1):
        unit = str(before_state["name"])
        projection[unit] = {
            **before_state,
            "load_state": "masked",
            "active_state": "inactive",
            "sub_state": "dead",
            "unit_file_state": "masked-runtime",
            "inactive_enter_timestamp_monotonic": str(index + 4),
            "runtime_mask": {
                "exists": True,
                "target": "/dev/null",
                "mode": 41471,
            },
        }
    handoff["quiesced_full_projection"] = {
        name: projection[name] for name in sorted(projection)
    }
    handoff["quiesced_full_projection_sha256"] = validator.canonical_sha256(
        handoff["quiesced_full_projection"]
    )
    handoff.pop("seal_sha256", None)
    handoff["seal_sha256"] = validator.canonical_sha256(handoff)
    return noise


def sysdig_noise_summary(noise: dict[str, object]) -> dict[str, object]:
    handoff = noise["handoff"]
    return {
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
                name: gate["passed"] for name, gate in handoff["gates"].items()
            },
        },
    }


def sysdig_guest_restoration(noise: dict[str, object]) -> dict[str, object]:
    noise_sha = json_sha256(noise)
    restoration = guest_restoration_evidence(noise_sha)
    restoration["vm"]["name"] = "nodrop-compare-68"
    handoff = noise["handoff"]
    verification = restoration["handoff"]["pre_revert_state"]
    verification.update(
        {
            "vm": "nodrop-compare-68",
            "guest_noise_control_sha256": noise_sha,
            "handoff_seal_sha256": handoff["seal_sha256"],
            "selected_units": handoff["selected_units"],
            "created_runtime_masks": handoff["created_runtime_masks"],
            "sealed_full_projection_sha256": handoff[
                "quiesced_full_projection_sha256"
            ],
            "observed_full_projection_sha256": handoff[
                "quiesced_full_projection_sha256"
            ],
            "observed_full_projection": handoff["quiesced_full_projection"],
            "package_activity": handoff["package_activity"],
            "gates": handoff["gates"],
        }
    )
    return restoration


def write_sysdig_provision_bundle(root: Path) -> Path:
    files = {
        "sysdig": b"#!/bin/sh\nexit 0\n",
        "scap.ko": b"fixture-scap-module\n",
        "workloads/nginx": b"#!/bin/sh\nexit 0\n",
        "workloads/nginx-html/test.html": b"fixture\n",
        "workloads/wrk": b"#!/bin/sh\nexit 0\n",
        "workloads/redis-server": b"#!/bin/sh\nexit 0\n",
        "workloads/redis-benchmark": b"#!/bin/sh\nexit 0\n",
    }
    executable = {
        "sysdig",
        "workloads/nginx",
        "workloads/wrk",
        "workloads/redis-server",
        "workloads/redis-benchmark",
    }
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        if relative in executable:
            path.chmod(0o755)

    def artifact(relative: str, *, vermagic: bool = False) -> dict[str, object]:
        path = root / relative
        value: dict[str, object] = {
            "path": relative,
            "sha256": file_sha256(path),
            "bytes": path.stat().st_size,
        }
        if vermagic:
            value["vermagic"] = "6.8.0-124-generic SMP preempt mod_unload"
            value["version"] = validator.SYSDIG_DRIVER_VERSION
            value["api_version"] = validator.SYSDIG_DRIVER_API_VERSION
            value["schema_version"] = validator.SYSDIG_DRIVER_SCHEMA_VERSION
        return value

    manifest = {
        "schema": validator.SYSDIG_PROVISION_SCHEMA,
        "version": validator.SYSDIG_VERSION,
        "source_repository": "https://github.com/draios/sysdig.git",
        "source_commit": validator.SYSDIG_COMMIT,
        "modern_bpf_enabled": True,
        "kernel_release": "6.8.0-124-generic",
        "binary": artifact("sysdig"),
        "kmod": artifact("scap.ko", vermagic=True),
        "source_dependencies": json.loads(
            json.dumps(validator.SYSDIG_SOURCE_DEPENDENCIES)
        ),
        "nodrop_build_inputs": {
            "schema": validator.NODROP_BUILD_INPUTS_SCHEMA,
            "architecture": validator.NODROP_BUILD_INPUTS_ARCHITECTURE,
            "archives": {
                name: {
                    **json.loads(json.dumps(value)),
                    "bytes": 1,
                }
                for name, value in validator.NODROP_BUILD_INPUT_ARCHIVES.items()
            },
            "recipes": {
                name: {"path": path, "sha256": str(index) * 64}
                for index, (name, path) in enumerate(
                    validator.NODROP_BUILD_INPUT_RECIPES.items(), start=1
                )
            },
        },
        "inputs": {
            name: {"path": path, "sha256": digest, "bytes": 1}
            for name, (path, digest) in validator.SYSDIG_PROVISION_INPUTS.items()
        },
        "workloads": {
            "nginx": artifact("workloads/nginx"),
            "nginx_html": artifact("workloads/nginx-html/test.html"),
            "wrk": artifact("workloads/wrk"),
            "redis_server": artifact("workloads/redis-server"),
            "redis_benchmark": artifact("workloads/redis-benchmark"),
        },
        "dependencies": {
            "cc": "cc fixture",
            "clang": "clang fixture",
            "cmake": "cmake fixture",
            "make": "make fixture",
            "libc": "libc fixture",
        },
    }
    write_json(root / "provision.fixture.json", manifest)
    return root / "provision.fixture.json"


def write_sysdig_host_evidence(
    root: Path,
    environment: dict[str, object],
    manifest: dict[str, object],
    noise: dict[str, object],
    egress: dict[str, object],
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    provenance_evidence = source_provenance_evidence(dirty=False)
    write_json(root / "source-provenance.before.json", provenance_evidence)
    write_json(root / "source-provenance.after.json", provenance_evidence)
    write_json(root / "source-snapshot.json", source_snapshot_evidence(provenance_evidence))
    write_json(root / "host-disk-budget.json", host_disk_evidence())
    before = environment["governors_before"]
    active = environment["governors_active"]
    assert isinstance(before, dict) and isinstance(active, dict)
    write_governor_evidence(root / "host-governors.before.tsv", before)
    write_governor_evidence(root / "host-governors.active.tsv", active)
    write_governor_evidence(root / "host-governors.pre-restore.tsv", active)
    write_governor_evidence(root / "host-governors.after.tsv", before)
    write_json(root / "host-cpu-shield.pre-restore.json", pre_restore_shield_state(environment))
    shield = environment["host_cpu_shield"]
    assert isinstance(shield, dict)
    write_json(root / "host-cpu-shield.after.json", shield["before"])
    write_json(root / "guest-restoration.json", sysdig_guest_restoration(noise))
    write_json(
        root / "guest-egress-isolation.pre-handoff.json",
        {
            "schema": sysdig_suite.EGRESS_ISOLATION_VERIFICATION_SCHEMA,
            "status": "active",
            "verified_at": "2026-07-15T00:59:59+00:00",
            "owner_run_id": "20260715T000000Z-f0ff224",
            "vm": "nodrop-compare-68",
            "snapshot": "clean",
            "evidence_sha256": json_sha256(egress),
            "ruleset_stateless_sha256": egress["ruleset"][
                "stateless_sha256"
            ],
            "ssh_management": {
                key: egress["ssh"][key]
                for key in (
                    "peer_address",
                    "peer_family",
                    "local_address",
                    "server_port",
                )
            },
            "blocked_counter_packets": {
                family: egress["blocked_probes"][family]["after_packets"]
                for family in ("ipv4", "ipv6")
            },
        },
    )


def sysdig_egress_isolation_evidence() -> dict[str, object]:
    run_id = "20260715T000000Z-f0ff224"
    ssh = {
        "peer_address": "192.0.2.1",
        "peer_family": "ipv4",
        "install_client_port": 54321,
        "local_address": "192.0.2.2",
        "server_port": 22,
    }
    table_comment = (
        f"owner={run_id};schema={sysdig_suite.EGRESS_ISOLATION_SCHEMA}"
    )
    ruleset = {
        "nftables": [
            {"metainfo": {"json_schema_version": 1}},
            {
                "table": {
                    "family": "inet",
                    "name": sysdig_suite.EGRESS_TABLE_NAME,
                    "comment": table_comment,
                }
            },
            {
                "counter": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "name": "blocked_ipv4",
                    "comment": "blocked ipv4 egress",
                }
            },
            {
                "counter": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "name": "blocked_ipv6",
                    "comment": "blocked ipv6 egress",
                }
            },
            {
                "chain": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "name": "output",
                    "type": "filter",
                    "hook": "output",
                    "prio": -150,
                    "policy": "drop",
                    "comment": "NoDrop formal benchmark fail-closed egress",
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "chain": "output",
                    "comment": "allow-loopback",
                    "expr": [
                        {
                            "match": {
                                "op": "==",
                                "left": {"meta": {"key": "oifname"}},
                                "right": "lo",
                            }
                        },
                        {"counter": None},
                        {"accept": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "chain": "output",
                    "comment": "allow-ssh-peer-ipv4",
                    "expr": [
                        {"match": {"left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                        {"match": {"left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": ssh["local_address"]}},
                        {"match": {"left": {"payload": {"protocol": "ip", "field": "daddr"}}, "right": ssh["peer_address"]}},
                        {"match": {"left": {"payload": {"protocol": "tcp", "field": "sport"}}, "right": 22}},
                        {"match": {"left": {"ct": {"key": "state"}}, "right": {"set": ["established", "related"]}}},
                        {"counter": None},
                        {"accept": None},
                    ],
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "chain": "output",
                    "comment": "reject-other-ipv4",
                    "expr": [
                        {"match": {"left": {"meta": {"key": "nfproto"}}, "right": "ipv4"}},
                        {"counter": {"name": "blocked_ipv4"}},
                        {"reject": {"type": "icmp", "expr": "admin-prohibited"}},
                    ],
                }
            },
            {
                "rule": {
                    "family": "inet",
                    "table": sysdig_suite.EGRESS_TABLE_NAME,
                    "chain": "output",
                    "comment": "reject-other-ipv6",
                    "expr": [
                        {"match": {"left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}},
                        {"counter": {"name": "blocked_ipv6"}},
                        {"reject": {"type": "icmpv6", "expr": "admin-prohibited"}},
                    ],
                }
            },
        ]
    }
    evidence: dict[str, object] = {
        "schema": sysdig_suite.EGRESS_ISOLATION_SCHEMA,
        "status": "active",
        "required": True,
        "owner_run_id": run_id,
        "vm": "nodrop-compare-68",
        "snapshot": "clean",
        "installed_at": "2026-07-15T00:00:01+00:00",
        "nft_version": "nftables v1.0.9 (fixture)",
        "guest_marker": {
            "path": "/run/nodrop-bpf-lab-guest",
            "sha256": "e" * 64,
            "uid": 0,
            "mode": "0644",
        },
        "table": {
            "family": "inet",
            "name": sysdig_suite.EGRESS_TABLE_NAME,
            "chain": "output",
            "hook": "output",
            "priority": -150,
            "policy": "drop",
            "owner_comment": table_comment,
            "blocked_counters": {
                "ipv4": "blocked_ipv4",
                "ipv6": "blocked_ipv6",
            },
        },
        "ssh": ssh,
        "contract": {
            "allowed": ["loopback", "authenticated-ssh-peer-established"],
            "established_scope": "exact-ssh-peer-only",
            "rejected": ["all-other-ipv4", "all-other-ipv6"],
            "probe": "per-family-named-counter-delta/v1",
            "restore": "host-clean-snapshot",
            "removal": "clean-snapshot-revert-only",
        },
        "ruleset": {
            "stateless_sha256": validator.canonical_sha256(ruleset),
            "stateless": ruleset,
        },
        "blocked_probes": {
            "ipv4": {
                "status": "blocked-counter-confirmed",
                "destination": "198.51.100.1",
                "port": 9,
                "interface_index": 0,
                "counter": "blocked_ipv4",
                "before_packets": 0,
                "after_packets": 1,
                "delta_packets": 1,
                "send_result": "socket-error-1",
            },
            "ipv6": {
                "status": "blocked-counter-confirmed",
                "destination": "ff02::1",
                "port": 9,
                "interface_index": 2,
                "counter": "blocked_ipv6",
                "before_packets": 0,
                "after_packets": 1,
                "delta_packets": 1,
                "send_result": "socket-error-1",
            },
        },
    }
    sysdig_suite.validate_guest_egress_isolation_evidence(evidence)
    return evidence


def write_sysdig_formal_fixture(
    root: Path,
) -> tuple[Path, Path, Path, dict[str, object]]:
    result = root / "result"
    result.mkdir()
    (result / "cases").mkdir()
    provision_path = write_sysdig_provision_bundle(root / "provision")
    provision = json.loads(provision_path.read_text(encoding="utf-8"))
    (result / "sysdig-provision.json").write_bytes(provision_path.read_bytes())
    provision_sha = file_sha256(result / "sysdig-provision.json")
    build_dependency_materialization = {
        "schema": (
            "nodrop.benchmark.nodrop-build-dependency-materialization/v1"
        ),
        "status": "installed",
        "run_id": "20260715T000000Z-f0ff224",
        "evidence_class": "formal",
        "source_snapshot_sha256": "b" * 64,
        "provision_manifest_sha256": provision_sha,
        "architecture": "x86_64",
        "install_layout": "repository-root",
        "inputs": {
            name: {"sha256": value["sha256"], "bytes": value["bytes"]}
            for name, value in sorted(
                provision["nodrop_build_inputs"]["archives"].items()
            )
        },
        "recipes": provision["nodrop_build_inputs"]["recipes"],
        "outputs": {
            "musl": {
                "tree_sha256": "4" * 64,
                "file_count": 2,
                "bytes": 2,
                "libc_a_sha256": "5" * 64,
            },
            "lua": {
                "tree_sha256": "6" * 64,
                "file_count": 3,
                "bytes": 3,
                "lua_h_sha256": "7" * 64,
                "lapi_c_sha256": "8" * 64,
                "linit_c_sha256": "9" * 64,
            },
            "musl_specs_sha256": "a" * 64,
        },
    }
    write_json(
        result / "build-dependency-materialization.json",
        build_dependency_materialization,
    )
    environment = sysdig_formal_environment()
    noise = sysdig_guest_noise_evidence()
    write_json(result / "guest-noise-control.json", noise)
    settle = suite_filesystem_settle_evidence()
    write_json(result / "suite-filesystem-settle.json", settle)
    egress = sysdig_egress_isolation_evidence()
    write_json(result / "guest-egress-isolation.json", egress)
    orders = {
        workload: sysdig_suite.balanced_mode_orders(
            validator.SYSDIG_MODES,
            validator.SYSDIG_REPEATS,
            validator.SYSDIG_SEED,
            salt=f"sysdig:{workload}",
        )
        for workload in validator.SYSDIG_WORKLOADS
    }
    configuration = {
        "modes": list(validator.SYSDIG_MODES),
        "workloads": list(validator.SYSDIG_WORKLOADS),
        "repeats": validator.SYSDIG_REPEATS,
        "seed": validator.SYSDIG_SEED,
        "case_retries": 0,
        "warmups_per_workload_mode": 1,
        "snaplen": validator.SYSDIG_SNAPLEN,
        "capture_scope": validator.SYSDIG_COMPARABILITY,
        "native_capture_formats": {
            "nodrop-global": "formatted-text-buf",
            "sysdig-kmod": "binary-scap",
            "sysdig-modern-bpf": "binary-scap",
            "bytes_comparable_as_encoding_efficiency": False,
        },
        "mode_orders": orders,
        "oracle_threads": 4,
        "oracle_events_per_thread": 10_000,
        "workload_sec": 6,
        "pwrite_workers": 4,
        "pwrite_block_size": 4096,
        "pwrite_block_count": 1,
        "nginx_wrk_threads": 4,
        "nginx_wrk_connections": 200,
        "nginx_worker_processes": 4,
        "redis_clients": 100,
        "redis_transport": "per-case-unix-socket",
        "redis_requests_per_operation": 300_000,
        "minimum_free_gib_requested": 14,
        "minimum_free_gib_effective_pre_reserve": 14.0,
        "raw_capacity_contract": {
            "case_capture_gib": 8,
            "case_auxiliary_gib": 1,
            "cleanup_reserve_gib": 5,
            "pre_reserve_free_gib": 14.0,
            "active_free_gib": 9.0,
        },
        "guest_noise_control": {
            "required": True,
            "restore_mode": "host-clean-snapshot",
            "runtime_mask": True,
            "quiesce_service_units": list(
                validator.SYSDIG_QUIESCE_SERVICE_UNITS
            ),
            "quiesce_service_states": {
                str(state["name"]): validator.sysdig_noise_fingerprint_state(
                    state
                )
                for state in noise["before"]["quiesce_service_units"]
            },
        },
        "guest_egress_isolation": (
            sysdig_suite.guest_egress_fingerprint_identity(egress)
        ),
        "benchmark_contract_sha256": "7" * 64,
    }
    guest_environment = {
        "kernel": "6.8.0-124-generic",
        "machine": "x86_64",
        "cpu_model": "fixture",
        "logical_cpus": 4,
        "affinity_cpus": [0, 1, 2, 3],
        "mem_total_kib": 8_000_000,
        "governors": {"policy0": "performance"},
        "storage": {"filesystems": [{"fstype": "ext4"}]},
        "toolchain": {"cc": "cc", "cmake": "cmake", "python": "python"},
        "vm": "nodrop-compare-68",
        "host": environment,
        "cgroup_v2": {"available": True},
    }
    fingerprint_payload = {
        "schema": validator.SYSDIG_MANIFEST_SCHEMA,
        "source_commit": "f" * 40,
        "environment": guest_environment,
        "configuration": configuration,
        "sysdig_binary_sha256": provision["binary"]["sha256"],
        "sysdig_kmod_sha256": provision["kmod"]["sha256"],
        "sysdig_provision": validator.sysdig_provision_fingerprint_identity(
            provision, provision_sha
        ),
        "build_dependency_materialization": (
            validator.sysdig_build_dependency_fingerprint_identity(
                build_dependency_materialization
            )
        ),
    }
    fingerprint = validator.canonical_sha256(fingerprint_payload)
    rows: list[dict[str, object]] = []
    oracle_rows: list[dict[str, object]] = []
    artifacts: list[dict[str, object]] = []
    raw_removals: list[dict[str, object]] = []

    def record(path: Path, role: str, retained: str = "yes") -> dict[str, object]:
        entry = {
            "role": role,
            "path": path.relative_to(result).as_posix(),
            "bytes": path.stat().st_size,
            "sha256": file_sha256(path),
            "retained": retained,
        }
        artifacts.append(entry)
        return entry

    record(result / "sysdig-provision.json", "sysdig-provision")
    record(
        result / "build-dependency-materialization.json",
        "build-dependency-materialization",
    )
    record(result / "guest-egress-isolation.json", "guest-egress-isolation")
    schedules = [("warmup", 0)] + [
        ("measured", index) for index in range(1, validator.SYSDIG_REPEATS + 1)
    ]
    for workload in validator.SYSDIG_WORKLOADS:
        for phase, run_idx in schedules:
            order = orders[workload][0 if phase == "warmup" else run_idx - 1]
            for position, mode in enumerate(order, start=1):
                case_name = f"{phase}-{run_idx:02d}-{position:02d}-{workload}-{mode}"
                case = result / "cases" / case_name
                case.mkdir()
                for name in (
                    "workload.command.txt",
                    "workload.stdout.log",
                    "workload.stderr.log",
                    "dmesg.delta.log",
                ):
                    (case / name).write_text("fixture\n", encoding="utf-8")
                write_json(case / "bpf.before.json", {})
                write_json(case / "bpf.after.json", {})
                case_settle = copy.deepcopy(settle)
                case_settle["schema"] = "nodrop.benchmark.filesystem-settle/v1"
                case_settle["scope"] = "case"
                case_settle["required_consecutive_samples"] = 2
                case_settle["timeout_sec"] = 30.0
                case_settle["final"]["consecutive_quiet_samples"] = 2
                write_json(case / "filesystem-settle.json", case_settle)
                record(case / "filesystem-settle.json", "filesystem-settle")
                if workload == "nginx_wrk_6s":
                    worker = {
                        "user": "kmoddebug",
                        "group": "kmoddebug",
                        "uid": 1000,
                        "gid": 1000,
                        "authentication": (
                            "sudo-caller-matches-repository-and-bundle-owner"
                        ),
                    }
                    prefix = case / "nginx-prefix"
                    runtime_directories = []
                    for relative in validator.SYSDIG_NGINX_RUNTIME_DIRECTORIES:
                        path = case / relative
                        path.mkdir(parents=True, exist_ok=True)
                        path.chmod(0o755)
                        runtime_directories.append(
                            {
                                "path": relative,
                                "mode": "0755",
                                "uid": worker["uid"],
                                "gid": worker["gid"],
                            }
                        )
                    source_document = (
                        provision_path.parent / "workloads/nginx-html/test.html"
                    )
                    document = prefix / "html/test.html"
                    document.write_bytes(source_document.read_bytes())
                    document.chmod(0o644)
                    document_sha = file_sha256(document)
                    config = case / "nginx.conf"
                    config.write_text(
                        f"user {worker['user']} {worker['group']};\n"
                        "worker_processes 4;\n"
                        f"pid {case / 'nginx.pid'};\n"
                        f"error_log {case / 'nginx.error.log'} notice;\n"
                        "events { worker_connections 1024; }\n"
                        "http {\n"
                        "  access_log off;\n"
                        "  server {\n"
                        "    listen 127.0.0.1:8089;\n"
                        "    location / {\n"
                        f"      root {prefix / 'html'};\n"
                        "    }\n"
                        "  }\n"
                        "}\n",
                        encoding="utf-8",
                    )
                    config.chmod(0o644)
                    (case / "nginx.command.txt").write_text(
                        "/guest/run/sysdig-artifacts/workloads/nginx "
                        f"-p {prefix}/ -c {config} "
                        "-g 'daemon off; master_process on;'\n",
                        encoding="utf-8",
                    )
                    (case / "workload.command.txt").write_text(
                        "/guest/run/sysdig-artifacts/workloads/wrk --latency "
                        "-s /guest/source/scripts/tests/wrk_latency.lua "
                        "-t 4 -c 200 -d 6s "
                        "http://127.0.0.1:8089/test.html\n",
                        encoding="utf-8",
                    )
                    (case / "workload.stdout.log").write_text(
                        "Requests/sec: 1000.00\n"
                        "Non-2xx or 3xx responses: 0\n"
                        "Socket errors: connect 0, read 0, write 0, timeout 0\n"
                        "nodrop_latency_p50_us=100.000\n"
                        "nodrop_latency_p95_us=200.000\n"
                        "nodrop_latency_p99_us=300.000\n",
                        encoding="utf-8",
                    )
                    (case / "workload.stderr.log").write_text("", encoding="utf-8")
                    proof = {
                        "schema": validator.SYSDIG_NGINX_DOCUMENT_PROOF_SCHEMA,
                        "status": "verified",
                        "error": "",
                        "source": {
                            "path": "workloads/nginx-html/test.html",
                            "bytes": provision["workloads"]["nginx_html"]["bytes"],
                            "sha256": provision["workloads"]["nginx_html"]["sha256"],
                        },
                        "worker": worker,
                        "runtime_directories": runtime_directories,
                        "document_root": next(
                            item
                            for item in runtime_directories
                            if item["path"] == "nginx-prefix/html"
                        ),
                        "document": {
                            "path": "nginx-prefix/html/test.html",
                            "mode": "0644",
                            "uid": worker["uid"],
                            "gid": worker["gid"],
                            "bytes": document.stat().st_size,
                            "sha256": document_sha,
                        },
                        "http_probe": {
                            "url": "http://127.0.0.1:8089/test.html",
                            "attempts": 1,
                            "status_code": 200,
                            "body_bytes": document.stat().st_size,
                            "body_sha256": document_sha,
                        },
                    }
                    write_json(case / "nginx.document-root.json", proof)
                    record(document, "nginx-document-root")
                    record(config, "nginx-config")
                    record(case / "nginx.document-root.json", "nginx-document-proof")
                    record(case / "workload.stdout.log", "nginx-wrk-stdout")
                    record(case / "workload.stderr.log", "nginx-wrk-stderr")
                row: dict[str, object] = {
                    column: "" for column in validator.SYSDIG_RAW_COLUMNS
                }
                row.update(
                    {
                        "run_ts": "2026-07-15T00:00:00+00:00",
                        "phase": phase,
                        "suite": "sysdig-comparison",
                        "workload": workload,
                        "mode": mode,
                        "run_idx": run_idx,
                        "attempt": 1,
                        "order_position": position,
                        "status": "ok",
                        "conclusion": "valid",
                        "comparability": validator.SYSDIG_COMPARABILITY,
                        "throughput_metric": "operations_per_sec",
                        "throughput_value": 1000.0,
                        "cgroup_status": "available",
                        "dmesg_bad_count": 0,
                        "cleanup_status": "ok",
                        "module_loaded_after": 0,
                        "case_dir": f"cases/{case_name}",
                    }
                )
                if workload == "nginx_wrk_6s":
                    row.update(
                        {
                            "throughput_metric": "requests_per_sec",
                            "latency_method": "wrk-histogram-lua",
                            "latency_p50_us": 100.0,
                            "latency_p95_us": 200.0,
                            "latency_p99_us": 300.0,
                        }
                    )
                elif workload in ("redis_get_300k", "redis_set_300k"):
                    row.update(
                        {
                            "latency_method": "fixture",
                            "latency_p50_us": 100.0,
                            "latency_p95_us": 200.0,
                            "latency_p99_us": 300.0,
                        }
                    )
                for metric in validator.SYSDIG_CGROUP_METRICS:
                    row[metric] = 1
                capture_entry: dict[str, object] | None = None
                capture_sha = ""
                if mode == "nodrop-global":
                    (case / "raw").mkdir()
                    capture = case / "raw" / "fixture.buf"
                    capture.write_bytes(b"one\ntwo\nthree\n")
                    capture_entry = record(
                        capture, "nodrop-raw", "removed-after-case-verification"
                    )
                    command = (
                        "/guest/source/build-vm/nodrop_bpf_ctl start "
                        "--mode global --uid all --data-snaplen 80 "
                        f"--ring-size-mb 8 --state-file {case / 'nodrop_bpf.state'} "
                        f"--stats-file {case / 'nodrop_bpf.stats.env'} "
                        f"--log-file {case / 'collector.log'} "
                        "--output-dir /tmp/nodrop "
                        "--nodrop-bin /guest/source/build-vm/nodrop\n"
                    )
                    (case / "collector.command.txt").write_text(command, encoding="utf-8")
                    for name in (
                        "insmod.stdout.log",
                        "insmod.stderr.log",
                        "collector.start.stdout.log",
                        "collector.start.stderr.log",
                        "collector.stop.stdout.log",
                        "collector.stop.stderr.log",
                        "collector.completion.env",
                    ):
                        (case / name).write_text("fixture\n", encoding="utf-8")
                    (case / "collector.stop.01.stdout.log").write_text(
                        "", encoding="utf-8"
                    )
                    (case / "collector.stop.01.stderr.log").write_text(
                        "", encoding="utf-8"
                    )
                    record(
                        case / "collector.stop.01.stderr.log",
                        "nodrop-stop-stderr",
                    )
                    collector_lines = [*validator.SYSDIG_NODROP_DRAIN_PHASES]
                    (case / "collector.log").write_text(
                        "\n".join(collector_lines) + "\n", encoding="utf-8"
                    )
                    record(case / "collector.log", "nodrop-collector-log")
                    run_id = hashlib.sha256(case_name.encode()).hexdigest()[:32]
                    state_before_stop = {
                        "collector_pid": 5000,
                        "collector_start_ticks": 7000,
                        "run_id": run_id,
                        "mode": 2,
                        "target_pid": 0,
                        "target_uid": 2**32 - 1,
                        "ring_size_mb": 8,
                        "target_comm": "",
                        "stats_file": case / "nodrop_bpf.stats.env",
                        "log_file": case / "collector.log",
                        "completion_receipt": (
                            f"/tmp/nodrop_bpf/collector-{run_id}.completion.env"
                        ),
                        "bpffs_dir": "/sys/fs/bpf/nodrop_bpf",
                        "nodrop_bin": "/guest/source/build-vm/nodrop",
                        "output_dir": "/tmp/nodrop",
                        "lua_path": "",
                    }
                    (case / "state.before-stop.env").write_text(
                        "".join(
                            f"{key}={value}\n"
                            for key, value in state_before_stop.items()
                        ),
                        encoding="utf-8",
                    )
                    record(
                        case / "state.before-stop.env",
                        "nodrop-state-before-stop",
                    )
                    completion = {
                        "schema": validator.SYSDIG_NODROP_COMPLETION_SCHEMA,
                        "run_id": run_id,
                        "status": "success",
                        "ebpf_seen": 3,
                        "ebpf_emitted": 3,
                        "ebpf_dropped": 0,
                        "ebpf_skipped": 0,
                        "ebpf_filtered": 0,
                        "ebpf_attach_fail": 0,
                        "threadlet_seen": 3,
                        "threadlet_emitted": 3,
                        "threadlet_dropped": 0,
                        "threadlet_skipped": 0,
                        "threadlet_filtered": 0,
                        "threadlet_flush_stop": 1,
                        "threadlet_active_threads": 0,
                        "threadlet_invariant_violation": 0,
                        "enabled": 0,
                        "runtime_state": 0,
                        "nodrop_bpf_gate": 0,
                        "active_threads": 0,
                    }
                    (case / "collector.completion.env").write_text(
                        "".join(f"{key}={value}\n" for key, value in completion.items()),
                        encoding="utf-8",
                    )
                    record(
                        case / "collector.completion.env",
                        "nodrop-completion-receipt",
                    )
                    stop_liveness = {
                        "schema": validator.SYSDIG_NODROP_STOP_LIVENESS_SCHEMA,
                        "status": "ok",
                        "collector_log": "collector.log",
                        "stop_attempts": 1,
                        "outer_stop_pending_logs": [],
                        "armed_wait_lines": 0,
                        "stop_pending_lines": 0,
                        "phase_markers": {
                            marker: 1
                            for marker in validator.SYSDIG_NODROP_DRAIN_PHASES
                        },
                        "stop_recording_retry_errors": [],
                        "collector_log_lines": len(collector_lines),
                    }
                    write_json(case / "nodrop.stop-liveness.json", stop_liveness)
                    record(
                        case / "nodrop.stop-liveness.json",
                        "nodrop-stop-liveness",
                    )
                    write_json(case / "status.ready.json", {})
                    write_json(case / "status.before-stop.json", {})
                    row.update(
                        {
                            "capture_seen": 3,
                            "capture_success": 3,
                            "capture_drops": 0,
                            "capture_success_ratio": 1.0,
                            "ebpf_seen": 3,
                            "ebpf_emitted": 3,
                            "ebpf_dropped": 0,
                            "threadlet_seen": 3,
                            "threadlet_emitted": 3,
                            "threadlet_dropped": 0,
                            "dropped_ring_full": 0,
                            "dropped_not_ready": 0,
                            "drop_build_fail": 0,
                            "drop_submit_enospc": 0,
                            "drop_submit_not_ready": 0,
                            "drop_output_full": 0,
                            "skipped": 0,
                            "skip_tail_call_miss": 0,
                            "skip_filler_internal": 0,
                            "filtered": 0,
                            "attach_fail": 0,
                            "invariant_violation": 0,
                            "capture_bytes": capture.stat().st_size,
                            "capture_events": 3,
                        }
                    )
                    verification = {
                        "fsync": [
                            {
                                "path": capture.name,
                                "capture": "fsync-ok",
                                "parent": "fsync-ok",
                            }
                        ],
                        "first": [
                            {
                                "path": capture.name,
                                "bytes": capture.stat().st_size,
                                "sha256": file_sha256(capture),
                            }
                        ],
                        "second": [
                            {
                                "path": capture.name,
                                "bytes": capture.stat().st_size,
                                "sha256": file_sha256(capture),
                            }
                        ],
                        "line_counts": [3],
                    }
                elif mode.startswith("sysdig-"):
                    capture = case / "capture.scap"
                    capture.write_bytes(b"fixture-scap\n")
                    capture_entry = record(
                        capture, "sysdig-scap", "removed-after-case-verification"
                    )
                    modern = "--modern-bpf " if mode == "sysdig-modern-bpf" else ""
                    (case / "collector.command.txt").write_text(
                        f"/guest/run/sysdig-artifacts/sysdig {modern}-v -s 80 -w {capture}\n",
                        encoding="utf-8",
                    )
                    (case / "collector.stdout.log").write_text("Events captured: 3\n", encoding="utf-8")
                    (case / "collector.stderr.log").write_text("Events dropped: 1\n", encoding="utf-8")
                    if mode == "sysdig-kmod":
                        (case / "sysdig.insmod.stdout.log").write_text("fixture\n", encoding="utf-8")
                        (case / "sysdig.insmod.stderr.log").write_text("fixture\n", encoding="utf-8")
                    row.update(
                        {
                            "capture_seen": 4,
                            "capture_success": 3,
                            "capture_drops": 1,
                            "capture_success_ratio": "",
                            "capture_bytes": capture.stat().st_size,
                            "capture_events": 3,
                        }
                    )
                    verification = {
                        "fsync": [
                            {
                                "path": capture.name,
                                "capture": "fsync-ok",
                                "parent": "fsync-ok",
                            }
                        ],
                        "first": [
                            {
                                "path": capture.name,
                                "bytes": capture.stat().st_size,
                                "sha256": file_sha256(capture),
                            }
                        ],
                        "second": [
                            {
                                "path": capture.name,
                                "bytes": capture.stat().st_size,
                                "sha256": file_sha256(capture),
                            }
                        ],
                        "offline_inspections": [
                            {
                                "pass": 1,
                                "read_mode": "stream-count-full-eof",
                                "returncode": 0,
                                "stdout_bytes": 3,
                                "stdout_sha256": "1" * 64,
                                "stderr_sha256": "2" * 64,
                                "event_count": 3,
                            },
                            {
                                "pass": 2,
                                "read_mode": "stream-count-full-eof",
                                "returncode": 0,
                                "stdout_bytes": 3,
                                "stdout_sha256": "1" * 64,
                                "stderr_sha256": "2" * 64,
                                "event_count": 3,
                            },
                        ],
                        "event_count": 3,
                    }
                else:
                    verification = None
                if verification is not None:
                    write_json(case / "capture.verification.json", verification)
                    record(case / "capture.verification.json", "capture-verification")
                    assert capture_entry is not None
                    capture_sha = hashlib.sha256(
                        str(capture_entry["sha256"]).encode("ascii")
                    ).hexdigest()
                    verification_relative = (
                        case / "capture.verification.json"
                    ).relative_to(result).as_posix()
                    raw_removals.append(
                        {
                            "path": capture_entry["path"],
                            "bytes": capture_entry["bytes"],
                            "sha256": capture_entry["sha256"],
                            "status": "removed-after-case-verification",
                            "verification": verification_relative,
                        }
                    )
                    capture.unlink()
                if workload == "common_event_oracle":
                    oracle: dict[str, object] = {
                        "phase": phase,
                        "mode": mode,
                        "run_idx": run_idx,
                        "attempt": 1,
                        "status": "ok",
                        "error": "",
                        "expected": validator.SYSDIG_ORACLE_EVENTS,
                        "case_dir": f"cases/{case_name}",
                        "canonical_sha256": hashlib.sha256(
                            f"canonical-{phase}-{run_idx}-{mode}".encode()
                        ).hexdigest(),
                    }
                    row["oracle_expected"] = validator.SYSDIG_ORACLE_EVENTS
                    if mode == "baseline":
                        oracle.update(
                            {
                                "observed": "",
                                "matched": "",
                                "duplicates": "",
                                "missing": "",
                                "unexpected": "",
                                "success_ratio": "",
                                "self_reported_drops": "",
                                "capture_sha256": "",
                            }
                        )
                    else:
                        matched = (
                            validator.SYSDIG_ORACLE_EVENTS
                            if mode == "nodrop-global"
                            else validator.SYSDIG_ORACLE_EVENTS - 1
                        )
                        missing = validator.SYSDIG_ORACLE_EVENTS - matched
                        ratio = matched / validator.SYSDIG_ORACLE_EVENTS
                        drops = 0 if mode == "nodrop-global" else 1
                        oracle.update(
                            {
                                "observed": matched,
                                "matched": matched,
                                "duplicates": 0,
                                "missing": missing,
                                "unexpected": 0,
                                "success_ratio": ratio,
                                "self_reported_drops": drops,
                                "capture_sha256": capture_sha,
                            }
                        )
                        row.update(
                            {
                                "oracle_observed": matched,
                                "oracle_matched": matched,
                                "oracle_duplicates": 0,
                                "oracle_missing": missing,
                                "oracle_unexpected": 0,
                                "oracle_success_ratio": ratio,
                            }
                        )
                    oracle_rows.append(oracle)
                rows.append(row)

    row_by_key = {
        (str(row["phase"]), int(row["run_idx"]), str(row["workload"]), str(row["mode"])): row
        for row in rows
    }
    ordered_rows: list[dict[str, object]] = []
    for workload in validator.SYSDIG_WORKLOADS:
        for mode in orders[workload][0]:
            ordered_rows.append(row_by_key[("warmup", 0, workload, mode)])
    workload_orders = sysdig_suite.balanced_mode_orders(
        validator.SYSDIG_WORKLOADS,
        validator.SYSDIG_REPEATS,
        validator.SYSDIG_SEED,
        salt="workloads",
    )
    for run_idx, workload_order in enumerate(workload_orders, start=1):
        for workload in workload_order:
            for mode in orders[workload][run_idx - 1]:
                ordered_rows.append(
                    row_by_key[("measured", run_idx, workload, mode)]
                )
    rows = ordered_rows
    summary = sysdig_suite.build_summary(rows, validator.SYSDIG_REPEATS, False)
    comparisons = sysdig_suite.build_comparisons(summary)
    sysdig_suite.write_tsv(result / "raw_runs.tsv", validator.SYSDIG_RAW_COLUMNS, rows)
    sysdig_suite.write_tsv(
        result / "summary.tsv", validator.SYSDIG_SUMMARY_COLUMNS, summary
    )
    sysdig_suite.write_tsv(
        result / "comparisons.tsv", validator.SYSDIG_COMPARISON_COLUMNS, comparisons
    )
    sysdig_suite.write_tsv(
        result / "invariant_violations.tsv", validator.SYSDIG_VIOLATION_COLUMNS, []
    )
    sysdig_suite.write_tsv(
        result / "common_event_oracle.tsv", validator.SYSDIG_ORACLE_COLUMNS, oracle_rows
    )
    write_json(
        result / "artifact_manifest.json",
        {
            "schema": validator.SYSDIG_ARTIFACT_MANIFEST_SCHEMA,
            "suite": "sysdig-comparison",
            "files": artifacts,
            "raw_removals": raw_removals,
        },
    )
    manifest = {
        "schema": validator.SYSDIG_MANIFEST_SCHEMA,
        "suite": "sysdig-comparison",
        "status": "completed",
        "conclusion": "conclusive",
        "created_at": "2026-07-15T00:00:00+00:00",
        "completed_at": "2026-07-15T01:00:00+00:00",
        "source_commit": "f" * 40,
        "source_dirty": False,
        "source_clean": True,
        "source_snapshot_sha256": "b" * 64,
        "repository": {
            "path": "/fixture",
            "commit": "f" * 40,
            "dirty": False,
            "snapshot_sha256": "b" * 64,
        },
        "environment_fingerprint": fingerprint,
        "environment_fingerprint_payload": fingerprint_payload,
        "kernel": "6.8.0-124-generic",
        "machine": "x86_64",
        "vm_name": "nodrop-compare-68",
        "smoke": False,
        "repeats": validator.SYSDIG_REPEATS,
        "seed": validator.SYSDIG_SEED,
        "case_retries": 0,
        "modes": list(validator.SYSDIG_MODES),
        "workloads": list(validator.SYSDIG_WORKLOADS),
        "orders": orders,
        "snaplen": validator.SYSDIG_SNAPLEN,
        "capture_scope": validator.SYSDIG_COMPARABILITY,
        "sysdig_artifacts": provision,
        "sysdig_provision": {
            "evidence": "sysdig-provision.json",
            "sha256": provision_sha,
            "schema": validator.SYSDIG_PROVISION_SCHEMA,
            "version": validator.SYSDIG_VERSION,
            "source_commit": validator.SYSDIG_COMMIT,
        },
        "build_dependency_materialization": {
            "evidence": "build-dependency-materialization.json",
            "sha256": json_sha256(build_dependency_materialization),
            "identity": build_dependency_materialization,
        },
        "cgroup_v2": {"available": True},
        "host_environment": environment,
        "environment": guest_environment,
        "configuration": configuration,
        "guest_noise_control": sysdig_noise_summary(noise),
        "guest_egress_isolation": {
            "evidence": "guest-egress-isolation.json",
            "sha256": json_sha256(egress),
            "identity": sysdig_suite.guest_egress_fingerprint_identity(egress),
        },
        "suite_filesystem_settle": {
            "evidence": "suite-filesystem-settle.json",
            "sha256": json_sha256(settle),
            "status": "settled",
        },
        "initial_module_loaded": False,
        "initial_bpf_inventory": {},
        "evidence_class": "formal",
        "cleanup_errors": [],
        "final_module_loaded": False,
        "cleanup_reserve": {
            "required": True,
            "path": ".cleanup-reserve",
            "bytes": 5 * 1024**3,
            "active": False,
            "events": [
                {
                    "action": "allocated",
                    "status": "active",
                    "bytes": 5 * 1024**3,
                },
                {
                    "action": "released",
                    "status": "removed",
                    "bytes": 5 * 1024**3,
                    "reason": "suite-finalization",
                },
            ],
        },
        "raw_capture_cleanup": {
            "status": "removed-after-case-verification",
            "files": len(raw_removals),
            "bytes": sum(int(item["bytes"]) for item in raw_removals),
        },
        "runtime_evidence_disposition": "provisional-awaiting-host-revert",
        "accepted_baseline_eligible": True,
    }
    write_json(result / "manifest.json", manifest)
    evidence = root / "evidence"
    write_sysdig_host_evidence(evidence, environment, manifest, noise, egress)
    return result, provision_path, evidence, manifest


class LuaBenchmarkVmRunnerTests(unittest.TestCase):
    def test_sysdig_build_dependency_fingerprint_is_stable_per_environment(self) -> None:
        evidence = {
            "schema": (
                "nodrop.benchmark.nodrop-build-dependency-materialization/v1"
            ),
            "status": "installed",
            "run_id": "20260715T000000Z-abcdef0",
            "evidence_class": "formal",
            "source_snapshot_sha256": "1" * 64,
            "provision_manifest_sha256": "2" * 64,
            "architecture": "x86_64",
            "install_layout": "repository-root",
            "inputs": {"musl": {"sha256": "3" * 64, "bytes": 1}},
            "recipes": {"materializer": {"path": "fixture", "sha256": "4" * 64}},
            "outputs": {"musl_specs_sha256": "5" * 64},
        }
        first = validator.sysdig_build_dependency_fingerprint_identity(evidence)
        replay = copy.deepcopy(evidence)
        replay["run_id"] = "20260716T000000Z-bcdef01"
        replay["source_snapshot_sha256"] = "6" * 64
        self.assertEqual(
            first,
            validator.sysdig_build_dependency_fingerprint_identity(replay),
        )
        changed = copy.deepcopy(evidence)
        changed["outputs"]["musl_specs_sha256"] = "7" * 64
        self.assertNotEqual(
            first,
            validator.sysdig_build_dependency_fingerprint_identity(changed),
        )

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

    def test_sysdig_noise_contract_requires_both_quiesce_services(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            noise = sysdig_guest_noise_evidence()
            noise_path = root / "guest-noise-control.json"
            write_json(noise_path, noise)
            before_states = noise["before"]["quiesce_service_units"]
            configuration = {
                "guest_noise_control": {
                    "required": True,
                    "restore_mode": "host-clean-snapshot",
                    "runtime_mask": True,
                    "quiesce_service_units": list(
                        validator.SYSDIG_QUIESCE_SERVICE_UNITS
                    ),
                    "quiesce_service_states": {
                        str(state["name"]): (
                            validator.sysdig_noise_fingerprint_state(state)
                        )
                        for state in before_states
                    },
                }
            }
            validator.validate_sysdig_noise_contract(root, configuration)

            for mutation in (
                "configuration-missing-rsyslog",
                "configuration-extra-service",
                "policy-missing-rsyslog",
                "before-missing-rsyslog",
                "handoff-missing-rsyslog",
            ):
                with self.subTest(mutation=mutation):
                    candidate_configuration = copy.deepcopy(configuration)
                    candidate_noise = copy.deepcopy(noise)
                    if mutation == "configuration-missing-rsyslog":
                        contract = candidate_configuration[
                            "guest_noise_control"
                        ]
                        contract["quiesce_service_units"].remove(
                            "rsyslog.service"
                        )
                        contract["quiesce_service_states"].pop(
                            "rsyslog.service"
                        )
                    elif mutation == "configuration-extra-service":
                        contract = candidate_configuration[
                            "guest_noise_control"
                        ]
                        contract["quiesce_service_units"].append(
                            "extra.service"
                        )
                    elif mutation == "policy-missing-rsyslog":
                        candidate_noise["policy"][
                            "quiesce_service_units"
                        ].remove("rsyslog.service")
                    elif mutation == "before-missing-rsyslog":
                        candidate_noise["before"][
                            "quiesce_service_units"
                        ] = [
                            state
                            for state in candidate_noise["before"][
                                "quiesce_service_units"
                            ]
                            if state["name"] != "rsyslog.service"
                        ]
                    else:
                        selected = candidate_noise["handoff"][
                            "selected_units"
                        ]
                        selected["quiesce_services"].remove(
                            "rsyslog.service"
                        )
                        selected["all"].remove("rsyslog.service")
                    write_json(noise_path, candidate_noise)
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_noise_contract(
                            root, candidate_configuration
                        )
            write_json(noise_path, noise)
            validator.validate_sysdig_noise_contract(root, configuration)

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

    def test_clean_formal_run_promotes_to_exact_commit_and_run_id_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "guest-output"
            source.mkdir()
            environment = formal_environment()
            write_guest_baseline_files(source, environment)
            run_id = "20260715T000000Z-f0ff224"
            target = (
                root
                / "lua-overhead"
                / "accepted-runs"
                / ("f" * 40)
                / run_id
            )
            stage = validator.stage_baseline(source, target)
            write_host_baseline_evidence(stage, environment)
            attestation_path = root / "runner-attestation.json"
            write_json(attestation_path, runner_attestation(stage, environment))

            self.assertEqual(
                validator.promote_staged_accepted_run(
                    stage, target, attestation_path
                ),
                "a" * 64,
            )
            self.assertEqual(validator.accepted_run_fingerprint(target), "a" * 64)
            self.assertEqual(
                {path.name for path in target.iterdir()},
                validator.ACCEPTED_BASELINE_FILES,
            )
            self.assertEqual(len(list(target.iterdir())), 16)

            wrong_run = target.parent / "20260715T000001Z-f0ff224"
            with self.assertRaisesRegex(
                validator.ValidationError, "attested run ID"
            ):
                validator.validate_accepted_run_target(
                    wrong_run,
                    target / "manifest.json",
                    target / "runner-attestation.json",
                )

            dirty_source = root / "dirty-source"
            dirty_source.mkdir()
            write_guest_baseline_files(dirty_source, environment, dirty=True)
            dirty_attestation = root / "dirty-attestation.json"
            write_json(
                dirty_attestation,
                {
                    **runner_attestation(target, environment),
                    "run_id": run_id,
                },
            )
            with self.assertRaisesRegex(validator.ValidationError, "clean source"):
                validator.validate_accepted_run_target(
                    target,
                    dirty_source / "manifest.json",
                    dirty_attestation,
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
        self.assertIn('VIRSH_CONSOLE_PTY_BIN="$(command -v script)"', source)
        self.assertIn('env SHELL="${BASH}"', source)
        self.assertIn('"${VIRSH_CONSOLE_PTY_BIN}" --quiet --return --flush', source)
        self.assertIn('--command "exec ${console_command}" /dev/null', source)
        self.assertIn('2>>"${LOG_DIR}/serial-console-wrapper.log"', source)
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

    def test_virsh_console_uses_pty_and_keeps_wrapper_output_out_of_serial_log(
        self,
    ) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        validate_start = source.index("\nvalidate_virsh_timeout()\n") + 1
        validate_end = source.index("\nlog_virsh_result()\n", validate_start)
        log_start = validate_end + 1
        log_end = source.index("\nrun_virsh_with_timeout()\n", log_start)
        console_start = source.index("\nstart_virsh_console()\n") + 1
        console_end = source.index("\nstop_managed_command()\n", console_start)
        stop_start = source.index("\nstop_serial_console()\n") + 1
        stop_end = source.index("\non_signal()\n", stop_start)
        functions = "\n".join(
            (
                source[validate_start:validate_end],
                source[log_start:log_end],
                source[console_start:console_end],
                source[stop_start:stop_end],
            )
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log_dir = root / "logs"
            tool_dir = root / "fake tools"
            log_dir.mkdir()
            tool_dir.mkdir()
            fake_virsh = tool_dir / "virsh fixture"
            fake_virsh.write_text(
                """#!/usr/bin/env bash
set -euo pipefail
[[ "$#" -eq 3 ]]
[[ "$1" == "console" ]]
[[ "$2" == "fixture vm" ]]
[[ "$3" == "--force" ]]
if [[ ! -t 0 || ! -t 1 || ! -t 2 ]]; then
    printf 'NO_CONTROLLING_TTY\\n' >&2
    exit 41
fi
printf 'SERIAL_PTY_OK\\n'
trap 'exit 0' HUP INT TERM
while :; do
    sleep 1
done
""",
                encoding="utf-8",
            )
            fake_virsh.chmod(0o755)
            environment = os.environ.copy()
            environment.update(
                {
                    "HARNESS_FAKE_VIRSH": str(fake_virsh),
                    "HARNESS_LOG_DIR": str(log_dir),
                }
            )
            script = (
                "set -uo pipefail\n"
                + functions
                + r'''
LOG_DIR="${HARNESS_LOG_DIR}"
VM="fixture vm"
VM_TIMEOUT=2
VIRSH_CONSOLE_TIMEOUT_MAX_SEC=86400
VIRSH_BASE=("${HARNESS_FAKE_VIRSH}")
VIRSH_CONSOLE_PTY_BIN="$(command -v script)"
serial_pid=""
serial_launching=0
serial_virsh_phase=""
serial_virsh_timeout=""
serial_launching=1
start_virsh_console </dev/null >"${LOG_DIR}/serial.log" 2>&1
serial_launching=0
for _ in {1..100}; do
    if grep -Fq SERIAL_PTY_OK "${LOG_DIR}/serial.log"; then
        break
    fi
    sleep 0.02
done
grep -Fxq $'SERIAL_PTY_OK\r' "${LOG_DIR}/serial.log"
stop_serial_console
[[ -z "${serial_pid}" ]]
[[ "$(grep -c '^virsh_phase=console ' "${LOG_DIR}/runner.log")" -eq 2 ]]
! grep -Fq 'Cannot run interactive console without a controlling TTY' \
    "${LOG_DIR}/serial.log"
! grep -Fq 'Session terminated' "${LOG_DIR}/serial.log"
'''
            )
            proc = subprocess.run(
                ["bash", "-c", script],
                env=environment,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                (log_dir / "serial.log").read_bytes(), b"SERIAL_PTY_OK\r\n"
            )
            self.assertTrue((log_dir / "serial-console-wrapper.log").is_file())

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

    def test_uncommitted_accepted_run_is_rolled_back_but_committed_run_is_kept(
        self,
    ) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        rollback_start = source.index("\nrollback_promoted_baseline()\n") + 1
        rollback_end = source.index("\non_exit()\n", rollback_start)
        rollback_function = source[rollback_start:rollback_end]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log_dir = root / "logs"
            log_dir.mkdir()
            attestation = root / "runner-attestation.json"
            attestation.write_text("accepted\n", encoding="utf-8")
            target = root / "accepted-run"
            target.mkdir()
            (target / "runner-attestation.json").write_bytes(attestation.read_bytes())
            script = (
                "set -euo pipefail\n"
                + rollback_function
                + f"\nLOG_DIR={str(log_dir)!r}\n"
                + f"RUNNER_ATTESTATION_JSON={str(attestation)!r}\n"
                + "formal_acceptance_committed=0\n"
                + "baseline_promote_target=''\n"
                + "baseline_promoted_by_run=0\n"
                + "baseline_promotion_attempted=0\n"
                + "baseline_stage_host=''\n"
                + f"accepted_run_promote_target={str(target)!r}\n"
                + "accepted_run_promoted_by_run=1\n"
                + "accepted_run_promotion_attempted=1\n"
                + "accepted_run_stage_host=''\n"
                + "rollback_promoted_baseline\n"
                + f"test ! -e {str(target)!r}\n"
                + f"mkdir {str(target)!r}\n"
                + f"cp {str(attestation)!r} {str(target / 'runner-attestation.json')!r}\n"
                + "formal_acceptance_committed=1\n"
                + "accepted_run_promoted_by_run=1\n"
                + "rollback_promoted_baseline\n"
                + f"test -d {str(target)!r}\n"
            )
            proc = subprocess.run(
                ["bash", "-c", script],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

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

    def test_sysdig_smoke_subset_validation_is_fail_closed(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        start = source.index("\nvalidate_sysdig_smoke_selection()\n") + 1
        end = source.index('\ncase "${ACTION}" in', start)
        function = source[start:end]
        script = function + r'''
set -euo pipefail
check_selection()
{
    local action="$1"
    local modes="$2"
    local workloads="$3"
    local expected="$4"
    local actual=0
    set +e
    validate_sysdig_smoke_selection "${action}" "${modes}" "${workloads}" \
        >/dev/null 2>&1
    actual=$?
    set -e
    [[ "${actual}" -eq "${expected}" ]]
}
check_selection sysdig-bench-smoke '' '' 0
check_selection sysdig-bench-smoke sysdig-kmod io_pwrite_6s 0
check_selection sysdig-bench-smoke \
    sysdig-kmod,sysdig-modern-bpf \
    io_pwrite_6s,common_event_oracle 0
check_selection sysdig-bench-formal sysdig-kmod io_pwrite_6s 2
check_selection sysdig-bench-provision sysdig-kmod '' 2
check_selection sysdig-bench-smoke unknown io_pwrite_6s 2
check_selection sysdig-bench-smoke sysdig-kmod, io_pwrite_6s 2
check_selection sysdig-bench-smoke sysdig-kmod,sysdig-kmod io_pwrite_6s 2
check_selection sysdig-bench-smoke 'sysdig-kmod, baseline' io_pwrite_6s 2
check_selection sysdig-bench-smoke "sysdig-kmod'bad" io_pwrite_6s 2
'''
        proc = subprocess.run(
            ["bash", "-c", script],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_sysdig_smoke_subset_is_wired_only_to_smoke(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        self.assertIn("SYSDIG_BENCH_SMOKE_MODES ?=", makefile)
        self.assertIn("SYSDIG_BENCH_SMOKE_WORKLOADS ?=", makefile)
        export_line = next(
            line for line in makefile.splitlines() if line.startswith("export TITLE ")
        )
        self.assertIn("SYSDIG_BENCH_SMOKE_MODES", export_line)
        self.assertIn("SYSDIG_BENCH_SMOKE_WORKLOADS", export_line)

        smoke_start = makefile.index("guest-sysdig-bench-smoke:")
        formal_start = makefile.index("guest-sysdig-bench-formal:", smoke_start)
        formal_end = makefile.index("guest-bench-smoke:", formal_start)
        smoke_recipe = makefile[smoke_start:formal_start]
        formal_recipe = makefile[formal_start:formal_end]
        self.assertIn('--modes "$(SYSDIG_BENCH_SMOKE_MODES)"', smoke_recipe)
        self.assertIn(
            '--workloads "$(SYSDIG_BENCH_SMOKE_WORKLOADS)"', smoke_recipe
        )
        self.assertNotIn("SYSDIG_BENCH_SMOKE_MODES", formal_recipe)
        self.assertNotIn("SYSDIG_BENCH_SMOKE_WORKLOADS", formal_recipe)

        self.assertIn(
            'SYSDIG_BENCH_SMOKE_MODES="${SYSDIG_BENCH_SMOKE_MODES:-}"',
            source,
        )
        self.assertIn(
            'SYSDIG_BENCH_SMOKE_WORKLOADS="${SYSDIG_BENCH_SMOKE_WORKLOADS:-}"',
            source,
        )
        self.assertEqual(
            source.count(
                "SYSDIG_BENCH_SMOKE_MODES='${SYSDIG_BENCH_SMOKE_MODES}'"
            ),
            2,
        )
        self.assertEqual(
            source.count(
                "SYSDIG_BENCH_SMOKE_WORKLOADS='${SYSDIG_BENCH_SMOKE_WORKLOADS}'"
            ),
            2,
        )
        validation_at = source.index(
            'validate_sysdig_smoke_selection "${ACTION}"'
        )
        self.assertLess(validation_at, source.index('mkdir -p "${LOCK_DIR}"'))

    def test_controlled_targeted_selection_validation_is_fail_closed(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        start = source.index("\nvalidate_controlled_targeted_selection()\n") + 1
        end = source.index('\ncase "${ACTION}" in', start)
        function = source[start:end]
        script = function + r'''
set -euo pipefail
SYSDIG_BENCH_SMOKE_MODES=
SYSDIG_BENCH_SMOKE_WORKLOADS=
fixed_modes=baseline,nodrop-targeted,sysdig-kmod-filtered,sysdig-modern-bpf-filtered
check_selection()
{
    local action="$1" enabled="$2" smoke="$3" modes="$4"
    local workloads="$5" repeats="$6" seed="$7" expected="$8"
    local actual=0
    set +e
    validate_controlled_targeted_selection \
        "${action}" "${enabled}" "${smoke}" "${modes}" \
        "${workloads}" "${repeats}" "${seed}" >/dev/null 2>&1
    actual=$?
    set -e
    [[ "${actual}" -eq "${expected}" ]]
}
check_selection sysdig-bench-smoke 1 1 "${fixed_modes}" common_event_oracle 1 20260713 0
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 10 42 0
CONTROLLED_TARGETED_PROFILE=normal-1k
check_selection sysdig-bench-smoke 1 1 "${fixed_modes}" common_event_oracle 1 42 0
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 10 42 0
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 11 42 2
CONTROLLED_TARGETED_PROFILE=normal-5k
check_selection sysdig-bench-smoke 1 1 "${fixed_modes}" common_event_oracle 1 42 0
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 10 42 0
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 11 42 2
CONTROLLED_TARGETED_PROFILE=invalid
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 10 42 2
CONTROLLED_TARGETED_PROFILE=burst
check_selection sysdig-bench-formal 1 0 "${fixed_modes}" common_event_oracle 10 42 2
check_selection sysdig-bench-smoke 2 0 "${fixed_modes}" common_event_oracle 10 42 2
check_selection sysdig-bench-smoke 1 2 "${fixed_modes}" common_event_oracle 10 42 2
check_selection sysdig-bench-smoke 1 0 baseline common_event_oracle 10 42 2
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" io_pwrite_6s 10 42 2
check_selection sysdig-bench-smoke 1 1 "${fixed_modes}" common_event_oracle 2 42 2
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 9 42 2
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle ten 42 2
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 10 bad 2
CONTROLLED_TARGETED_SMOKE=1
check_selection sysdig-bench-smoke 0 1 "${fixed_modes}" common_event_oracle 1 42 2
CONTROLLED_TARGETED_SMOKE=0
SYSDIG_BENCH_SMOKE_MODES=nodrop-global
check_selection sysdig-bench-smoke 1 0 "${fixed_modes}" common_event_oracle 10 42 2
'''
        proc = subprocess.run(
            ["bash", "-c", script],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_controlled_targeted_entrypoints_reuse_sysdig_smoke_lifecycle(self) -> None:
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        fixed_modes = (
            "baseline,nodrop-targeted,sysdig-kmod-filtered,"
            "sysdig-modern-bpf-filtered"
        )
        for required in (
            "sysdig-targeted-bench-smoke:",
            "sysdig-targeted-bench:",
            "sysdig-targeted-normal-bench-smoke:",
            "sysdig-targeted-normal-bench:",
            "sysdig-targeted-normal-5k-bench-smoke:",
            "sysdig-targeted-normal-5k-bench:",
            "override CONTROLLED_TARGETED := 1",
            "override CONTROLLED_TARGETED_SMOKE := 1",
            "override CONTROLLED_TARGETED_SMOKE := 0",
            "$(call run_vm,sysdig-bench-smoke)",
            "--suite controlled-targeted",
            '--oracle-profile "$(CONTROLLED_TARGETED_PROFILE)"',
            f'--modes "$(CONTROLLED_TARGETED_MODES)"',
            '--workloads "$(CONTROLLED_TARGETED_WORKLOADS)"',
        ):
            with self.subTest(required=required):
                self.assertIn(required, makefile)
        self.assertIn(f"CONTROLLED_TARGETED_MODES ?= {fixed_modes}", makefile)
        self.assertIn(
            "CONTROLLED_TARGETED_WORKLOADS ?= common_event_oracle", makefile
        )
        self.assertIn("CONTROLLED_TARGETED_PROFILE ?= burst", makefile)
        self.assertIn(
            "override CONTROLLED_TARGETED_PROFILE := normal-1k", makefile
        )
        self.assertIn(
            "override CONTROLLED_TARGETED_PROFILE := normal-5k", makefile
        )
        self.assertIn(
            "--oracle-events-per-thread 60000 --oracle-interval-us 1000",
            makefile,
        )
        self.assertIn(
            "--oracle-events-per-thread 300 --oracle-interval-us 200",
            makefile,
        )
        self.assertIn(
            "--oracle-events-per-thread 300000 --oracle-interval-us 200",
            makefile,
        )
        self.assertEqual(
            source.count("CONTROLLED_TARGETED='${CONTROLLED_TARGETED}'"), 2
        )
        self.assertEqual(
            source.count("CONTROLLED_TARGETED_SMOKE='${CONTROLLED_TARGETED_SMOKE}'"),
            2,
        )
        self.assertEqual(
            source.count("CONTROLLED_TARGETED_PROFILE='${CONTROLLED_TARGETED_PROFILE}'"),
            2,
        )
        self.assertIn('benchmark_suite="controlled-targeted"', source)
        self.assertIn("controlled_targeted_measurement=1", source)
        self.assertIn("performance_control=1", source)
        self.assertIn("controlled-targeted-result-validation.log", source)
        self.assertIn('"${controlled_targeted_measurement}" == "1"', source)
        timeout_guard = source.index('if [[ ( "${ACTION}" == "lua-bench"')
        timeout_guard_end = source.index("\nfi", timeout_guard)
        self.assertIn(
            '"${controlled_targeted_measurement}" == "1"',
            source[timeout_guard:timeout_guard_end],
        )
        validation_at = source.index(
            'validate_controlled_targeted_selection "${ACTION}"'
        )
        self.assertLess(validation_at, source.index('mkdir -p "${LOCK_DIR}"'))

    def test_controlled_targeted_make_dry_run_is_fixed_and_vm_backed(self) -> None:
        cases = (
            ("sysdig-targeted-bench-smoke", "1", "1", "900", "burst"),
            ("sysdig-targeted-bench", "10", "0", "14400", "burst"),
            ("sysdig-targeted-normal-bench-smoke", "1", "1", "900", "normal-1k"),
            ("sysdig-targeted-normal-bench", "10", "0", "14400", "normal-1k"),
            ("sysdig-targeted-normal-5k-bench-smoke", "1", "1", "900", "normal-5k"),
            ("sysdig-targeted-normal-5k-bench", "10", "0", "14400", "normal-5k"),
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn(
            "suite_args+=(--oracle-threads 1 --oracle-events-per-thread 100 --oracle-interval-us 1000)",
            makefile,
        )
        self.assertIn(
            "suite_args+=(--oracle-threads 1 --oracle-events-per-thread 60000 --oracle-interval-us 1000)",
            makefile,
        )
        self.assertIn(
            "suite_args+=(--oracle-threads 1 --oracle-events-per-thread 300 --oracle-interval-us 200)",
            makefile,
        )
        self.assertIn(
            "suite_args+=(--oracle-threads 1 --oracle-events-per-thread 300000 --oracle-interval-us 200)",
            makefile,
        )
        for target, repeats, smoke, timeout, profile in cases:
            with self.subTest(target=target):
                proc = subprocess.run(
                    ["make", "-n", target],
                    cwd=ROOT,
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn('VM="nodrop-compare-68"', proc.stdout)
                self.assertIn('VM_SNAPSHOT="clean"', proc.stdout)
                self.assertIn(f'VM_TIMEOUT="{timeout}"', proc.stdout)
                self.assertIn('CONTROLLED_TARGETED="1"', proc.stdout)
                self.assertIn(f'CONTROLLED_TARGETED_SMOKE="{smoke}"', proc.stdout)
                self.assertIn(f'CONTROLLED_TARGETED_PROFILE="{profile}"', proc.stdout)
                self.assertIn(f'BENCH_REPEATS="{repeats}"', proc.stdout)
                self.assertIn(
                    "./scripts/lab/run-vm.sh sysdig-bench-smoke", proc.stdout
                )

    def test_runner_static_ordering_contract(self) -> None:
        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        self.assertIn('formal lua benchmark requires VM=nodrop-perf-68', source)
        self.assertIn('formal lua benchmark requires VM_SNAPSHOT=clean', source)
        self.assertIn('formal lua benchmark requires BENCH_GOVERNOR=performance', source)
        self.assertIn(
            'formal lua benchmark requires a clean source worktree', source
        )
        self.assertIn(
            'formal Lua benchmark source became dirty before snapshot creation', source
        )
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
        self.assertEqual(
            source.count('rm -rf -- "${accepted_run_promote_target}"'), 1
        )
        self.assertIn('/accepted-runs"', source)
        self.assertIn(
            'accepted_run_promote_target="${lua_accepted_run_catalog_host}/${SOURCE_COMMIT}/${RUN_ID}"',
            source,
        )
        self.assertIn("--accepted-run-promote", source)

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
        source_install_at = source.index(
            "run_bounded_ssh source-snapshot-install", vm_start_at
        )
        bundle_verify_at = source.index(
            "run_bounded_ssh sysdig-artifact-verify", source_install_at
        )
        egress_install_at = source.index(
            "run_bounded_ssh formal-egress-install", bundle_verify_at
        )
        dependency_install_at = source.index(
            "run_bounded_ssh build-dependency-install", egress_install_at
        )
        after_workload_gate_at = source.index(
            "require_no_other_active_vms after-workload", guest_action_at
        )
        self.assertLess(preflight_vm_gate_at, shield_apply_at)
        self.assertLess(shield_apply_at, vm_start_at)
        self.assertLess(vm_start_at, before_workload_gate_at)
        self.assertLess(source_install_at, bundle_verify_at)
        self.assertLess(bundle_verify_at, egress_install_at)
        self.assertLess(egress_install_at, dependency_install_at)
        self.assertLess(dependency_install_at, guest_action_at)
        self.assertLess(before_workload_gate_at, guest_action_at)
        self.assertLess(guest_action_at, after_workload_gate_at)
        self.assertNotIn("formal-dependency-preserve", source)
        self.assertNotIn("formal-dependency-restore", source)
        self.assertNotIn("guest_dependency_cache", source)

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
        sysdig_acceptance_at = source.index(
            '"${formal_benchmark_suite}" == "sysdig-comparison"',
            raw_cleanup_at,
        )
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
        self.assertNotIn("run_rc=", source[raw_cleanup_at:sysdig_acceptance_at])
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

    def test_sysdig_formal_attestation_cleanup_and_atomic_series(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, provision, evidence, manifest = write_sysdig_formal_fixture(root)
            fingerprint = manifest["environment_fingerprint"]
            self.assertEqual(
                validator.validate_sysdig_completed_result(
                    result,
                    expected_commit="f" * 40,
                    expected_dirty=False,
                )["environment_fingerprint"],
                fingerprint,
            )
            completed_cli = subprocess.run(
                [
                    sys.executable,
                    str(VALIDATOR_PATH),
                    "--sysdig-completed",
                    str(result),
                    "f" * 40,
                    "0",
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(completed_cli.returncode, 0, completed_cli.stderr)
            self.assertEqual(completed_cli.stdout.strip(), fingerprint)
            attestation = evidence / "runner-attestation.json"
            run_id = "20260715T000000Z-f0ff224"
            fixture_provision = (
                validator.validate_sysdig_provision_manifest_contract(
                    json.loads(provision.read_text(encoding="utf-8")),
                    expected_kernel="6.8.0-124-generic",
                )
            )
            with mock.patch.object(
                validator,
                "validate_sysdig_provision_bundle",
                return_value=fixture_provision,
            ):
                self.assertEqual(
                    validator.write_sysdig_runner_attestation(
                        attestation,
                        result,
                        provision,
                        evidence,
                        run_id,
                    ),
                    fingerprint,
                )
            artifact = json.loads(
                (result / "artifact_manifest.json").read_text(encoding="utf-8")
            )
            raw_entries = [
                item
                for item in artifact["files"]
                if item["role"] in ("nodrop-raw", "sysdig-scap")
            ]
            self.assertTrue(raw_entries)
            self.assertTrue(
                all(
                    item["retained"] == "removed-after-case-verification"
                    for item in raw_entries
                )
            )
            self.assertTrue(
                all(not (result / item["path"]).exists() for item in raw_entries)
            )
            accepted = json.loads(attestation.read_text(encoding="utf-8"))
            self.assertEqual(accepted["status"], "accepted")
            self.assertEqual(accepted["environment_fingerprint"], fingerprint)
            self.assertEqual(
                accepted["artifact_manifest_sha256"],
                file_sha256(result / "artifact_manifest.json"),
            )
            self.assertEqual(
                accepted["sysdig_provision"]["source_dependencies"],
                validator.SYSDIG_SOURCE_DEPENDENCIES,
            )
            self.assertEqual(
                accepted["sysdig_provision"]["kmod_version"],
                validator.SYSDIG_DRIVER_VERSION,
            )
            self.assertEqual(
                accepted["sysdig_provision"]["kmod_api_version"],
                validator.SYSDIG_DRIVER_API_VERSION,
            )
            self.assertEqual(
                accepted["sysdig_provision"]["kmod_schema_version"],
                validator.SYSDIG_DRIVER_SCHEMA_VERSION,
            )
            tampered = json.loads(json.dumps(accepted))
            tampered["sysdig_provision"]["source_dependencies"]["driver"][
                "archive_sha256"
            ] = "0" * 64
            write_json(attestation, tampered)
            with self.assertRaisesRegex(
                validator.ValidationError, "provision attestation is stale"
            ):
                validator.validate_sysdig_runner_attestation(
                    attestation, result, provision
                )
            write_json(attestation, accepted)
            attestation_cli = subprocess.run(
                [
                    sys.executable,
                    str(VALIDATOR_PATH),
                    "--sysdig-runner-attestation",
                    str(attestation),
                    str(result),
                    str(provision),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(attestation_cli.returncode, 0, attestation_cli.stderr)
            self.assertEqual(attestation_cli.stdout.strip(), fingerprint)

            target = root / "catalog" / "series" / str(fingerprint)
            stage = target.parent / f".{fingerprint}.pending-fixture"
            self.assertEqual(
                validator.stage_sysdig_series(result, target, evidence, stage), stage
            )
            self.assertEqual(
                validator.promote_staged_sysdig_series(stage, target, attestation),
                fingerprint,
            )
            self.assertEqual(
                validator.accepted_sysdig_series_fingerprint(target), fingerprint
            )
            accepted_stop = next(
                (target / "cases").glob("*-nodrop-global/nodrop.stop-liveness.json")
            )
            stop_bytes = accepted_stop.read_bytes()
            artifact_path = target / "artifact_manifest.json"
            artifact_bytes = artifact_path.read_bytes()
            stop_value = json.loads(stop_bytes)
            stop_value["armed_wait_lines"] = int(stop_value["armed_wait_lines"]) + 1
            write_json(accepted_stop, stop_value)
            with self.assertRaises(validator.ValidationError):
                validator.accepted_sysdig_series_fingerprint(target)
            accepted_stop.write_bytes(stop_bytes)
            stop_value = json.loads(stop_bytes)
            stop_value["armed_wait_lines"] = int(stop_value["armed_wait_lines"]) + 1
            write_json(accepted_stop, stop_value)
            refresh_sysdig_fixture_artifact(target, accepted_stop)
            with self.assertRaises(validator.ValidationError):
                validator.accepted_sysdig_series_fingerprint(target)
            accepted_stop.write_bytes(stop_bytes)
            artifact_path.write_bytes(artifact_bytes)
            self.assertEqual(
                validator.accepted_sysdig_series_fingerprint(target), fingerprint
            )
            with self.assertRaisesRegex(validator.ValidationError, "already exists"):
                validator.stage_sysdig_series(result, target, evidence)

    def test_sysdig_formal_validator_rejects_scope_drop_oracle_and_case_tamper(self) -> None:
        mutations = (
            "uid",
            "drop",
            "oracle",
            "case-log",
            "timesyncd-before",
            "fingerprint",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
                if mutation == "uid":
                    command = next(
                        path
                        for path in (result / "cases").glob(
                            "*-nodrop-global/collector.command.txt"
                        )
                    )
                    command.write_text(
                        command.read_text(encoding="utf-8").replace(
                            "--uid all", "--uid 1000"
                        ),
                        encoding="utf-8",
                    )
                elif mutation == "drop":
                    path = result / "raw_runs.tsv"
                    with path.open("r", encoding="utf-8", newline="") as stream:
                        reader = csv.DictReader(stream, delimiter="\t")
                        rows = list(reader)
                        fields = list(reader.fieldnames or ())
                    row = next(item for item in rows if item["mode"] == "nodrop-global")
                    row["capture_drops"] = "1"
                    with path.open("w", encoding="utf-8", newline="") as stream:
                        writer = csv.DictWriter(
                            stream, fieldnames=fields, delimiter="\t", lineterminator="\n"
                        )
                        writer.writeheader()
                        writer.writerows(rows)
                elif mutation == "oracle":
                    path = result / "common_event_oracle.tsv"
                    with path.open("r", encoding="utf-8", newline="") as stream:
                        reader = csv.DictReader(stream, delimiter="\t")
                        rows = list(reader)
                        fields = list(reader.fieldnames or ())
                    row = next(item for item in rows if item["mode"] == "nodrop-global")
                    row["missing"] = "1"
                    with path.open("w", encoding="utf-8", newline="") as stream:
                        writer = csv.DictWriter(
                            stream, fieldnames=fields, delimiter="\t", lineterminator="\n"
                        )
                        writer.writeheader()
                        writer.writerows(rows)
                elif mutation == "case-log":
                    next(
                        (result / "cases").glob("*-sysdig-modern-bpf/collector.stderr.log")
                    ).unlink()
                elif mutation == "timesyncd-before":
                    path = result / "guest-noise-control.json"
                    value = json.loads(path.read_text(encoding="utf-8"))
                    value["before"]["quiesce_service_units"][0][
                        "active_state"
                    ] = "inactive"
                    write_json(path, value)
                else:
                    value = json.loads((result / "manifest.json").read_text(encoding="utf-8"))
                    value["environment_fingerprint_payload"]["sysdig_provision"][
                        "modern_bpf_enabled"
                    ] = False
                    write_json(result / "manifest.json", value)
                with self.assertRaises(validator.ValidationError):
                    validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_binds_nodrop_stop_and_raw_conservation_evidence(
        self,
    ) -> None:
        mutations = (
            "missing-stop-liveness",
            "stop-liveness-role",
            "collector-log-role",
            "stop-stderr-role",
            "state-role",
            "state-run-id",
            "hidden-internal-retry",
            "missing-stop-pending-field",
            "stop-pending-count",
            "stop-pending-type",
            "hidden-stop-pending",
            "receipt-threadlet",
            "receipt-role",
            "verification-lines",
            "verification-role",
            "stop-attempt-without-drain",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
                case = next((result / "cases").glob("*-nodrop-global"))
                artifact_path = result / "artifact_manifest.json"
                if mutation == "missing-stop-liveness":
                    (case / "nodrop.stop-liveness.json").unlink()
                elif mutation == "stop-liveness-role":
                    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                    relative = (case / "nodrop.stop-liveness.json").relative_to(
                        result
                    ).as_posix()
                    entry = next(
                        item for item in artifact["files"] if item["path"] == relative
                    )
                    entry["role"] = "generic-json"
                    write_json(artifact_path, artifact)
                elif mutation in {
                    "collector-log-role",
                    "stop-stderr-role",
                    "state-role",
                    "receipt-role",
                }:
                    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                    basename = {
                        "collector-log-role": "collector.log",
                        "stop-stderr-role": "collector.stop.01.stderr.log",
                        "state-role": "state.before-stop.env",
                        "receipt-role": "collector.completion.env",
                    }[mutation]
                    relative = (case / basename).relative_to(result).as_posix()
                    entry = next(
                        item for item in artifact["files"] if item["path"] == relative
                    )
                    entry["role"] = "generic-log"
                    write_json(artifact_path, artifact)
                elif mutation == "state-run-id":
                    state = case / "state.before-stop.env"
                    state.write_text(
                        state.read_text(encoding="utf-8").replace(
                            "run_id=", "run_id=0", 1
                        ),
                        encoding="utf-8",
                    )
                    refresh_sysdig_fixture_artifact(result, state)
                elif mutation == "hidden-internal-retry":
                    collector = case / "collector.log"
                    with collector.open("a", encoding="utf-8") as stream:
                        stream.write(
                            "nodrop-bpf-teardown phase=stop-recording retry error=-110\n"
                        )
                    refresh_sysdig_fixture_artifact(result, collector)
                    stop_path = case / "nodrop.stop-liveness.json"
                    stop = json.loads(stop_path.read_text(encoding="utf-8"))
                    stop["collector_log_lines"] += 1
                    write_json(stop_path, stop)
                    refresh_sysdig_fixture_artifact(result, stop_path)
                elif mutation in {
                    "missing-stop-pending-field",
                    "stop-pending-count",
                    "stop-pending-type",
                }:
                    stop_path = case / "nodrop.stop-liveness.json"
                    stop = json.loads(stop_path.read_text(encoding="utf-8"))
                    if mutation == "missing-stop-pending-field":
                        stop.pop("stop_pending_lines")
                    else:
                        stop["stop_pending_lines"] = (
                            1 if mutation == "stop-pending-count" else True
                        )
                    write_json(stop_path, stop)
                    refresh_sysdig_fixture_artifact(result, stop_path)
                elif mutation == "hidden-stop-pending":
                    collector = case / "collector.log"
                    with collector.open("a", encoding="utf-8") as stream:
                        stream.write("nodrop-bpf-drain=stop-pending\n")
                    refresh_sysdig_fixture_artifact(result, collector)
                    stop_path = case / "nodrop.stop-liveness.json"
                    stop = json.loads(stop_path.read_text(encoding="utf-8"))
                    stop["collector_log_lines"] += 1
                    write_json(stop_path, stop)
                    refresh_sysdig_fixture_artifact(result, stop_path)
                elif mutation == "receipt-threadlet":
                    receipt = case / "collector.completion.env"
                    receipt.write_text(
                        receipt.read_text(encoding="utf-8").replace(
                            "threadlet_emitted=3\n", "threadlet_emitted=2\n"
                        ),
                        encoding="utf-8",
                    )
                    refresh_sysdig_fixture_artifact(result, receipt)
                elif mutation == "verification-lines":
                    verification = case / "capture.verification.json"
                    value = json.loads(verification.read_text(encoding="utf-8"))
                    value["line_counts"] = [2]
                    write_json(verification, value)
                    refresh_sysdig_fixture_artifact(result, verification)
                elif mutation == "verification-role":
                    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                    relative = (case / "capture.verification.json").relative_to(
                        result
                    ).as_posix()
                    entry = next(
                        item for item in artifact["files"] if item["path"] == relative
                    )
                    entry["role"] = "generic-json"
                    write_json(artifact_path, artifact)
                else:
                    drain = install_sysdig_passive_drain_fixture(result, case)
                    drain.unlink()
                    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                    relative = drain.relative_to(result).as_posix()
                    artifact["files"] = [
                        item for item in artifact["files"] if item["path"] != relative
                    ]
                    write_json(artifact_path, artifact)
                with self.assertRaises(validator.ValidationError):
                    validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_accepts_bound_passive_drain_and_rejects_tamper(
        self,
    ) -> None:
        mutations = (
            "none",
            "policy",
            "growth",
            "broad-wake",
            "pending-reason",
            "pending-reason-early-return",
            "artifact-role",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_passive_drain_fixture(result, case)
                if mutation == "policy":
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    drain["passive_policy"]["timeout_sec"] = 4.0
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation == "growth":
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    row = drain["passive_poll"][1]
                    row.update(
                        {
                            "armed_count": 2,
                            "armed_tids": [1, 365],
                            "armed_tids_sha256": hashlib.sha256(b"1,365").hexdigest(),
                            "task_candidates": [{"tid": 1}, {"tid": 365}],
                        }
                    )
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation == "broad-wake":
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    drain["wake_sequence"] = [{"phase": "broad", "send_rc": 0}]
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation in {
                    "pending-reason",
                    "pending-reason-early-return",
                }:
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    if mutation == "pending-reason-early-return":
                        for field in (
                            "passive",
                            "passive_task_candidates",
                            "passive_policy",
                            "passive_poll",
                            "passive_final",
                        ):
                            drain.pop(field)
                        drain["collector_exited"] = True
                    drain["pending_reason"] = (
                        "armed-map has 2 unresolved tasks; continuing authenticated "
                        "natural drain without broad wake"
                    )
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation == "artifact-role":
                    artifact_path = result / "artifact_manifest.json"
                    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                    relative = drain_path.relative_to(result).as_posix()
                    entry = next(
                        item for item in artifact["files"] if item["path"] == relative
                    )
                    entry["role"] = "generic-json"
                    write_json(artifact_path, artifact)
                if mutation == "none":
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_authenticates_phase2_stop_queue_proof(self) -> None:
        mutations = (
            "none",
            "missing-queue-proof",
            "baseline-hash",
            "prefix-line",
            "marker-order",
            "stable-drift",
            "changed-fields",
            "missing-recheck",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_phase2_drain_fixture(result, case)
                drain = json.loads(drain_path.read_text(encoding="utf-8"))
                if mutation == "missing-queue-proof":
                    drain.pop("post_stop_queue_proof")
                elif mutation == "baseline-hash":
                    drain["post_stop_queue_proof"]["baseline_sha256"] = "0" * 64
                elif mutation == "prefix-line":
                    drain["post_stop_queue_proof"]["prefix_lines"] += 1
                elif mutation == "marker-order":
                    collector = case / "collector.log"
                    collector.write_text(
                        "nodrop-bpf-drain=admission-closed\n"
                        "nodrop-bpf-drain=sys-enter-detached\n"
                        "nodrop-bpf-drain=sys-exit-detached\n"
                        "nodrop-bpf-drain=kernel-stop-complete\n"
                        "nodrop-bpf-drain=stop-pending\n"
                        "nodrop-bpf-drain=runtime-disabled\n",
                        encoding="utf-8",
                    )
                    refresh_sysdig_fixture_artifact(result, collector)
                    queue = drain["post_stop_queue_proof"]
                    drain["post_stop_queue_proof"] = (
                        sysdig_fixture_stop_queue_proof(
                            collector.read_bytes(),
                            collector_pid=queue["collector_pid"],
                            collector_start_ticks=queue[
                                "collector_start_ticks"
                            ],
                            stop_attempt=1,
                            baseline_lines=3,
                            sys_exit_detached_line=3,
                            stop_pending_line=5,
                        )
                    )
                elif mutation == "stable-drift":
                    drain["post_stop_wait_recheck"]["control_fd"] += 1
                    drain["post_stop_wait_changed_fields"] = [
                        "control_fd",
                        "wchan",
                    ]
                elif mutation == "changed-fields":
                    drain["post_stop_wait_changed_fields"] = []
                elif mutation == "missing-recheck":
                    drain.pop("post_stop_wait_recheck")
                write_json(drain_path, drain)
                refresh_sysdig_fixture_artifact(result, drain_path)
                if mutation == "none":
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_binds_multi_to_single_wake_identity(self) -> None:
        mutations = (
            "none",
            "initial",
            "passive",
            "poll",
            "final",
            "terminal",
            "proof",
            "candidate-executable",
            "pre-authentication-error",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(
                    root
                )
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_phase2_drain_fixture(
                    result, case, multi_to_single=True
                )
                drain = json.loads(drain_path.read_text(encoding="utf-8"))
                if mutation == "initial":
                    drain["initial_task_candidates"][1]["start_ticks"] += 1
                elif mutation == "passive":
                    drain["passive_task_candidates"][1]["comm"] = (
                        "systemd-udevd"
                    )
                elif mutation == "poll":
                    drain["passive_poll"][0]["task_candidates"][0][
                        "exe_dev"
                    ] += 1
                elif mutation == "final":
                    drain["passive_final"]["task_candidates"][0][
                        "exe_ino"
                    ] += 1
                elif mutation == "terminal":
                    drain["task_candidate"]["start_ticks"] += 1
                elif mutation == "proof":
                    drain["task"]["start_ticks"] += 1
                elif mutation == "candidate-executable":
                    for candidate in (
                        drain["initial_task_candidates"][1],
                        drain["passive_task_candidates"][1],
                        drain["passive_poll"][0]["task_candidates"][0],
                        drain["passive_final"]["task_candidates"][0],
                        drain["task_candidate"],
                    ):
                        candidate["exe"] = "/usr/bin/udevadm"
                elif mutation == "pre-authentication-error":
                    drain["task_pre_authentication_error"] = (
                        "initial journald authentication failed"
                    )
                write_json(drain_path, drain)
                refresh_sysdig_fixture_artifact(result, drain_path)
                if mutation == "none":
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_requires_woken_collector_exit_proof(self) -> None:
        for collector_exited in (True, False, None):
            with self.subTest(collector_exited=collector_exited), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(
                    root
                )
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_phase2_drain_fixture(result, case)
                drain = json.loads(drain_path.read_text(encoding="utf-8"))
                drain["status"] = "woken-collector-exited"
                drain["wake_sequence"] = [
                    {"phase": "armed-marker", "send_rc": 0}
                ]
                for field in (
                    "post_stop_wait",
                    "post_stop_wait_recheck",
                    "post_stop_wait_changed_fields",
                    "post_stop_queue_proof",
                    "task_revalidated",
                    "pre_second_nudge_armed",
                    "task_fresh_pre_send",
                    "second_wake_send_rc",
                    "post_stop_target_identity_unchanged",
                ):
                    drain.pop(field)
                if collector_exited is None:
                    drain.pop("collector_exited", None)
                else:
                    drain["collector_exited"] = collector_exited
                write_json(drain_path, drain)
                refresh_sysdig_fixture_artifact(result, drain_path)
                if collector_exited is True:
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_requires_authenticated_passive_pending_settle(
        self,
    ) -> None:
        mutations = (
            "none",
            "wake",
            "growth",
            "missing-pending-reason",
            "pending-reason-count",
            "missing-settle",
            "settle-role",
            "settle-pid",
            "settle-run-id",
            "settle-drain-path",
            "settle-status-timeout",
            "settle-timeout-phase",
            "settle-armed-timeout",
            "settle-stop-timeout",
            "settle-marker-line",
            "settle-marker-prefix",
            "settle-phase-order",
            "settle-marker-transition",
            "settle-phase-origin",
            "settle-derived-elapsed",
            "settle-pre-marker-exit",
            "settle-live",
            "settle-receipt",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_passive_drain_fixture(
                    result, case, passive_pending=True
                )
                settle_path = case / "collector.drain-settle.json"
                if mutation == "wake":
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    drain["wake_sequence"] = [
                        {"phase": "armed-marker", "send_rc": 0}
                    ]
                    drain["wake_send_rc"] = 0
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation == "growth":
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    row = drain["passive_poll"][0]
                    row.update(
                        {
                            "armed_count": 3,
                            "armed_tids": [1, 365, 999],
                            "armed_tids_sha256": hashlib.sha256(
                                b"1,365,999"
                            ).hexdigest(),
                        }
                    )
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation in {
                    "missing-pending-reason",
                    "pending-reason-count",
                }:
                    drain = json.loads(drain_path.read_text(encoding="utf-8"))
                    if mutation == "missing-pending-reason":
                        drain.pop("pending_reason")
                    else:
                        drain["pending_reason"] = (
                            "armed-map has 3 unresolved tasks; continuing "
                            "authenticated natural drain without broad wake"
                        )
                    write_json(drain_path, drain)
                    refresh_sysdig_fixture_artifact(result, drain_path)
                elif mutation == "missing-settle":
                    settle_path.unlink()
                elif mutation == "settle-role":
                    artifact_path = result / "artifact_manifest.json"
                    artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
                    relative = settle_path.relative_to(result).as_posix()
                    entry = next(
                        item for item in artifact["files"] if item["path"] == relative
                    )
                    entry["role"] = "generic-json"
                    write_json(artifact_path, artifact)
                elif mutation.startswith("settle-"):
                    settle = json.loads(settle_path.read_text(encoding="utf-8"))
                    if mutation == "settle-pid":
                        settle["collector_pid"] += 1
                    elif mutation == "settle-run-id":
                        settle["run_id"] = "0" * 32
                    elif mutation == "settle-drain-path":
                        settle["drain_evidence"] = (
                            case / "nodrop-drain-02.json"
                        ).relative_to(result).as_posix()
                    elif mutation == "settle-status-timeout":
                        settle["status"] = "timeout"
                        settle["timeout_phase"] = "stop_and_receipt"
                    elif mutation == "settle-timeout-phase":
                        settle["timeout_phase"] = "armed_pairing"
                    elif mutation == "settle-armed-timeout":
                        settle["phase_elapsed_ms"]["armed_pairing"] = 180_000
                        settle["samples"][1]["elapsed_ms"] = 180_000
                        settle["samples"][1]["phase_elapsed_ms"] = 180_000
                        settle["samples"][2]["elapsed_ms"] = 180_000
                        settle["samples"][3]["elapsed_ms"] = 180_800
                        settle["elapsed_ms"] = 180_800
                    elif mutation == "settle-stop-timeout":
                        settle["phase_elapsed_ms"]["stop_and_receipt"] = 180_000
                        settle["samples"][3]["elapsed_ms"] = 180_400
                        settle["samples"][3]["phase_elapsed_ms"] = 180_000
                        settle["elapsed_ms"] = 180_400
                    elif mutation == "settle-marker-line":
                        settle["sys_exit_detached_line"] += 1
                    elif mutation == "settle-marker-prefix":
                        settle["sys_exit_detached_prefix_sha256"] = "0" * 64
                    elif mutation == "settle-phase-order":
                        settle["samples"][1], settle["samples"][2] = (
                            settle["samples"][2],
                            settle["samples"][1],
                        )
                    elif mutation == "settle-marker-transition":
                        settle["samples"][1]["sys_exit_detached"] = False
                    elif mutation == "settle-phase-origin":
                        settle["samples"][2]["elapsed_ms"] = 410
                    elif mutation == "settle-derived-elapsed":
                        settle["phase_elapsed_ms"]["armed_pairing"] += 1
                    elif mutation == "settle-pre-marker-exit":
                        for sample in settle["samples"]:
                            sample["collector_state"] = "gone"
                    elif mutation == "settle-live":
                        settle["samples"][-1]["collector_state"] = "D"
                    else:
                        settle["samples"][-1]["receipt_ready"] = False
                    write_json(settle_path, settle)
                    refresh_sysdig_fixture_artifact(result, settle_path)
                if mutation == "none":
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_authenticates_singleton_passive_pending(
        self,
    ) -> None:
        mutations = (
            "none",
            "missing-policy",
            "missing-authentication-error",
            "missing-pre-authentication-error",
            "empty-authentication-error",
            "non-string-authentication-error",
            "mismatched-authentication-error",
            "missing-task-candidate",
            "task-candidate-tid",
            "missing-stable-field",
            "initial-selected-identity-drift",
            "initial-snapshot-identity-drift",
            "passive-snapshot-identity-drift",
            "passive-final-identity-drift",
            "terminal-identity-drift",
            "missing-poll-candidate",
            "poll-identity-drift",
            "empty-poll",
            "growth",
            "identity-drift",
            "pending-reason",
            "wake-phase",
            "wake-field",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(
                    root
                )
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_passive_drain_fixture(
                    result,
                    case,
                    passive_pending=True,
                    singleton_pending=True,
                )
                drain = json.loads(drain_path.read_text(encoding="utf-8"))
                if mutation == "missing-policy":
                    drain.pop("passive_policy")
                elif mutation == "missing-authentication-error":
                    drain.pop("task_authentication_error")
                elif mutation == "missing-pre-authentication-error":
                    drain.pop("task_pre_authentication_error")
                elif mutation == "empty-authentication-error":
                    drain["task_authentication_error"] = "   "
                elif mutation == "non-string-authentication-error":
                    drain["task_authentication_error"] = 1
                elif mutation == "mismatched-authentication-error":
                    drain["task_pre_authentication_error"] = (
                        "armed task executable changed before passive settle"
                    )
                elif mutation == "missing-task-candidate":
                    drain.pop("task_candidate")
                elif mutation == "task-candidate-tid":
                    drain["task_candidate"]["tid"] = 999
                elif mutation == "missing-stable-field":
                    drain["task_candidate"].pop("start_ticks")
                elif mutation == "initial-selected-identity-drift":
                    drain["initial_task_candidate"]["start_ticks"] += 1
                elif mutation == "initial-snapshot-identity-drift":
                    drain["initial_task_candidates"][0]["comm"] = (
                        "systemd-journal"
                    )
                elif mutation == "passive-snapshot-identity-drift":
                    drain["passive_task_candidates"][0]["exe"] = (
                        "/usr/lib/systemd/systemd-journald"
                    )
                elif mutation == "passive-final-identity-drift":
                    drain["passive_final"]["task_candidates"][0][
                        "exe_ino"
                    ] += 1
                elif mutation == "terminal-identity-drift":
                    drain["task_candidate"]["exe_dev"] += 1
                elif mutation == "missing-poll-candidate":
                    drain["passive_poll"][0].pop("task_candidates")
                elif mutation == "poll-identity-drift":
                    drain["passive_poll"][0]["task_candidates"][0][
                        "start_ticks"
                    ] += 1
                elif mutation == "empty-poll":
                    drain["passive_poll"] = []
                elif mutation == "growth":
                    row = drain["passive_poll"][0]
                    row.update(
                        {
                            "armed_count": 2,
                            "armed_tids": [426, 999],
                            "armed_tids_sha256": hashlib.sha256(
                                b"426,999"
                            ).hexdigest(),
                            "task_candidates": [
                                {"tid": 426},
                                {"tid": 999},
                            ],
                        }
                    )
                elif mutation == "identity-drift":
                    drain["passive_final"]["map_id"] += 1
                elif mutation == "pending-reason":
                    drain["pending_reason"] = (
                        "armed-map has 2 unresolved tasks; continuing "
                        "authenticated natural drain without broad wake"
                    )
                elif mutation == "wake-phase":
                    drain["wake_sequence"] = [
                        {"phase": "armed-marker", "send_rc": 0}
                    ]
                    drain["wake_send_rc"] = 0
                elif mutation == "wake-field":
                    drain["pre_send"] = copy.deepcopy(drain["passive"])
                write_json(drain_path, drain)
                refresh_sysdig_fixture_artifact(result, drain_path)
                if mutation == "none":
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(
                root
            )
            case = next((result / "cases").glob("*-nodrop-global"))
            drain_path = install_sysdig_passive_drain_fixture(
                result, case, passive_pending=True
            )
            drain = json.loads(drain_path.read_text(encoding="utf-8"))
            drain["task_authentication_error"] = (
                "unexpected singleton authentication evidence"
            )
            write_json(drain_path, drain)
            refresh_sysdig_fixture_artifact(result, drain_path)
            with self.assertRaises(validator.ValidationError):
                validator.validate_sysdig_completed_result(result)

    def test_sysdig_validator_distinguishes_multi_to_single_auth_failure(
        self,
    ) -> None:
        for mutation in (
            "none",
            "unexpected-pre-authentication-error",
            "missing-change-candidates",
        ):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(
                    root
                )
                case = next((result / "cases").glob("*-nodrop-global"))
                drain_path = install_sysdig_passive_drain_fixture(
                    result,
                    case,
                    passive_pending=True,
                    singleton_pending=True,
                )
                drain = json.loads(drain_path.read_text(encoding="utf-8"))
                survivor = copy.deepcopy(drain["task_candidate"])
                for field in ("initial", "passive"):
                    drain[field].update(
                        {
                            "armed_count": 2,
                            "armed_tids": [1, 426],
                            "armed_tids_sha256": hashlib.sha256(
                                b"1,426"
                            ).hexdigest(),
                        }
                    )
                drain["initial_task_candidates"] = [
                    {"tid": 1},
                    copy.deepcopy(survivor),
                ]
                drain["passive_task_candidates"] = [
                    {"tid": 1},
                    copy.deepcopy(survivor),
                ]
                drain["natural_tids"] = [1]
                drain.pop("initial_task_candidate")
                drain.pop("task_pre_authentication_error")
                if mutation == "unexpected-pre-authentication-error":
                    drain["task_pre_authentication_error"] = (
                        "unexpected initial authentication attempt"
                    )
                elif mutation == "missing-change-candidates":
                    drain["passive_poll"][0].pop("task_candidates")
                write_json(drain_path, drain)
                refresh_sysdig_fixture_artifact(result, drain_path)
                if mutation == "none":
                    validator.validate_sysdig_completed_result(result)
                else:
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_completed_result(result)

    def test_sysdig_drain_settle_rejects_boolean_integer_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            result = Path(directory)
            case_relative = Path("cases/fixture-nodrop-global")
            case = result / case_relative
            case.mkdir(parents=True)
            collector_log = b"nodrop-bpf-drain=sys-exit-detached\n"
            marker_digest = hashlib.sha256(collector_log).hexdigest()
            state: dict[str, int | str] = {
                "collector_pid": 1,
                "collector_start_ticks": 1,
                "run_id": "a" * 32,
            }
            settle = {
                "schema": validator.SYSDIG_NODROP_DRAIN_SETTLE_SCHEMA,
                "status": "settled",
                **state,
                "stop_attempt": 1,
                "drain_evidence": (
                    case_relative / "nodrop-drain-01.json"
                ).as_posix(),
                "collector_log": "collector.log",
                "phase_timeouts_sec": {
                    "armed_pairing": 180.0,
                    "stop_and_receipt": 180.0,
                },
                "phase_elapsed_ms": {
                    "armed_pairing": 1,
                    "stop_and_receipt": 1,
                },
                "sys_exit_detached_line": 1,
                "sys_exit_detached_prefix_bytes": len(collector_log),
                "sys_exit_detached_prefix_sha256": marker_digest,
                "timeout_phase": "",
                "elapsed_ms": 2,
                "samples": [
                    {
                        "phase": "armed_pairing",
                        "elapsed_ms": 1,
                        "phase_elapsed_ms": 1,
                        "collector_state": "D",
                        "receipt_ready": False,
                        "sys_exit_detached": True,
                    },
                    {
                        "phase": "stop_and_receipt",
                        "elapsed_ms": 2,
                        "phase_elapsed_ms": 1,
                        "collector_state": "gone",
                        "receipt_ready": True,
                        "sys_exit_detached": True,
                    },
                ],
            }
            settle_path = case / "collector.drain-settle.json"
            artifact_by_path = {
                (case_relative / "collector.drain-settle.json").as_posix(): {
                    "role": "nodrop-drain-settle",
                    "retained": "yes",
                }
            }
            write_json(settle_path, settle)
            validator.validate_sysdig_nodrop_drain_settle(
                result,
                case_relative,
                artifact_by_path,
                state,
                stop_attempt=1,
                collector_log=collector_log,
            )
            for field in (
                "collector_pid",
                "collector_start_ticks",
                "stop_attempt",
                "sys_exit_detached_line",
                "sys_exit_detached_prefix_bytes",
            ):
                with self.subTest(field=field):
                    changed = copy.deepcopy(settle)
                    changed[field] = True
                    write_json(settle_path, changed)
                    with self.assertRaises(validator.ValidationError):
                        validator.validate_sysdig_nodrop_drain_settle(
                            result,
                            case_relative,
                            artifact_by_path,
                            state,
                            stop_attempt=1,
                            collector_log=collector_log,
                        )

    def test_sysdig_formal_validator_rejects_nginx_evidence_tamper(self) -> None:
        mutations = (
            "missing-proof",
            "artifact-role",
            "shared-config-root",
            "document-mode",
            "ownership",
            "document-hash",
            "http-status",
            "wrk-non-success",
            "wrk-socket-error",
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
                case = next(
                    (result / "cases").glob(
                        "*-nginx_wrk_6s-baseline"
                    )
                )
                proof_path = case / "nginx.document-root.json"
                document_path = case / "nginx-prefix/html/test.html"
                config_path = case / "nginx.conf"
                stdout_path = case / "workload.stdout.log"
                if mutation == "missing-proof":
                    proof_path.unlink()
                elif mutation == "artifact-role":
                    manifest_path = result / "artifact_manifest.json"
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    relative = proof_path.relative_to(result).as_posix()
                    entry = next(
                        item for item in manifest["files"] if item["path"] == relative
                    )
                    entry["role"] = "generic-json"
                    write_json(manifest_path, manifest)
                elif mutation == "shared-config-root":
                    config_path.write_text(
                        re.sub(
                            r"(?m)^\s*root\s+[^;]+;\s*$",
                            "      root /guest/run/sysdig-artifacts/"
                            "workloads/nginx-html;",
                            config_path.read_text(encoding="utf-8"),
                            count=1,
                        ),
                        encoding="utf-8",
                    )
                    refresh_sysdig_fixture_artifact(result, config_path)
                elif mutation == "document-mode":
                    document_path.chmod(0o600)
                elif mutation == "ownership":
                    proof = json.loads(proof_path.read_text(encoding="utf-8"))
                    proof["worker"]["uid"] = 1001
                    write_json(proof_path, proof)
                    refresh_sysdig_fixture_artifact(result, proof_path)
                elif mutation == "document-hash":
                    document_path.write_bytes(b"tampered document\n")
                    refresh_sysdig_fixture_artifact(result, document_path)
                elif mutation == "http-status":
                    proof = json.loads(proof_path.read_text(encoding="utf-8"))
                    proof["http_probe"]["status_code"] = 403
                    write_json(proof_path, proof)
                    refresh_sysdig_fixture_artifact(result, proof_path)
                elif mutation == "wrk-non-success":
                    with stdout_path.open("a", encoding="utf-8") as stream:
                        stream.write("Non-2xx or 3xx responses: 1\n")
                    refresh_sysdig_fixture_artifact(result, stdout_path)
                else:
                    with stdout_path.open("a", encoding="utf-8") as stream:
                        stream.write(
                            "Socket errors: connect 0, read 1, write 0, timeout 0\n"
                        )
                    refresh_sysdig_fixture_artifact(result, stdout_path)
                with self.assertRaises(validator.ValidationError):
                    validator.validate_sysdig_completed_result(result)

    def test_sysdig_failed_case_preserves_capture_and_runner_uses_separate_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result, _provision, _evidence, _manifest = write_sysdig_formal_fixture(root)
            raw_path = result / "raw_runs.tsv"
            with raw_path.open("r", encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream, delimiter="\t")
                rows = list(reader)
                fields = list(reader.fieldnames or ())
            failed = next(item for item in rows if item["mode"] == "sysdig-kmod")
            failed["status"] = "failed"
            failed["conclusion"] = "failed"
            failed["error"] = "fixture startup failure"
            with raw_path.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(
                    stream, fieldnames=fields, delimiter="\t", lineterminator="\n"
                )
                writer.writeheader()
                writer.writerows(rows)
            capture = result / failed["case_dir"] / "capture.scap"
            capture.write_bytes(b"failed-capture\n")
            self.assertTrue(capture.is_file())
            with self.assertRaises(validator.ValidationError):
                validator.validate_sysdig_completed_result(result)
            self.assertTrue(capture.is_file())

        source = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")
        self.assertIn(
            "baselines/nodrop_bpf/${VM}/sysdig-comparison", source
        )
        self.assertIn("--write-sysdig-attestation", source)
        self.assertNotIn("--sysdig-raw-finalize", source)
        self.assertIn("--sysdig-series-stage", source)
        self.assertIn("--sysdig-series-publish", source)
        sysdig_block = source[source.index("sysdig_runner_attestation=accepted") :]
        self.assertNotIn("--housekeep-raw", sysdig_block)
        cleanup_start = source.index("\ncleanup()\n")
        cleanup_end = source.index("\ndiscard_pending_baseline()\n", cleanup_start)
        self.assertIn('${benchmark_action:-0}', source[cleanup_start:cleanup_end])

    def test_collector_command_argv_grammar_is_exact_and_fail_closed(self) -> None:
        case = Path("/guest/results/cases/measured-01-01-io_pwrite_6s-sysdig-kmod")
        nodrop_case = Path(
            "/guest/results/cases/measured-01-01-io_pwrite_6s-nodrop-global"
        )
        nodrop = [
            "/guest/source/build-vm/nodrop_bpf_ctl",
            "start",
            "--mode",
            "global",
            "--uid",
            "all",
            "--data-snaplen",
            "80",
            "--ring-size-mb",
            "8",
            "--state-file",
            str(nodrop_case / "nodrop_bpf.state"),
            "--stats-file",
            str(nodrop_case / "nodrop_bpf.stats.env"),
            "--log-file",
            str(nodrop_case / "collector.log"),
            "--output-dir",
            "/tmp/nodrop",
            "--nodrop-bin",
            "/guest/source/build-vm/nodrop",
        ]
        validator.validate_nodrop_global_collector_command(nodrop, nodrop_case)
        missing_ring = nodrop[:8] + nodrop[10:]
        missing_output = nodrop[:16] + nodrop[18:]
        missing_nodrop_bin = nodrop[:18]
        reordered = [*nodrop]
        reordered[2:6] = nodrop[4:6] + nodrop[2:4]
        nodrop_mutations = (
            nodrop + ["--uid", "all"],
            nodrop + ["--pid", "123"],
            [value if value != "global" else "targeted" for value in nodrop],
            nodrop + ["evt.type=open"],
            [*nodrop[:1], "start", "start", *nodrop[2:]],
            missing_ring,
            missing_output,
            missing_nodrop_bin,
            reordered,
            ["/guest/bin/nodrop_bpf_ctl", *nodrop[1:]],
            [*nodrop[:11], "/guest/results/cases/other/nodrop_bpf.state", *nodrop[12:]],
        )
        for command in nodrop_mutations:
            with self.subTest(command=command), self.assertRaises(
                validator.ValidationError
            ):
                validator.validate_nodrop_global_collector_command(
                    command, nodrop_case
                )

        kmod = [
            "/guest/run/sysdig-artifacts/sysdig",
            "-v",
            "-s",
            "80",
            "-w",
            str(case / "capture.scap"),
        ]
        modern_case = Path(
            "/guest/results/cases/measured-01-02-io_pwrite_6s-sysdig-modern-bpf"
        )
        modern = [
            "/guest/run/sysdig-artifacts/sysdig",
            "--modern-bpf",
            "-v",
            "-s",
            "80",
            "-w",
            str(modern_case / "capture.scap"),
        ]
        validator.validate_sysdig_collector_command(kmod, "sysdig-kmod", case)
        validator.validate_sysdig_collector_command(
            modern, "sysdig-modern-bpf", modern_case
        )
        sysdig_mutations = (
            (kmod + ["evt.type=open"], "sysdig-kmod", case),
            (kmod[:2] + ["-z"] + kmod[2:], "sysdig-kmod", case),
            (kmod[:2] + ["--bpf"] + kmod[2:], "sysdig-kmod", case),
            (kmod[:3] + ["80", "-s", "80"] + kmod[4:], "sysdig-kmod", case),
            (
                [*kmod[:-1], "/guest/results/cases/other/capture.scap"],
                "sysdig-kmod",
                case,
            ),
            (
                modern[:2] + ["--modern-bpf"] + modern[2:],
                "sysdig-modern-bpf",
                modern_case,
            ),
            (["/usr/bin/sysdig", *kmod[1:]], "sysdig-kmod", case),
        )
        for command, mode, command_case in sysdig_mutations:
            with self.subTest(command=command), self.assertRaises(
                validator.ValidationError
            ):
                validator.validate_sysdig_collector_command(
                    command, mode, command_case
                )

    def test_sysdig_egress_evidence_and_handoff_are_hash_bound(self) -> None:
        evidence = sysdig_egress_isolation_evidence()
        identity = sysdig_suite.guest_egress_fingerprint_identity(evidence)
        self.assertTrue(identity["required"])
        self.assertEqual(identity["table"]["policy"], "drop")
        self.assertEqual(
            identity["contract"]["established_scope"], "exact-ssh-peer-only"
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence_path = root / "guest-egress-isolation.json"
            write_json(evidence_path, evidence)
            verification = {
                "schema": sysdig_suite.EGRESS_ISOLATION_VERIFICATION_SCHEMA,
                "status": "active",
                "verified_at": "2026-07-15T00:59:59+00:00",
                "owner_run_id": "20260715T000000Z-f0ff224",
                "vm": "nodrop-compare-68",
                "snapshot": "clean",
                "evidence_sha256": file_sha256(evidence_path),
                "ruleset_stateless_sha256": evidence["ruleset"][
                    "stateless_sha256"
                ],
                "ssh_management": {
                    key: evidence["ssh"][key]
                    for key in (
                        "peer_address",
                        "peer_family",
                        "local_address",
                        "server_port",
                    )
                },
                "blocked_counter_packets": {"ipv4": 1, "ipv6": 1},
            }
            verification_path = root / "guest-egress-isolation.pre-handoff.json"
            write_json(verification_path, verification)
            validator.validate_sysdig_egress_pre_handoff(
                verification_path,
                evidence_path,
                expected_run_id="20260715T000000Z-f0ff224",
            )
            mutations = (
                ("owner", lambda value: value.__setitem__("owner_run_id", "20260715T000000Z-aaaaaaa")),
                ("probe", lambda value: value["blocked_probes"]["ipv4"].__setitem__("delta_packets", 0)),
                ("ssh", lambda value: value["ssh"].__setitem__("peer_address", "192.0.2.9")),
                ("rule", lambda value: value["ruleset"]["stateless"]["nftables"].append({"rule": {"comment": "hidden-allow"}})),
            )
            for label, mutate in mutations:
                with self.subTest(label=label):
                    changed = copy.deepcopy(evidence)
                    mutate(changed)
                    changed["ruleset"]["stateless_sha256"] = validator.canonical_sha256(
                        changed["ruleset"]["stateless"]
                    )
                    with self.assertRaises(RuntimeError):
                        sysdig_suite.validate_guest_egress_isolation_evidence(
                            changed
                        )


if __name__ == "__main__":
    unittest.main()
