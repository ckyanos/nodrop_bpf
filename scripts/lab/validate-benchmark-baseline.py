#!/usr/bin/env python3
"""Validate formal benchmark evidence and atomically promote baselines."""

from __future__ import annotations

import csv
import ctypes
import errno
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import shlex
import stat
import statistics
import sys
import tempfile
from typing import Any


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
SHA256_RE = re.compile(r"[0-9a-f]{64}")
GIT_COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}")
FORMAL_VM = "nodrop-perf-68"
SYSDIG_FORMAL_VM = "nodrop-compare-68"
FORMAL_SNAPSHOT = "clean"
FORMAL_GUEST_MARKER = "/run/nodrop-bpf-lab-guest"
FORMAL_GOVERNOR = "performance"
FORMAL_VCPUS = 4
FORMAL_MEMORY_KIB = 8 * 1024 * 1024
MIN_GUEST_MEMORY_KIB = int(7.5 * 1024 * 1024)
HOST_CPU_SHIELD_TARGETS = ("init.scope", "system.slice", "user.slice")
HOST_CPU_SHIELD_PROTECTED = "machine.slice"
HOST_CPU_SHIELD_PLAN_SCHEMA = "nodrop.benchmark.host-cpu-shield-plan/v2"
HOST_CPU_SHIELD_STATE_SCHEMA = "nodrop.benchmark.host-cpu-shield-state/v2"
GUEST_NOISE_CONTROL_V1_SCHEMA = "nodrop.benchmark.guest-noise-control/v1"
GUEST_NOISE_CONTROL_V2_SCHEMA = "nodrop.benchmark.guest-noise-control/v2"
GUEST_RESTORATION_SCHEMA = "nodrop.benchmark.guest-restoration/v1"
RUNNER_ATTESTATION_SCHEMA = "nodrop.benchmark.runner-attestation/v2"
SYSDIG_RUNNER_ATTESTATION_SCHEMA = (
    "nodrop.benchmark.sysdig-runner-attestation/v1"
)
SYSDIG_MANIFEST_SCHEMA = "nodrop.benchmark.sysdig-comparison/v1"
SYSDIG_PROVISION_SCHEMA = "nodrop.benchmark.sysdig-provision/v2"
NODROP_BUILD_INPUTS_SCHEMA = "nodrop.benchmark.nodrop-build-inputs/v1"
NODROP_BUILD_INPUTS_ARCHITECTURE = "x86_64"
NODROP_BUILD_DEPENDENCY_MATERIALIZATION_SCHEMA = (
    "nodrop.benchmark.nodrop-build-dependency-materialization/v1"
)
SYSDIG_ARTIFACT_MANIFEST_SCHEMA = (
    "nodrop.benchmark.sysdig-artifact-manifest/v1"
)
SYSDIG_EGRESS_ISOLATION_SCHEMA = (
    "nodrop.benchmark.guest-egress-isolation/v1"
)
SYSDIG_EGRESS_VERIFICATION_SCHEMA = (
    "nodrop.benchmark.guest-egress-isolation-verification/v1"
)
SYSDIG_VERSION = "0.41.4"
SYSDIG_COMMIT = "7f09646f010f257f3854bc7a6cfbf432c85897d3"
SYSDIG_QUIESCE_SERVICE_UNITS = (
    "rsyslog.service",
    "systemd-timesyncd.service",
)
SYSDIG_DRIVER_VERSION = "8.1.0+driver"
SYSDIG_DRIVER_API_VERSION = "8.0.3"
SYSDIG_DRIVER_SCHEMA_VERSION = "3.6.1"
SYSDIG_SOURCE_DEPENDENCIES = {
    "falcosecurity-libs": {
        "repository": "https://github.com/falcosecurity/libs",
        "version": "0.21.0",
        "archive_url": "https://github.com/falcosecurity/libs/archive/0.21.0.tar.gz",
        "archive_sha256": (
            "9e977001dd42586df42a5dc7e7a948c297124865a233402e44bdec68839d322a"
        ),
    },
    "driver": {
        "repository": "https://github.com/falcosecurity/libs",
        "version": SYSDIG_DRIVER_VERSION,
        "archive_url": (
            "https://github.com/falcosecurity/libs/archive/8.1.0+driver.tar.gz"
        ),
        "archive_sha256": (
            "182e6787bf86249a846a3baeb4dcd31578b76d4a13efa16ce3f44d66b18a77a6"
        ),
        "compatibility_patch_path": (
            "scripts/lab/patches/sysdig-driver-8.1.0-flexible-array.patch"
        ),
        "compatibility_patch_sha256": (
            "7587b84ad4785cc30bc11ec8540707c4eb29aae48fddcdbf9a13f4c476426b48"
        ),
        "compatibility_patch_upstream_commit": (
            "eb2c1a3146edd68cac9df7939196594b6c4abb5e"
        ),
        "compatibility_patch_target": "driver/ppm_events_public.h",
        "compatibility_patch_preimage_sha256": (
            "9a01a449ef5b4f606093fd46ce4ac1ebc9ce8c787c97da2a90fe56639a9fadb1"
        ),
        "compatibility_patch_result_sha256": (
            "c8ea4f395af2fd43e993c4c50ccb0f5da289e8d68f7d8e2b1addc6f8bf4c60fe"
        ),
    },
}
SYSDIG_MODES = ("baseline", "nodrop-global", "sysdig-kmod", "sysdig-modern-bpf")
SYSDIG_WORKLOADS = (
    "io_pwrite_6s",
    "nginx_wrk_6s",
    "redis_get_300k",
    "redis_set_300k",
    "common_event_oracle",
)
SYSDIG_REPEATS = 10
SYSDIG_SEED = 20260713
SYSDIG_SNAPLEN = 80
SYSDIG_ORACLE_EVENTS = 4 * 10_000
SYSDIG_COMPARABILITY = "system-global"
SYSDIG_NGINX_DOCUMENT_PROOF_SCHEMA = (
    "nodrop.benchmark.nginx-document-root/v1"
)
SYSDIG_NGINX_RUNTIME_DIRECTORIES = (
    "nginx-prefix",
    "nginx-prefix/html",
    "nginx-prefix/logs",
    "nginx-prefix/client_body_temp",
    "nginx-prefix/proxy_temp",
    "nginx-prefix/fastcgi_temp",
    "nginx-prefix/uwsgi_temp",
    "nginx-prefix/scgi_temp",
)
SYSDIG_CGROUP_METRICS = tuple(
    f"{role}_{metric}"
    for role in ("workload", "collector")
    for metric in (
        "cpu_usec",
        "user_usec",
        "system_usec",
        "memory_peak_bytes",
        "io_rbytes",
        "io_wbytes",
        "io_rios",
        "io_wios",
    )
)
SYSDIG_RAW_COLUMNS = (
    "run_ts",
    "phase",
    "suite",
    "workload",
    "mode",
    "run_idx",
    "attempt",
    "order_position",
    "status",
    "conclusion",
    "error",
    "comparability",
    "throughput_metric",
    "throughput_value",
    "latency_method",
    "latency_p50_us",
    "latency_p95_us",
    "latency_p99_us",
    "capture_seen",
    "capture_success",
    "capture_drops",
    "capture_success_ratio",
    "ebpf_seen",
    "ebpf_emitted",
    "ebpf_dropped",
    "threadlet_seen",
    "threadlet_emitted",
    "threadlet_dropped",
    "dropped_ring_full",
    "dropped_not_ready",
    "drop_build_fail",
    "drop_submit_enospc",
    "drop_submit_not_ready",
    "drop_output_full",
    "skipped",
    "skip_tail_call_miss",
    "skip_filler_internal",
    "filtered",
    "attach_fail",
    "invariant_violation",
    "capture_bytes",
    "capture_events",
    "oracle_expected",
    "oracle_observed",
    "oracle_matched",
    "oracle_duplicates",
    "oracle_missing",
    "oracle_unexpected",
    "oracle_success_ratio",
    *SYSDIG_CGROUP_METRICS,
    "cgroup_status",
    "dmesg_bad_count",
    "cleanup_status",
    "module_loaded_after",
    "case_dir",
)
SYSDIG_SUMMARY_METRICS = (
    "throughput_value",
    "latency_p50_us",
    "latency_p95_us",
    "latency_p99_us",
    "capture_bytes",
    "capture_success_ratio",
    "capture_drops",
    "oracle_success_ratio",
    "workload_cpu_usec",
    "workload_memory_peak_bytes",
    "workload_io_rbytes",
    "workload_io_wbytes",
    "collector_cpu_usec",
    "collector_memory_peak_bytes",
    "collector_io_rbytes",
    "collector_io_wbytes",
)
SYSDIG_SUMMARY_COLUMNS = (
    "suite",
    "workload",
    "mode",
    "comparability",
    "throughput_metric",
    "runs_requested",
    "attempts",
    "runs_ok",
    "runs_failed",
    "conclusion",
    *(
        field
        for metric in SYSDIG_SUMMARY_METRICS
        for field in (
            f"{metric}_p50",
            f"{metric}_p95",
            f"{metric}_p99",
            f"{metric}_cv",
        )
    ),
)
SYSDIG_COMPARISON_COLUMNS = (
    "comparison",
    "workload",
    "mode",
    "reference_mode",
    "metric",
    "reference_value",
    "current_value",
    "delta",
    "delta_ratio",
    "completeness_value",
    "self_reported_drops",
    "conclusion",
    "notes",
)
SYSDIG_VIOLATION_COLUMNS = (
    "rule",
    "phase",
    "workload",
    "mode",
    "run_idx",
    "attempt",
    "evidence",
    "case_dir",
)
SYSDIG_ORACLE_COLUMNS = (
    "phase",
    "mode",
    "run_idx",
    "attempt",
    "status",
    "error",
    "expected",
    "observed",
    "matched",
    "duplicates",
    "missing",
    "unexpected",
    "success_ratio",
    "self_reported_drops",
    "capture_sha256",
    "canonical_sha256",
    "case_dir",
)
SYSDIG_PROVISION_INPUTS = {
    "nginx_archive": (
        "benchmark/nginx/nginx-1.21.1.tar.gz",
        "68ba0311342115163a0354cad34f90c05a7e8bf689dc498abf07899eda155560",
    ),
    "nginx_data_archive": (
        "benchmark/nginx/http-test-files-1.tar.xz",
        "9d6eace9544c59b910ea403a4693338efc12a6b0915fe227aed86c971b82d3dd",
    ),
    "wrk_archive": (
        "benchmark/nginx/wrk.zip",
        "3576b4b271dbacc0b2c08a15ec210d1f606f538062e2c00d40db2fb09272de5b",
    ),
    "redis_archive": (
        "benchmark/redis/redis-6.0.9.tar.gz",
        "dc2bdcf81c620e9f09cfd12e85d3bc631c897b2db7a55218fd8a65eaa37f86dd",
    ),
}
NODROP_BUILD_INPUT_ARCHIVES = {
    "musl": {
        "path": "inputs/musl-1.2.3.tar.gz",
        "version": "1.2.3",
        "url": "https://musl.libc.org/releases/musl-1.2.3.tar.gz",
        "sha256": (
            "7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4"
        ),
    },
    "lua": {
        "path": "inputs/lua-5.4.6.tar.gz",
        "version": "5.4.6",
        "url": "https://www.lua.org/ftp/lua-5.4.6.tar.gz",
        "sha256": (
            "7d5ea1b9cb6aa0b59ca3dde1c6adcb57ef83a1ba8e5432c0ecd06bf439b3ad88"
        ),
    },
}
NODROP_BUILD_INPUT_RECIPES = {
    "getmusl": "scripts/getmusl.sh",
    "getlua": "scripts/getlua.sh",
    "materializer": "scripts/lab/install-nodrop-build-deps.py",
}
SYSDIG_RESULT_FILES = frozenset(
    {
        "manifest.json",
        "raw_runs.tsv",
        "summary.tsv",
        "comparisons.tsv",
        "invariant_violations.tsv",
        "common_event_oracle.tsv",
        "artifact_manifest.json",
        "guest-noise-control.json",
        "suite-filesystem-settle.json",
        "guest-egress-isolation.json",
        "build-dependency-materialization.json",
    }
)
SYSDIG_NODROP_STOP_LIVENESS_SCHEMA = "nodrop.benchmark.stop-liveness/v1"
SYSDIG_NODROP_DRAIN_SCHEMA = "nodrop.collector.drain/v1"
SYSDIG_NODROP_STOP_QUEUE_PROOF_SCHEMA = (
    "nodrop.collector.stop-queue-proof/v1"
)
SYSDIG_NODROP_STOP_QUEUE_PROOF = "post-rearm-stop-pending/v1"
SYSDIG_NODROP_COMPLETION_SCHEMA = "nodrop.collector.completion/v1"
SYSDIG_NODROP_DRAIN_SETTLE_SCHEMA = "nodrop.collector.drain-settle/v2"
SYSDIG_JOURNALD_EXE = "/usr/lib/systemd/systemd-journald"
SYSDIG_NODROP_DRAIN_SETTLE_PHASES = (
    "armed_pairing",
    "stop_and_receipt",
)
SYSDIG_NODROP_STOP_MAX_ATTEMPTS = 3
SYSDIG_NODROP_STOP_PENDING_TEXT = "nodrop_bpf_ctl stop pending:"
SYSDIG_NODROP_STOP_RETRY_RE = re.compile(
    r"^nodrop-bpf-teardown phase=stop-recording retry error=(?P<error>-?[0-9]+)"
)
SYSDIG_NODROP_DRAIN_PHASES = (
    "nodrop-bpf-drain=admission-closed",
    "nodrop-bpf-drain=sys-enter-detached",
    "nodrop-bpf-drain=sys-exit-detached",
    "nodrop-bpf-drain=kernel-stop-complete",
    "nodrop-bpf-drain=runtime-disabled",
)
SYSDIG_NODROP_COMPLETION_NUMERIC_FIELDS = (
    "ebpf_seen",
    "ebpf_emitted",
    "ebpf_dropped",
    "ebpf_skipped",
    "ebpf_filtered",
    "ebpf_attach_fail",
    "threadlet_seen",
    "threadlet_emitted",
    "threadlet_dropped",
    "threadlet_skipped",
    "threadlet_filtered",
    "threadlet_flush_stop",
    "threadlet_active_threads",
    "threadlet_invariant_violation",
    "enabled",
    "runtime_state",
    "nodrop_bpf_gate",
    "active_threads",
)
SYSDIG_NODROP_DRAIN_ACCEPTED_WAKE_SEQUENCES = {
    "passive-pending": {()},
    "natural": {()},
    "natural-after-marker-empty": {(), ("armed-marker",)},
    "natural-after-stop-proof": {(), ("armed-marker",)},
    "woken-collector-exited": {("armed-marker",)},
    "natural-marker-phase2-woken": {("post-stop-task-work",)},
    "two-stage-woken": {("armed-marker", "post-stop-task-work")},
}
SYSDIG_NODROP_STOP_WAIT_STABLE_FIELDS = (
    "pid",
    "start_ticks",
    "exe_dev",
    "exe_ino",
    "syscall_nr",
    "control_fd",
    "request",
    "control_path",
    "proof",
)
GUEST_BASELINE_FILES = frozenset(
    {
        "manifest.json",
        "summary.tsv",
        "guest-noise-control.json",
        "suite-filesystem-settle.json",
    }
)
HOST_BASELINE_EVIDENCE_FILES = frozenset(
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
SYSDIG_HOST_EVIDENCE_FILES = HOST_BASELINE_EVIDENCE_FILES | {
    "guest-egress-isolation.pre-handoff.json"
}
PRE_ATTESTATION_FILES = GUEST_BASELINE_FILES | HOST_BASELINE_EVIDENCE_FILES
ACCEPTED_BASELINE_FILES = PRE_ATTESTATION_FILES | {"runner-attestation.json"}
SOURCE_PROVENANCE_SCHEMA = "nodrop.benchmark.source-provenance/v1"
SOURCE_SNAPSHOT_SCHEMA = "nodrop.benchmark.source-snapshot/v1"
HOST_DISK_SCHEMA = "nodrop.benchmark.host-disk-budget/v1"
HOST_DISK_PHASES = ("initial", "pre-rsync", "completion")
HOST_ARTIFACT_VALIDATION_SCHEMA = (
    "nodrop.benchmark.host-artifact-validation/v1"
)
HOST_RAW_CLEANUP_SCHEMA = "nodrop.benchmark.host-raw-capture-cleanup/v1"
ARTIFACT_INVENTORY_FIELDS = (
    "kind",
    "source",
    "bytes",
    "lines",
    "sha256",
    "retained",
    "relocation",
    "cleanup_error",
)
_HOST_CPU_SHIELD_MODULE: Any | None = None
_GUEST_NOISE_CONTROL_MODULE: Any | None = None
_SYSDIG_COMPARISON_MODULE: Any | None = None


class ValidationError(RuntimeError):
    """Formal benchmark evidence does not satisfy the acceptance contract."""


def guest_noise_control_module() -> Any:
    global _GUEST_NOISE_CONTROL_MODULE
    if _GUEST_NOISE_CONTROL_MODULE is not None:
        return _GUEST_NOISE_CONTROL_MODULE
    path = Path(__file__).with_name("guest-noise-control-smoke.py")
    spec = importlib.util.spec_from_file_location(
        "nodrop_guest_noise_control_contract", path
    )
    if spec is None or spec.loader is None:
        raise ValidationError(
            f"cannot load Guest noise-control contract validator: {path}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ValidationError(
            f"cannot initialize Guest noise-control contract validator: {exc}"
        ) from exc
    _GUEST_NOISE_CONTROL_MODULE = module
    return module


def sysdig_comparison_module() -> Any:
    global _SYSDIG_COMPARISON_MODULE
    if _SYSDIG_COMPARISON_MODULE is not None:
        return _SYSDIG_COMPARISON_MODULE
    path = Path(__file__).parent.parent / "tests" / "sysdig_comparison_suite.py"
    search_path = str(path.parent)
    spec = importlib.util.spec_from_file_location(
        "nodrop_sysdig_comparison_contract", path
    )
    if spec is None or spec.loader is None:
        raise ValidationError(
            f"cannot load Sysdig comparison contract validator: {path}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    inserted = search_path not in sys.path
    if inserted:
        sys.path.insert(0, search_path)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ValidationError(
            f"cannot initialize Sysdig comparison contract validator: {exc}"
        ) from exc
    finally:
        if inserted:
            sys.path.remove(search_path)
    _SYSDIG_COMPARISON_MODULE = module
    return module


def read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{label} is not a JSON object: {path}")
    return value


def require_regular_file(path: Path, label: str) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValidationError(f"cannot inspect {label} {path}: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise ValidationError(f"{label} must be a regular file: {path}")


def require_plain_directory(path: Path, label: str) -> None:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise ValidationError(f"cannot inspect {label} {path}: {exc}") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise ValidationError(f"{label} must be a real directory: {path}")


def validate_sysdig_provision_manifest_contract(
    value: dict[str, Any], *, expected_kernel: str | None = None
) -> dict[str, Any]:
    """Validate the portable identity contract of a Sysdig provision manifest."""
    required_fields = {
        "schema",
        "version",
        "source_repository",
        "source_commit",
        "modern_bpf_enabled",
        "kernel_release",
        "binary",
        "kmod",
        "inputs",
        "workloads",
        "dependencies",
        "source_dependencies",
        "nodrop_build_inputs",
    }
    if set(value) != required_fields:
        raise ValidationError("Sysdig provision manifest has an unexpected field set")
    if value.get("schema") != SYSDIG_PROVISION_SCHEMA:
        raise ValidationError("unexpected Sysdig provision manifest schema")
    if (
        value.get("version") != SYSDIG_VERSION
        or value.get("source_commit") != SYSDIG_COMMIT
        or value.get("source_repository")
        != "https://github.com/draios/sysdig.git"
        or value.get("modern_bpf_enabled") is not True
    ):
        raise ValidationError("Sysdig provision source identity is not pinned")
    kernel = value.get("kernel_release")
    if not isinstance(kernel, str) or not kernel:
        raise ValidationError("Sysdig provision kernel release is missing")
    if expected_kernel is not None and kernel != expected_kernel:
        raise ValidationError(
            f"Sysdig provision kernel is {kernel!r}, expected {expected_kernel!r}"
        )
    if value.get("source_dependencies") != SYSDIG_SOURCE_DEPENDENCIES:
        raise ValidationError(
            "Sysdig provision source dependency identity is not pinned"
        )
    nodrop_build_inputs = value.get("nodrop_build_inputs")
    if not isinstance(nodrop_build_inputs, dict) or set(nodrop_build_inputs) != {
        "schema",
        "architecture",
        "archives",
        "recipes",
    }:
        raise ValidationError("NoDrop offline build input contract is incomplete")
    if (
        nodrop_build_inputs.get("schema") != NODROP_BUILD_INPUTS_SCHEMA
        or nodrop_build_inputs.get("architecture")
        != NODROP_BUILD_INPUTS_ARCHITECTURE
    ):
        raise ValidationError("NoDrop offline build input identity is not pinned")
    build_archives = nodrop_build_inputs.get("archives")
    if not isinstance(build_archives, dict) or set(build_archives) != set(
        NODROP_BUILD_INPUT_ARCHIVES
    ):
        raise ValidationError("NoDrop offline build archive set is incomplete")
    for label, expected in NODROP_BUILD_INPUT_ARCHIVES.items():
        archive = build_archives.get(label)
        if (
            not isinstance(archive, dict)
            or set(archive) != {"path", "version", "url", "sha256", "bytes"}
            or any(archive.get(field) != expected[field] for field in expected)
            or isinstance(archive.get("bytes"), bool)
            or not isinstance(archive.get("bytes"), int)
            or archive["bytes"] <= 0
        ):
            raise ValidationError(
                f"NoDrop offline build archive identity is invalid: {label}"
            )
    build_recipes = nodrop_build_inputs.get("recipes")
    if not isinstance(build_recipes, dict) or set(build_recipes) != set(
        NODROP_BUILD_INPUT_RECIPES
    ):
        raise ValidationError("NoDrop offline build recipe set is incomplete")
    for label, expected_path in NODROP_BUILD_INPUT_RECIPES.items():
        recipe = build_recipes.get(label)
        if (
            not isinstance(recipe, dict)
            or set(recipe) != {"path", "sha256"}
            or recipe.get("path") != expected_path
        ):
            raise ValidationError(
                f"NoDrop offline build recipe identity is invalid: {label}"
            )
        require_sha256(
            recipe.get("sha256"), f"NoDrop offline build recipe {label} digest"
        )

    def validate_artifact_contract(
        artifact: object,
        section: str,
        expected_path: str,
        *,
        kmod_fields: bool = False,
    ) -> dict[str, Any]:
        if not isinstance(artifact, dict):
            raise ValidationError(f"Sysdig provision {section} is missing")
        expected = {"path", "sha256", "bytes"}
        if kmod_fields:
            expected.update(
                {"vermagic", "version", "api_version", "schema_version"}
            )
        if set(artifact) != expected or artifact.get("path") != expected_path:
            raise ValidationError(
                f"Sysdig provision {section} has an unexpected contract"
            )
        require_sha256(artifact.get("sha256"), f"Sysdig provision {section} digest")
        size = artifact.get("bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise ValidationError(f"Sysdig provision {section} size is invalid")
        return artifact

    validate_artifact_contract(value.get("binary"), "binary", "sysdig")
    kmod = validate_artifact_contract(
        value.get("kmod"),
        "kmod",
        "scap.ko",
        kmod_fields=True,
    )
    vermagic = kmod.get("vermagic")
    if not isinstance(vermagic, str) or not vermagic or vermagic.split()[0] != kernel:
        raise ValidationError("Sysdig provision module vermagic is malformed")
    expected_kmod_metadata = {
        "version": SYSDIG_DRIVER_VERSION,
        "api_version": SYSDIG_DRIVER_API_VERSION,
        "schema_version": SYSDIG_DRIVER_SCHEMA_VERSION,
    }
    if any(
        kmod.get(field) != expected
        for field, expected in expected_kmod_metadata.items()
    ):
        raise ValidationError("Sysdig provision module metadata is not pinned")
    inputs = value.get("inputs")
    if not isinstance(inputs, dict) or set(inputs) != set(SYSDIG_PROVISION_INPUTS):
        raise ValidationError("Sysdig provision workload input set is incomplete")
    for label, (expected_path, expected_sha) in SYSDIG_PROVISION_INPUTS.items():
        item = inputs.get(label)
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "sha256", "bytes"}
            or item.get("path") != expected_path
            or item.get("sha256") != expected_sha
            or isinstance(item.get("bytes"), bool)
            or not isinstance(item.get("bytes"), int)
            or item["bytes"] <= 0
        ):
            raise ValidationError(
                f"Sysdig provision workload input is invalid: {label}"
            )
    workloads = value.get("workloads")
    workload_contract = {
        "nginx": ("workloads/nginx", True),
        "nginx_html": ("workloads/nginx-html/test.html", False),
        "wrk": ("workloads/wrk", True),
        "redis_server": ("workloads/redis-server", True),
        "redis_benchmark": ("workloads/redis-benchmark", True),
    }
    if not isinstance(workloads, dict) or set(workloads) != set(workload_contract):
        raise ValidationError("Sysdig provision workload artifact set is incomplete")
    for label, (expected_path, _executable) in workload_contract.items():
        validate_artifact_contract(
            workloads.get(label),
            f"workloads.{label}",
            expected_path,
        )
    dependencies = value.get("dependencies")
    if (
        not isinstance(dependencies, dict)
        or set(dependencies) != {"cc", "clang", "cmake", "make", "libc"}
        or any(
            not isinstance(item, str) or not item
            for item in dependencies.values()
        )
    ):
        raise ValidationError("Sysdig provision dependency versions are incomplete")
    return value


def validate_sysdig_provision_bundle(
    manifest_path: Path,
    *,
    expected_kernel: str | None = None,
    require_current_recipes: bool = False,
) -> dict[str, Any]:
    """Validate the immutable Sysdig binary/module bundle used by comparisons."""
    require_regular_file(manifest_path, "Sysdig provision manifest")
    root = manifest_path.parent
    require_plain_directory(root, "Sysdig provision bundle")
    names = {
        str(child.relative_to(root))
        for child in root.rglob("*")
        if child.is_file() or child.is_symlink()
    }
    expected_names = {
        "manifest.json",
        "sysdig",
        "scap.ko",
        "workloads/nginx",
        "workloads/nginx-html/test.html",
        "workloads/wrk",
        "workloads/redis-server",
        "workloads/redis-benchmark",
        "inputs/musl-1.2.3.tar.gz",
        "inputs/lua-5.4.6.tar.gz",
    }
    if names != expected_names:
        raise ValidationError(
            "Sysdig provision bundle has an unexpected file set: "
            f"{sorted(names)}"
        )
    value = validate_sysdig_provision_manifest_contract(
        read_json(manifest_path, "Sysdig provision manifest"),
        expected_kernel=expected_kernel,
    )
    if require_current_recipes:
        recipes = value["nodrop_build_inputs"]["recipes"]
        for label, relative in NODROP_BUILD_INPUT_RECIPES.items():
            current = REPOSITORY_ROOT / relative
            require_regular_file(current, f"current NoDrop build recipe {label}")
            if recipes[label]["sha256"] != file_sha256(
                current, f"current NoDrop build recipe {label}"
            ):
                raise ValidationError(
                    f"Sysdig provision recipe does not match current source: {label}"
                )
    artifact_contract = {
        "binary": ("sysdig", True),
        "kmod": ("scap.ko", False),
        "workloads.nginx": ("workloads/nginx", True),
        "workloads.nginx_html": ("workloads/nginx-html/test.html", False),
        "workloads.wrk": ("workloads/wrk", True),
        "workloads.redis_server": ("workloads/redis-server", True),
        "workloads.redis_benchmark": ("workloads/redis-benchmark", True),
    }
    for section, (relative, executable) in artifact_contract.items():
        if section.startswith("workloads."):
            artifact = value["workloads"][section.split(".", 1)[1]]
        else:
            artifact = value[section]
        path = root / relative
        require_regular_file(path, f"Sysdig provision {section}")
        if path.is_symlink():
            raise ValidationError(f"Sysdig provision {section} cannot be a symlink")
        if executable and not os.access(path, os.X_OK):
            raise ValidationError(f"Sysdig provision {section} is not executable")
        if artifact["bytes"] != path.stat().st_size:
            raise ValidationError(f"Sysdig provision {section} size is stale")
        if artifact["sha256"] != file_sha256(path, f"Sysdig provision {section}"):
            raise ValidationError(f"Sysdig provision {section} digest is stale")
    for label, archive in value["nodrop_build_inputs"]["archives"].items():
        path = root / archive["path"]
        require_regular_file(path, f"NoDrop offline build archive {label}")
        if path.is_symlink():
            raise ValidationError(
                f"NoDrop offline build archive {label} cannot be a symlink"
            )
        if archive["bytes"] != path.stat().st_size:
            raise ValidationError(
                f"NoDrop offline build archive {label} size is stale"
            )
        if archive["sha256"] != file_sha256(
            path, f"NoDrop offline build archive {label}"
        ):
            raise ValidationError(
                f"NoDrop offline build archive {label} digest is stale"
            )
    return value


def sysdig_provision_fingerprint_identity(
    provision: dict[str, Any], manifest_sha256: str
) -> dict[str, Any]:
    """Return the exact provision identity bound into the Guest fingerprint."""
    require_sha256(manifest_sha256, "Sysdig provision manifest digest")
    return {
        "manifest_sha256": manifest_sha256,
        "schema": provision["schema"],
        "version": provision["version"],
        "source_commit": provision["source_commit"],
        "kernel_release": provision["kernel_release"],
        "modern_bpf_enabled": provision["modern_bpf_enabled"] is True,
        "binary_sha256": provision["binary"]["sha256"],
        "kmod_sha256": provision["kmod"]["sha256"],
        "kmod_version": provision["kmod"]["version"],
        "kmod_api_version": provision["kmod"]["api_version"],
        "kmod_schema_version": provision["kmod"]["schema_version"],
        "source_dependencies": {
            name: {
                field: value
                for field, value in sorted(dependency.items())
            }
            for name, dependency in sorted(provision["source_dependencies"].items())
        },
        "nodrop_build_inputs": {
            "schema": provision["nodrop_build_inputs"]["schema"],
            "architecture": provision["nodrop_build_inputs"]["architecture"],
            "archives": {
                name: {
                    field: value
                    for field, value in sorted(archive.items())
                }
                for name, archive in sorted(
                    provision["nodrop_build_inputs"]["archives"].items()
                )
            },
            "recipes": {
                name: {
                    field: value
                    for field, value in sorted(recipe.items())
                }
                for name, recipe in sorted(
                    provision["nodrop_build_inputs"]["recipes"].items()
                )
            },
        },
        "input_archive_sha256": {
            name: item["sha256"]
            for name, item in sorted(provision["inputs"].items())
        },
        "workload_sha256": {
            name: item["sha256"]
            for name, item in sorted(provision["workloads"].items())
        },
        "dependencies": {
            name: value
            for name, value in sorted(provision["dependencies"].items())
        },
    }


def sysdig_build_dependency_fingerprint_identity(
    evidence: dict[str, Any],
) -> dict[str, Any]:
    """Return stable materialized dependency identity for series matching."""
    expected_fields = {
        "schema",
        "status",
        "run_id",
        "evidence_class",
        "source_snapshot_sha256",
        "provision_manifest_sha256",
        "architecture",
        "install_layout",
        "inputs",
        "recipes",
        "outputs",
    }
    if set(evidence) != expected_fields:
        raise ValidationError(
            "Sysdig build-dependency materialization evidence has unexpected fields"
        )
    return {
        "schema": evidence["schema"],
        "evidence_class": evidence["evidence_class"],
        "architecture": evidence["architecture"],
        "install_layout": evidence["install_layout"],
        "inputs": evidence["inputs"],
        "recipes": evidence["recipes"],
        "outputs": evidence["outputs"],
    }


def validate_sysdig_artifact_inventory(
    result_dir: Path,
    *,
    inspect_retained: bool = True,
    require_success_raw_removed: bool = True,
) -> dict[str, Any]:
    path = result_dir / "artifact_manifest.json"
    require_regular_file(path, "Sysdig result artifact manifest")
    value = read_json(path, "Sysdig result artifact manifest")
    if value.get("schema") != SYSDIG_ARTIFACT_MANIFEST_SCHEMA:
        raise ValidationError("unexpected Sysdig result artifact manifest schema")
    if value.get("suite") != "sysdig-comparison":
        raise ValidationError("unexpected Sysdig result artifact suite")
    files = value.get("files")
    removals = value.get("raw_removals")
    if not isinstance(files, list) or not files:
        raise ValidationError("Sysdig result artifact manifest has no files")
    if not isinstance(removals, list):
        raise ValidationError("Sysdig result raw-removal inventory is malformed")
    try:
        root = result_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValidationError(f"cannot resolve Sysdig result directory: {exc}") from exc
    seen: set[str] = set()
    removed_entries: dict[str, tuple[int, str, str]] = {}
    pending_success_raw: list[str] = []
    removed_success_raw: list[str] = []
    raw_roles = {"nodrop-raw", "sysdig-scap"}
    failed_raw_roles = {"nodrop-raw-failure", "sysdig-scap-failure"}
    failed_raw: list[str] = []
    for index, item in enumerate(files):
        if not isinstance(item, dict) or set(item) != {
            "role",
            "path",
            "bytes",
            "sha256",
            "retained",
        }:
            raise ValidationError(
                f"Sysdig result artifact row {index} has an unexpected field set"
            )
        role = item.get("role")
        recorded = item.get("path")
        if not isinstance(role, str) or not role:
            raise ValidationError(f"Sysdig result artifact row {index} has no role")
        absolute, parts = recorded_path_parts(
            recorded, f"Sysdig result artifact row {index} path"
        )
        if absolute:
            raise ValidationError(
                f"Sysdig result artifact row {index} path must be relative"
            )
        relative = Path(*parts)
        if str(relative) in seen:
            raise ValidationError(f"duplicate Sysdig result artifact: {relative}")
        seen.add(str(relative))
        size = item.get("bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValidationError(
                f"Sysdig result artifact row {index} has invalid size"
            )
        digest = require_sha256(
            item.get("sha256"), f"Sysdig result artifact row {index} digest"
        )
        retained = item.get("retained")
        retained_states = {
            "yes",
            "retained-for-failure",
            "until-double-parse",
            "removed-after-double-parse",
            "delete-pending-after-case-verification",
            "removed-after-case-verification",
        }
        if retained not in retained_states:
            raise ValidationError(
                f"Sysdig result artifact row {index} has invalid retention state"
            )
        candidate = result_dir / relative
        if retained in {"removed-after-double-parse", "removed-after-case-verification"}:
            if os.path.lexists(candidate):
                raise ValidationError(
                    f"removed Sysdig result artifact reappeared: {relative}"
                )
            if role in raw_roles and retained == "removed-after-case-verification":
                verification = (
                    Path(*relative.parts[:2]) / "capture.verification.json"
                ).as_posix()
                removed_entries[str(relative)] = (size, digest, verification)
        elif inspect_retained and retained != "delete-pending-after-case-verification":
            require_regular_file(candidate, f"Sysdig result artifact {relative}")
            resolved = candidate.resolve(strict=True)
            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise ValidationError(
                    f"Sysdig result artifact escapes result root: {relative}"
                ) from exc
            if candidate.stat().st_size != size:
                raise ValidationError(
                    f"Sysdig result artifact size is stale: {relative}"
                )
            if file_sha256(candidate, f"Sysdig result artifact {relative}") != digest:
                raise ValidationError(
                    f"Sysdig result artifact digest is stale: {relative}"
                )
        elif inspect_retained and os.path.lexists(candidate):
            require_regular_file(candidate, f"pending Sysdig result artifact {relative}")
            if candidate.stat().st_size != size or file_sha256(
                candidate, f"pending Sysdig result artifact {relative}"
            ) != digest:
                raise ValidationError(
                    f"pending Sysdig result artifact identity is stale: {relative}"
                )
        if role in raw_roles:
            if retained == "delete-pending-after-case-verification":
                pending_success_raw.append(str(relative))
            elif retained == "removed-after-case-verification":
                removed_success_raw.append(str(relative))
            else:
                raise ValidationError(
                    f"successful capture artifact has invalid retention state: {relative}"
                )
        elif role in failed_raw_roles:
            if retained != "retained-for-failure":
                raise ValidationError(
                    f"failed capture is not retained for diagnosis: {relative}"
                )
            failed_raw.append(str(relative))
    removal_rows: dict[str, tuple[int, str, str]] = {}
    for index, item in enumerate(removals):
        if not isinstance(item, dict) or set(item) != {
            "path",
            "bytes",
            "sha256",
            "status",
            "verification",
        }:
            raise ValidationError(
                f"Sysdig raw-removal row {index} has an unexpected field set"
            )
        absolute, parts = recorded_path_parts(
            item.get("path"), f"Sysdig raw-removal row {index} path"
        )
        if absolute:
            raise ValidationError("Sysdig raw-removal paths must be relative")
        path_text = Path(*parts).as_posix()
        if path_text in removal_rows:
            raise ValidationError(f"duplicate Sysdig raw-removal row: {path_text}")
        size = item.get("bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValidationError(f"Sysdig raw-removal row {index} has invalid size")
        digest = require_sha256(
            item.get("sha256"), f"Sysdig raw-removal row {index} digest"
        )
        if item.get("status") != "removed-after-case-verification":
            raise ValidationError(
                f"Sysdig raw-removal row {index} has an invalid status"
            )
        verification_absolute, verification_parts = recorded_path_parts(
            item.get("verification"),
            f"Sysdig raw-removal row {index} verification",
        )
        if verification_absolute:
            raise ValidationError("Sysdig raw-removal verification paths must be relative")
        verification = Path(*verification_parts).as_posix()
        expected_verification = (
            Path(*Path(path_text).parts[:2]) / "capture.verification.json"
        ).as_posix()
        if verification != expected_verification:
            raise ValidationError(
                f"Sysdig raw-removal verification differs for {path_text}"
            )
        require_regular_file(
            result_dir / verification,
            f"Sysdig raw-removal verification {verification}",
        )
        removal_rows[path_text] = (size, digest, verification)
    if removal_rows != removed_entries:
        raise ValidationError(
            "Sysdig removed-artifact inventory differs from artifact_manifest files"
        )
    if require_success_raw_removed and pending_success_raw:
        raise ValidationError(
            "successful Sysdig comparison captures remain after Host acceptance: "
            + ", ".join(sorted(pending_success_raw))
        )
    if require_success_raw_removed and not removed_success_raw:
        raise ValidationError("Sysdig comparison removed no successful capture artifacts")
    if require_success_raw_removed and failed_raw:
        raise ValidationError(
            "accepted Sysdig comparison retains failed captures: "
            + ", ".join(sorted(failed_raw))
        )
    return value


def recorded_path_parts(value: object, label: str) -> tuple[bool, tuple[str, ...]]:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValidationError(f"{label} is missing or malformed")
    if "\\" in value or "\x00" in value:
        raise ValidationError(f"{label} contains an unsafe path separator")
    absolute = value.startswith("/")
    parts = value.split("/")
    if absolute:
        parts = parts[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise ValidationError(f"{label} contains an unsafe path component")
    return absolute, tuple(parts)


def recorded_case_relative(value: object, label: str) -> Path:
    absolute, parts = recorded_path_parts(value, label)
    relative_parts = parts[-2:] if absolute else parts
    if len(relative_parts) != 2 or relative_parts[0] != "cases":
        raise ValidationError(
            f"{label} must identify exactly one result-relative case directory"
        )
    return Path(*relative_parts)


def validate_recorded_case_file(
    value: object,
    *,
    case_relative: Path,
    basename: str,
    label: str,
) -> None:
    absolute, parts = recorded_path_parts(value, label)
    expected = (*case_relative.parts, basename)
    actual = parts[-len(expected) :] if absolute else parts
    if actual != expected:
        raise ValidationError(
            f"{label} does not identify {case_relative / basename}"
        )


def validate_exact_file_set(root: Path, expected: frozenset[str], label: str) -> None:
    require_plain_directory(root, label)
    try:
        children = list(root.iterdir())
    except OSError as exc:
        raise ValidationError(f"cannot enumerate {label} {root}: {exc}") from exc
    names = {child.name for child in children}
    missing = sorted(expected - names)
    unexpected = sorted(names - expected)
    if missing or unexpected:
        details = []
        if missing:
            details.append("missing=" + ",".join(missing))
        if unexpected:
            details.append("unexpected=" + ",".join(unexpected))
        raise ValidationError(f"{label} file set is invalid: " + " ".join(details))
    for child in children:
        require_regular_file(child, f"{label} entry")


def file_sha256(path: Path, label: str) -> str:
    require_regular_file(path, label)
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise ValidationError(f"cannot hash {label} {path}: {exc}") from exc
    return digest.hexdigest()


def atomic_write_json(path: Path, value: object) -> None:
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temporary.open("w", encoding="utf-8") as stream:
            stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(
            path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0),
        )
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def host_cpu_shield_module() -> Any:
    global _HOST_CPU_SHIELD_MODULE
    if _HOST_CPU_SHIELD_MODULE is not None:
        return _HOST_CPU_SHIELD_MODULE
    path = Path(__file__).with_name("benchmark-host-cpu-shield.py")
    spec = importlib.util.spec_from_file_location(
        "nodrop_benchmark_host_cpu_shield_validator", path
    )
    if spec is None or spec.loader is None:
        raise ValidationError(f"cannot load Host CPU shield validator: {path}")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ValidationError(f"cannot load Host CPU shield validator: {exc}") from exc
    _HOST_CPU_SHIELD_MODULE = module
    return module


def canonical_sha256(value: object) -> str:
    encoded = json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def canonical_pretty_sha256(value: object) -> str:
    encoded = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def require_sha256(value: object, label: str) -> str:
    text = str(value)
    if not SHA256_RE.fullmatch(text):
        raise ValidationError(f"{label} is not a lowercase SHA256 digest")
    return text


def require_git_commit(value: object, label: str) -> str:
    text = str(value)
    if not GIT_COMMIT_RE.fullmatch(text):
        raise ValidationError(f"{label} is not a lowercase full Git object ID")
    return text


def require_nonnegative_integer(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValidationError(f"{label} is not a non-negative integer")
    return value


def parse_cpu_list(value: object, label: str) -> list[int]:
    if not isinstance(value, list) or not value:
        raise ValidationError(f"{label} must be a non-empty CPU list")
    cpus: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ValidationError(f"{label} contains an invalid CPU: {item!r}")
        cpus.append(item)
    if len(cpus) != len(set(cpus)):
        raise ValidationError(f"{label} contains duplicate CPUs: {cpus}")
    return cpus


def validate_source_provenance(path: Path, label: str) -> dict[str, Any]:
    evidence = read_json(path, label)
    expected_keys = {
        "schema",
        "main_commit",
        "dirty",
        "repositories",
        "files",
        "state_sha256",
    }
    if set(evidence) != expected_keys:
        raise ValidationError(f"{label} has an unexpected field set")
    if evidence.get("schema") != SOURCE_PROVENANCE_SCHEMA:
        raise ValidationError(f"unexpected {label} schema")
    main_commit = require_git_commit(evidence.get("main_commit"), f"{label} commit")
    dirty = evidence.get("dirty")
    if not isinstance(dirty, bool):
        raise ValidationError(f"{label} dirty state is not boolean")

    repositories = evidence.get("repositories")
    if not isinstance(repositories, list) or not repositories:
        raise ValidationError(f"{label} repository inventory is empty")
    repository_paths: list[str] = []
    for index, repository in enumerate(repositories):
        if not isinstance(repository, dict) or set(repository) != {
            "path",
            "commit",
            "status_sha256",
            "diff_sha256",
        }:
            raise ValidationError(f"{label} repository row {index} is malformed")
        repository_path = repository.get("path")
        if not isinstance(repository_path, str) or not repository_path:
            raise ValidationError(f"{label} repository row {index} has no path")
        repository_paths.append(repository_path)
        require_git_commit(
            repository.get("commit"), f"{label} repository {repository_path} commit"
        )
        require_sha256(
            repository.get("status_sha256"),
            f"{label} repository {repository_path} status digest",
        )
        require_sha256(
            repository.get("diff_sha256"),
            f"{label} repository {repository_path} diff digest",
        )
    if repository_paths[0] != "." or len(repository_paths) != len(
        set(repository_paths)
    ):
        raise ValidationError(f"{label} repository inventory is not canonical")
    if repositories[0].get("commit") != main_commit:
        raise ValidationError(f"{label} main commit differs from its root repository")

    files = evidence.get("files")
    if not isinstance(files, list):
        raise ValidationError(f"{label} file inventory is not a list")
    file_paths: list[str] = []
    for index, item in enumerate(files):
        if not isinstance(item, dict):
            raise ValidationError(f"{label} file row {index} is malformed")
        file_path = item.get("path")
        kind = item.get("type")
        if not isinstance(file_path, str) or not file_path or file_path.startswith("/"):
            raise ValidationError(f"{label} file row {index} has an unsafe path")
        if ".." in Path(file_path).parts:
            raise ValidationError(f"{label} file row {index} escapes the source root")
        file_paths.append(file_path)
        require_nonnegative_integer(item.get("mode"), f"{label} {file_path} mode")
        if kind == "file":
            if set(item) != {"path", "type", "mode", "size", "sha256"}:
                raise ValidationError(f"{label} file row {index} is malformed")
            require_nonnegative_integer(item.get("size"), f"{label} {file_path} size")
            require_sha256(item.get("sha256"), f"{label} {file_path} digest")
        elif kind == "symlink":
            if set(item) != {"path", "type", "mode", "target"} or not isinstance(
                item.get("target"), str
            ):
                raise ValidationError(f"{label} symlink row {index} is malformed")
        else:
            raise ValidationError(f"{label} file row {index} has invalid type")
    if file_paths != sorted(set(file_paths)):
        raise ValidationError(f"{label} file inventory is not sorted and unique")

    state = {
        "main_commit": main_commit,
        "dirty": dirty,
        "repositories": repositories,
        "files": files,
    }
    expected_state_sha = require_sha256(
        evidence.get("state_sha256"), f"{label} state digest"
    )
    if canonical_sha256(state) != expected_state_sha:
        raise ValidationError(f"{label} state digest is stale")
    return evidence


def validate_source_snapshot(path: Path) -> dict[str, Any]:
    evidence = read_json(path, "source snapshot evidence")
    expected_keys = {
        "schema",
        "source_commit",
        "source_dirty",
        "source_provenance_sha256",
        "source_snapshot_sha256",
        "guest_source_snapshot_sha256",
        "transport_verified",
    }
    if set(evidence) != expected_keys:
        raise ValidationError("source snapshot evidence has an unexpected field set")
    if evidence.get("schema") != SOURCE_SNAPSHOT_SCHEMA:
        raise ValidationError("unexpected source snapshot evidence schema")
    require_git_commit(evidence.get("source_commit"), "source snapshot commit")
    if not isinstance(evidence.get("source_dirty"), bool):
        raise ValidationError("source snapshot dirty state is not boolean")
    require_sha256(
        evidence.get("source_provenance_sha256"), "source provenance digest"
    )
    source_sha = require_sha256(
        evidence.get("source_snapshot_sha256"), "source snapshot digest"
    )
    guest_sha = require_sha256(
        evidence.get("guest_source_snapshot_sha256"),
        "Guest source snapshot digest",
    )
    if guest_sha != source_sha or evidence.get("transport_verified") is not True:
        raise ValidationError("source snapshot transport was not verified")
    return evidence


def validate_host_disk_evidence(path: Path) -> dict[str, Any]:
    evidence = read_json(path, "Host disk evidence")
    if evidence.get("schema") != HOST_DISK_SCHEMA:
        raise ValidationError("unexpected Host disk evidence schema")
    phases = evidence.get("phases")
    if not isinstance(phases, dict) or set(phases) != set(HOST_DISK_PHASES):
        raise ValidationError("Host disk evidence phase set is incomplete")

    for phase_name in HOST_DISK_PHASES:
        phase = phases.get(phase_name)
        if not isinstance(phase, dict) or phase.get("phase") != phase_name:
            raise ValidationError(f"Host disk {phase_name} phase is malformed")
        enforce = phase_name != "completion"
        expected_status = "passed" if enforce else "observed"
        if phase.get("enforced") is not enforce or phase.get("status") != expected_status:
            raise ValidationError(f"Host disk {phase_name} phase did not pass its contract")
        if not isinstance(phase.get("checked_at"), str) or not phase["checked_at"]:
            raise ValidationError(f"Host disk {phase_name} timestamp is missing")
        reserve = require_nonnegative_integer(
            phase.get("reserve_bytes_per_filesystem"),
            f"Host disk {phase_name} reserve",
        )
        facts = phase.get("facts")
        if not isinstance(facts, dict):
            raise ValidationError(f"Host disk {phase_name} facts are malformed")

        allocations = phase.get("allocations")
        if not isinstance(allocations, list) or not allocations:
            raise ValidationError(f"Host disk {phase_name} allocations are missing")
        allocation_roles: set[str] = set()
        allocation_by_filesystem: dict[str, int] = {}
        roles_by_filesystem: dict[str, set[str]] = {}
        for index, allocation in enumerate(allocations):
            if not isinstance(allocation, dict) or set(allocation) != {
                "role",
                "requested_bytes",
                "filesystem_id",
            }:
                raise ValidationError(
                    f"Host disk {phase_name} allocation {index} is malformed"
                )
            role = allocation.get("role")
            filesystem_id = allocation.get("filesystem_id")
            if (
                not isinstance(role, str)
                or not role
                or role in allocation_roles
                or not isinstance(filesystem_id, str)
                or not filesystem_id
            ):
                raise ValidationError(
                    f"Host disk {phase_name} allocation {index} identity is invalid"
                )
            requested = require_nonnegative_integer(
                allocation.get("requested_bytes"),
                f"Host disk {phase_name} allocation {role}",
            )
            if phase_name == "completion" and requested != 0:
                raise ValidationError("Host disk completion must be observation-only")
            allocation_roles.add(role)
            allocation_by_filesystem[filesystem_id] = (
                allocation_by_filesystem.get(filesystem_id, 0) + requested
            )
            roles_by_filesystem.setdefault(filesystem_id, set()).add(role)

        filesystems = phase.get("filesystems")
        if not isinstance(filesystems, list) or not filesystems:
            raise ValidationError(f"Host disk {phase_name} filesystem data is missing")
        seen_filesystems: set[str] = set()
        for index, filesystem in enumerate(filesystems):
            if not isinstance(filesystem, dict):
                raise ValidationError(
                    f"Host disk {phase_name} filesystem {index} is malformed"
                )
            filesystem_id = filesystem.get("filesystem_id")
            if (
                not isinstance(filesystem_id, str)
                or not filesystem_id
                or filesystem_id in seen_filesystems
            ):
                raise ValidationError(
                    f"Host disk {phase_name} filesystem {index} identity is invalid"
                )
            seen_filesystems.add(filesystem_id)
            free_bytes = require_nonnegative_integer(
                filesystem.get("free_bytes"),
                f"Host disk {phase_name} {filesystem_id} free bytes",
            )
            require_nonnegative_integer(
                filesystem.get("total_bytes"),
                f"Host disk {phase_name} {filesystem_id} total bytes",
            )
            allocation_bytes = require_nonnegative_integer(
                filesystem.get("allocation_bytes"),
                f"Host disk {phase_name} {filesystem_id} allocation bytes",
            )
            filesystem_reserve = require_nonnegative_integer(
                filesystem.get("reserve_bytes"),
                f"Host disk {phase_name} {filesystem_id} reserve bytes",
            )
            required_bytes = require_nonnegative_integer(
                filesystem.get("required_bytes"),
                f"Host disk {phase_name} {filesystem_id} required bytes",
            )
            roles = filesystem.get("roles")
            if (
                not isinstance(roles, list)
                or not all(isinstance(role, str) and role for role in roles)
                or roles != sorted(set(roles))
            ):
                raise ValidationError(
                    f"Host disk {phase_name} {filesystem_id} roles are invalid"
                )
            expected_allocation = allocation_by_filesystem.get(filesystem_id)
            expected_roles = roles_by_filesystem.get(filesystem_id)
            sufficient = filesystem.get("sufficient")
            if (
                expected_allocation is None
                or allocation_bytes != expected_allocation
                or set(roles) != expected_roles
                or filesystem_reserve != reserve
                or required_bytes != allocation_bytes + reserve
                or not isinstance(sufficient, bool)
                or sufficient is not (free_bytes >= required_bytes)
                or (enforce and sufficient is not True)
            ):
                raise ValidationError(
                    f"Host disk {phase_name} {filesystem_id} accounting is inconsistent"
                )
        if seen_filesystems != set(allocation_by_filesystem):
            raise ValidationError(
                f"Host disk {phase_name} filesystem allocation set is inconsistent"
            )
        if phase_name == "completion" and reserve != 0:
            raise ValidationError("Host disk completion reserve must be zero")
    return evidence


def parse_governor_evidence(path: Path, label: str) -> dict[str, str]:
    require_regular_file(path, label)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValidationError(f"cannot read {label} {path}: {exc}") from exc
    if not raw or not raw.endswith(b"\n") or b"\r" in raw:
        raise ValidationError(f"{label} is empty or not canonical TSV")
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise ValidationError(f"{label} is not UTF-8") from exc
    values: dict[str, str] = {}
    paths: list[str] = []
    for index, line in enumerate(lines, start=1):
        fields = line.split("\t")
        if len(fields) != 2 or not fields[0] or not fields[1]:
            raise ValidationError(f"{label} line {index} is malformed")
        governor_path, governor = fields
        if governor_path in values:
            raise ValidationError(f"{label} repeats governor path {governor_path}")
        paths.append(governor_path)
        values[governor_path] = governor
    if paths != sorted(paths):
        raise ValidationError(f"{label} paths are not sorted")
    return values


def machine_scope_paths_sha256(paths: list[str]) -> str:
    return hashlib.sha256(("\n".join(paths) + "\n").encode("utf-8")).hexdigest()


def validate_machine_scope_inventory(
    value: object, label: str, *, require_available: bool
) -> dict[str, Any]:
    expected_fields = {
        "available",
        "scope_paths",
        "cgroup_paths",
        "cgroup_paths_sha256",
    }
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise ValidationError(f"{label} machine.slice inventory is invalid")
    available = value.get("available")
    scopes = value.get("scope_paths")
    paths = value.get("cgroup_paths")
    digest = value.get("cgroup_paths_sha256")
    for kind, items in (("scope", scopes), ("cgroup", paths)):
        if not isinstance(items, list) or not all(
            isinstance(path, str)
            and path.startswith("/machine.slice/")
            and Path(path).as_posix() == path
            and ".." not in Path(path).parts
            for path in items
        ):
            raise ValidationError(
                f"{label} machine.slice {kind} paths are invalid"
            )
        if items != sorted(set(items)):
            raise ValidationError(
                f"{label} machine.slice {kind} paths are not sorted and unique"
            )
    assert isinstance(scopes, list) and isinstance(paths, list)
    if available is False:
        if require_available:
            raise ValidationError(f"{label} machine.slice inventory is unavailable")
        if scopes or paths or digest is not None:
            raise ValidationError(
                f"{label} unavailable machine.slice inventory contains evidence"
            )
        return value
    if available is not True:
        raise ValidationError(
            f"{label} machine.slice inventory availability is invalid"
        )
    if digest != machine_scope_paths_sha256(paths):
        raise ValidationError(
            f"{label} machine.slice cgroup-path digest is invalid"
        )
    expected_scopes = [
        path for path in paths if Path(path).parent == Path("/machine.slice")
    ]
    if scopes != expected_scopes:
        raise ValidationError(
            f"{label} machine.slice direct-scope inventory is inconsistent"
        )
    path_set = set(paths)
    for path in paths:
        parent = Path(path).parent
        while parent != Path("/machine.slice"):
            if parent.as_posix() not in path_set:
                raise ValidationError(
                    f"{label} machine.slice inventory omits parent {parent}"
                )
            parent = parent.parent
    return value


def systemd_escape_vm_name(value: str) -> str:
    escaped: list[str] = []
    for byte in value.encode("utf-8"):
        character = chr(byte)
        if character.isascii() and (character.isalnum() or character in "_."):
            escaped.append(character)
        else:
            escaped.append(f"\\x{byte:02x}")
    return "".join(escaped)


def formal_vm_scope_for_path(path: str, vm_name: str) -> str | None:
    prefix = "/machine.slice/machine-qemu\\x2d"
    suffix = f"\\x2d{systemd_escape_vm_name(vm_name)}.scope"
    if not path.startswith(prefix):
        return None
    component = path[len("/machine.slice/") :].split("/", 1)[0]
    if not component.endswith(suffix):
        return None
    identifier = component[
        len("machine-qemu\\x2d") : len(component) - len(suffix)
    ]
    if not identifier.isdigit():
        return None
    return f"/machine.slice/{component}"


def validate_vm_active_inventory(
    state: dict[str, Any], plan: dict[str, Any], label: str
) -> None:
    if state.get("schema") != HOST_CPU_SHIELD_STATE_SCHEMA:
        raise ValidationError(f"unexpected {label} Host CPU shield state schema")
    inventory = validate_machine_scope_inventory(
        state.get("machine_scope_inventory"), label, require_available=True
    )
    vm_name = plan["vm_name"]
    scopes = inventory["scope_paths"]
    matching = [
        path for path in scopes if formal_vm_scope_for_path(path, vm_name) == path
    ]
    if len(scopes) != 1 or len(matching) != 1:
        raise ValidationError(
            f"{label} must contain exactly one matching formal VM scope"
        )
    scope = matching[0]
    libvirt = f"{scope}/libvirt"
    pins = plan.get("vm_vcpu_pins")
    if not isinstance(pins, dict):
        raise ValidationError("Host CPU shield plan vCPU map is missing")
    expected = sorted(
        [
            scope,
            libvirt,
            f"{libvirt}/emulator",
            *[
                f"{libvirt}/vcpu{vcpu_id}"
                for vcpu_id in sorted(pins, key=int)
            ],
        ]
    )
    if inventory["cgroup_paths"] != expected:
        raise ValidationError(
            f"{label} machine.slice inventory differs from the formal VM layout"
        )


def validate_host_cpu_shield(
    value: object,
    *,
    pinned_cpus: list[int],
    emulator_cpus: list[int],
    expected_vm_name: str,
) -> None:
    if not isinstance(value, dict) or value.get("required") is not True:
        raise ValidationError("formal Host CPU shield evidence is missing")
    plan = value.get("plan")
    before = value.get("before")
    active = value.get("active")
    if not all(isinstance(item, dict) for item in (plan, before, active)):
        raise ValidationError("formal Host CPU shield plan/state is incomplete")
    assert isinstance(plan, dict)
    assert isinstance(before, dict)
    assert isinstance(active, dict)
    if plan.get("schema") != HOST_CPU_SHIELD_PLAN_SCHEMA:
        raise ValidationError("unexpected Host CPU shield plan schema")
    vm_name = plan.get("vm_name")
    if not isinstance(vm_name, str) or re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", vm_name
    ) is None:
        raise ValidationError("Host CPU shield plan VM name is missing or invalid")
    if vm_name != expected_vm_name:
        raise ValidationError(
            "Host CPU shield plan VM name differs from the formal environment"
        )
    if plan.get("target_units") != list(HOST_CPU_SHIELD_TARGETS):
        raise ValidationError("Host CPU shield target units changed")
    if plan.get("protected_unit") != HOST_CPU_SHIELD_PROTECTED:
        raise ValidationError("Host CPU shield no longer protects machine.slice")
    online = parse_cpu_list(plan.get("online_cpus"), "Host shield online CPUs")
    planned_pins = parse_cpu_list(
        plan.get("vm_vcpu_cpus"), "Host shield VM vCPU pins"
    )
    housekeeping = parse_cpu_list(
        plan.get("housekeeping_cpus"), "Host shield housekeeping CPUs"
    )
    planned_emulator = parse_cpu_list(
        plan.get("vm_emulator_cpus"), "Host shield emulator CPUs"
    )
    planned_pin_map = plan.get("vm_vcpu_pins")
    expected_pin_keys = {str(index) for index in range(len(planned_pins))}
    if not isinstance(planned_pin_map, dict) or set(planned_pin_map) != expected_pin_keys:
        raise ValidationError("Host CPU shield plan vCPU map is incomplete")
    flattened_plan_pins: list[int] = []
    for vcpu_id in sorted(planned_pin_map, key=int):
        values = parse_cpu_list(
            planned_pin_map[vcpu_id], f"Host shield vCPU {vcpu_id} pin"
        )
        if len(values) != 1:
            raise ValidationError(
                f"Host CPU shield vCPU {vcpu_id} must have one Host CPU"
            )
        flattened_plan_pins.extend(values)
    if sorted(flattened_plan_pins) != planned_pins:
        raise ValidationError(
            "Host CPU shield plan vCPU map differs from its flattened pins"
        )
    if planned_pins != sorted(pinned_cpus):
        raise ValidationError("Host CPU shield pins differ from libvirt pins")
    if planned_emulator != sorted(emulator_cpus):
        raise ValidationError("Host CPU shield emulator CPUs differ from libvirt")
    if sorted(set(planned_pins) | set(housekeeping)) != online:
        raise ValidationError("Host CPU shield does not partition online CPUs")
    if set(planned_pins) & set(housekeeping):
        raise ValidationError("Host CPU shield lets Host work use a VM vCPU pin")
    if not set(planned_emulator).issubset(housekeeping):
        raise ValidationError("Host CPU shield excludes a VM emulator CPU")
    if plan.get("logical_vcpu_shielding") is not True:
        raise ValidationError("Host logical-vCPU shielding is not enabled")

    expected_units = {*HOST_CPU_SHIELD_TARGETS, HOST_CPU_SHIELD_PROTECTED}
    for phase, state in (("before", before), ("active", active)):
        if state.get("schema") != HOST_CPU_SHIELD_STATE_SCHEMA:
            raise ValidationError(f"unexpected Host CPU shield {phase} schema")
        if state.get("target_units") != list(HOST_CPU_SHIELD_TARGETS):
            raise ValidationError(f"Host CPU shield {phase} targets changed")
        if state.get("protected_unit") != HOST_CPU_SHIELD_PROTECTED:
            raise ValidationError(f"Host CPU shield {phase} protected unit changed")
        if state.get("online_cpus") != online:
            raise ValidationError(f"Host online CPUs changed in shield {phase}")
        inventory = validate_machine_scope_inventory(
            state.get("machine_scope_inventory"),
            f"Host CPU shield {phase}",
            require_available=True,
        )
        if inventory["scope_paths"] or inventory["cgroup_paths"]:
            raise ValidationError(
                f"Host CPU shield {phase} machine.slice inventory is not empty"
            )
        units = state.get("units")
        if not isinstance(units, dict) or set(units) != expected_units:
            raise ValidationError(f"Host CPU shield {phase} unit state is incomplete")

    before_units = before["units"]
    active_units = active["units"]
    for unit in HOST_CPU_SHIELD_TARGETS:
        item = active_units.get(unit)
        if not isinstance(item, dict):
            raise ValidationError(f"Host CPU shield active state lacks {unit}")
        for field in (
            "allowed_cpus",
            "effective_cpus",
            "cpuset_cpus",
            "cpuset_cpus_effective",
        ):
            if item.get(field) != housekeeping:
                raise ValidationError(
                    f"Host CPU shield {unit} {field} differs from housekeeping"
                )
    if active_units.get(HOST_CPU_SHIELD_PROTECTED) != before_units.get(
        HOST_CPU_SHIELD_PROTECTED
    ):
        raise ValidationError("machine.slice changed during Host CPU shielding")
    machine = active_units[HOST_CPU_SHIELD_PROTECTED]
    if not isinstance(machine, dict) or not set(planned_pins).issubset(
        machine.get("effective_cpus", [])
    ):
        raise ValidationError("machine.slice cannot execute on every VM vCPU pin")


def validate_formal_environment(
    environment: dict[str, Any], *, require_guest: bool = True,
    expected_vm: str = FORMAL_VM,
) -> None:
    if environment.get("schema") != "nodrop.benchmark.host-environment/v1":
        raise ValidationError("unexpected Host environment schema")
    if environment.get("vm") != expected_vm:
        raise ValidationError(f"formal benchmark VM must be {expected_vm}")
    if environment.get("snapshot") != FORMAL_SNAPSHOT:
        raise ValidationError("formal benchmark snapshot must be clean")
    if re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        str(environment.get("vm_uuid", "")),
    ) is None:
        raise ValidationError("formal benchmark VM UUID is missing or invalid")
    require_sha256(
        environment.get("clean_snapshot_dumpxml_sha256"),
        "formal clean snapshot dumpxml digest",
    )
    if environment.get("governor_requested") != FORMAL_GOVERNOR:
        raise ValidationError("formal benchmark governor must be performance")

    before = environment.get("governors_before")
    active = environment.get("governors_active")
    if not isinstance(before, dict) or not before:
        raise ValidationError("Host governor baseline is missing")
    if not isinstance(active, dict) or set(active) != set(before):
        raise ValidationError("Host governor evidence changed policy identity")
    if any(value != FORMAL_GOVERNOR for value in active.values()):
        raise ValidationError("not every Host governor is performance")

    if environment.get("vm_vcpus") != FORMAL_VCPUS:
        raise ValidationError("formal benchmark requires exactly 4 vCPUs")
    if environment.get("vm_vcpu_placement") != "static":
        raise ValidationError("formal benchmark requires static vCPU placement")
    if environment.get("vm_memory_kib") != FORMAL_MEMORY_KIB:
        raise ValidationError("formal benchmark requires exactly 8 GiB")
    if environment.get("vm_current_memory_kib") != FORMAL_MEMORY_KIB:
        raise ValidationError("formal benchmark current memory must be 8 GiB")
    if environment.get("vm_cpu_mode") != "host-passthrough":
        raise ValidationError("formal benchmark requires host-passthrough CPU mode")

    pins = environment.get("vm_vcpu_pins")
    if not isinstance(pins, dict) or set(pins) != {"0", "1", "2", "3"}:
        raise ValidationError("formal benchmark requires one pin for every vCPU")
    pinned_cpus: list[int] = []
    for vcpu in ("0", "1", "2", "3"):
        values = parse_cpu_list(pins[vcpu], f"vCPU {vcpu} pin")
        if len(values) != 1:
            raise ValidationError(f"vCPU {vcpu} must be pinned to exactly one CPU")
        pinned_cpus.extend(values)
    if len(set(pinned_cpus)) != FORMAL_VCPUS:
        raise ValidationError(f"vCPU pins overlap: {pinned_cpus}")
    emulator_cpus = parse_cpu_list(
        environment.get("vm_emulator_cpus"), "emulator pin"
    )
    if set(emulator_cpus) & set(pinned_cpus):
        raise ValidationError("emulator pin overlaps a benchmark vCPU pin")
    validate_host_cpu_shield(
        environment.get("host_cpu_shield"),
        pinned_cpus=pinned_cpus,
        emulator_cpus=emulator_cpus,
        expected_vm_name=environment["vm"],
    )

    require_sha256(environment.get("domain_xml_sha256"), "domain XML digest")
    require_sha256(
        environment.get("benchmark_runner_contract_sha256"),
        "benchmark runner contract digest",
    )
    if environment.get("other_active_vms") != []:
        raise ValidationError("formal benchmark requires every other VM to be stopped")

    guest = environment.get("guest")
    if not require_guest and guest is None:
        return
    if environment.get("live_topology_validated") is not True:
        raise ValidationError("formal benchmark live VM topology was not validated")
    require_sha256(
        environment.get("live_topology_sha256"), "live VM topology digest"
    )
    if not isinstance(guest, dict):
        raise ValidationError("Guest environment evidence is missing")
    kernel = str(guest.get("kernel_release", ""))
    if re.match(r"^6\.8(?:[.-]|$)", kernel) is None:
        raise ValidationError(f"formal Guest kernel is not Linux 6.8: {kernel!r}")
    if guest.get("logical_cpus") != FORMAL_VCPUS:
        raise ValidationError("formal Guest does not expose exactly 4 vCPUs")
    mem_total = guest.get("mem_total_kib")
    if (
        isinstance(mem_total, bool)
        or not isinstance(mem_total, int)
        or mem_total < MIN_GUEST_MEMORY_KIB
        or mem_total > FORMAL_MEMORY_KIB
    ):
        raise ValidationError(f"formal Guest memory evidence is invalid: {mem_total!r}")


def mark_environment(
    path: Path, *, require_guest: bool, expected_vm: str = FORMAL_VM
) -> None:
    value = read_json(path, "Host environment evidence")
    validate_formal_environment(
        value, require_guest=require_guest, expected_vm=expected_vm
    )
    value["formal_validation"] = "passed" if require_guest else "host-passed"
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def validate_runtime_evidence(
    root: Path,
    manifest: dict[str, Any],
    *,
    require_deferred_handoff: bool = False,
    expected_vm: str = FORMAL_VM,
) -> str:
    noise_summary = manifest.get("guest_noise_control")
    if not isinstance(noise_summary, dict):
        raise ValidationError("benchmark guest_noise_control summary is missing")
    if noise_summary.get("evidence") != "guest-noise-control.json":
        raise ValidationError("benchmark guest_noise_control evidence path changed")
    noise_path = root / "guest-noise-control.json"
    require_regular_file(noise_path, "Guest noise-control evidence")
    noise_sha = file_sha256(noise_path, "Guest noise-control evidence")
    if noise_sha != require_sha256(
        noise_summary.get("sha256"), "guest_noise_control digest"
    ):
        raise ValidationError(
            "benchmark guest_noise_control digest does not match evidence"
        )
    noise = read_json(noise_path, "guest noise control")
    noise_schema = noise.get("schema")
    if noise.get("required") is not True:
        raise ValidationError("formal guest_noise_control evidence was not required")

    if noise_schema == GUEST_NOISE_CONTROL_V1_SCHEMA:
        if require_deferred_handoff:
            raise ValidationError(
                "collected formal result lacks the deferred Guest handoff"
            )
        restore = noise.get("restore")
        if (
            noise_summary.get("status") != "restored"
            or noise_summary.get("restore_exact") is not True
            or noise.get("status") != "restored"
            or not isinstance(restore, dict)
            or restore.get("status") != "restored"
            or restore.get("exact_match") is not True
            or restore.get("errors") != []
            or restore.get("normalized_before_sha256")
            != restore.get("normalized_after_sha256")
        ):
            raise ValidationError(
                "Guest noise-control evidence was not restored exactly"
            )
        require_sha256(
            restore.get("normalized_before_sha256"),
            "Guest noise-control restored-state digest",
        )
        noise_disposition = "live-restored"
    elif noise_schema == GUEST_NOISE_CONTROL_V2_SCHEMA:
        try:
            guest_noise_control_module().validate_deferred_noise_evidence(
                noise,
                expected_sha256=noise_sha,
                evidence_path=noise_path,
                expected_run_id=(
                    str(noise_summary.get("handoff", {}).get("run_id", ""))
                    if isinstance(noise_summary.get("handoff"), dict)
                    else None
                ),
                expected_owner=(
                    str(noise_summary.get("handoff", {}).get("owner", ""))
                    if isinstance(noise_summary.get("handoff"), dict)
                    else None
                ),
                expected_guest_marker=FORMAL_GUEST_MARKER,
                expected_vm=expected_vm,
                expected_snapshot=FORMAL_SNAPSHOT,
            )
        except Exception as exc:
            raise ValidationError(
                f"deferred Guest noise-control handoff is invalid: {exc}"
            ) from exc
        handoff = noise["handoff"]
        gates = {
            name: gate.get("passed") is True
            for name, gate in handoff["gates"].items()
        }
        expected_handoff_summary = {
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
            "gates": gates,
        }
        if (
            noise_summary.get("status") != "handoff-ready"
            or noise_summary.get("mode") != "deferred-clean-snapshot"
            or noise_summary.get("restore_exact") is not False
            or noise_summary.get("handoff_ready") is not True
            or noise_summary.get("handoff") != expected_handoff_summary
            or manifest.get("runtime_evidence_disposition")
            != "provisional-awaiting-host-revert"
        ):
            raise ValidationError(
                "benchmark manifest deferred Guest handoff summary is stale"
            )
        noise_disposition = "deferred-clean-snapshot"
    else:
        raise ValidationError("unexpected guest_noise_control schema")

    settle_summary = manifest.get("suite_filesystem_settle")
    if not isinstance(settle_summary, dict):
        raise ValidationError("benchmark suite_filesystem_settle summary is missing")
    if settle_summary.get("evidence") != "suite-filesystem-settle.json":
        raise ValidationError("benchmark suite_filesystem_settle evidence path changed")
    settle_path = root / "suite-filesystem-settle.json"
    require_regular_file(settle_path, "suite filesystem settle evidence")
    settle_sha = file_sha256(settle_path, "suite filesystem settle evidence")
    if settle_sha != require_sha256(
        settle_summary.get("sha256"), "suite_filesystem_settle digest"
    ):
        raise ValidationError(
            "benchmark suite_filesystem_settle digest does not match evidence"
        )
    settle = read_json(settle_path, "suite filesystem settle")
    if settle.get("schema") != "nodrop.benchmark.suite-filesystem-settle/v1":
        raise ValidationError("unexpected suite_filesystem_settle schema")
    if settle.get("required") is not True:
        raise ValidationError("formal suite_filesystem_settle evidence was not required")
    final = settle.get("final")
    if (
        settle_summary.get("status") != "settled"
        or settle.get("status") != "settled"
        or settle.get("scope") != "suite"
        or settle.get("sync_called") is not True
        or settle.get("dirty_writeback_max_kib") != 1024
        or settle.get("required_consecutive_samples") != 8
        or settle.get("poll_interval_sec") != 0.25
        or settle.get("timeout_sec") != 180.0
        or not isinstance(final, dict)
        or final.get("consecutive_quiet_samples", 0) < 8
        or final.get("dirty_writeback_kib", 1025) > 1024
    ):
        raise ValidationError("suite filesystem settle evidence is not accepted")
    return noise_disposition


def completed_manifest_fingerprint(
    path: Path, *, require_deferred_handoff: bool = False
) -> str:
    manifest = read_json(path, "benchmark manifest")
    if manifest.get("schema") != "nodrop.benchmark.manifest/v1":
        raise ValidationError(f"unexpected benchmark manifest schema: {path}")
    if manifest.get("suite") != "lua-overhead":
        raise ValidationError(f"unexpected benchmark suite: {path}")
    if manifest.get("status") != "completed":
        raise ValidationError(f"benchmark manifest status is not completed: {path}")
    if manifest.get("accepted_baseline_eligible") is not True:
        raise ValidationError("completed benchmark is not eligible for formal acceptance")
    fingerprint = require_sha256(
        manifest.get("environment_fingerprint"), "environment fingerprint"
    )
    if manifest.get("final_module_loaded") not in (False, 0):
        raise ValidationError("completed benchmark left nodrop_bpf loaded")
    cleanup_errors = manifest.get("cleanup_errors")
    if cleanup_errors not in ([], None):
        raise ValidationError(f"completed benchmark has cleanup errors: {cleanup_errors}")
    environment = manifest.get("environment")
    if not isinstance(environment, dict):
        raise ValidationError("benchmark environment is missing")
    host = environment.get("host")
    if not isinstance(host, dict):
        raise ValidationError("benchmark Host evidence is missing")
    validate_formal_environment(host, require_guest=True)
    if host.get("formal_validation") != "passed":
        raise ValidationError("benchmark Host evidence was not formally validated")
    guest = host["guest"]
    if environment.get("kernel") != guest.get("kernel_release"):
        raise ValidationError("manifest kernel differs from runner Guest evidence")
    if environment.get("vm") != FORMAL_VM:
        raise ValidationError("manifest VM differs from the formal performance VM")
    validate_runtime_evidence(
        path.parent,
        manifest,
        require_deferred_handoff=require_deferred_handoff,
    )
    return fingerprint


def read_tsv_contract(
    path: Path,
    expected_columns: tuple[str, ...],
    label: str,
    *,
    allow_empty: bool = False,
) -> list[dict[str, str]]:
    require_regular_file(path, label)
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if tuple(reader.fieldnames or ()) != expected_columns:
                raise ValidationError(f"{label} header differs from the v1 contract")
            rows: list[dict[str, str]] = []
            for line_number, row in enumerate(reader, start=2):
                if None in row:
                    raise ValidationError(f"{label} row {line_number} has extra fields")
                normalized = {
                    field: str(row.get(field, "")) for field in expected_columns
                }
                if any("\n" in value or "\r" in value for value in normalized.values()):
                    raise ValidationError(f"{label} row {line_number} contains a newline")
                rows.append(normalized)
    except OSError as exc:
        raise ValidationError(f"cannot read {label} {path}: {exc}") from exc
    if not rows and not allow_empty:
        raise ValidationError(f"{label} has no rows")
    return rows


def sysdig_unsigned(value: object, label: str) -> int:
    rendered = str(value)
    if re.fullmatch(r"[0-9]+", rendered) is None:
        raise ValidationError(f"{label} is not an unsigned integer: {rendered!r}")
    return int(rendered)


def sysdig_number(value: object, label: str, *, allow_blank: bool = False) -> float | None:
    rendered = str(value)
    if rendered == "" and allow_blank:
        return None
    try:
        number = float(rendered)
    except ValueError as exc:
        raise ValidationError(f"{label} is not numeric: {rendered!r}") from exc
    if not math.isfinite(number):
        raise ValidationError(f"{label} must be finite")
    return number


def sysdig_percentile(values: list[float], quantile: float) -> float:
    ordered = sorted(values)
    rank = max(1, math.ceil(quantile * len(ordered)))
    return ordered[min(len(ordered), rank) - 1]


def sysdig_cv(values: list[float]) -> float:
    mean = statistics.mean(values)
    if mean == 0.0 or len(values) == 1:
        return 0.0
    return statistics.pstdev(values) / mean


def sysdig_balanced_orders(
    items: tuple[str, ...], repeats: int, seed: int, *, salt: str
) -> list[list[str]]:
    base = list(items)
    random.Random(f"{seed}:{salt}").shuffle(base)
    orders: list[list[str]] = []
    for run_idx in range(repeats):
        block = run_idx // len(base)
        source = list(reversed(base)) if block % 2 else list(base)
        offset = run_idx % len(source)
        orders.append(source[offset:] + source[:offset])
    return orders


def expected_sysdig_comparisons(
    summary_rows: list[dict[str, str]],
) -> list[dict[str, str]]:
    by_key = {(row["workload"], row["mode"]): row for row in summary_rows}
    comparisons: list[dict[str, str]] = []

    def optional(row: dict[str, str], field: str) -> float | None:
        return sysdig_number(
            row[field], f"Sysdig summary {row['workload']}/{row['mode']} {field}",
            allow_blank=True,
        )

    for workload in sorted(SYSDIG_WORKLOADS):
        baseline = by_key[(workload, "baseline")]
        for mode in SYSDIG_MODES[1:]:
            current = by_key[(workload, mode)]
            for source_metric in ("throughput_value_p50", "latency_p99_us_p50"):
                reference = optional(baseline, source_metric)
                value = optional(current, source_metric)
                if reference is None or value is None:
                    continue
                delta = value - reference
                completeness = optional(current, "oracle_success_ratio_p50")
                drops = optional(current, "capture_drops_p50")
                comparisons.append(
                    {
                        "comparison": "versus-baseline",
                        "workload": workload,
                        "mode": mode,
                        "reference_mode": "baseline",
                        "metric": source_metric.removesuffix("_p50"),
                        "reference_value": f"{reference:.6f}",
                        "current_value": f"{value:.6f}",
                        "delta": f"{delta:.6f}",
                        "delta_ratio": "" if reference == 0 else f"{delta / reference:.6f}",
                        "completeness_value": (
                            "" if completeness is None else f"{completeness:.6f}"
                        ),
                        "self_reported_drops": "" if drops is None else f"{drops:.6f}",
                        "conclusion": "conclusive",
                        "notes": (
                            "native capture formats differ; bytes are not "
                            "encoding-efficiency evidence"
                        ),
                    }
                )
        nodrop = by_key[(workload, "nodrop-global")]
        for mode in ("sysdig-kmod", "sysdig-modern-bpf"):
            current = by_key[(workload, mode)]
            for source_metric in ("throughput_value_p50", "latency_p99_us_p50"):
                reference = optional(nodrop, source_metric)
                value = optional(current, source_metric)
                if reference is None or value is None:
                    continue
                delta = value - reference
                completeness = optional(current, "oracle_success_ratio_p50")
                drops = optional(current, "capture_drops_p50")
                reference_drops = optional(nodrop, "capture_drops_p50")
                comparisons.append(
                    {
                        "comparison": "sysdig-versus-nodrop",
                        "workload": workload,
                        "mode": mode,
                        "reference_mode": "nodrop-global",
                        "metric": source_metric.removesuffix("_p50"),
                        "reference_value": f"{reference:.6f}",
                        "current_value": f"{value:.6f}",
                        "delta": f"{delta:.6f}",
                        "delta_ratio": "" if reference == 0 else f"{delta / reference:.6f}",
                        "completeness_value": (
                            "" if completeness is None else f"{completeness:.6f}"
                        ),
                        "self_reported_drops": "" if drops is None else f"{drops:.6f}",
                        "conclusion": "conclusive",
                        "notes": (
                            "NoDrop reference drops="
                            + (
                                "N/A"
                                if reference_drops is None
                                else f"{reference_drops:.6f}"
                            )
                            + "; native capture formats differ"
                        ),
                    }
                )
    return comparisons


def validate_nodrop_global_collector_command(
    command: list[str], case_dir: Path
) -> None:
    def exact_absolute_suffix(value: str, suffix: tuple[str, ...]) -> bool:
        path = Path(value)
        return (
            path.is_absolute()
            and ".." not in path.parts
            and path.parts[-len(suffix) :] == suffix
        )

    if not command or not exact_absolute_suffix(
        command[0], ("build-vm", "nodrop_bpf_ctl")
    ):
        raise ValidationError("NoDrop collector command executable is invalid")
    fixed_tokens = {
        1: "start",
        2: "--mode",
        3: "global",
        4: "--uid",
        5: "all",
        6: "--data-snaplen",
        7: str(SYSDIG_SNAPLEN),
        8: "--ring-size-mb",
        9: "8",
        10: "--state-file",
        12: "--stats-file",
        14: "--log-file",
        16: "--output-dir",
        17: "/tmp/nodrop",
        18: "--nodrop-bin",
    }
    if len(command) != 20 or any(
        command[index] != expected for index, expected in fixed_tokens.items()
    ):
        raise ValidationError(
            "NoDrop collector command differs from the exact global contract"
        )
    for index, filename in (
        (11, "nodrop_bpf.state"),
        (13, "nodrop_bpf.stats.env"),
        (15, "collector.log"),
    ):
        if not exact_absolute_suffix(
            command[index], ("cases", case_dir.name, filename)
        ):
            raise ValidationError(
                f"NoDrop collector command path drifted for {command[index - 1]}"
            )
    if not exact_absolute_suffix(command[19], ("build-vm", "nodrop")):
        raise ValidationError("NoDrop collector binary path drifted")


def validate_sysdig_collector_command(
    command: list[str], mode: str, case_dir: Path
) -> None:
    executable = Path(command[0]) if command else Path()
    if (
        not command
        or not executable.is_absolute()
        or ".." in executable.parts
        or executable.parts[-2:] != ("sysdig-artifacts", "sysdig")
    ):
        raise ValidationError("Sysdig collector command executable is invalid")
    expected = ["-v", "-s", str(SYSDIG_SNAPLEN), "-w"]
    if mode == "sysdig-modern-bpf":
        expected.insert(0, "--modern-bpf")
    elif mode != "sysdig-kmod":
        raise ValidationError(f"unexpected Sysdig collector mode: {mode}")
    if len(command) != len(expected) + 2 or command[1:-1] != expected:
        raise ValidationError(
            f"Sysdig {mode} command differs from the exact unfiltered contract"
        )
    capture = Path(command[-1])
    if (
        not capture.is_absolute()
        or ".." in capture.parts
        or capture.parts[-3:] != ("cases", case_dir.name, "capture.scap")
    ):
        raise ValidationError(f"Sysdig {mode} capture path drifted from its case")


def validate_sysdig_nginx_case(
    case_dir: Path,
    case_relative: Path,
    row: dict[str, str],
    artifact_by_path: dict[str, dict[str, Any]],
    provision: dict[str, Any],
) -> None:
    """Validate the case-owned Nginx document and retained wrk evidence."""

    case_text = case_relative.as_posix()
    label = f"Sysdig Nginx case {case_text}"

    def require_case_suffix(value: object, suffix: tuple[str, ...], field: str) -> None:
        absolute, parts = recorded_path_parts(value, f"{label} {field}")
        expected = ("cases", case_dir.name, *suffix)
        if not absolute or parts[-len(expected) :] != expected:
            raise ValidationError(
                f"{label} {field} does not identify {'/'.join(expected)}"
            )

    def require_case_artifact(relative: str, role: str) -> None:
        path = f"{case_text}/{relative}"
        item = artifact_by_path.get(path)
        if (
            not isinstance(item, dict)
            or item.get("role") != role
            or item.get("retained") != "yes"
        ):
            raise ValidationError(
                f"{label} artifact is missing or has the wrong role: {path}"
            )

    expected_artifacts = {
        "nginx-prefix/html/test.html": "nginx-document-root",
        "nginx.conf": "nginx-config",
        "nginx.document-root.json": "nginx-document-proof",
        "workload.stdout.log": "nginx-wrk-stdout",
        "workload.stderr.log": "nginx-wrk-stderr",
    }
    for relative, role in expected_artifacts.items():
        require_case_artifact(relative, role)

    if stat.S_IMODE(case_dir.lstat().st_mode) != 0o755:
        raise ValidationError(f"{label} directory mode is not 0755")
    for relative in SYSDIG_NGINX_RUNTIME_DIRECTORIES:
        directory = case_dir / relative
        require_plain_directory(directory, f"{label} {relative}")
        if stat.S_IMODE(directory.lstat().st_mode) != 0o755:
            raise ValidationError(f"{label} {relative} mode is not 0755")

    document_path = case_dir / "nginx-prefix/html/test.html"
    config_path = case_dir / "nginx.conf"
    proof_path = case_dir / "nginx.document-root.json"
    stdout_path = case_dir / "workload.stdout.log"
    stderr_path = case_dir / "workload.stderr.log"
    for path, name in (
        (document_path, "document"),
        (config_path, "configuration"),
        (proof_path, "document proof"),
        (case_dir / "nginx.command.txt", "Nginx command"),
        (stdout_path, "wrk stdout"),
        (stderr_path, "wrk stderr"),
    ):
        require_regular_file(path, f"{label} {name}")
    if stat.S_IMODE(document_path.lstat().st_mode) != 0o644:
        raise ValidationError(f"{label} document mode is not 0644")
    if stat.S_IMODE(config_path.lstat().st_mode) != 0o644:
        raise ValidationError(f"{label} configuration mode is not 0644")

    proof = read_json(proof_path, f"{label} document proof")
    if set(proof) != {
        "schema",
        "status",
        "error",
        "source",
        "worker",
        "runtime_directories",
        "document_root",
        "document",
        "http_probe",
    } or (
        proof.get("schema") != SYSDIG_NGINX_DOCUMENT_PROOF_SCHEMA
        or proof.get("status") != "verified"
        or proof.get("error") != ""
    ):
        raise ValidationError(f"{label} document proof is not verified")

    worker = proof.get("worker")
    if not isinstance(worker, dict) or set(worker) != {
        "user",
        "group",
        "uid",
        "gid",
        "authentication",
    }:
        raise ValidationError(f"{label} worker identity is malformed")
    name_pattern = r"[A-Za-z_][A-Za-z0-9_.-]*[$]?"
    uid = worker.get("uid")
    gid = worker.get("gid")
    if (
        re.fullmatch(name_pattern, str(worker.get("user", ""))) is None
        or re.fullmatch(name_pattern, str(worker.get("group", ""))) is None
        or isinstance(uid, bool)
        or not isinstance(uid, int)
        or uid <= 0
        or isinstance(gid, bool)
        or not isinstance(gid, int)
        or gid <= 0
        or worker.get("authentication")
        != "sudo-caller-matches-repository-and-bundle-owner"
    ):
        raise ValidationError(f"{label} worker identity is not authenticated")

    source = proof.get("source")
    provision_document = provision.get("workloads", {}).get("nginx_html")
    if (
        not isinstance(source, dict)
        or set(source) != {"path", "bytes", "sha256"}
        or not isinstance(provision_document, dict)
        or source.get("path") != "workloads/nginx-html/test.html"
        or source.get("bytes") != provision_document.get("bytes")
        or source.get("sha256") != provision_document.get("sha256")
    ):
        raise ValidationError(f"{label} source document identity is stale")

    directory_rows = proof.get("runtime_directories")
    if not isinstance(directory_rows, list) or len(directory_rows) != len(
        SYSDIG_NGINX_RUNTIME_DIRECTORIES
    ):
        raise ValidationError(f"{label} runtime-directory proof is incomplete")
    directory_by_path: dict[str, dict[str, Any]] = {}
    for item in directory_rows:
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "mode", "uid", "gid"}
            or item.get("path") not in SYSDIG_NGINX_RUNTIME_DIRECTORIES
            or item.get("mode") != "0755"
            or item.get("uid") != uid
            or item.get("gid") != gid
            or str(item.get("path")) in directory_by_path
        ):
            raise ValidationError(f"{label} runtime-directory proof is malformed")
        directory_by_path[str(item["path"])] = item
    if set(directory_by_path) != set(SYSDIG_NGINX_RUNTIME_DIRECTORIES):
        raise ValidationError(f"{label} runtime-directory inventory is incomplete")
    if proof.get("document_root") != directory_by_path["nginx-prefix/html"]:
        raise ValidationError(f"{label} document-root proof is stale")

    document = proof.get("document")
    if (
        not isinstance(document, dict)
        or set(document) != {"path", "mode", "uid", "gid", "bytes", "sha256"}
        or document.get("path") != "nginx-prefix/html/test.html"
        or document.get("mode") != "0644"
        or document.get("uid") != uid
        or document.get("gid") != gid
        or document.get("bytes") != source.get("bytes")
        or document.get("sha256") != source.get("sha256")
        or document.get("bytes") != document_path.stat().st_size
        or document.get("sha256") != file_sha256(document_path, f"{label} document")
    ):
        raise ValidationError(f"{label} case-owned document identity is stale")

    probe = proof.get("http_probe")
    attempts = probe.get("attempts") if isinstance(probe, dict) else None
    if (
        not isinstance(probe, dict)
        or set(probe)
        != {"url", "attempts", "status_code", "body_bytes", "body_sha256"}
        or probe.get("url") != "http://127.0.0.1:8089/test.html"
        or isinstance(attempts, bool)
        or not isinstance(attempts, int)
        or attempts <= 0
        or probe.get("status_code") != 200
        or probe.get("body_bytes") != document.get("bytes")
        or probe.get("body_sha256") != document.get("sha256")
    ):
        raise ValidationError(f"{label} HTTP document probe is incomplete")

    try:
        config_text = config_path.read_text(encoding="utf-8")
        nginx_command = shlex.split(
            (case_dir / "nginx.command.txt").read_text(encoding="utf-8")
        )
        workload_command = shlex.split(
            (case_dir / "workload.command.txt").read_text(encoding="utf-8")
        )
    except (OSError, ValueError) as exc:
        raise ValidationError(f"cannot parse {label} commands: {exc}") from exc
    if "sysdig-artifacts" in config_text or "workloads/nginx-html" in config_text:
        raise ValidationError(f"{label} configuration references the shared bundle")
    root_directives = re.findall(r"^\s*root\s+([^;\s]+);\s*$", config_text, re.MULTILINE)
    user_directives = re.findall(
        r"^\s*user\s+([^;\s]+)\s+([^;\s]+);\s*$", config_text, re.MULTILINE
    )
    if len(root_directives) != 1:
        raise ValidationError(f"{label} configuration root directive is ambiguous")
    require_case_suffix(
        root_directives[0], ("nginx-prefix", "html"), "configuration root"
    )
    if user_directives != [(worker["user"], worker["group"])]:
        raise ValidationError(f"{label} configuration worker identity is stale")

    if len(nginx_command) != 7:
        raise ValidationError(f"{label} Nginx command differs from the fixed contract")
    prefix_argument = nginx_command[2]
    if not prefix_argument.endswith("/") or prefix_argument.endswith("//"):
        raise ValidationError(f"{label} Nginx prefix is not directory-qualified")
    require_case_suffix(
        prefix_argument[:-1], ("nginx-prefix",), "Nginx prefix"
    )
    require_case_suffix(nginx_command[4], ("nginx.conf",), "Nginx configuration")
    nginx_executable = Path(nginx_command[0])
    if (
        not nginx_executable.is_absolute()
        or ".." in nginx_executable.parts
        or nginx_executable.parts[-3:] != ("sysdig-artifacts", "workloads", "nginx")
        or nginx_command[1] != "-p"
        or nginx_command[3] != "-c"
        or nginx_command[5:] != ["-g", "daemon off; master_process on;"]
    ):
        raise ValidationError(f"{label} Nginx command differs from the fixed contract")

    if len(workload_command) != 11:
        raise ValidationError(f"{label} wrk command differs from the fixed contract")
    wrk_executable = Path(workload_command[0])
    wrk_script = Path(workload_command[3])
    if (
        not wrk_executable.is_absolute()
        or ".." in wrk_executable.parts
        or wrk_executable.parts[-3:] != ("sysdig-artifacts", "workloads", "wrk")
        or workload_command[1:3] != ["--latency", "-s"]
        or not wrk_script.is_absolute()
        or ".." in wrk_script.parts
        or wrk_script.parts[-3:] != ("scripts", "tests", "wrk_latency.lua")
        or workload_command[4:]
        != ["-t", "4", "-c", "200", "-d", "6s", probe["url"]]
    ):
        raise ValidationError(f"{label} wrk command differs from the fixed contract")

    try:
        stdout = stdout_path.read_text(encoding="utf-8")
        stderr = stderr_path.read_text(encoding="utf-8")
        parsed = sysdig_comparison_module().parse_wrk_output(
            stdout + "\n" + stderr
        )
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValidationError(f"{label} retained wrk evidence is invalid: {exc}") from exc
    observed = {
        "throughput_metric": parsed.throughput_metric,
        "latency_method": parsed.latency_method,
    }
    if any(row[field] != value for field, value in observed.items()):
        raise ValidationError(f"{label} retained wrk labels differ from raw_runs.tsv")
    for field, value in (
        ("throughput_value", parsed.throughput_value),
        ("latency_p50_us", parsed.latency_p50_us),
        ("latency_p95_us", parsed.latency_p95_us),
        ("latency_p99_us", parsed.latency_p99_us),
    ):
        recorded = sysdig_number(row[field], f"{label} {field}")
        if recorded is None or not math.isclose(recorded, value, rel_tol=0.0, abs_tol=1e-9):
            raise ValidationError(
                f"{label} retained wrk {field} differs from raw_runs.tsv"
            )


def require_sysdig_case_artifact(
    artifact_by_path: dict[str, dict[str, Any]],
    relative: Path,
    *,
    role: str,
    label: str,
) -> dict[str, Any]:
    path = relative.as_posix()
    item = artifact_by_path.get(path)
    if (
        not isinstance(item, dict)
        or item.get("role") != role
        or item.get("retained") != "yes"
    ):
        raise ValidationError(
            f"{label} is not bound to artifact_manifest.json as role {role}"
        )
    return item


def read_strict_key_values(path: Path, label: str) -> dict[str, str]:
    require_regular_file(path, label)
    try:
        lines = path.read_text(encoding="utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot read {label}: {exc}") from exc
    values: dict[str, str] = {}
    for line_number, line in enumerate(lines, start=1):
        if not line or "=" not in line:
            raise ValidationError(f"{label} line {line_number} is malformed")
        key, value = line.split("=", 1)
        if not key or key in values:
            raise ValidationError(f"{label} line {line_number} is duplicate or empty")
        values[key] = value
    return values


def validate_sysdig_nodrop_state_before_stop(
    result_dir: Path,
    case_relative: Path,
    artifact_by_path: dict[str, dict[str, Any]],
) -> dict[str, int | str]:
    relative = case_relative / "state.before-stop.env"
    label = f"NoDrop case {case_relative} pre-stop state"
    require_sysdig_case_artifact(
        artifact_by_path,
        relative,
        role="nodrop-state-before-stop",
        label=label,
    )
    values = read_strict_key_values(result_dir / relative, label)
    required = {
        "collector_pid",
        "collector_start_ticks",
        "run_id",
        "mode",
        "target_pid",
        "target_uid",
        "ring_size_mb",
        "target_comm",
        "stats_file",
        "log_file",
        "completion_receipt",
        "bpffs_dir",
        "nodrop_bin",
        "output_dir",
        "lua_path",
    }
    if set(values) != required:
        raise ValidationError(f"{label} field set differs")
    collector_pid = sysdig_unsigned(values["collector_pid"], f"{label} PID")
    collector_start_ticks = sysdig_unsigned(
        values["collector_start_ticks"], f"{label} start ticks"
    )
    run_id = values["run_id"]
    if (
        collector_pid <= 0
        or collector_start_ticks <= 0
        or re.fullmatch(r"[0-9a-f]{32}", run_id) is None
        or values["mode"] != "2"
        or values["target_pid"] != "0"
        or values["target_uid"] != str(2**32 - 1)
        or values["ring_size_mb"] != "8"
        or values["target_comm"] != ""
        or values["bpffs_dir"] != "/sys/fs/bpf/nodrop_bpf"
        or values["output_dir"] != "/tmp/nodrop"
        or values["lua_path"] != ""
        or values["completion_receipt"]
        != f"/tmp/nodrop_bpf/collector-{run_id}.completion.env"
    ):
        raise ValidationError(f"{label} global collector identity is invalid")
    for field, basename in (
        ("stats_file", "nodrop_bpf.stats.env"),
        ("log_file", "collector.log"),
    ):
        validate_recorded_case_file(
            values[field],
            case_relative=case_relative,
            basename=basename,
            label=f"{label} {field}",
        )
    nodrop_bin = Path(values["nodrop_bin"])
    if (
        not nodrop_bin.is_absolute()
        or ".." in nodrop_bin.parts
        or nodrop_bin.parts[-2:] != ("build-vm", "nodrop")
    ):
        raise ValidationError(f"{label} NoDrop binary identity is invalid")
    return {
        "collector_pid": collector_pid,
        "collector_start_ticks": collector_start_ticks,
        "run_id": run_id,
    }


def validate_sysdig_nodrop_drain_settle(
    result_dir: Path,
    case_relative: Path,
    artifact_by_path: dict[str, dict[str, Any]],
    state: dict[str, int | str],
    *,
    stop_attempt: int,
    collector_log: bytes,
) -> None:
    relative = case_relative / "collector.drain-settle.json"
    label = f"NoDrop case {case_relative} collector drain settle"
    require_sysdig_case_artifact(
        artifact_by_path,
        relative,
        role="nodrop-drain-settle",
        label=label,
    )
    value = read_json(result_dir / relative, label)
    expected_fields = {
        "schema",
        "status",
        "collector_pid",
        "collector_start_ticks",
        "run_id",
        "stop_attempt",
        "drain_evidence",
        "collector_log",
        "phase_timeouts_sec",
        "phase_elapsed_ms",
        "sys_exit_detached_line",
        "sys_exit_detached_prefix_bytes",
        "sys_exit_detached_prefix_sha256",
        "timeout_phase",
        "elapsed_ms",
        "samples",
    }
    if set(value) != expected_fields:
        raise ValidationError(f"{label} field set differs")

    def nonnegative_integer(item: object, field: str) -> int:
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ValidationError(f"{label} {field} is not a non-negative integer")
        return item

    collector_pid = nonnegative_integer(
        value.get("collector_pid"), "collector_pid"
    )
    collector_start_ticks = nonnegative_integer(
        value.get("collector_start_ticks"), "collector_start_ticks"
    )
    recorded_stop_attempt = nonnegative_integer(
        value.get("stop_attempt"), "stop_attempt"
    )
    if (
        value.get("schema") != SYSDIG_NODROP_DRAIN_SETTLE_SCHEMA
        or value.get("status") != "settled"
        or collector_pid <= 0
        or collector_start_ticks <= 0
        or collector_pid != state["collector_pid"]
        or collector_start_ticks != state["collector_start_ticks"]
        or value.get("run_id") != state["run_id"]
        or recorded_stop_attempt <= 0
        or recorded_stop_attempt != stop_attempt
        or value.get("collector_log") != "collector.log"
        or value.get("timeout_phase") != ""
    ):
        raise ValidationError(f"{label} identity/status is invalid")
    validate_recorded_case_file(
        value.get("drain_evidence"),
        case_relative=case_relative,
        basename=f"nodrop-drain-{stop_attempt:02d}.json",
        label=f"{label} drain evidence",
    )

    phase_timeouts = value.get("phase_timeouts_sec")
    if (
        not isinstance(phase_timeouts, dict)
        or set(phase_timeouts) != set(SYSDIG_NODROP_DRAIN_SETTLE_PHASES)
    ):
        raise ValidationError(f"{label} phase timeout field set differs")
    timeout_ms: dict[str, float] = {}
    for phase in SYSDIG_NODROP_DRAIN_SETTLE_PHASES:
        timeout = phase_timeouts[phase]
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(float(timeout))
            or float(timeout) != 180.0
        ):
            raise ValidationError(f"{label} {phase} timeout differs")
        timeout_ms[phase] = float(timeout) * 1000.0

    phase_elapsed = value.get("phase_elapsed_ms")
    if (
        not isinstance(phase_elapsed, dict)
        or set(phase_elapsed) != set(SYSDIG_NODROP_DRAIN_SETTLE_PHASES)
    ):
        raise ValidationError(f"{label} phase elapsed field set differs")
    recorded_phase_elapsed = {
        phase: nonnegative_integer(
            phase_elapsed[phase], f"phase_elapsed_ms.{phase}"
        )
        for phase in SYSDIG_NODROP_DRAIN_SETTLE_PHASES
    }
    for phase, elapsed in recorded_phase_elapsed.items():
        if elapsed >= timeout_ms[phase]:
            raise ValidationError(
                f"{label} accepted completion reached the {phase} timeout"
            )
    elapsed_ms = nonnegative_integer(value.get("elapsed_ms"), "elapsed_ms")

    try:
        collector_lines = collector_log.decode(
            "utf-8", errors="strict"
        ).splitlines()
    except UnicodeError as exc:
        raise ValidationError(f"{label} collector log is not UTF-8") from exc
    collector_chunks = collector_log.splitlines(keepends=True)
    if len(collector_chunks) != len(collector_lines):
        raise ValidationError(f"{label} collector log line framing is ambiguous")
    marker = "nodrop-bpf-drain=sys-exit-detached"
    marker_lines = [
        index
        for index, line in enumerate(collector_lines, start=1)
        if line == marker
    ]
    if len(marker_lines) != 1:
        raise ValidationError(f"{label} collector log marker count differs")
    marker_line = marker_lines[0]
    if not collector_chunks[marker_line - 1].endswith(b"\n"):
        raise ValidationError(f"{label} collector log marker is not a complete line")
    marker_prefix = b"".join(collector_chunks[:marker_line])
    marker_prefix_digest = hashlib.sha256(marker_prefix).hexdigest()
    recorded_marker_line = nonnegative_integer(
        value.get("sys_exit_detached_line"), "sys_exit_detached_line"
    )
    recorded_prefix_bytes = nonnegative_integer(
        value.get("sys_exit_detached_prefix_bytes"),
        "sys_exit_detached_prefix_bytes",
    )
    if (
        recorded_marker_line <= 0
        or recorded_prefix_bytes <= 0
        or recorded_marker_line != marker_line
        or recorded_prefix_bytes != len(marker_prefix)
        or value.get("sys_exit_detached_prefix_sha256")
        != marker_prefix_digest
    ):
        raise ValidationError(
            f"{label} sys-exit-detached prefix differs from collector.log"
        )

    samples = value.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValidationError(f"{label} has no bounded completion samples")
    sample_fields = {
        "phase",
        "elapsed_ms",
        "phase_elapsed_ms",
        "collector_state",
        "receipt_ready",
        "sys_exit_detached",
    }
    phase_index = 0
    phase_seen = {phase: False for phase in SYSDIG_NODROP_DRAIN_SETTLE_PHASES}
    last_elapsed = -1
    last_phase_elapsed = {
        phase: -1 for phase in SYSDIG_NODROP_DRAIN_SETTLE_PHASES
    }
    receipt_seen = False
    terminal_collector_seen = False
    armed_marker_samples = 0
    stop_phase_origin: int | None = None
    for index, sample in enumerate(samples, start=1):
        if (
            not isinstance(sample, dict)
            or set(sample) != sample_fields
            or sample.get("phase")
            not in SYSDIG_NODROP_DRAIN_SETTLE_PHASES
            or not isinstance(sample.get("collector_state"), str)
            or (
                sample["collector_state"] != "gone"
                and re.fullmatch(r"[RSDTtXZxKWPI]", sample["collector_state"])
                is None
            )
            or not isinstance(sample.get("receipt_ready"), bool)
            or not isinstance(sample.get("sys_exit_detached"), bool)
        ):
            raise ValidationError(f"{label} sample {index} is malformed")
        phase = str(sample["phase"])
        current_phase_index = SYSDIG_NODROP_DRAIN_SETTLE_PHASES.index(phase)
        if current_phase_index < phase_index or current_phase_index > phase_index + 1:
            raise ValidationError(f"{label} sample {index} phase order regressed")
        if current_phase_index == phase_index + 1:
            phase_index = current_phase_index
        phase_seen[phase] = True

        sample_elapsed = nonnegative_integer(
            sample.get("elapsed_ms"), f"sample {index} elapsed_ms"
        )
        sample_phase_elapsed = nonnegative_integer(
            sample.get("phase_elapsed_ms"),
            f"sample {index} phase_elapsed_ms",
        )
        if (
            sample_elapsed < last_elapsed
            or sample_phase_elapsed < last_phase_elapsed[phase]
            or sample_phase_elapsed >= timeout_ms[phase]
        ):
            raise ValidationError(
                f"{label} sample {index} elapsed evidence is not bounded/monotonic"
            )
        last_elapsed = sample_elapsed
        last_phase_elapsed[phase] = sample_phase_elapsed
        if phase == "armed_pairing":
            if sample_elapsed != sample_phase_elapsed:
                raise ValidationError(
                    f"{label} sample {index} armed elapsed origins differ"
                )
        else:
            origin = sample_elapsed - sample_phase_elapsed
            if origin < 0:
                raise ValidationError(
                    f"{label} sample {index} stop phase elapsed exceeds total"
                )
            if stop_phase_origin is None:
                stop_phase_origin = origin
            elif abs(origin - stop_phase_origin) > 1:
                raise ValidationError(
                    f"{label} stop phase clock origin drifted"
                )

        marker_seen = bool(sample["sys_exit_detached"])
        if phase == "armed_pairing":
            if marker_seen:
                armed_marker_samples += 1
                if index != len(samples) and samples[index].get("phase") != (
                    "stop_and_receipt"
                ):
                    raise ValidationError(
                        f"{label} marker observation did not transition phases"
                    )
            elif armed_marker_samples:
                raise ValidationError(
                    f"{label} sys-exit-detached observation regressed"
                )
            elif sample["collector_state"] in {"gone", "Z"}:
                raise ValidationError(
                    f"{label} collector exited before sys-exit-detached"
                )
        elif not marker_seen:
            raise ValidationError(
                f"{label} stop-and-receipt sample predates sys-exit-detached"
            )

        if receipt_seen and sample["receipt_ready"] is not True:
            raise ValidationError(f"{label} receipt readiness regressed")
        receipt_seen = bool(sample["receipt_ready"])
        collector_terminal = sample["collector_state"] in {"gone", "Z"}
        if terminal_collector_seen and not collector_terminal:
            raise ValidationError(f"{label} collector liveness regressed")
        terminal_collector_seen = collector_terminal

    if (
        not all(phase_seen.values())
        or phase_index != len(SYSDIG_NODROP_DRAIN_SETTLE_PHASES) - 1
        or armed_marker_samples != 1
        or stop_phase_origin is None
    ):
        raise ValidationError(f"{label} does not prove both ordered phases")

    final = samples[-1]
    if (
        final["collector_state"] not in {"gone", "Z"}
        or final["receipt_ready"] is not True
        or final["sys_exit_detached"] is not True
    ):
        raise ValidationError(
            f"{label} does not prove natural collector exit plus a ready receipt"
        )
    if (
        recorded_phase_elapsed["armed_pairing"]
        != last_phase_elapsed["armed_pairing"]
        or recorded_phase_elapsed["stop_and_receipt"]
        != last_phase_elapsed["stop_and_receipt"]
        or elapsed_ms != last_elapsed
        or abs(
            recorded_phase_elapsed["armed_pairing"] - stop_phase_origin
        )
        > 1
        or abs(
            elapsed_ms
            - sum(recorded_phase_elapsed.values())
        )
        > 1
    ):
        raise ValidationError(f"{label} derived elapsed fields differ from samples")


def validate_sysdig_nodrop_completion_receipt(
    result_dir: Path,
    case_dir: Path,
    case_relative: Path,
    row: dict[str, str],
    artifact_by_path: dict[str, dict[str, Any]],
    capture_events: int,
    expected_run_id: str,
) -> None:
    relative = case_relative / "collector.completion.env"
    require_sysdig_case_artifact(
        artifact_by_path,
        relative,
        role="nodrop-completion-receipt",
        label=f"NoDrop case {case_relative} completion receipt",
    )
    values = read_strict_key_values(
        result_dir / relative,
        f"NoDrop case {case_relative} completion receipt",
    )
    expected_fields = {
        "schema",
        "run_id",
        "status",
        *SYSDIG_NODROP_COMPLETION_NUMERIC_FIELDS,
    }
    if set(values) != expected_fields:
        raise ValidationError(
            f"NoDrop completion receipt field set differs in {case_relative}"
        )
    if (
        values.get("schema") != SYSDIG_NODROP_COMPLETION_SCHEMA
        or re.fullmatch(r"[0-9a-f]{32}", values.get("run_id", "")) is None
        or values.get("run_id") != expected_run_id
        or values.get("status") != "success"
    ):
        raise ValidationError(
            f"NoDrop completion receipt identity is invalid in {case_relative}"
        )
    counters = {
        field: sysdig_unsigned(
            values[field], f"NoDrop completion receipt {case_relative} {field}"
        )
        for field in SYSDIG_NODROP_COMPLETION_NUMERIC_FIELDS
    }
    row_fields = {
        "ebpf_seen": "ebpf_seen",
        "ebpf_emitted": "ebpf_emitted",
        "ebpf_dropped": "ebpf_dropped",
        "ebpf_skipped": "skipped",
        "ebpf_filtered": "filtered",
        "ebpf_attach_fail": "attach_fail",
        "threadlet_seen": "threadlet_seen",
        "threadlet_emitted": "threadlet_emitted",
        "threadlet_dropped": "threadlet_dropped",
        "threadlet_invariant_violation": "invariant_violation",
    }
    for receipt_field, row_field in row_fields.items():
        if counters[receipt_field] != sysdig_unsigned(
            row[row_field], f"NoDrop raw row {case_relative} {row_field}"
        ):
            raise ValidationError(
                f"NoDrop completion receipt differs from raw_runs.tsv in "
                f"{case_relative}: {receipt_field}"
            )
    zero_fields = (
        "ebpf_dropped",
        "ebpf_skipped",
        "ebpf_filtered",
        "ebpf_attach_fail",
        "threadlet_dropped",
        "threadlet_skipped",
        "threadlet_filtered",
        "threadlet_active_threads",
        "threadlet_invariant_violation",
        "enabled",
        "runtime_state",
        "nodrop_bpf_gate",
        "active_threads",
    )
    if any(counters[field] != 0 for field in zero_fields):
        raise ValidationError(
            f"NoDrop completion receipt is not lossless and disabled in {case_relative}"
        )
    if counters["threadlet_flush_stop"] != 1:
        raise ValidationError(
            f"NoDrop completion receipt has no exact stop flush in {case_relative}"
        )
    if not (
        counters["ebpf_seen"]
        == counters["ebpf_emitted"]
        == counters["threadlet_seen"]
        == counters["threadlet_emitted"]
        == capture_events
    ):
        raise ValidationError(
            f"NoDrop receipt/raw-line/threadlet conservation failed in {case_relative}"
        )


def sysdig_nodrop_armed_tids(value: object, label: str) -> tuple[int, ...]:
    if not isinstance(value, list) or any(
        isinstance(tid, bool) or not isinstance(tid, int) or tid <= 0
        for tid in value
    ):
        raise ValidationError(f"{label} armed TID set is invalid")
    tids = tuple(value)
    if tuple(sorted(set(tids))) != tids:
        raise ValidationError(f"{label} armed TID set is not sorted and unique")
    return tids


def validate_sysdig_nodrop_task_candidates(
    value: object, tids: tuple[int, ...], label: str
) -> None:
    if not isinstance(value, list) or any(
        not isinstance(item, dict)
        or isinstance(item.get("tid"), bool)
        or not isinstance(item.get("tid"), int)
        for item in value
    ):
        raise ValidationError(f"{label} task candidates are malformed")
    if tuple(int(item["tid"]) for item in value) != tids:
        raise ValidationError(f"{label} task candidates differ from the armed set")


def sysdig_nodrop_task_candidate_stable_identity(
    value: object, label: str
) -> tuple[int, int, str, str, int, int]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} task candidate is missing")
    numeric_fields = ("tid", "start_ticks", "exe_dev", "exe_ino")
    text_fields = ("comm", "exe")
    if any(
        isinstance(value.get(field), bool)
        or not isinstance(value.get(field), int)
        or int(value[field]) <= 0
        for field in numeric_fields
    ) or any(
        not isinstance(value.get(field), str)
        or not str(value[field]).strip()
        for field in text_fields
    ):
        raise ValidationError(f"{label} stable task identity is incomplete")
    return (
        int(value["tid"]),
        int(value["start_ticks"]),
        str(value["comm"]),
        str(value["exe"]),
        int(value["exe_dev"]),
        int(value["exe_ino"]),
    )


def sysdig_nodrop_matching_task_candidate(
    value: object, tid: int, label: str
) -> dict[str, Any]:
    if not isinstance(value, list):
        raise ValidationError(f"{label} task candidates are missing")
    matches = [
        item
        for item in value
        if isinstance(item, dict)
        and not isinstance(item.get("tid"), bool)
        and item.get("tid") == tid
    ]
    if len(matches) != 1:
        raise ValidationError(f"{label} has no unique matching task candidate")
    return matches[0]


def validate_sysdig_nodrop_singleton_task_continuity(
    value: dict[str, Any],
    tid: int,
    label: str,
    *,
    require_initial_selected: bool,
) -> tuple[int, int, str, str, int, int]:
    passive_final = value.get("passive_final")
    if not isinstance(passive_final, dict):
        raise ValidationError(f"{label} singleton passive final is missing")
    candidates: list[tuple[str, object]] = []
    if require_initial_selected:
        candidates.append(
            ("initial selected", value.get("initial_task_candidate"))
        )
    candidates.extend(
        (
            (
                "initial snapshot",
                sysdig_nodrop_matching_task_candidate(
                    value.get("initial_task_candidates"),
                    tid,
                    f"{label} initial",
                ),
            ),
            (
                "passive snapshot",
                sysdig_nodrop_matching_task_candidate(
                    value.get("passive_task_candidates"),
                    tid,
                    f"{label} passive",
                ),
            ),
            (
                "passive final",
                sysdig_nodrop_matching_task_candidate(
                    passive_final.get("task_candidates"),
                    tid,
                    f"{label} passive final",
                ),
            ),
            ("terminal", value.get("task_candidate")),
        )
    )
    passive_poll = value.get("passive_poll")
    if isinstance(passive_poll, list):
        for sample, row in enumerate(passive_poll, start=1):
            if not isinstance(row, dict) or "task_candidates" not in row:
                continue
            task_candidates = row.get("task_candidates")
            if not isinstance(task_candidates, list):
                continue
            if any(
                isinstance(candidate, dict)
                and candidate.get("tid") == tid
                for candidate in task_candidates
            ):
                candidates.append(
                    (
                        f"passive poll {sample}",
                        sysdig_nodrop_matching_task_candidate(
                            task_candidates,
                            tid,
                            f"{label} passive poll {sample}",
                        ),
                    )
                )
    identities = [
        sysdig_nodrop_task_candidate_stable_identity(
            candidate, f"{label} {candidate_label}"
        )
        for candidate_label, candidate in candidates
    ]
    if any(identity != identities[0] for identity in identities[1:]):
        raise ValidationError(f"{label} singleton task identity drifted")
    return identities[0]


def validate_sysdig_nodrop_armed_snapshot(
    value: object,
    label: str,
    *,
    task_candidates: bool = False,
) -> tuple[tuple[int, ...], tuple[int, int | None, str]]:
    if not isinstance(value, dict):
        raise ValidationError(f"{label} armed snapshot is missing")
    required = {
        "map_id",
        "btf_id",
        "armed_count",
        "armed_tids",
        "armed_tids_sha256",
        "owner_proof",
    }
    allowed = set(required)
    if task_candidates:
        required.add("task_candidates")
        allowed.update({"task_candidates", "snapshot_status"})
    if not required.issubset(value) or not set(value).issubset(allowed):
        raise ValidationError(f"{label} armed snapshot field set differs")
    map_id = value.get("map_id")
    btf_id = value.get("btf_id")
    owner = value.get("owner_proof")
    if (
        isinstance(map_id, bool)
        or not isinstance(map_id, int)
        or map_id <= 0
        or (
            btf_id is not None
            and (
                isinstance(btf_id, bool)
                or not isinstance(btf_id, int)
                or btf_id <= 0
            )
        )
        or owner not in {"bpftool-pids", "proc-fdinfo-map-id"}
    ):
        raise ValidationError(f"{label} armed-map identity is invalid")
    tids = sysdig_nodrop_armed_tids(value.get("armed_tids"), label)
    if value.get("armed_count") != len(tids):
        raise ValidationError(f"{label} armed count differs from its TID set")
    digest = hashlib.sha256(
        ",".join(str(tid) for tid in tids).encode("ascii")
    ).hexdigest()
    if value.get("armed_tids_sha256") != digest:
        raise ValidationError(f"{label} armed TID digest is stale")
    if task_candidates:
        validate_sysdig_nodrop_task_candidates(
            value.get("task_candidates"), tids, label
        )
        if "snapshot_status" in value and (
            value.get("snapshot_status") != "collector-exited-map-unavailable"
            or tids
        ):
            raise ValidationError(f"{label} collector-exit snapshot is invalid")
    return tids, (map_id, btf_id, str(owner))


def validate_sysdig_nodrop_journald_proof(
    value: object, label: str
) -> dict[str, Any]:
    expected_fields = {
        "tid",
        "tgid",
        "start_ticks",
        "comm",
        "exe_dev",
        "exe_ino",
        "cgroup",
        "task_state",
        "syscall_nr",
        "syscall_name",
        "epoll_fd",
        "wchan",
        "journal_target_fd",
        "journal_socket_inode",
        "adapter",
    }
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise ValidationError(f"{label} journald proof field set differs")
    numeric = (
        "tid",
        "tgid",
        "start_ticks",
        "exe_dev",
        "exe_ino",
        "syscall_nr",
        "epoll_fd",
        "journal_target_fd",
        "journal_socket_inode",
    )
    if any(
        isinstance(value[field], bool)
        or not isinstance(value[field], int)
        or value[field] <= 0
        for field in numeric
    ) or (
        value.get("comm") != "systemd-journal"
        or value.get("cgroup")
        != "0::/system.slice/systemd-journald.service"
        or value.get("task_state") != "S"
        or value.get("syscall_nr") not in {232, 281, 441}
        or value.get("syscall_name")
        != {232: "epoll_wait", 281: "epoll_pwait", 441: "epoll_pwait2"}[
            int(value["syscall_nr"])
        ]
        or value.get("adapter") != "journald-native-empty-dgram/v1"
        or not isinstance(value.get("wchan"), str)
        or not value["wchan"]
    ):
        raise ValidationError(f"{label} journald proof is not allowlisted")
    return value


def validate_sysdig_nodrop_stop_wait(value: object, label: str) -> dict[str, Any]:
    expected_fields = {
        "pid",
        "start_ticks",
        "task_state",
        "exe_dev",
        "exe_ino",
        "syscall_nr",
        "control_fd",
        "request",
        "control_path",
        "wchan",
        "proof",
    }
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise ValidationError(f"{label} STOP wait proof field set differs")
    numeric = ("pid", "start_ticks", "exe_dev", "exe_ino", "control_fd")
    if any(
        isinstance(value[field], bool)
        or not isinstance(value[field], int)
        or value[field] <= 0
        for field in numeric
    ) or (
        value.get("task_state") != "D"
        or value.get("syscall_nr") != 16
        or value.get("request") != (ord("n") << 8) | 5
        or value.get("control_path") != "/proc/nodrop_bpf"
        or value.get("proof") != "x86-64-stop-recording-ioctl-wait/v1"
        or not isinstance(value.get("wchan"), str)
        or not value["wchan"]
    ):
        raise ValidationError(f"{label} is not an authenticated STOP ioctl wait")
    return value


def validate_sysdig_nodrop_stop_queue_proof(
    value: object,
    *,
    collector_log: bytes,
    state: dict[str, int | str],
    stop_attempt: int,
    label: str,
) -> None:
    expected_fields = {
        "schema",
        "collector_pid",
        "collector_start_ticks",
        "stop_attempt",
        "collector_log",
        "baseline_lines",
        "baseline_bytes",
        "baseline_sha256",
        "sys_exit_detached_line",
        "stop_pending_line",
        "prefix_lines",
        "prefix_bytes",
        "prefix_sha256",
        "proof",
    }
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise ValidationError(f"{label} field set differs")
    numeric_fields = (
        "collector_pid",
        "collector_start_ticks",
        "stop_attempt",
        "baseline_lines",
        "baseline_bytes",
        "sys_exit_detached_line",
        "stop_pending_line",
        "prefix_lines",
        "prefix_bytes",
    )
    if any(
        isinstance(value[field], bool)
        or not isinstance(value[field], int)
        or value[field] <= 0
        for field in numeric_fields
    ) or (
        value.get("schema") != SYSDIG_NODROP_STOP_QUEUE_PROOF_SCHEMA
        or value.get("collector_pid") != state["collector_pid"]
        or value.get("collector_start_ticks")
        != state["collector_start_ticks"]
        or value.get("stop_attempt") != stop_attempt
        or value.get("collector_log") != "collector.log"
        or value.get("proof") != SYSDIG_NODROP_STOP_QUEUE_PROOF
    ):
        raise ValidationError(f"{label} identity is invalid")
    baseline_digest = require_sha256(
        value.get("baseline_sha256"), f"{label} baseline digest"
    )
    prefix_digest = require_sha256(
        value.get("prefix_sha256"), f"{label} prefix digest"
    )
    try:
        text = collector_log.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationError(f"{label} collector log is not UTF-8: {exc}") from exc
    line_bytes = collector_log.splitlines(keepends=True)
    lines = text.splitlines()
    if len(line_bytes) != len(lines):
        raise ValidationError(f"{label} collector log line framing is ambiguous")

    baseline_lines = int(value["baseline_lines"])
    baseline_bytes = int(value["baseline_bytes"])
    sys_exit_line = int(value["sys_exit_detached_line"])
    stop_pending_line = int(value["stop_pending_line"])
    prefix_lines = int(value["prefix_lines"])
    prefix_bytes = int(value["prefix_bytes"])
    if (
        prefix_lines != stop_pending_line
        or not 1 <= sys_exit_line <= baseline_lines < stop_pending_line
        or prefix_lines > len(lines)
        or baseline_lines > len(lines)
        or not line_bytes[baseline_lines - 1].endswith(b"\n")
        or not line_bytes[prefix_lines - 1].endswith(b"\n")
    ):
        raise ValidationError(f"{label} line boundaries/order are invalid")
    baseline_prefix = b"".join(line_bytes[:baseline_lines])
    queue_prefix = b"".join(line_bytes[:prefix_lines])
    if (
        baseline_bytes != len(baseline_prefix)
        or prefix_bytes != len(queue_prefix)
        or baseline_bytes >= prefix_bytes
        or prefix_bytes > len(collector_log)
        or hashlib.sha256(baseline_prefix).hexdigest() != baseline_digest
        or hashlib.sha256(queue_prefix).hexdigest() != prefix_digest
    ):
        raise ValidationError(f"{label} collector-log prefix identity drifted")

    sys_exit_marker = "nodrop-bpf-drain=sys-exit-detached"
    stop_pending_marker = "nodrop-bpf-drain=stop-pending"
    kernel_complete_marker = "nodrop-bpf-drain=kernel-stop-complete"
    new_lines = lines[baseline_lines:stop_pending_line]
    if (
        lines[sys_exit_line - 1] != sys_exit_marker
        or lines[stop_pending_line - 1] != stop_pending_marker
        or not new_lines
        or new_lines[-1] != stop_pending_marker
        or sum(line == stop_pending_marker for line in new_lines) != 1
    ):
        raise ValidationError(f"{label} new stop-pending marker is invalid")
    if kernel_complete_marker in lines[:stop_pending_line]:
        raise ValidationError(f"{label} kernel stop completed before queue proof")
    if any("retry error=" in line for line in lines):
        raise ValidationError(f"{label} collector log contains a retry error")


def validate_sysdig_nodrop_drain_evidence(
    value: dict[str, Any],
    *,
    stop_attempt: int,
    label: str,
    collector_log: bytes,
    state: dict[str, int | str],
) -> str:
    allowed_fields = {
        "schema",
        "stop_attempt",
        "status",
        "adapter",
        "wake_bytes",
        "wake_sequence",
        "initial",
        "initial_task_candidates",
        "initial_task_candidate",
        "task_pre_authenticated",
        "task_pre_authentication_error",
        "task_authentication_error",
        "passive",
        "passive_task_candidates",
        "passive_policy",
        "passive_poll",
        "passive_final",
        "natural_tids",
        "pending_reason",
        "collector_exited",
        "task_candidate",
        "task",
        "pre_send",
        "task_phase1_fresh_pre_send",
        "wake_send_rc",
        "poll",
        "target_identity_unchanged",
        "post_stop_wait",
        "post_stop_wait_recheck",
        "post_stop_wait_changed_fields",
        "post_stop_queue_proof",
        "task_revalidated",
        "pre_second_nudge_armed",
        "task_fresh_pre_send",
        "second_wake_send_rc",
        "post_stop_target_identity_unchanged",
        "error",
    }
    required_fields = {
        "schema",
        "stop_attempt",
        "status",
        "adapter",
        "wake_bytes",
        "wake_sequence",
        "initial",
        "initial_task_candidates",
    }
    if not required_fields.issubset(value) or not set(value).issubset(allowed_fields):
        raise ValidationError(f"{label} drain evidence field set differs")
    status = value.get("status")
    if (
        value.get("schema") != SYSDIG_NODROP_DRAIN_SCHEMA
        or value.get("stop_attempt") != stop_attempt
        or status not in SYSDIG_NODROP_DRAIN_ACCEPTED_WAKE_SEQUENCES
        or value.get("adapter") != "journald-native-empty-dgram/v1"
        or value.get("wake_bytes") != 0
        or "error" in value
    ):
        raise ValidationError(f"{label} drain identity/status is invalid")
    sequence = value.get("wake_sequence")
    if not isinstance(sequence, list) or any(
        not isinstance(item, dict)
        or set(item) != {"phase", "send_rc"}
        or item.get("phase") not in {"armed-marker", "post-stop-task-work"}
        or item.get("send_rc") != 0
        for item in sequence
    ):
        raise ValidationError(f"{label} wake sequence is malformed")
    phases = tuple(str(item["phase"]) for item in sequence)
    if phases not in SYSDIG_NODROP_DRAIN_ACCEPTED_WAKE_SEQUENCES[str(status)]:
        raise ValidationError(f"{label} wake sequence violates the accepted policy")
    if ("armed-marker" in phases) != (value.get("wake_send_rc") == 0):
        raise ValidationError(f"{label} phase-1 wake receipt differs")
    if ("post-stop-task-work" in phases) != (
        value.get("second_wake_send_rc") == 0
    ):
        raise ValidationError(f"{label} phase-2 wake receipt differs")
    if phases and "task_pre_authentication_error" in value:
        raise ValidationError(
            f"{label} wake follows a failed initial task authentication"
        )
    if status != "passive-pending" and "pending_reason" in value:
        raise ValidationError(
            f"{label} non-passive drain carries a pending reason"
        )
    if status != "passive-pending" and "task_authentication_error" in value:
        raise ValidationError(
            f"{label} non-passive drain carries authentication-failure evidence"
        )

    initial_tids, initial_identity = validate_sysdig_nodrop_armed_snapshot(
        value.get("initial"), f"{label} initial"
    )
    validate_sysdig_nodrop_task_candidates(
        value.get("initial_task_candidates"), initial_tids, f"{label} initial"
    )
    if not initial_tids:
        raise ValidationError(f"{label} pending drain has no initial armed task")

    passive_value = value.get("passive")
    if passive_value is None:
        if value.get("collector_exited") is not True or status != "natural":
            raise ValidationError(f"{label} missing passive snapshot is not natural")
        if any(
            field in value
            for field in (
                "passive_task_candidates",
                "passive_policy",
                "passive_poll",
                "passive_final",
            )
        ):
            raise ValidationError(f"{label} has partial passive evidence")
        return str(status)

    passive_tids, passive_identity = validate_sysdig_nodrop_armed_snapshot(
        passive_value, f"{label} passive"
    )
    if passive_identity != initial_identity or not set(passive_tids).issubset(
        initial_tids
    ):
        raise ValidationError(f"{label} passive armed-map identity/set changed")
    validate_sysdig_nodrop_task_candidates(
        value.get("passive_task_candidates"), passive_tids, f"{label} passive"
    )

    terminal_tids = passive_tids
    policy = value.get("passive_policy")
    if policy is not None:
        expected_policy = {
            "timeout_sec": 3.0,
            "poll_interval_sec": 0.1,
            "max_samples": 30,
        }
        if policy != expected_policy or not passive_tids:
            raise ValidationError(f"{label} passive policy differs")
        polls = value.get("passive_poll")
        if not isinstance(polls, list) or len(polls) > 30:
            raise ValidationError(f"{label} passive poll evidence is malformed")
        previous = passive_tids
        previous_elapsed = -1
        for sample, item in enumerate(polls, start=1):
            required = {
                "sample",
                "elapsed_ms",
                "armed_count",
                "armed_tids",
                "armed_tids_sha256",
            }
            if (
                not isinstance(item, dict)
                or not required.issubset(item)
                or not set(item).issubset(required | {"task_candidates"})
                or item.get("sample") != sample
                or isinstance(item.get("elapsed_ms"), bool)
                or not isinstance(item.get("elapsed_ms"), int)
                or not 0 <= int(item["elapsed_ms"]) <= 3000
                or int(item["elapsed_ms"]) < previous_elapsed
            ):
                raise ValidationError(f"{label} passive poll row {sample} is invalid")
            tids = sysdig_nodrop_armed_tids(
                item.get("armed_tids"), f"{label} passive poll row {sample}"
            )
            digest = hashlib.sha256(
                ",".join(str(tid) for tid in tids).encode("ascii")
            ).hexdigest()
            if (
                item.get("armed_count") != len(tids)
                or item.get("armed_tids_sha256") != digest
                or not set(tids).issubset(previous)
            ):
                raise ValidationError(
                    f"{label} passive poll row {sample} grew or is stale"
                )
            task_candidates_present = "task_candidates" in item
            if (
                (tids != previous or (len(initial_tids) == 1 and tids))
                and not task_candidates_present
            ):
                raise ValidationError(
                    f"{label} passive poll row {sample} is missing task candidates"
                )
            if task_candidates_present:
                validate_sysdig_nodrop_task_candidates(
                    item["task_candidates"],
                    tids,
                    f"{label} passive poll row {sample}",
                )
            previous = tids
            previous_elapsed = int(item["elapsed_ms"])
        terminal_tids, final_identity = validate_sysdig_nodrop_armed_snapshot(
            value.get("passive_final"),
            f"{label} passive final",
            task_candidates=True,
        )
        terminal_limit = len(initial_tids) if status == "passive-pending" else 1
        if final_identity != initial_identity or len(terminal_tids) > terminal_limit:
            raise ValidationError(f"{label} passive final identity/set is invalid")
        if value.get("collector_exited") is not True and terminal_tids != previous:
            raise ValidationError(f"{label} passive final differs from the last poll")
        if value.get("collector_exited") is not True and not polls:
            raise ValidationError(f"{label} passive path has no poll sample")
    elif any(field in value for field in ("passive_poll", "passive_final")):
        raise ValidationError(f"{label} passive evidence has no policy")

    natural_tids = sysdig_nodrop_armed_tids(
        value.get("natural_tids"), f"{label} natural"
    )
    expected_natural = tuple(sorted(set(initial_tids) - set(terminal_tids)))
    if natural_tids != expected_natural:
        raise ValidationError(f"{label} natural task set is stale")
    if status == "passive-pending":
        expected_pending_reason = (
            f"armed-map has {len(terminal_tids)} unresolved tasks; "
            "continuing authenticated natural drain without broad wake"
        )
        wake_only_fields = {
            "task",
            "task_pre_authenticated",
            "pre_send",
            "task_phase1_fresh_pre_send",
            "wake_send_rc",
            "poll",
            "target_identity_unchanged",
            "post_stop_wait",
            "post_stop_wait_recheck",
            "post_stop_wait_changed_fields",
            "post_stop_queue_proof",
            "task_revalidated",
            "pre_second_nudge_armed",
            "task_fresh_pre_send",
            "second_wake_send_rc",
            "post_stop_target_identity_unchanged",
        }
        if (
            policy is None
            or not terminal_tids
            or phases
            or value.get("collector_exited") is True
            or any(field in value for field in wake_only_fields)
            or value.get("pending_reason") != expected_pending_reason
        ):
            raise ValidationError(
                f"{label} passive-pending evidence is not read-only and stable"
            )
        authentication_error = value.get("task_authentication_error")
        if len(terminal_tids) == 1:
            tid = terminal_tids[0]
            if (
                not isinstance(authentication_error, str)
                or not authentication_error.strip()
            ):
                raise ValidationError(
                    f"{label} singleton passive-pending authentication evidence is invalid"
                )
            initial_singleton = len(initial_tids) == 1
            pre_authentication_error = value.get("task_pre_authentication_error")
            if initial_singleton:
                if (
                    not isinstance(pre_authentication_error, str)
                    or not pre_authentication_error.strip()
                    or pre_authentication_error != authentication_error
                ):
                    raise ValidationError(
                        f"{label} initial-singleton authentication evidence is invalid"
                    )
            elif "task_pre_authentication_error" in value:
                raise ValidationError(
                    f"{label} multi-task passive path carries a pre-authentication error"
                )
            validate_sysdig_nodrop_singleton_task_continuity(
                value,
                tid,
                label,
                require_initial_selected=initial_singleton,
            )
        elif "task_authentication_error" in value:
            raise ValidationError(
                f"{label} multi-task passive-pending carries singleton authentication evidence"
            )
    if status == "natural" and not phases and terminal_tids:
        naturally_empty = False
        if value.get("collector_exited") is True:
            naturally_empty = True
        elif "pre_send" in value:
            pre_send_tids, pre_send_identity = (
                validate_sysdig_nodrop_armed_snapshot(
                    value["pre_send"], f"{label} natural pre-send"
                )
            )
            naturally_empty = (
                not pre_send_tids and pre_send_identity == initial_identity
            )
        if not naturally_empty:
            raise ValidationError(
                f"{label} natural completion leaves an unresolved armed task"
            )
    if status in {
        "natural-after-marker-empty",
        "natural-after-stop-proof",
        "woken-collector-exited",
    } and value.get("collector_exited") is not True:
        raise ValidationError(f"{label} collector-exit status has no exit proof")

    proof: dict[str, Any] | None = None
    if "task" in value:
        proof = validate_sysdig_nodrop_journald_proof(
            value["task"], f"{label} task"
        )
    elif "task_pre_authenticated" in value:
        proof = validate_sysdig_nodrop_journald_proof(
            value["task_pre_authenticated"], f"{label} pre-authenticated task"
        )
    if phases and proof is None:
        raise ValidationError(f"{label} wake has no authenticated journald task")
    if phases and policy is not None and len(terminal_tids) == 1:
        if proof is None:
            raise ValidationError(
                f"{label} singleton wake has no authenticated journald proof"
            )
        candidate_identity = validate_sysdig_nodrop_singleton_task_continuity(
            value,
            terminal_tids[0],
            label,
            require_initial_selected=len(initial_tids) == 1,
        )
        candidate_proof_identity = (
            candidate_identity[0],
            candidate_identity[1],
            candidate_identity[2],
            candidate_identity[4],
            candidate_identity[5],
        )
        proof_identity = (
            int(proof["tid"]),
            int(proof["start_ticks"]),
            str(proof["comm"]),
            int(proof["exe_dev"]),
            int(proof["exe_ino"]),
        )
        if (
            candidate_identity[3] != SYSDIG_JOURNALD_EXE
            or candidate_proof_identity != proof_identity
        ):
            raise ValidationError(
                f"{label} singleton wake task identity differs from journald proof"
            )
    stable_fields = (
        "tid",
        "tgid",
        "start_ticks",
        "comm",
        "exe_dev",
        "exe_ino",
        "cgroup",
        "syscall_nr",
        "epoll_fd",
        "journal_target_fd",
        "journal_socket_inode",
    )
    if "armed-marker" in phases:
        pre_send_tids, pre_send_identity = validate_sysdig_nodrop_armed_snapshot(
            value.get("pre_send"), f"{label} phase-1 pre-send"
        )
        fresh = validate_sysdig_nodrop_journald_proof(
            value.get("task_phase1_fresh_pre_send"),
            f"{label} phase-1 fresh task",
        )
        assert proof is not None
        if (
            pre_send_identity != initial_identity
            or int(proof["tid"]) not in pre_send_tids
            or any(fresh[field] != proof[field] for field in stable_fields)
        ):
            raise ValidationError(f"{label} phase-1 wake identity changed")
    if "post-stop-task-work" in phases:
        wait = validate_sysdig_nodrop_stop_wait(
            value.get("post_stop_wait"), f"{label} post-STOP wait"
        )
        recheck = validate_sysdig_nodrop_stop_wait(
            value.get("post_stop_wait_recheck"), f"{label} post-STOP wait recheck"
        )
        revalidated = validate_sysdig_nodrop_journald_proof(
            value.get("task_revalidated"), f"{label} revalidated task"
        )
        fresh = validate_sysdig_nodrop_journald_proof(
            value.get("task_fresh_pre_send"), f"{label} phase-2 fresh task"
        )
        second_tids, second_identity = validate_sysdig_nodrop_armed_snapshot(
            value.get("pre_second_nudge_armed"), f"{label} phase-2 armed snapshot"
        )
        changed_fields = value.get("post_stop_wait_changed_fields")
        actual_changed_fields = sorted(
            field for field in wait if wait[field] != recheck[field]
        )
        if (
            not isinstance(changed_fields, list)
            or any(not isinstance(field, str) for field in changed_fields)
            or changed_fields != actual_changed_fields
        ):
            raise ValidationError(
                f"{label} STOP wait changed-field evidence is stale"
            )
        stable_drift = [
            field
            for field in SYSDIG_NODROP_STOP_WAIT_STABLE_FIELDS
            if wait[field] != recheck[field]
        ]
        if stable_drift:
            raise ValidationError(
                f"{label} STOP wait stable identity changed: "
                + ",".join(stable_drift)
            )
        if (
            wait["pid"] != state["collector_pid"]
            or wait["start_ticks"] != state["collector_start_ticks"]
        ):
            raise ValidationError(f"{label} STOP wait is not bound to the collector")
        validate_sysdig_nodrop_stop_queue_proof(
            value.get("post_stop_queue_proof"),
            collector_log=collector_log,
            state=state,
            stop_attempt=stop_attempt,
            label=f"{label} post-STOP queue proof",
        )
        assert proof is not None
        if (
            second_tids
            or second_identity != initial_identity
            or value.get("post_stop_target_identity_unchanged") is not True
            or any(revalidated[field] != proof[field] for field in stable_fields)
            or any(fresh[field] != proof[field] for field in stable_fields)
        ):
            raise ValidationError(f"{label} phase-2 wake identity changed")
    return str(status)


def validate_sysdig_nodrop_stop_liveness(
    result_dir: Path,
    case_dir: Path,
    case_relative: Path,
    artifact_by_path: dict[str, dict[str, Any]],
) -> dict[str, int | str]:
    label = f"NoDrop case {case_relative}"
    state = validate_sysdig_nodrop_state_before_stop(
        result_dir, case_relative, artifact_by_path
    )
    collector_relative = case_relative / "collector.log"
    stop_relative = case_relative / "nodrop.stop-liveness.json"
    require_sysdig_case_artifact(
        artifact_by_path,
        collector_relative,
        role="nodrop-collector-log",
        label=f"{label} collector log",
    )
    require_sysdig_case_artifact(
        artifact_by_path,
        stop_relative,
        role="nodrop-stop-liveness",
        label=f"{label} stop-liveness evidence",
    )
    collector_path = result_dir / collector_relative
    try:
        collector_log = collector_path.read_bytes()
        lines = collector_log.decode("utf-8", errors="strict").splitlines()
    except (OSError, UnicodeError) as exc:
        raise ValidationError(f"cannot read {label} collector log: {exc}") from exc
    evidence = read_json(
        result_dir / stop_relative, f"{label} stop-liveness evidence"
    )
    expected_fields = {
        "schema",
        "status",
        "collector_log",
        "stop_attempts",
        "outer_stop_pending_logs",
        "armed_wait_lines",
        "stop_pending_lines",
        "phase_markers",
        "stop_recording_retry_errors",
        "collector_log_lines",
    }
    if set(evidence) != expected_fields:
        raise ValidationError(f"{label} stop-liveness field set differs")
    attempts = evidence.get("stop_attempts")
    if (
        evidence.get("schema") != SYSDIG_NODROP_STOP_LIVENESS_SCHEMA
        or evidence.get("status") != "ok"
        or evidence.get("collector_log") != "collector.log"
        or isinstance(attempts, bool)
        or not isinstance(attempts, int)
        or not 1 <= attempts <= SYSDIG_NODROP_STOP_MAX_ATTEMPTS
        or evidence.get("collector_log_lines") != len(lines)
    ):
        raise ValidationError(f"{label} stop-liveness identity is invalid")
    phase_markers = {
        marker: sum(1 for line in lines if line == marker)
        for marker in SYSDIG_NODROP_DRAIN_PHASES
    }
    phase_positions = [
        next(index for index, line in enumerate(lines) if line == marker)
        for marker in SYSDIG_NODROP_DRAIN_PHASES
        if phase_markers[marker] == 1
    ]
    if (
        evidence.get("phase_markers") != phase_markers
        or any(count != 1 for count in phase_markers.values())
        or phase_positions != sorted(phase_positions)
    ):
        raise ValidationError(f"{label} collector drain phases are incomplete or reordered")
    armed_wait_lines = sum(
        1 for line in lines if line.startswith("nodrop-bpf-drain=armed-wait tid=")
    )
    stop_pending_lines = sum(
        1 for line in lines if line == "nodrop-bpf-drain=stop-pending"
    )
    retries = []
    for line_number, line in enumerate(lines, start=1):
        match = SYSDIG_NODROP_STOP_RETRY_RE.match(line)
        if match is not None:
            retries.append({"line": line_number, "error": int(match.group("error"))})
    if (
        evidence.get("armed_wait_lines") != armed_wait_lines
        or isinstance(evidence.get("stop_pending_lines"), bool)
        or not isinstance(evidence.get("stop_pending_lines"), int)
        or evidence.get("stop_pending_lines") != stop_pending_lines
        or evidence.get("stop_recording_retry_errors") != retries
        or retries
    ):
        raise ValidationError(f"{label} has an internal stop_recording retry")

    expected_attempt_names = {
        f"collector.stop.{attempt:02d}.stderr.log"
        for attempt in range(1, attempts + 1)
    }
    actual_attempt_names = {
        path.name for path in case_dir.glob("collector.stop.[0-9][0-9].stderr.log")
    }
    if actual_attempt_names != expected_attempt_names:
        raise ValidationError(f"{label} stop stderr inventory differs from stop_attempts")
    pending_names = []
    for attempt in range(1, attempts + 1):
        name = f"collector.stop.{attempt:02d}.stderr.log"
        relative = case_relative / name
        require_sysdig_case_artifact(
            artifact_by_path,
            relative,
            role="nodrop-stop-stderr",
            label=f"{label} {name}",
        )
        try:
            text = (result_dir / relative).read_text(
                encoding="utf-8", errors="strict"
            )
        except (OSError, UnicodeError) as exc:
            raise ValidationError(f"cannot read {label} {name}: {exc}") from exc
        if SYSDIG_NODROP_STOP_PENDING_TEXT in text:
            pending_names.append(name)
    expected_pending_names = [
        f"collector.stop.{attempt:02d}.stderr.log"
        for attempt in range(1, attempts)
    ]
    if (
        pending_names != expected_pending_names
        or evidence.get("outer_stop_pending_logs") != expected_pending_names
    ):
        raise ValidationError(f"{label} pending-stop evidence differs from stop_attempts")

    expected_drain_names = {
        f"nodrop-drain-{attempt:02d}.json" for attempt in range(1, attempts)
    }
    actual_drain_names = {
        path.name for path in case_dir.glob("nodrop-drain-[0-9][0-9].json")
    }
    if actual_drain_names != expected_drain_names:
        raise ValidationError(f"{label} drain evidence inventory differs from stop_attempts")
    drain_statuses: list[str] = []
    for attempt in range(1, attempts):
        name = f"nodrop-drain-{attempt:02d}.json"
        relative = case_relative / name
        require_sysdig_case_artifact(
            artifact_by_path,
            relative,
            role="nodrop-drain",
            label=f"{label} {name}",
        )
        drain_statuses.append(
            validate_sysdig_nodrop_drain_evidence(
                read_json(result_dir / relative, f"{label} {name}"),
                stop_attempt=attempt,
                label=f"{label} {name}",
                collector_log=collector_log,
                state=state,
            )
        )
    settle_relative = case_relative / "collector.drain-settle.json"
    if attempts == 1:
        if (
            os.path.lexists(result_dir / settle_relative)
            or settle_relative.as_posix() in artifact_by_path
        ):
            raise ValidationError(f"{label} has drain-settle evidence without pending stop")
    else:
        if attempts != 2 or len(drain_statuses) != 1:
            raise ValidationError(
                f"{label} accepted result has repeated outer stop-pending attempts"
            )
        validate_sysdig_nodrop_drain_settle(
            result_dir,
            case_relative,
            artifact_by_path,
            state,
            stop_attempt=1,
            collector_log=collector_log,
        )
    return state


def validate_sysdig_fixed_matrix(
    result_dir: Path,
    manifest: dict[str, Any],
    artifact_manifest: dict[str, Any],
) -> None:
    raw_rows = read_tsv_contract(
        result_dir / "raw_runs.tsv", SYSDIG_RAW_COLUMNS, "Sysdig raw runs"
    )
    expected_attempts = len(SYSDIG_WORKLOADS) * len(SYSDIG_MODES) * (
        SYSDIG_REPEATS + 1
    )
    if len(raw_rows) != expected_attempts:
        raise ValidationError(
            f"Sysdig fixed matrix has {len(raw_rows)} rows, expected {expected_attempts}"
        )
    configuration = manifest["configuration"]
    orders = configuration.get("mode_orders")
    if not isinstance(orders, dict) or set(orders) != set(SYSDIG_WORKLOADS):
        raise ValidationError("Sysdig balanced mode-order matrix is incomplete")
    for workload in SYSDIG_WORKLOADS:
        workload_orders = orders.get(workload)
        if not isinstance(workload_orders, list) or len(workload_orders) != SYSDIG_REPEATS:
            raise ValidationError(f"Sysdig mode order count is invalid for {workload}")
        expected_orders = sysdig_balanced_orders(
            SYSDIG_MODES,
            SYSDIG_REPEATS,
            SYSDIG_SEED,
            salt=f"sysdig:{workload}",
        )
        if workload_orders != expected_orders:
            raise ValidationError(f"Sysdig mode order does not match the recorded seed for {workload}")
        position_counts = {
            mode: [0] * len(SYSDIG_MODES) for mode in SYSDIG_MODES
        }
        for order in workload_orders:
            if not isinstance(order, list) or tuple(sorted(order)) != tuple(
                sorted(SYSDIG_MODES)
            ):
                raise ValidationError(f"Sysdig mode order is invalid for {workload}")
            for position, mode in enumerate(order):
                position_counts[mode][position] += 1
        if any(max(counts) - min(counts) > 1 for counts in position_counts.values()):
            raise ValidationError(f"Sysdig mode order is not balanced for {workload}")
    if manifest.get("orders") != orders:
        raise ValidationError("Sysdig top-level and configuration mode orders differ")

    artifacts = artifact_manifest["files"]
    artifact_by_path = {
        str(item["path"]): item for item in artifacts if isinstance(item, dict)
    }
    seen: dict[tuple[str, int, str, str], dict[str, str]] = {}
    raw_sequence: list[tuple[str, int, str, str]] = []
    case_dirs: set[str] = set()
    nodrop_zero_fields = (
        "capture_drops",
        "ebpf_dropped",
        "threadlet_dropped",
        "dropped_ring_full",
        "dropped_not_ready",
        "drop_build_fail",
        "drop_submit_enospc",
        "drop_submit_not_ready",
        "drop_output_full",
        "skipped",
        "skip_tail_call_miss",
        "skip_filler_internal",
        "filtered",
        "attach_fail",
        "invariant_violation",
    )
    for line_number, row in enumerate(raw_rows, start=2):
        phase = row["phase"]
        workload = row["workload"]
        mode = row["mode"]
        run_idx = sysdig_unsigned(row["run_idx"], f"raw row {line_number} run_idx")
        attempt = sysdig_unsigned(row["attempt"], f"raw row {line_number} attempt")
        position = sysdig_unsigned(
            row["order_position"], f"raw row {line_number} order_position"
        )
        if phase not in ("warmup", "measured"):
            raise ValidationError(f"Sysdig raw row {line_number} has invalid phase")
        if workload not in SYSDIG_WORKLOADS or mode not in SYSDIG_MODES:
            raise ValidationError(f"Sysdig raw row {line_number} is outside the fixed matrix")
        if (
            attempt != 1
            or position not in range(1, len(SYSDIG_MODES) + 1)
            or (phase == "warmup" and run_idx != 0)
            or (phase == "measured" and run_idx not in range(1, SYSDIG_REPEATS + 1))
        ):
            raise ValidationError(f"Sysdig raw row {line_number} attempt identity is invalid")
        key = (phase, run_idx, workload, mode)
        if key in seen:
            raise ValidationError(f"duplicate Sysdig fixed-matrix row: {key}")
        seen[key] = row
        raw_sequence.append(key)
        expected_order = orders[workload][0 if phase == "warmup" else run_idx - 1]
        if expected_order[position - 1] != mode:
            raise ValidationError(f"Sysdig raw row {line_number} violates seeded order")
        if (
            row["suite"] != "sysdig-comparison"
            or row["comparability"] != SYSDIG_COMPARABILITY
            or row["status"] != "ok"
            or row["conclusion"] != "valid"
            or row["error"] != ""
            or row["cleanup_status"] != "ok"
            or row["cgroup_status"] != "available"
            or sysdig_unsigned(row["dmesg_bad_count"], "dmesg_bad_count") != 0
            or sysdig_unsigned(row["module_loaded_after"], "module_loaded_after") != 0
        ):
            raise ValidationError(f"Sysdig raw row {line_number} did not complete cleanly")
        throughput = sysdig_number(
            row["throughput_value"], f"raw row {line_number} throughput"
        )
        if throughput is None or throughput <= 0 or not row["throughput_metric"]:
            raise ValidationError(f"Sysdig raw row {line_number} throughput is invalid")
        for metric in SYSDIG_CGROUP_METRICS:
            sysdig_unsigned(row[metric], f"raw row {line_number} {metric}")
        if workload in ("nginx_wrk_6s", "redis_get_300k", "redis_set_300k"):
            for metric in ("latency_p50_us", "latency_p95_us", "latency_p99_us"):
                latency = sysdig_number(row[metric], f"raw row {line_number} {metric}")
                if latency is None or latency < 0:
                    raise ValidationError(f"Sysdig raw row {line_number} latency is invalid")

        case_relative = recorded_case_relative(
            row["case_dir"], f"Sysdig raw row {line_number} case_dir"
        )
        case_text = case_relative.as_posix()
        if case_text in case_dirs:
            raise ValidationError(f"duplicate Sysdig case directory: {case_text}")
        case_dirs.add(case_text)
        case_dir = result_dir / case_relative
        require_plain_directory(case_dir, f"Sysdig case {case_text}")
        for name in (
            "workload.command.txt",
            "workload.stdout.log",
            "workload.stderr.log",
            "dmesg.delta.log",
            "bpf.before.json",
            "bpf.after.json",
            "filesystem-settle.json",
        ):
            require_regular_file(case_dir / name, f"Sysdig case {case_text} {name}")
        settle = read_json(case_dir / "filesystem-settle.json", "case filesystem settle")
        final = settle.get("final")
        if (
            settle.get("schema") != "nodrop.benchmark.filesystem-settle/v1"
            or settle.get("scope") != "case"
            or settle.get("required") is not True
            or settle.get("status") != "settled"
            or settle.get("sync_called") is not True
            or settle.get("required_consecutive_samples") != 2
            or settle.get("dirty_writeback_max_kib") != 1024
            or not isinstance(final, dict)
            or final.get("consecutive_quiet_samples", 0) < 2
            or final.get("dirty_writeback_kib", 1025) > 1024
        ):
            raise ValidationError(f"Sysdig case {case_text} did not settle storage")

        if workload == "nginx_wrk_6s":
            validate_sysdig_nginx_case(
                case_dir,
                case_relative,
                row,
                artifact_by_path,
                manifest["sysdig_artifacts"],
            )

        if mode == "baseline":
            if any(
                row[field] != ""
                for field in (
                    "capture_seen",
                    "capture_success",
                    "capture_drops",
                    "capture_success_ratio",
                    "capture_bytes",
                    "capture_events",
                )
            ):
                raise ValidationError(f"baseline row {line_number} contains capture counters")
            continue

        command_path = case_dir / "collector.command.txt"
        require_regular_file(command_path, f"Sysdig case {case_text} collector command")
        try:
            command = shlex.split(command_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValidationError(f"cannot parse collector command for {case_text}: {exc}") from exc
        nodrop_state: dict[str, int | str] | None = None
        if mode == "nodrop-global":
            validate_nodrop_global_collector_command(command, case_dir)
            for name in (
                "insmod.stdout.log",
                "insmod.stderr.log",
                "collector.start.stdout.log",
                "collector.start.stderr.log",
                "status.ready.json",
                "status.before-stop.json",
                "collector.stop.stdout.log",
                "collector.stop.stderr.log",
                "collector.completion.env",
            ):
                require_regular_file(case_dir / name, f"NoDrop case {case_text} {name}")
            nodrop_state = validate_sysdig_nodrop_stop_liveness(
                result_dir,
                case_dir,
                case_relative,
                artifact_by_path,
            )
        else:
            validate_sysdig_collector_command(command, mode, case_dir)
            for name in ("collector.stdout.log", "collector.stderr.log"):
                require_regular_file(case_dir / name, f"Sysdig case {case_text} {name}")
            if mode == "sysdig-kmod":
                for name in ("sysdig.insmod.stdout.log", "sysdig.insmod.stderr.log"):
                    require_regular_file(case_dir / name, f"Sysdig case {case_text} {name}")

        capture_bytes = sysdig_unsigned(row["capture_bytes"], "capture_bytes")
        capture_events = sysdig_unsigned(row["capture_events"], "capture_events")
        if capture_bytes <= 0 or capture_events <= 0:
            raise ValidationError(f"capture evidence is empty for {case_text}")
        verification_path = case_dir / "capture.verification.json"
        require_sysdig_case_artifact(
            artifact_by_path,
            case_relative / "capture.verification.json",
            role="capture-verification",
            label=f"capture verification for {case_text}",
        )
        require_regular_file(verification_path, f"capture verification for {case_text}")
        verification = read_json(verification_path, "capture verification")
        first = verification.get("first")
        second = verification.get("second")
        if not isinstance(first, list) or not first or first != second:
            raise ValidationError(f"capture double verification failed for {case_text}")
        fsync_evidence = verification.get("fsync")
        if (
            not isinstance(fsync_evidence, list)
            or len(fsync_evidence) != len(first)
            or any(
                not isinstance(item, dict)
                or set(item) != {"path", "capture", "parent"}
                or item.get("capture") != "fsync-ok"
                or item.get("parent") != "fsync-ok"
                for item in fsync_evidence
            )
        ):
            raise ValidationError(f"capture durability verification failed for {case_text}")
        capture_metadata: list[tuple[str, int, str]] = []
        for item in first:
            if not isinstance(item, dict) or set(item) != {"path", "bytes", "sha256"}:
                raise ValidationError(f"capture verification is malformed for {case_text}")
            capture_metadata.append(
                (
                    str(item["path"]),
                    sysdig_unsigned(item["bytes"], "capture verification bytes"),
                    require_sha256(item["sha256"], "capture verification digest"),
                )
            )
        if sorted(str(item["path"]) for item in fsync_evidence) != sorted(
            item[0] for item in capture_metadata
        ):
            raise ValidationError(f"capture fsync inventory differs for {case_text}")
        raw_roles = {"nodrop-raw"} if mode == "nodrop-global" else {"sysdig-scap"}
        case_artifacts = [
            item
            for path, item in artifact_by_path.items()
            if len(Path(path).parts) >= 3
            and Path(*Path(path).parts[:2]).as_posix() == case_text
            and item.get("role") in raw_roles
        ]
        actual_metadata = sorted(
            (
                Path(str(item["path"])).name,
                int(item["bytes"]),
                str(item["sha256"]),
            )
            for item in case_artifacts
        )
        if sorted(capture_metadata) != actual_metadata:
            raise ValidationError(f"capture artifact inventory differs for {case_text}")
        if sum(item[1] for item in capture_metadata) != capture_bytes:
            raise ValidationError(f"capture byte total differs for {case_text}")
        if mode == "nodrop-global":
            for field in nodrop_zero_fields:
                if sysdig_unsigned(row[field], f"NoDrop {field}") != 0:
                    raise ValidationError(f"NoDrop contract violation {field} in {case_text}")
            seen_count = sysdig_unsigned(row["capture_seen"], "NoDrop capture_seen")
            emitted = sysdig_unsigned(row["capture_success"], "NoDrop capture_success")
            ebpf_seen = sysdig_unsigned(row["ebpf_seen"], "NoDrop ebpf_seen")
            ebpf_emitted = sysdig_unsigned(row["ebpf_emitted"], "NoDrop ebpf_emitted")
            threadlet_seen = sysdig_unsigned(row["threadlet_seen"], "NoDrop threadlet_seen")
            threadlet_emitted = sysdig_unsigned(
                row["threadlet_emitted"], "NoDrop threadlet_emitted"
            )
            if not (
                seen_count
                == emitted
                == ebpf_seen
                == ebpf_emitted
                == threadlet_seen
                == threadlet_emitted
                == capture_events
            ):
                raise ValidationError(f"NoDrop conservation failed in {case_text}")
            if sysdig_number(row["capture_success_ratio"], "NoDrop success ratio") != 1.0:
                raise ValidationError(f"NoDrop success ratio is not one in {case_text}")
            line_counts = verification.get("line_counts")
            if not isinstance(line_counts, list) or sum(
                sysdig_unsigned(value, "NoDrop capture line count") for value in line_counts
            ) != capture_events:
                raise ValidationError(f"NoDrop raw-line conservation failed in {case_text}")
            if nodrop_state is None:
                raise ValidationError(f"NoDrop state identity is missing in {case_text}")
            validate_sysdig_nodrop_completion_receipt(
                result_dir,
                case_dir,
                case_relative,
                row,
                artifact_by_path,
                capture_events,
                str(nodrop_state["run_id"]),
            )
        else:
            if row["capture_seen"] != "":
                sysdig_unsigned(row["capture_seen"], "Sysdig capture_seen")
            sysdig_unsigned(row["capture_success"], "Sysdig capture_success")
            sysdig_unsigned(row["capture_drops"], "Sysdig capture_drops")
            if row["capture_success_ratio"] != "":
                raise ValidationError(
                    f"Sysdig row invents a cross-counter success ratio in {case_text}"
                )
            inspections = verification.get("offline_inspections")
            if (
                not isinstance(inspections, list)
                or len(inspections) != 2
                or any(
                    not isinstance(item, dict)
                    or set(item)
                    != {
                        "pass",
                        "read_mode",
                        "returncode",
                        "stdout_bytes",
                        "stdout_sha256",
                        "stderr_sha256",
                        "event_count",
                    }
                    or item.get("pass") != index
                    or item.get("read_mode") != "stream-count-full-eof"
                    or item.get("returncode") != 0
                    or sysdig_unsigned(
                        item.get("stdout_bytes"),
                        f"Sysdig parse stdout bytes for {case_text}",
                    )
                    != capture_events
                    or require_sha256(
                        item.get("stdout_sha256"),
                        f"Sysdig parse stdout digest for {case_text}",
                    )
                    != item.get("stdout_sha256")
                    or require_sha256(
                        item.get("stderr_sha256"),
                        f"Sysdig parse stderr digest for {case_text}",
                    )
                    != item.get("stderr_sha256")
                    or sysdig_unsigned(
                        item.get("event_count"),
                        f"Sysdig parse event count for {case_text}",
                    )
                    != capture_events
                    for index, item in enumerate(inspections, start=1)
                )
                or verification.get("event_count") != capture_events
                or inspections[0].get("stdout_sha256")
                != inspections[1].get("stdout_sha256")
                or inspections[0].get("stderr_sha256")
                != inspections[1].get("stderr_sha256")
            ):
                raise ValidationError(f"Sysdig capture parse verification failed in {case_text}")

    expected_keys = {
        (phase, run_idx, workload, mode)
        for workload in SYSDIG_WORKLOADS
        for mode in SYSDIG_MODES
        for phase, run_idx in (
            [("warmup", 0)]
            + [("measured", index) for index in range(1, SYSDIG_REPEATS + 1)]
        )
    }
    if set(seen) != expected_keys:
        raise ValidationError("Sysdig fixed matrix is incomplete")
    expected_sequence: list[tuple[str, int, str, str]] = []
    for workload in SYSDIG_WORKLOADS:
        for mode in orders[workload][0]:
            expected_sequence.append(("warmup", 0, workload, mode))
    workload_orders = sysdig_balanced_orders(
        SYSDIG_WORKLOADS,
        SYSDIG_REPEATS,
        SYSDIG_SEED,
        salt="workloads",
    )
    for run_idx, workload_order in enumerate(workload_orders, start=1):
        for workload in workload_order:
            for mode in orders[workload][run_idx - 1]:
                expected_sequence.append(("measured", run_idx, workload, mode))
    if raw_sequence != expected_sequence:
        raise ValidationError("Sysdig raw row order does not match the seeded schedule")
    actual_case_dirs = {
        f"cases/{child.name}"
        for child in (result_dir / "cases").iterdir()
        if child.is_dir() and not child.is_symlink()
    }
    if actual_case_dirs != case_dirs:
        raise ValidationError("Sysdig case directory inventory differs from raw_runs.tsv")

    summary_rows = read_tsv_contract(
        result_dir / "summary.tsv", SYSDIG_SUMMARY_COLUMNS, "Sysdig summary"
    )
    if len(summary_rows) != len(SYSDIG_WORKLOADS) * len(SYSDIG_MODES):
        raise ValidationError("Sysdig summary does not cover the fixed matrix")
    grouped: dict[tuple[str, str], list[dict[str, str]]] = {}
    for row in raw_rows:
        if row["phase"] == "measured":
            grouped.setdefault((row["workload"], row["mode"]), []).append(row)
    summary_by_key: dict[tuple[str, str], dict[str, str]] = {}
    for row in summary_rows:
        key = (row["workload"], row["mode"])
        if key in summary_by_key or key not in grouped:
            raise ValidationError(f"Sysdig summary row is duplicate or unexpected: {key}")
        summary_by_key[key] = row
        group = grouped[key]
        if (
            row["suite"] != "sysdig-comparison"
            or row["comparability"] != SYSDIG_COMPARABILITY
            or row["runs_requested"] != str(SYSDIG_REPEATS)
            or row["attempts"] != str(SYSDIG_REPEATS)
            or row["runs_ok"] != str(SYSDIG_REPEATS)
            or row["runs_failed"] != "0"
            or row["conclusion"] != "conclusive"
            or row["throughput_metric"] != group[0]["throughput_metric"]
        ):
            raise ValidationError(f"Sysdig summary acceptance is invalid for {key}")
        for metric in SYSDIG_SUMMARY_METRICS:
            values = [
                value
                for item in group
                if (
                    value := sysdig_number(
                        item[metric], f"Sysdig raw metric {metric}", allow_blank=True
                    )
                )
                is not None
            ]
            expected_values = {
                "p50": "" if not values else f"{sysdig_percentile(values, 0.50):.6f}",
                "p95": "" if not values else f"{sysdig_percentile(values, 0.95):.6f}",
                "p99": "" if not values else f"{sysdig_percentile(values, 0.99):.6f}",
                "cv": "" if not values else f"{sysdig_cv(values):.6f}",
            }
            for suffix, expected in expected_values.items():
                if row[f"{metric}_{suffix}"] != expected:
                    raise ValidationError(f"Sysdig summary {metric}_{suffix} is stale for {key}")
        throughput_cv = sysdig_number(row["throughput_value_cv"], "throughput CV")
        latency_cv = sysdig_number(
            row["latency_p99_us_cv"], "latency P99 CV", allow_blank=True
        )
        if throughput_cv is None or throughput_cv > 0.05 or (
            latency_cv is not None and latency_cv > 0.10
        ):
            raise ValidationError(f"Sysdig summary CV gate failed for {key}")
    if set(summary_by_key) != set(grouped):
        raise ValidationError("Sysdig summary matrix is incomplete")

    comparisons = read_tsv_contract(
        result_dir / "comparisons.tsv",
        SYSDIG_COMPARISON_COLUMNS,
        "Sysdig comparisons",
    )
    if comparisons != expected_sysdig_comparisons(summary_rows):
        raise ValidationError("Sysdig comparisons.tsv is not reproducible from summary.tsv")
    violations = read_tsv_contract(
        result_dir / "invariant_violations.tsv",
        SYSDIG_VIOLATION_COLUMNS,
        "Sysdig invariant violations",
        allow_empty=True,
    )
    if violations:
        raise ValidationError("formal Sysdig comparison contains invariant violations")

    oracle_rows = read_tsv_contract(
        result_dir / "common_event_oracle.tsv",
        SYSDIG_ORACLE_COLUMNS,
        "Sysdig common-event oracle",
    )
    expected_oracle_keys = {
        (phase, run_idx, mode)
        for mode in SYSDIG_MODES
        for phase, run_idx in (
            [("warmup", 0)]
            + [("measured", index) for index in range(1, SYSDIG_REPEATS + 1)]
        )
    }
    oracle_seen: set[tuple[str, int, str]] = set()
    for line_number, row in enumerate(oracle_rows, start=2):
        run_idx = sysdig_unsigned(row["run_idx"], f"oracle row {line_number} run_idx")
        key = (row["phase"], run_idx, row["mode"])
        if key not in expected_oracle_keys or key in oracle_seen:
            raise ValidationError(f"Sysdig oracle row is unexpected or duplicate: {key}")
        oracle_seen.add(key)
        raw = seen[(row["phase"], run_idx, "common_event_oracle", row["mode"])]
        if (
            row["attempt"] != "1"
            or row["status"] != "ok"
            or row["error"] != ""
            or row["case_dir"] != raw["case_dir"]
            or sysdig_unsigned(row["expected"], "oracle expected") != SYSDIG_ORACLE_EVENTS
        ):
            raise ValidationError(f"Sysdig oracle row {line_number} is incomplete")
        if row["mode"] == "baseline":
            if any(
                row[field] != ""
                for field in (
                    "observed",
                    "matched",
                    "duplicates",
                    "missing",
                    "unexpected",
                    "success_ratio",
                    "self_reported_drops",
                    "capture_sha256",
                )
            ):
                raise ValidationError("baseline oracle row contains capture evidence")
            require_sha256(row["canonical_sha256"], "baseline oracle canonical digest")
            continue
        observed = sysdig_unsigned(row["observed"], "oracle observed")
        matched = sysdig_unsigned(row["matched"], "oracle matched")
        duplicates = sysdig_unsigned(row["duplicates"], "oracle duplicates")
        missing = sysdig_unsigned(row["missing"], "oracle missing")
        unexpected = sysdig_unsigned(row["unexpected"], "oracle unexpected")
        ratio = sysdig_number(row["success_ratio"], "oracle success ratio")
        drops = sysdig_unsigned(row["self_reported_drops"], "oracle drops")
        if (
            matched + missing != SYSDIG_ORACLE_EVENTS
            or observed != matched + duplicates + unexpected
            or ratio is None
            or abs(ratio - matched / SYSDIG_ORACLE_EVENTS) > 1e-12
            or row["capture_sha256"] == ""
        ):
            raise ValidationError(f"Sysdig oracle conservation failed at row {line_number}")
        require_sha256(row["capture_sha256"], "oracle capture digest")
        require_sha256(row["canonical_sha256"], "oracle canonical digest")
        if (
            raw["oracle_expected"] != row["expected"]
            or raw["oracle_observed"] != row["observed"]
            or raw["oracle_matched"] != row["matched"]
            or raw["oracle_duplicates"] != row["duplicates"]
            or raw["oracle_missing"] != row["missing"]
            or raw["oracle_unexpected"] != row["unexpected"]
            or abs(
                float(raw["oracle_success_ratio"]) - float(row["success_ratio"])
            )
            > 1e-12
            or sysdig_unsigned(raw["capture_drops"], "raw capture drops") != drops
        ):
            raise ValidationError(f"Sysdig oracle and raw row differ at row {line_number}")
        if row["mode"] == "nodrop-global" and (
            matched != SYSDIG_ORACLE_EVENTS
            or duplicates != 0
            or missing != 0
            or unexpected != 0
            or ratio != 1.0
            or drops != 0
        ):
            raise ValidationError("NoDrop common-event oracle is not complete")
    if oracle_seen != expected_oracle_keys:
        raise ValidationError("Sysdig common-event oracle matrix is incomplete")


def sysdig_noise_fingerprint_state(
    state: dict[str, Any]
) -> dict[str, object]:
    return {
        "name": state.get("name"),
        "present": state.get("present"),
        "load_state": state.get("load_state"),
        "active_state": state.get("active_state"),
        "sub_state": state.get("sub_state"),
        "unit_file_state": state.get("unit_file_state"),
        "fragment_path": state.get("fragment_path"),
        "kill_mode": state.get("kill_mode"),
        "runtime_mask": state.get("runtime_mask"),
    }


def validate_sysdig_noise_contract(
    result_dir: Path, configuration: dict[str, Any]
) -> None:
    contract = configuration.get("guest_noise_control")
    if not isinstance(contract, dict):
        raise ValidationError(
            "Sysdig comparison Guest noise-control fingerprint is missing"
        )
    if (
        contract.get("required") is not True
        or contract.get("restore_mode") != "host-clean-snapshot"
        or contract.get("runtime_mask") is not True
        or contract.get("quiesce_service_units")
        != list(SYSDIG_QUIESCE_SERVICE_UNITS)
    ):
        raise ValidationError(
            "Sysdig comparison Guest noise-control policy differs"
        )
    fingerprint_states = contract.get("quiesce_service_states")
    if (
        not isinstance(fingerprint_states, dict)
        or set(fingerprint_states) != set(SYSDIG_QUIESCE_SERVICE_UNITS)
    ):
        raise ValidationError(
            "Sysdig comparison quiesce-service fingerprint is incomplete"
        )
    for unit in SYSDIG_QUIESCE_SERVICE_UNITS:
        state = fingerprint_states.get(unit)
        if (
            not isinstance(state, dict)
            or set(state)
            != {
                "name",
                "present",
                "load_state",
                "active_state",
                "sub_state",
                "unit_file_state",
                "fragment_path",
                "kill_mode",
                "runtime_mask",
            }
            or state.get("name") != unit
            or state.get("present") is not True
            or not isinstance(state.get("runtime_mask"), dict)
        ):
            raise ValidationError(
                f"Sysdig comparison quiesce-service fingerprint is malformed: {unit}"
            )

    noise = read_json(
        result_dir / "guest-noise-control.json",
        "Sysdig Guest noise-control evidence",
    )
    policy = noise.get("policy")
    if (
        not isinstance(policy, dict)
        or policy.get("quiesce_service_units")
        != list(SYSDIG_QUIESCE_SERVICE_UNITS)
    ):
        raise ValidationError(
            "Sysdig Guest noise-control evidence omitted the quiesce service"
        )
    before = noise.get("before")
    before_rows = (
        before.get("quiesce_service_units")
        if isinstance(before, dict)
        else None
    )
    if (
        not isinstance(before_rows, list)
        or len(before_rows) != len(SYSDIG_QUIESCE_SERVICE_UNITS)
        or any(not isinstance(row, dict) for row in before_rows)
    ):
        raise ValidationError(
            "Sysdig quiesce-service takeover state is incomplete"
        )
    before_by_name = {str(row.get("name", "")): row for row in before_rows}
    if set(before_by_name) != set(SYSDIG_QUIESCE_SERVICE_UNITS):
        raise ValidationError(
            "Sysdig quiesce-service takeover inventory is stale"
        )
    projected_before = {
        unit: sysdig_noise_fingerprint_state(before_by_name[unit])
        for unit in SYSDIG_QUIESCE_SERVICE_UNITS
    }
    if projected_before != fingerprint_states:
        raise ValidationError(
            "Sysdig quiesce-service fingerprint differs from takeover state"
        )
    handoff = noise.get("handoff")
    selected = handoff.get("selected_units") if isinstance(handoff, dict) else None
    if (
        not isinstance(selected, dict)
        or selected.get("quiesce_services")
        != list(SYSDIG_QUIESCE_SERVICE_UNITS)
        or not set(SYSDIG_QUIESCE_SERVICE_UNITS).issubset(
            set(selected.get("all", []))
        )
    ):
        raise ValidationError(
            "Sysdig deferred handoff omitted the quiesce service"
        )


def validate_sysdig_egress_isolation(
    result_dir: Path,
    manifest: dict[str, Any],
    *,
    expected_run_id: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    path = result_dir / "guest-egress-isolation.json"
    require_regular_file(path, "Sysdig Guest egress-isolation evidence")
    evidence = read_json(path, "Sysdig Guest egress-isolation evidence")
    module = sysdig_comparison_module()
    try:
        module.validate_guest_egress_isolation_evidence(
            evidence,
            expected_run_id=expected_run_id,
            expected_vm=SYSDIG_FORMAL_VM,
            expected_snapshot=FORMAL_SNAPSHOT,
        )
        identity = module.guest_egress_fingerprint_identity(evidence)
    except Exception as exc:
        raise ValidationError(
            f"Sysdig Guest egress-isolation evidence is invalid: {exc}"
        ) from exc
    if evidence.get("schema") != SYSDIG_EGRESS_ISOLATION_SCHEMA:
        raise ValidationError("unexpected Sysdig Guest egress-isolation schema")
    expected_summary = {
        "evidence": "guest-egress-isolation.json",
        "sha256": file_sha256(path, "Sysdig Guest egress-isolation evidence"),
        "identity": identity,
    }
    if manifest.get("guest_egress_isolation") != expected_summary:
        raise ValidationError(
            "Sysdig Guest egress-isolation manifest summary is stale"
        )
    configuration = manifest.get("configuration")
    if (
        not isinstance(configuration, dict)
        or configuration.get("guest_egress_isolation") != identity
    ):
        raise ValidationError(
            "Sysdig Guest egress-isolation fingerprint identity is stale"
        )
    return evidence, identity


def validate_sysdig_egress_pre_handoff(
    verification_path: Path,
    evidence_path: Path,
    *,
    expected_run_id: str,
) -> dict[str, Any]:
    require_regular_file(
        verification_path, "Sysdig Guest egress-isolation pre-handoff evidence"
    )
    require_regular_file(evidence_path, "Sysdig Guest egress-isolation evidence")
    verification = read_json(
        verification_path, "Sysdig Guest egress-isolation pre-handoff evidence"
    )
    evidence = read_json(evidence_path, "Sysdig Guest egress-isolation evidence")
    module = sysdig_comparison_module()
    try:
        value = module.validate_guest_egress_isolation_verification(
            verification,
            evidence,
            expected_run_id=expected_run_id,
            expected_vm=SYSDIG_FORMAL_VM,
            expected_snapshot=FORMAL_SNAPSHOT,
            evidence_sha256=file_sha256(
                evidence_path, "Sysdig Guest egress-isolation evidence"
            ),
        )
    except Exception as exc:
        raise ValidationError(
            "Sysdig Guest egress-isolation pre-handoff evidence is invalid: "
            f"{exc}"
        ) from exc
    if value.get("schema") != SYSDIG_EGRESS_VERIFICATION_SCHEMA:
        raise ValidationError(
            "unexpected Sysdig Guest egress-isolation verification schema"
        )
    return value


def validate_sysdig_build_dependency_materialization(
    result_dir: Path,
    manifest: dict[str, Any],
    provision: dict[str, Any],
    provision_sha256: str,
    source_snapshot_sha256: str,
    *,
    expected_run_id: str | None = None,
) -> dict[str, Any]:
    """Validate the build inputs installed before the formal Guest build."""
    path = result_dir / "build-dependency-materialization.json"
    require_regular_file(path, "Sysdig build-dependency materialization evidence")
    evidence = read_json(path, "Sysdig build-dependency materialization evidence")
    expected_fields = {
        "schema",
        "status",
        "run_id",
        "evidence_class",
        "source_snapshot_sha256",
        "provision_manifest_sha256",
        "architecture",
        "install_layout",
        "inputs",
        "recipes",
        "outputs",
    }
    run_id = str(evidence.get("run_id", "")) if isinstance(evidence, dict) else ""
    if not isinstance(evidence, dict) or set(evidence) != expected_fields:
        raise ValidationError(
            "Sysdig build-dependency materialization evidence has unexpected fields"
        )
    if (
        evidence.get("schema")
        != NODROP_BUILD_DEPENDENCY_MATERIALIZATION_SCHEMA
        or evidence.get("status") != "installed"
        or evidence.get("evidence_class") != "formal"
        or RUN_ID_RE.fullmatch(run_id) is None
        or (expected_run_id is not None and run_id != expected_run_id)
        or evidence.get("source_snapshot_sha256") != source_snapshot_sha256
        or evidence.get("provision_manifest_sha256") != provision_sha256
        or evidence.get("architecture") != NODROP_BUILD_INPUTS_ARCHITECTURE
        or evidence.get("architecture")
        != provision["nodrop_build_inputs"]["architecture"]
        or evidence.get("install_layout") != "repository-root"
    ):
        raise ValidationError(
            "Sysdig build-dependency materialization identity is stale"
        )
    require_sha256(
        evidence.get("source_snapshot_sha256"),
        "Sysdig build-dependency source snapshot digest",
    )
    require_sha256(
        evidence.get("provision_manifest_sha256"),
        "Sysdig build-dependency provision manifest digest",
    )

    expected_inputs = {
        name: {"sha256": archive["sha256"], "bytes": archive["bytes"]}
        for name, archive in sorted(
            provision["nodrop_build_inputs"]["archives"].items()
        )
    }
    if evidence.get("inputs") != expected_inputs:
        raise ValidationError("Sysdig build-dependency input identity is stale")
    if evidence.get("recipes") != provision["nodrop_build_inputs"]["recipes"]:
        raise ValidationError("Sysdig build-dependency recipe identity is stale")

    outputs = evidence.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != {
        "musl",
        "lua",
        "musl_specs_sha256",
    }:
        raise ValidationError("Sysdig build-dependency output evidence is malformed")
    output_contracts = {
        "musl": {
            "tree_sha256",
            "file_count",
            "bytes",
            "libc_a_sha256",
        },
        "lua": {
            "tree_sha256",
            "file_count",
            "bytes",
            "lua_h_sha256",
            "lapi_c_sha256",
            "linit_c_sha256",
        },
    }
    for name, expected_output_fields in output_contracts.items():
        output = outputs.get(name)
        if not isinstance(output, dict) or set(output) != expected_output_fields:
            raise ValidationError(
                f"Sysdig build-dependency {name} output evidence is malformed"
            )
        for field in sorted(expected_output_fields):
            if field.endswith("_sha256"):
                require_sha256(
                    output.get(field),
                    f"Sysdig build-dependency {name} {field}",
                )
        for field in ("file_count", "bytes"):
            value = output.get(field)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValidationError(
                    f"Sysdig build-dependency {name} {field} is not positive"
                )
    require_sha256(
        outputs.get("musl_specs_sha256"),
        "Sysdig build-dependency musl specs digest",
    )

    summary = manifest.get("build_dependency_materialization")
    expected_summary = {
        "evidence": "build-dependency-materialization.json",
        "sha256": file_sha256(
            path, "Sysdig build-dependency materialization evidence"
        ),
        "identity": evidence,
    }
    if (
        not isinstance(summary, dict)
        or set(summary) != {"evidence", "sha256", "identity"}
        or summary != expected_summary
    ):
        raise ValidationError(
            "Sysdig build-dependency materialization manifest summary is stale"
        )
    return evidence


def validate_sysdig_completed_result(
    result_dir: Path,
    *,
    expected_commit: str | None = None,
    expected_dirty: bool | None = None,
    require_deferred_handoff: bool = True,
    require_success_raw_removed: bool = True,
) -> dict[str, Any]:
    """Validate the completed Guest half of the Sysdig comparison contract."""
    require_plain_directory(result_dir, "Sysdig comparison result")
    for name in sorted(SYSDIG_RESULT_FILES):
        require_regular_file(result_dir / name, f"Sysdig comparison {name}")
    require_regular_file(
        result_dir / "sysdig-provision.json", "Sysdig comparison provision copy"
    )
    require_plain_directory(result_dir / "cases", "Sysdig comparison cases")
    manifest = read_json(result_dir / "manifest.json", "Sysdig comparison manifest")
    if manifest.get("schema") != SYSDIG_MANIFEST_SCHEMA:
        raise ValidationError("unexpected Sysdig comparison manifest schema")
    if manifest.get("suite") != "sysdig-comparison":
        raise ValidationError("unexpected Sysdig comparison suite")
    if (
        manifest.get("status") != "completed"
        or manifest.get("conclusion") != "conclusive"
        or manifest.get("smoke") is not False
        or manifest.get("source_clean") is not True
        or manifest.get("source_dirty") is not False
        or manifest.get("accepted_baseline_eligible") is not True
        or manifest.get("capture_scope") != SYSDIG_COMPARABILITY
        or manifest.get("snaplen") != SYSDIG_SNAPLEN
        or manifest.get("vm_name") != SYSDIG_FORMAL_VM
        or tuple(manifest.get("modes", ())) != SYSDIG_MODES
        or tuple(manifest.get("workloads", ())) != SYSDIG_WORKLOADS
        or manifest.get("repeats") != SYSDIG_REPEATS
        or manifest.get("seed") != SYSDIG_SEED
        or manifest.get("case_retries") != 0
    ):
        raise ValidationError("Sysdig comparison is not a clean conclusive formal run")
    source_snapshot_sha = require_sha256(
        manifest.get("source_snapshot_sha256"),
        "Sysdig comparison source snapshot digest",
    )
    repository = manifest.get("repository")
    if not isinstance(repository, dict):
        raise ValidationError("Sysdig comparison repository evidence is missing")
    repository_commit = require_git_commit(
        repository.get("commit"), "Sysdig comparison repository commit"
    )
    if repository.get("dirty") is not False:
        raise ValidationError("Sysdig comparison repository was dirty")
    if repository.get("snapshot_sha256") != source_snapshot_sha:
        raise ValidationError("Sysdig comparison repository snapshot digest is stale")
    if manifest.get("source_commit") != repository_commit:
        raise ValidationError("Sysdig comparison source commit fields differ")
    if expected_commit is not None and repository_commit != expected_commit:
        raise ValidationError("Sysdig comparison commit differs from the Host snapshot")
    if expected_dirty is not None and repository.get("dirty") is not expected_dirty:
        raise ValidationError("Sysdig comparison dirty state differs from the Host snapshot")

    configuration = manifest.get("configuration")
    if not isinstance(configuration, dict):
        raise ValidationError("Sysdig comparison configuration is missing")
    if (
        configuration.get("case_retries") != 0
        or configuration.get("repeats") != SYSDIG_REPEATS
        or configuration.get("seed") != SYSDIG_SEED
        or configuration.get("warmups_per_workload_mode") != 1
        or tuple(configuration.get("modes", ())) != SYSDIG_MODES
        or tuple(configuration.get("workloads", ())) != SYSDIG_WORKLOADS
        or configuration.get("snaplen") != SYSDIG_SNAPLEN
        or configuration.get("capture_scope") != SYSDIG_COMPARABILITY
        or configuration.get("oracle_threads") != 4
        or configuration.get("oracle_events_per_thread") != 10_000
        or configuration.get("minimum_free_gib_requested") != 14
        or configuration.get("minimum_free_gib_effective_pre_reserve") != 14.0
    ):
        raise ValidationError("Sysdig comparison configuration differs from the fixed contract")
    raw_capacity = configuration.get("raw_capacity_contract")
    if raw_capacity != {
        "case_capture_gib": 8,
        "case_auxiliary_gib": 1,
        "cleanup_reserve_gib": 5,
        "pre_reserve_free_gib": 14.0,
        "active_free_gib": 9.0,
    }:
        raise ValidationError("Sysdig comparison raw-capacity contract differs")
    validate_sysdig_noise_contract(result_dir, configuration)

    environment = manifest.get("environment")
    if not isinstance(environment, dict):
        raise ValidationError("Sysdig comparison environment is missing")
    host = environment.get("host")
    if not isinstance(host, dict):
        raise ValidationError("Sysdig comparison Host environment is missing")
    validate_formal_environment(
        host, require_guest=True, expected_vm=SYSDIG_FORMAL_VM
    )
    if host.get("formal_validation") != "passed":
        raise ValidationError("Sysdig comparison Host environment is not accepted")
    if environment.get("vm") != SYSDIG_FORMAL_VM:
        raise ValidationError("Sysdig comparison used the wrong performance VM")
    if environment.get("kernel") != host["guest"]["kernel_release"]:
        raise ValidationError("Sysdig comparison Guest kernel evidence is stale")
    if (
        manifest.get("kernel") != environment.get("kernel")
        or manifest.get("machine") != "x86_64"
        or environment.get("machine") != "x86_64"
    ):
        raise ValidationError("Sysdig comparison public platform identity is stale")
    if manifest.get("final_module_loaded") not in (False, 0):
        raise ValidationError("Sysdig comparison left the NoDrop module loaded")
    if manifest.get("cleanup_errors") not in ([], None):
        raise ValidationError("Sysdig comparison reports cleanup errors")
    cleanup_reserve = manifest.get("cleanup_reserve")
    reserve_events = (
        cleanup_reserve.get("events") if isinstance(cleanup_reserve, dict) else None
    )
    if (
        not isinstance(cleanup_reserve, dict)
        or set(cleanup_reserve) != {"required", "path", "bytes", "active", "events"}
        or cleanup_reserve.get("required") is not True
        or cleanup_reserve.get("path") != ".cleanup-reserve"
        or cleanup_reserve.get("bytes") != 5 * 1024**3
        or cleanup_reserve.get("active") is not False
        or not isinstance(reserve_events, list)
        or len(reserve_events) != 2
        or reserve_events[0]
        != {
            "action": "allocated",
            "status": "active",
            "bytes": 5 * 1024**3,
        }
        or reserve_events[1]
        != {
            "action": "released",
            "status": "removed",
            "bytes": 5 * 1024**3,
            "reason": "suite-finalization",
        }
        or os.path.lexists(result_dir / ".cleanup-reserve")
    ):
        raise ValidationError("Sysdig cleanup-reserve lifecycle is incomplete")

    provision_path = result_dir / "sysdig-provision.json"
    provision_copy = validate_sysdig_provision_manifest_contract(
        read_json(provision_path, "Sysdig comparison provision copy"),
        expected_kernel=str(environment.get("kernel", "")),
    )
    provision_sha = file_sha256(provision_path, "Sysdig comparison provision copy")
    provision_summary = manifest.get("sysdig_provision")
    if (
        manifest.get("sysdig_artifacts") != provision_copy
        or not isinstance(provision_summary, dict)
        or set(provision_summary)
        != {"evidence", "sha256", "schema", "version", "source_commit"}
        or provision_summary.get("evidence") != "sysdig-provision.json"
        or provision_summary.get("sha256") != provision_sha
        or provision_summary.get("schema") != SYSDIG_PROVISION_SCHEMA
        or provision_summary.get("version") != SYSDIG_VERSION
        or provision_summary.get("source_commit") != SYSDIG_COMMIT
    ):
        raise ValidationError("Sysdig comparison provision identity is stale")
    build_dependency_materialization = (
        validate_sysdig_build_dependency_materialization(
            result_dir,
            manifest,
            provision_copy,
            provision_sha,
            source_snapshot_sha,
        )
    )
    validate_sysdig_egress_isolation(result_dir, manifest)
    fingerprint_payload = manifest.get("environment_fingerprint_payload")
    expected_fingerprint_payload = {
        "schema": SYSDIG_MANIFEST_SCHEMA,
        "source_commit": repository_commit,
        "environment": environment,
        "configuration": configuration,
        "sysdig_binary_sha256": provision_copy["binary"]["sha256"],
        "sysdig_kmod_sha256": provision_copy["kmod"]["sha256"],
        "sysdig_provision": sysdig_provision_fingerprint_identity(
            provision_copy, provision_sha
        ),
        "build_dependency_materialization": (
            sysdig_build_dependency_fingerprint_identity(
                build_dependency_materialization
            )
        ),
    }
    fingerprint = require_sha256(
        manifest.get("environment_fingerprint"),
        "Sysdig comparison environment fingerprint",
    )
    if (
        fingerprint_payload != expected_fingerprint_payload
        or canonical_sha256(expected_fingerprint_payload) != fingerprint
    ):
        raise ValidationError("Sysdig comparison environment fingerprint is stale")
    validate_runtime_evidence(
        result_dir,
        manifest,
        require_deferred_handoff=require_deferred_handoff,
        expected_vm=SYSDIG_FORMAL_VM,
    )
    artifact_manifest = validate_sysdig_artifact_inventory(
        result_dir,
        require_success_raw_removed=require_success_raw_removed,
    )
    materialization_path = "build-dependency-materialization.json"
    materialization_artifacts = [
        item
        for item in artifact_manifest["files"]
        if item.get("path") == materialization_path
    ]
    materialization_file = result_dir / materialization_path
    if (
        len(materialization_artifacts) != 1
        or materialization_artifacts[0].get("role")
        != "build-dependency-materialization"
        or materialization_artifacts[0].get("retained") != "yes"
        or materialization_artifacts[0].get("bytes")
        != materialization_file.stat().st_size
        or materialization_artifacts[0].get("sha256")
        != file_sha256(
            materialization_file,
            "Sysdig build-dependency materialization evidence",
        )
    ):
        raise ValidationError(
            "Sysdig build-dependency materialization artifact binding is stale"
        )
    raw_cleanup = manifest.get("raw_capture_cleanup")
    removals = artifact_manifest["raw_removals"]
    expected_raw_cleanup = {
        "status": "removed-after-case-verification",
        "files": len(removals),
        "bytes": sum(int(item["bytes"]) for item in removals),
    }
    if raw_cleanup != expected_raw_cleanup:
        raise ValidationError("Sysdig Guest raw-capture cleanup summary is stale")
    validate_sysdig_fixed_matrix(result_dir, manifest, artifact_manifest)
    return manifest


def validate_plain_tree(root: Path, label: str) -> None:
    require_plain_directory(root, label)
    for path in root.rglob("*"):
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode):
            raise ValidationError(f"{label} contains a symlink: {path.relative_to(root)}")
        if not (stat.S_ISDIR(metadata.st_mode) or stat.S_ISREG(metadata.st_mode)):
            raise ValidationError(
                f"{label} contains a special file: {path.relative_to(root)}"
            )


def stage_sysdig_series(
    source: Path,
    target: Path,
    evidence_root: Path,
    stage: Path | None = None,
) -> Path:
    manifest = validate_sysdig_completed_result(
        source, require_success_raw_removed=True
    )
    fingerprint = require_sha256(
        manifest.get("environment_fingerprint"), "Sysdig environment fingerprint"
    )
    if target.name != fingerprint:
        raise ValidationError("Sysdig series target name differs from its fingerprint")
    if os.path.lexists(target):
        raise ValidationError(f"Sysdig series target already exists: {target}")
    validate_plain_tree(source, "Sysdig completed result")
    forbidden = set(SYSDIG_HOST_EVIDENCE_FILES) | {"runner-attestation.json"}
    collisions = sorted(name for name in forbidden if os.path.lexists(source / name))
    if collisions:
        raise ValidationError(
            "Guest Sysdig result contains Host-owned evidence names: "
            + ", ".join(collisions)
        )
    target.parent.mkdir(parents=True, exist_ok=True)
    if stage is None:
        stage = target.parent / f".{target.name}.pending-{os.getpid()}"
    if (
        stage.parent.resolve() != target.parent.resolve()
        or not stage.name.startswith(f".{target.name}.pending-")
        or os.path.lexists(stage)
    ):
        raise ValidationError("Sysdig series stage is not a fresh target-local path")
    try:
        shutil.copytree(source, stage, copy_function=shutil.copy2)
        for name in sorted(SYSDIG_HOST_EVIDENCE_FILES):
            source_evidence = evidence_root / name
            require_regular_file(source_evidence, f"Sysdig Host evidence {name}")
            shutil.copy2(source_evidence, stage / name, follow_symlinks=False)
            if source_evidence.read_bytes() != (stage / name).read_bytes():
                raise ValidationError(f"Sysdig staged Host evidence changed: {name}")
        validate_plain_tree(stage, "staged Sysdig series")
        validate_sysdig_completed_result(stage, require_success_raw_removed=True)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return stage


def validate_case_evidence(result_dir: Path) -> None:
    require_plain_directory(result_dir, "collected formal result")
    try:
        result_root = result_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValidationError(
            f"cannot resolve collected formal result {result_dir}: {exc}"
        ) from exc
    raw_path = result_dir / "raw_runs.tsv"
    require_regular_file(raw_path, "collected raw runs")
    try:
        with raw_path.open("r", encoding="utf-8", newline="") as stream:
            rows = list(csv.DictReader(stream, delimiter="\t"))
    except OSError as exc:
        raise ValidationError(f"cannot read collected raw runs: {exc}") from exc
    if not rows:
        raise ValidationError("collected formal result has no raw run rows")

    cases_path = result_dir / "cases"
    require_plain_directory(cases_path, "collected case root")
    try:
        cases_root = cases_path.resolve(strict=True)
        cases_relative = cases_root.relative_to(result_root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ValidationError(
            f"collected case root escapes the result directory: {cases_path}"
        ) from exc
    if cases_relative != Path("cases"):
        raise ValidationError(
            f"collected case root has an unexpected location: {cases_path}"
        )
    seen_cases: set[Path] = set()
    general_files = (
        "workload.command.txt",
        "workload.stdout.log",
        "workload.stderr.log",
        "filesystem-settle.json",
        "dmesg.delta.log",
        "dmesg.bad.log",
        "artifacts.tsv",
    )
    nodrop_files = (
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
    )
    for index, row in enumerate(rows, start=2):
        recorded_case = row.get("case_dir", "")
        case_relative = recorded_case_relative(
            recorded_case, f"raw run row {index} case_dir"
        )
        candidate = result_dir / case_relative
        require_plain_directory(candidate, f"case evidence {case_relative}")
        try:
            candidate_root = candidate.resolve(strict=True)
            resolved_relative = candidate_root.relative_to(result_root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValidationError(
                f"raw run row {index} case_dir escapes the collected result: "
                f"{recorded_case}"
            ) from exc
        if resolved_relative != case_relative or candidate_root.parent != cases_root:
            raise ValidationError(
                f"raw run row {index} case_dir identifies the wrong case: "
                f"{recorded_case}"
            )
        if candidate_root in seen_cases:
            raise ValidationError(f"duplicate case_dir in raw runs: {recorded_case}")
        seen_cases.add(candidate_root)
        if row.get("status") != "ok" or row.get("cleanup_status") != "ok":
            raise ValidationError(
                f"completed formal result contains failed case row {index}"
            )
        required = list(general_files)
        mode = row.get("mode", "")
        if mode != "baseline":
            required.extend(nodrop_files)
        missing = [
            name for name in required if not os.path.lexists(candidate / name)
        ]
        if missing:
            raise ValidationError(
                f"case evidence {case_relative} is incomplete: "
                + ", ".join(missing)
            )
        for name in required:
            require_regular_file(candidate / name, f"case evidence {case_relative}/{name}")

        filesystem_settle_path = candidate / "filesystem-settle.json"
        filesystem_settle = read_json(
            filesystem_settle_path,
            f"case {case_relative} filesystem settle evidence",
        )
        validate_recorded_case_file(
            row.get("filesystem_settle_evidence"),
            case_relative=case_relative,
            basename="filesystem-settle.json",
            label=f"raw run row {index} filesystem_settle_evidence",
        )
        if (
            filesystem_settle.get("schema")
            != "nodrop.benchmark.filesystem-settle/v1"
            or filesystem_settle.get("required") is not True
            or filesystem_settle.get("status") != "settled"
            or filesystem_settle.get("sync_called") is not True
            or row.get("filesystem_settle_status") != "settled"
        ):
            raise ValidationError(
                f"case {case_relative} has invalid filesystem settle evidence"
            )

        if mode == "baseline":
            if row.get("settled_snapshot_evidence") not in (None, ""):
                raise ValidationError(
                    f"baseline case {case_relative} unexpectedly records settled snapshot evidence"
                )
            if row.get("stats_source") not in (None, ""):
                raise ValidationError(
                    f"baseline case {case_relative} unexpectedly records collector statistics evidence"
                )
        else:
            validate_recorded_case_file(
                row.get("settled_snapshot_evidence"),
                case_relative=case_relative,
                basename="status.settled.json",
                label=f"raw run row {index} settled_snapshot_evidence",
            )
            validate_recorded_case_file(
                row.get("stats_source"),
                case_relative=case_relative,
                basename="stats.settled.env",
                label=f"raw run row {index} stats_source",
            )

        try:
            with (candidate / "artifacts.tsv").open(
                "r", encoding="utf-8", newline=""
            ) as stream:
                artifacts = list(csv.DictReader(stream, delimiter="\t"))
        except OSError as exc:
            raise ValidationError(
                f"cannot read artifact inventory for {case_relative}: {exc}"
            ) from exc
        kinds: set[str] = set()
        for artifact in artifacts:
            kind = artifact.get("kind", "")
            if kind not in ("raw", "analysis"):
                raise ValidationError(
                    f"case {case_relative} has invalid artifact kind: {kind!r}"
                )
            try:
                size = int(artifact.get("bytes", ""))
                lines = int(artifact.get("lines", ""))
            except ValueError as exc:
                raise ValidationError(
                    f"case {case_relative} has non-numeric artifact evidence"
                ) from exc
            require_sha256(
                artifact.get("sha256"),
                f"case {case_relative} artifact digest",
            )
            if size <= 0 or lines <= 0:
                raise ValidationError(
                    f"case {case_relative} has empty {kind} artifact evidence"
                )
            kinds.add(kind)
        if mode != "baseline" and "raw" not in kinds:
            raise ValidationError(f"case {case_relative} has no raw artifact evidence")
        if mode.startswith("lua-") and "analysis" not in kinds:
            raise ValidationError(
                f"case {case_relative} has no analysis artifact evidence"
            )


def inspect_artifact_file(
    path: Path,
    *,
    expected_bytes: int,
    expected_lines: int,
    expected_sha256: str,
    label: str,
) -> dict[str, int | str]:
    try:
        before = path.lstat()
    except OSError as exc:
        raise ValidationError(f"cannot inspect {label} {path}: {exc}") from exc
    if not stat.S_ISREG(before.st_mode):
        raise ValidationError(f"{label} must be a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ValidationError(f"cannot open {label} {path}: {exc}") from exc
    digest = hashlib.sha256()
    lines = 0
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise ValidationError(f"{label} changed to a non-regular file: {path}")
        if (
            metadata.st_dev != before.st_dev
            or metadata.st_ino != before.st_ino
            or metadata.st_size != before.st_size
        ):
            raise ValidationError(f"{label} identity changed while opening: {path}")
        if metadata.st_size != expected_bytes:
            raise ValidationError(f"{label} size differs from artifacts.tsv: {path}")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
                lines += chunk.count(b"\n")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    actual_sha256 = digest.hexdigest()
    if lines != expected_lines:
        raise ValidationError(
            f"{label} newline count differs from artifacts.tsv: {path}"
        )
    if actual_sha256 != expected_sha256:
        raise ValidationError(f"{label} SHA256 differs from artifacts.tsv: {path}")
    try:
        after = path.lstat()
    except OSError as exc:
        raise ValidationError(f"cannot re-inspect {label} {path}: {exc}") from exc
    if (
        not stat.S_ISREG(after.st_mode)
        or after.st_dev != metadata.st_dev
        or after.st_ino != metadata.st_ino
        or after.st_size != metadata.st_size
    ):
        raise ValidationError(f"{label} identity changed during validation: {path}")
    return {
        "bytes": metadata.st_size,
        "lines": lines,
        "sha256": actual_sha256,
        "device": metadata.st_dev,
        "inode": metadata.st_ino,
    }


def _artifact_inventory(result_dir: Path) -> list[dict[str, object]]:
    require_plain_directory(result_dir, "collected formal result")
    cases_root = result_dir / "cases"
    require_plain_directory(cases_root, "collected case root")
    rows: list[dict[str, object]] = []
    expected_paths: set[Path] = set()
    case_directories: list[Path] = []
    try:
        case_entries = sorted(cases_root.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise ValidationError(f"cannot enumerate collected cases: {exc}") from exc
    if not case_entries:
        raise ValidationError("collected formal result has no case directories")
    for case_dir in case_entries:
        require_plain_directory(case_dir, "collected case evidence")
        case_directories.append(case_dir)
        inventory_path = case_dir / "artifacts.tsv"
        require_regular_file(inventory_path, "case artifact inventory")
        try:
            with inventory_path.open("r", encoding="utf-8", newline="") as stream:
                reader = csv.DictReader(stream, delimiter="\t")
                if tuple(reader.fieldnames or ()) != ARTIFACT_INVENTORY_FIELDS:
                    raise ValidationError(
                        f"artifact inventory has an unexpected header: {inventory_path}"
                    )
                inventory_rows = list(reader)
        except OSError as exc:
            raise ValidationError(
                f"cannot read artifact inventory {inventory_path}: {exc}"
            ) from exc
        expected_by_kind: dict[str, set[Path]] = {"raw": set(), "analysis": set()}
        for index, row in enumerate(inventory_rows, start=2):
            kind = row.get("kind", "")
            if kind not in expected_by_kind:
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} has invalid kind"
                )
            source_text = row.get("source", "")
            source = Path(source_text)
            if (
                not source_text
                or not source.is_absolute()
                or source.name in ("", ".", "..")
                or "/" in source.name
            ):
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} has unsafe source"
                )
            expected_suffix = ".buf" if kind == "raw" else ".analysis.jsonl"
            if not source.name.endswith(expected_suffix):
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} source suffix differs from kind"
                )
            try:
                expected_bytes = int(row.get("bytes", ""))
                expected_lines = int(row.get("lines", ""))
            except ValueError as exc:
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} has non-numeric counts"
                ) from exc
            if expected_bytes <= 0 or expected_lines <= 0:
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} describes an empty artifact"
                )
            expected_sha256 = require_sha256(
                row.get("sha256"),
                f"artifact inventory {inventory_path}:{index} digest",
            )
            if row.get("cleanup_error", ""):
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} records a relocation error"
                )
            if row.get("relocation") not in ("rename", "copy-verify-rename"):
                raise ValidationError(
                    f"artifact inventory {inventory_path}:{index} has invalid relocation"
                )
            target = case_dir / kind / source.name
            if target in expected_paths:
                raise ValidationError(f"duplicate artifact inventory path: {target}")
            expected_paths.add(target)
            expected_by_kind[kind].add(target)
            evidence = inspect_artifact_file(
                target,
                expected_bytes=expected_bytes,
                expected_lines=expected_lines,
                expected_sha256=expected_sha256,
                label=f"collected {kind} artifact",
            )
            rows.append(
                {
                    "kind": kind,
                    "path": str(target.relative_to(result_dir)),
                    **evidence,
                }
            )
        for kind, expected in expected_by_kind.items():
            artifact_dir = case_dir / kind
            if not expected:
                if os.path.lexists(artifact_dir):
                    require_plain_directory(artifact_dir, f"case {kind} artifact directory")
                    try:
                        extra = sorted(item.name for item in artifact_dir.iterdir())
                    except OSError as exc:
                        raise ValidationError(
                            f"cannot enumerate {kind} artifact directory: {exc}"
                        ) from exc
                    if extra:
                        raise ValidationError(
                            f"case {kind} artifact directory has untracked entries: {extra}"
                        )
                continue
            require_plain_directory(artifact_dir, f"case {kind} artifact directory")
            try:
                actual = set(artifact_dir.iterdir())
            except OSError as exc:
                raise ValidationError(
                    f"cannot enumerate {kind} artifact directory: {exc}"
                ) from exc
            missing = sorted(str(path.relative_to(result_dir)) for path in expected - actual)
            extra = sorted(str(path.relative_to(result_dir)) for path in actual - expected)
            if missing or extra:
                raise ValidationError(
                    f"collected {kind} artifact set differs from artifacts.tsv: "
                    f"missing={missing} extra={extra}"
                )

    discovered: set[Path] = set()
    pending = [result_dir]
    while pending:
        directory = pending.pop()
        try:
            entries = list(os.scandir(directory))
        except OSError as exc:
            raise ValidationError(f"cannot scan collected artifact tree: {exc}") from exc
        for entry in entries:
            path = Path(entry.path)
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise ValidationError(f"cannot inspect collected artifact tree: {exc}") from exc
            if stat.S_ISDIR(metadata.st_mode):
                pending.append(path)
            elif path.name.endswith((".buf", ".analysis.jsonl")):
                discovered.add(path)
    missing = sorted(str(path.relative_to(result_dir)) for path in expected_paths - discovered)
    extra = sorted(str(path.relative_to(result_dir)) for path in discovered - expected_paths)
    if missing or extra:
        raise ValidationError(
            "collected artifact tree differs from artifacts.tsv: "
            f"missing={missing} extra={extra}"
        )
    if not any(row["kind"] == "raw" for row in rows):
        raise ValidationError("formal result has no collected raw artifacts")
    if not any(row["kind"] == "analysis" for row in rows):
        raise ValidationError("formal result has no collected analysis artifacts")
    return sorted(rows, key=lambda item: str(item["path"]))


def validate_collected_artifacts(
    result_dir: Path,
    validation_path: Path,
    cleanup_path: Path,
    run_id: str,
) -> dict[str, object]:
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValidationError("artifact validation run ID is invalid")
    if os.path.lexists(validation_path) or os.path.lexists(cleanup_path):
        raise ValidationError("artifact validation output already exists")
    artifacts = _artifact_inventory(result_dir)
    totals = {
        kind: {
            "files": sum(1 for item in artifacts if item["kind"] == kind),
            "bytes": sum(
                int(item["bytes"]) for item in artifacts if item["kind"] == kind
            ),
            "lines": sum(
                int(item["lines"]) for item in artifacts if item["kind"] == kind
            ),
        }
        for kind in ("raw", "analysis")
    }
    result_root = str(result_dir.resolve())
    payload: dict[str, object] = {
        "schema": HOST_ARTIFACT_VALIDATION_SCHEMA,
        "status": "validated",
        "run_id": run_id,
        "result_root": result_root,
        "totals": totals,
        "artifacts": artifacts,
    }
    atomic_write_json(validation_path, payload)
    validation_sha256 = file_sha256(
        validation_path, "Host artifact validation evidence"
    )
    pending_payload = {
        "schema": HOST_RAW_CLEANUP_SCHEMA,
        "status": "pending-after-runner-acceptance",
        "run_id": run_id,
        "result_root": result_root,
        "artifact_validation_sha256": validation_sha256,
        "validated_raw_files": totals["raw"]["files"],
        "validated_raw_bytes": totals["raw"]["bytes"],
        "deleted_files": [],
        "retained_files": [
            {
                key: item[key]
                for key in ("path", "bytes", "lines", "sha256")
            }
            for item in artifacts
            if item["kind"] == "raw"
        ],
        "errors": [],
    }
    atomic_write_json(cleanup_path, pending_payload)
    return payload


def housekeep_raw_captures(
    result_dir: Path,
    validation_path: Path,
    cleanup_path: Path,
    run_id: str,
) -> dict[str, object]:
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValidationError("raw housekeeping run ID is invalid")
    require_plain_directory(result_dir, "raw housekeeping result")
    try:
        result_root = result_dir.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ValidationError(
            f"cannot resolve raw housekeeping result {result_dir}: {exc}"
        ) from exc
    validation = read_json(validation_path, "Host artifact validation evidence")
    if (
        validation.get("schema") != HOST_ARTIFACT_VALIDATION_SCHEMA
        or validation.get("status") != "validated"
        or validation.get("run_id") != run_id
        or validation.get("result_root") != str(result_root)
    ):
        raise ValidationError("Host artifact validation evidence is stale")
    artifacts = validation.get("artifacts")
    if not isinstance(artifacts, list):
        raise ValidationError("Host artifact validation inventory is malformed")
    validation_sha256 = file_sha256(
        validation_path, "Host artifact validation evidence"
    )
    cleanup = read_json(cleanup_path, "Host raw cleanup evidence")
    cleanup_status = cleanup.get("status")
    retryable_statuses = {
        "pending-after-runner-acceptance",
        "in-progress-after-runner-acceptance",
        "partial-cleanup-warning",
        "removed-after-runner-acceptance",
    }
    if (
        cleanup.get("schema") != HOST_RAW_CLEANUP_SCHEMA
        or cleanup_status not in retryable_statuses
        or cleanup.get("run_id") != run_id
        or cleanup.get("result_root") != str(result_root)
        or cleanup.get("artifact_validation_sha256") != validation_sha256
    ):
        raise ValidationError("Host raw cleanup placeholder is stale")

    raw_order: list[str] = []
    raw_by_path: dict[str, tuple[Path, dict[str, object], dict[str, object]]] = {}
    for index, item in enumerate(artifacts, start=1):
        if not isinstance(item, dict):
            raise ValidationError(
                f"Host artifact validation inventory row {index} is malformed"
            )
        kind = item.get("kind")
        if kind not in ("raw", "analysis"):
            raise ValidationError(
                f"Host artifact validation inventory row {index} has invalid kind"
            )
        if kind != "raw":
            continue
        absolute, parts = recorded_path_parts(
            item.get("path"), f"validated raw artifact row {index} path"
        )
        if (
            absolute
            or len(parts) != 4
            or parts[0] != "cases"
            or parts[-2] != "raw"
            or not parts[-1].endswith(".buf")
        ):
            raise ValidationError("raw artifact path escapes the result root")
        relative = Path(*parts)
        path_text = relative.as_posix()
        if path_text in raw_by_path:
            raise ValidationError("duplicate raw artifact path in validation evidence")
        try:
            expected_bytes = int(item["bytes"])
            expected_lines = int(item["lines"])
            expected_device = int(item["device"])
            expected_inode = int(item["inode"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValidationError("validated raw artifact metadata is malformed") from exc
        if (
            expected_bytes <= 0
            or expected_lines <= 0
            or expected_device < 0
            or expected_inode <= 0
        ):
            raise ValidationError("validated raw artifact metadata is invalid")
        expected_sha256 = require_sha256(
            item.get("sha256"), "validated raw artifact digest"
        )
        public = {
            "path": path_text,
            "bytes": expected_bytes,
            "lines": expected_lines,
            "sha256": expected_sha256,
        }
        normalized = {
            **item,
            **public,
            "device": expected_device,
            "inode": expected_inode,
        }
        raw_order.append(path_text)
        raw_by_path[path_text] = (relative, normalized, public)
    if not raw_order:
        raise ValidationError("Host artifact validation inventory has no raw files")

    totals = validation.get("totals")
    raw_totals = totals.get("raw") if isinstance(totals, dict) else None
    expected_total_bytes = sum(
        int(raw_by_path[path][1]["bytes"]) for path in raw_order
    )
    if (
        not isinstance(raw_totals, dict)
        or raw_totals.get("files") != len(raw_order)
        or raw_totals.get("bytes") != expected_total_bytes
        or cleanup.get("validated_raw_files") != len(raw_order)
        or cleanup.get("validated_raw_bytes") != expected_total_bytes
    ):
        raise ValidationError("Host raw cleanup totals differ from validation evidence")

    def parse_public_list(
        name: str, *, default_empty: bool = False
    ) -> dict[str, dict[str, object]]:
        value = cleanup.get(name, []) if default_empty else cleanup.get(name)
        if not isinstance(value, list):
            raise ValidationError(f"Host raw cleanup {name} is malformed")
        parsed: dict[str, dict[str, object]] = {}
        for entry in value:
            if not isinstance(entry, dict):
                raise ValidationError(f"Host raw cleanup {name} is malformed")
            path_text = entry.get("path")
            if not isinstance(path_text, str) or path_text not in raw_by_path:
                raise ValidationError(f"Host raw cleanup {name} has an unknown path")
            expected = raw_by_path[path_text][2]
            if set(entry) != set(expected) or entry != expected:
                raise ValidationError(
                    f"Host raw cleanup {name} differs from validation evidence"
                )
            if path_text in parsed:
                raise ValidationError(f"Host raw cleanup {name} has duplicates")
            parsed[path_text] = entry
        return parsed

    deleted = parse_public_list("deleted_files")
    deleting = parse_public_list("deleting_files", default_empty=True)
    retained = parse_public_list("retained_files")
    state_sets = (set(deleted), set(deleting), set(retained))
    if (
        any(
            state_sets[left] & state_sets[right]
            for left in range(3)
            for right in range(left + 1, 3)
        )
        or set().union(*state_sets) != set(raw_order)
    ):
        raise ValidationError("Host raw cleanup inventory is incomplete or overlapping")
    cleanup_errors = cleanup.get("errors")
    if not isinstance(cleanup_errors, list):
        raise ValidationError("Host raw cleanup errors are malformed")
    for error in cleanup_errors:
        if (
            not isinstance(error, dict)
            or set(error) != {"path", "error"}
            or error.get("path") not in retained
            or not isinstance(error.get("error"), str)
            or not error["error"]
        ):
            raise ValidationError("Host raw cleanup error evidence is malformed")
    if cleanup_status == "pending-after-runner-acceptance":
        if deleted or deleting or set(retained) != set(raw_order) or cleanup_errors:
            raise ValidationError("pending Host raw cleanup state is inconsistent")
    elif cleanup_status == "removed-after-runner-acceptance":
        if set(deleted) != set(raw_order) or deleting or retained or cleanup_errors:
            raise ValidationError("completed Host raw cleanup state is inconsistent")
    elif cleanup_status == "partial-cleanup-warning":
        if deleting:
            raise ValidationError("partial Host raw cleanup retained delete intent")
    else:
        if "deleted_count" in cleanup and cleanup.get("deleted_count") != len(deleted):
            raise ValidationError("Host raw cleanup deleted count is inconsistent")
        if "deleting_count" in cleanup and cleanup.get("deleting_count") != len(deleting):
            raise ValidationError("Host raw cleanup deleting count is inconsistent")
        if "retained_count" in cleanup and cleanup.get("retained_count") != len(retained):
            raise ValidationError("Host raw cleanup retained count is inconsistent")

    history = cleanup.get("attempt_history", [])
    if not isinstance(history, list) or any(not isinstance(item, dict) for item in history):
        raise ValidationError("Host raw cleanup attempt history is malformed")
    history = list(history)
    if cleanup_status not in (
        "pending-after-runner-acceptance",
        "removed-after-runner-acceptance",
    ):
        history.append(
            {
                "status": cleanup_status,
                "deleted_count": len(deleted),
                "deleting_count": len(deleting),
                "retained_count": len(retained),
                "errors": cleanup_errors,
            }
        )

    def canonical_candidate(relative: Path, *, require_exists: bool) -> Path:
        candidate = result_root / relative
        try:
            parent_root = candidate.parent.resolve(strict=True)
            parent_relative = parent_root.relative_to(result_root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValidationError("raw artifact parent escapes the result root") from exc
        if parent_relative != relative.parent:
            raise ValidationError("raw artifact parent resolves to the wrong location")
        if not require_exists:
            if os.path.lexists(candidate):
                raise ValidationError("previously deleted raw artifact reappeared")
            return candidate
        try:
            resolved = candidate.resolve(strict=True)
            resolved_relative = resolved.relative_to(result_root)
        except (OSError, RuntimeError, ValueError) as exc:
            raise ValidationError("raw artifact path escapes the result root") from exc
        if resolved_relative != relative:
            raise ValidationError("raw artifact path resolves to the wrong location")
        return resolved

    for path_text in raw_order:
        if path_text in deleted:
            canonical_candidate(raw_by_path[path_text][0], require_exists=False)
    if cleanup_status == "removed-after-runner-acceptance":
        return cleanup

    def state_payload(
        status: str, current_errors: list[dict[str, str]]
    ) -> dict[str, object]:
        deleted_files = [raw_by_path[path][2] for path in raw_order if path in deleted]
        deleting_files = [raw_by_path[path][2] for path in raw_order if path in deleting]
        retained_files = [raw_by_path[path][2] for path in raw_order if path in retained]
        return {
            **cleanup,
            "status": status,
            "attempt_history": history,
            "deleted_count": len(deleted_files),
            "deleted_bytes": sum(int(item["bytes"]) for item in deleted_files),
            "deleting_count": len(deleting_files),
            "deleting_bytes": sum(int(item["bytes"]) for item in deleting_files),
            "retained_count": len(retained_files),
            "retained_bytes": sum(int(item["bytes"]) for item in retained_files),
            "deleted_files": deleted_files,
            "deleting_files": deleting_files,
            "retained_files": retained_files,
            "errors": current_errors,
        }

    errors: list[dict[str, str]] = []
    in_progress = state_payload("in-progress-after-runner-acceptance", errors)
    atomic_write_json(cleanup_path, in_progress)
    for path_text in raw_order:
        if path_text not in retained and path_text not in deleting:
            continue
        relative, item, public = raw_by_path[path_text]
        prevalidated_path: Path | None = None
        if path_text in retained:
            try:
                prevalidated_path = canonical_candidate(
                    relative, require_exists=True
                )
                evidence = inspect_artifact_file(
                    prevalidated_path,
                    expected_bytes=int(item["bytes"]),
                    expected_lines=int(item["lines"]),
                    expected_sha256=str(item["sha256"]),
                    label="validated raw artifact before housekeeping",
                )
                if (
                    evidence["device"] != item["device"]
                    or evidence["inode"] != item["inode"]
                ):
                    raise ValidationError(
                        "raw artifact identity changed after validation"
                    )
            except (
                OSError,
                KeyError,
                TypeError,
                ValueError,
                ValidationError,
            ) as exc:
                errors.append(
                    {
                        "path": path_text,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
                atomic_write_json(
                    cleanup_path,
                    state_payload(
                        "in-progress-after-runner-acceptance", errors
                    ),
                )
                continue
            retained.pop(path_text)
            deleting[path_text] = public
            atomic_write_json(
                cleanup_path,
                state_payload("in-progress-after-runner-acceptance", errors),
            )
        try:
            candidate = result_root / relative
            try:
                parent_root = candidate.parent.resolve(strict=True)
                parent_relative = parent_root.relative_to(result_root)
            except (OSError, RuntimeError, ValueError) as exc:
                raise ValidationError(
                    "raw artifact parent escapes the result root"
                ) from exc
            if parent_relative != relative.parent:
                raise ValidationError(
                    "raw artifact parent resolves to the wrong location"
                )
            if not os.path.lexists(candidate):
                deleting.pop(path_text)
                deleted[path_text] = public
                atomic_write_json(
                    cleanup_path,
                    state_payload("in-progress-after-runner-acceptance", errors),
                )
                continue
            path = canonical_candidate(relative, require_exists=True)
            if prevalidated_path is None:
                evidence = inspect_artifact_file(
                    path,
                    expected_bytes=int(item["bytes"]),
                    expected_lines=int(item["lines"]),
                    expected_sha256=str(item["sha256"]),
                    label="validated raw artifact before housekeeping retry",
                )
                if (
                    evidence["device"] != item["device"]
                    or evidence["inode"] != item["inode"]
                ):
                    raise ValidationError(
                        "raw artifact identity changed after validation"
                    )
            else:
                try:
                    metadata = path.lstat()
                except OSError as exc:
                    raise ValidationError(
                        "cannot re-inspect raw artifact after delete intent"
                    ) from exc
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_dev != item["device"]
                    or metadata.st_ino != item["inode"]
                    or metadata.st_size != item["bytes"]
                ):
                    raise ValidationError(
                        "raw artifact identity changed after delete intent"
                    )
            path.unlink()
            if os.path.lexists(path):
                raise OSError("raw artifact still exists after unlink")
            deleting.pop(path_text)
            deleted[path_text] = public
        except (OSError, KeyError, TypeError, ValueError, ValidationError) as exc:
            deleting.pop(path_text, None)
            retained[path_text] = public
            errors.append(
                {
                    "path": path_text,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
        atomic_write_json(
            cleanup_path,
            state_payload("in-progress-after-runner-acceptance", errors),
        )
    payload = state_payload(
        (
            "removed-after-runner-acceptance"
            if not retained and not errors
            else "partial-cleanup-warning"
        ),
        errors,
    )
    atomic_write_json(cleanup_path, payload)
    return payload


def collected_formal_result_fingerprint(
    result_dir: Path,
    expected_commit: str,
    expected_dirty: bool,
    baseline_dir: Path | None = None,
) -> str:
    required = (
        "manifest.json",
        "raw_runs.tsv",
        "summary.tsv",
        "comparisons.tsv",
        "invariant_violations.tsv",
        "guest-noise-control.json",
        "suite-filesystem-settle.json",
    )
    missing = [name for name in required if not (result_dir / name).is_file()]
    if missing:
        raise ValidationError(
            "collected formal result is incomplete: " + ", ".join(missing)
        )
    cases = result_dir / "cases"
    if not cases.is_dir() or not any(path.is_dir() for path in cases.iterdir()):
        raise ValidationError("collected formal result has no per-case evidence")
    if (result_dir / "raw_runs.tsv").read_bytes().count(b"\n") < 2:
        raise ValidationError("collected formal result has no raw run rows")
    if (result_dir / "summary.tsv").read_bytes().count(b"\n") < 2:
        raise ValidationError("collected formal result has no summary rows")
    validate_case_evidence(result_dir)

    fingerprint = completed_manifest_fingerprint(
        result_dir / "manifest.json", require_deferred_handoff=True
    )
    manifest = read_json(result_dir / "manifest.json", "collected benchmark manifest")
    repository = manifest.get("repository")
    if not isinstance(repository, dict):
        raise ValidationError("collected benchmark repository evidence is missing")
    if str(repository.get("commit", "")).lower() != expected_commit.lower():
        raise ValidationError("collected benchmark commit differs from source snapshot")
    dirty = repository.get("dirty")
    if not isinstance(dirty, bool) or dirty is not expected_dirty:
        raise ValidationError(
            "collected benchmark dirty state differs from source snapshot"
        )

    if baseline_dir is not None:
        baseline_fingerprint = completed_manifest_fingerprint(
            baseline_dir / "manifest.json", require_deferred_handoff=True
        )
        if baseline_fingerprint != fingerprint:
            raise ValidationError("staged baseline fingerprint differs from full result")
        for name in (
            "manifest.json",
            "summary.tsv",
            "guest-noise-control.json",
            "suite-filesystem-settle.json",
        ):
            if (result_dir / name).read_bytes() != (baseline_dir / name).read_bytes():
                raise ValidationError(
                    f"staged baseline {name} differs from collected full result"
                )
    return fingerprint


def validate_attested_source(
    root: Path, manifest: dict[str, Any], attestation: dict[str, Any]
) -> None:
    snapshot_path = root / "source-snapshot.json"
    before_path = root / "source-provenance.before.json"
    after_path = root / "source-provenance.after.json"
    if attestation.get("source_snapshot_evidence_sha256") != file_sha256(
        snapshot_path, "source snapshot evidence"
    ):
        raise ValidationError("runner attestation source snapshot evidence is stale")
    if attestation.get("source_provenance_before_sha256") != file_sha256(
        before_path, "source provenance before evidence"
    ):
        raise ValidationError("runner attestation source provenance before is stale")
    if attestation.get("source_provenance_after_sha256") != file_sha256(
        after_path, "source provenance after evidence"
    ):
        raise ValidationError("runner attestation source provenance after is stale")

    snapshot = validate_source_snapshot(snapshot_path)
    before = validate_source_provenance(before_path, "source provenance before")
    after = validate_source_provenance(after_path, "source provenance after")
    if before != after or before_path.read_bytes() != after_path.read_bytes():
        raise ValidationError("source provenance changed while the snapshot was created")

    provenance_sha = before["state_sha256"]
    source_commit = before["main_commit"]
    source_dirty = before["dirty"]
    if (
        snapshot.get("source_provenance_sha256") != provenance_sha
        or snapshot.get("source_commit") != source_commit
        or snapshot.get("source_dirty") is not source_dirty
    ):
        raise ValidationError("source snapshot evidence differs from source provenance")

    repository = manifest.get("repository")
    if not isinstance(repository, dict):
        raise ValidationError("benchmark repository evidence is missing")
    manifest_commit = require_git_commit(
        repository.get("commit"), "benchmark repository commit"
    )
    manifest_dirty = repository.get("dirty")
    if not isinstance(manifest_dirty, bool):
        raise ValidationError("benchmark repository dirty state is not boolean")
    if manifest_commit != source_commit or manifest_dirty is not source_dirty:
        raise ValidationError("benchmark repository differs from source provenance")

    source_sha = snapshot["source_snapshot_sha256"]
    guest_sha = snapshot["guest_source_snapshot_sha256"]
    if (
        attestation.get("source_snapshot_sha256") != source_sha
        or attestation.get("guest_source_snapshot_sha256") != guest_sha
        or attestation.get("source_provenance_sha256") != provenance_sha
    ):
        raise ValidationError("runner attestation source identity is stale")


def validate_attested_governors(
    root: Path, host: dict[str, Any], attestation: dict[str, Any]
) -> None:
    governor_attestation = attestation.get("host_governors")
    expected_fields = {
        "before_sha256",
        "active_sha256",
        "pre_restore_sha256",
        "after_sha256",
        "exact_restore",
        "active_unchanged",
    }
    if not isinstance(governor_attestation, dict) or set(
        governor_attestation
    ) != expected_fields:
        raise ValidationError("runner attestation Host governor evidence is incomplete")

    paths = {
        "before": root / "host-governors.before.tsv",
        "active": root / "host-governors.active.tsv",
        "pre_restore": root / "host-governors.pre-restore.tsv",
        "after": root / "host-governors.after.tsv",
    }
    values: dict[str, dict[str, str]] = {}
    for phase, path in paths.items():
        field = f"{phase}_sha256"
        if governor_attestation.get(field) != file_sha256(
            path, f"Host governor {phase} evidence"
        ):
            raise ValidationError(f"runner attestation Host governor {phase} is stale")
        values[phase] = parse_governor_evidence(
            path, f"Host governor {phase} evidence"
        )

    if (
        paths["before"].read_bytes() != paths["after"].read_bytes()
        or values["before"] != values["after"]
        or governor_attestation.get("exact_restore") is not True
    ):
        raise ValidationError("Host governors were not restored exactly")
    if (
        paths["active"].read_bytes() != paths["pre_restore"].read_bytes()
        or values["active"] != values["pre_restore"]
        or governor_attestation.get("active_unchanged") is not True
    ):
        raise ValidationError("Host governors changed during the formal run")
    if host.get("governor_requested") != FORMAL_GOVERNOR or any(
        value != FORMAL_GOVERNOR for value in values["active"].values()
    ):
        raise ValidationError("Host governors were not held at performance")
    if host.get("governors_before") != values["before"]:
        raise ValidationError("Host governor before evidence differs from the manifest")
    if host.get("governors_active") != values["active"]:
        raise ValidationError("Host governor active evidence differs from the manifest")


def validate_guest_restoration(
    path: Path,
    *,
    expected_run_id: str,
    expected_guest_noise_sha256: str,
    expected_vm: str = FORMAL_VM,
) -> dict[str, Any]:
    require_regular_file(path, "Guest restoration evidence")
    value = read_json(path, "Guest restoration evidence")
    expected_fields = {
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
    }
    if set(value) != expected_fields:
        raise ValidationError("Guest restoration evidence has an unexpected field set")
    if value.get("schema") != GUEST_RESTORATION_SCHEMA:
        raise ValidationError("unexpected Guest restoration evidence schema")
    if (
        value.get("status") != "restored-by-clean-snapshot"
        or value.get("run_id") != expected_run_id
        or value.get("errors") != []
        or value.get("guest_noise_control_sha256")
        != expected_guest_noise_sha256
    ):
        raise ValidationError("Guest restoration evidence is not accepted")

    vm = value.get("vm")
    if not isinstance(vm, dict) or set(vm) != {
        "name",
        "uuid_before",
        "uuid_after",
        "exact",
    }:
        raise ValidationError("Guest restoration VM identity is malformed")
    uuid_re = re.compile(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    if (
        vm.get("name") != expected_vm
        or uuid_re.fullmatch(str(vm.get("uuid_before", ""))) is None
        or vm.get("uuid_before") != vm.get("uuid_after")
        or vm.get("exact") is not True
    ):
        raise ValidationError("Guest restoration VM identity changed")

    snapshot = value.get("snapshot")
    if not isinstance(snapshot, dict) or set(snapshot) != {
        "name",
        "dumpxml_before_sha256",
        "dumpxml_after_sha256",
        "exact",
    }:
        raise ValidationError("Guest restoration snapshot identity is malformed")
    before_sha = require_sha256(
        snapshot.get("dumpxml_before_sha256"),
        "Guest restoration snapshot-before digest",
    )
    after_sha = require_sha256(
        snapshot.get("dumpxml_after_sha256"),
        "Guest restoration snapshot-after digest",
    )
    if (
        snapshot.get("name") != FORMAL_SNAPSHOT
        or before_sha != after_sha
        or snapshot.get("exact") is not True
    ):
        raise ValidationError("Guest restoration clean snapshot identity changed")

    handoff = value.get("handoff")
    if not isinstance(handoff, dict) or set(handoff) != {
        "verified",
        "pre_revert_state",
    }:
        raise ValidationError("Guest restoration handoff evidence is malformed")
    verification = handoff.get("pre_revert_state")
    if handoff.get("verified") is not True or not isinstance(verification, dict):
        raise ValidationError("Guest restoration live handoff was not verified")
    try:
        guest_noise_control_module().validate_verification(
            verification,
            expected_sha256=expected_guest_noise_sha256,
            run_id=expected_run_id,
            owner=expected_run_id,
            guest_marker=FORMAL_GUEST_MARKER,
            vm=expected_vm,
            snapshot=FORMAL_SNAPSHOT,
        )
    except Exception as exc:
        raise ValidationError(
            f"Guest restoration pre-revert handoff is invalid: {exc}"
        ) from exc

    destroy = value.get("destroy")
    if not isinstance(destroy, dict) or set(destroy) != {
        "state_query_rc",
        "state_before",
        "attempted",
        "rc",
        "timeout_sec",
        "timed_out",
    }:
        raise ValidationError("Guest restoration destroy result is malformed")
    attempted = destroy.get("attempted")
    if not isinstance(attempted, bool):
        raise ValidationError("Guest restoration destroy attempted flag is invalid")
    if (
        destroy.get("state_query_rc") != 0
        or not isinstance(destroy.get("state_before"), str)
        or (attempted and destroy.get("state_before") == "shut off")
        or (not attempted and destroy.get("state_before") != "shut off")
        or (attempted and destroy.get("rc") != 0)
        or (not attempted and destroy.get("rc") is not None)
        or destroy.get("timed_out") is not False
        or not isinstance(destroy.get("timeout_sec"), int)
        or destroy.get("timeout_sec", 0) <= 0
    ):
        raise ValidationError("Guest restoration bounded destroy did not succeed")

    revert = value.get("snapshot_revert")
    if not isinstance(revert, dict) or set(revert) != {
        "attempted",
        "rc",
        "timeout_sec",
        "timed_out",
    }:
        raise ValidationError("Guest restoration snapshot-revert result is malformed")
    if (
        revert.get("attempted") is not True
        or revert.get("rc") != 0
        or revert.get("timed_out") is not False
        or not isinstance(revert.get("timeout_sec"), int)
        or revert.get("timeout_sec", 0) <= 0
    ):
        raise ValidationError("Guest restoration bounded snapshot revert failed")

    final = value.get("final")
    if not isinstance(final, dict) or set(final) != {
        "domain_state_query_rc",
        "domain_state",
        "current_snapshot_query_rc",
        "current_snapshot",
        "snapshot_dumpxml_query_rc",
        "domain_uuid_query_rc",
    }:
        raise ValidationError("Guest restoration final state is malformed")
    if final != {
        "domain_state_query_rc": 0,
        "domain_state": "shut off",
        "current_snapshot_query_rc": 0,
        "current_snapshot": FORMAL_SNAPSHOT,
        "snapshot_dumpxml_query_rc": 0,
        "domain_uuid_query_rc": 0,
    }:
        raise ValidationError("Guest restoration final VM state is not clean")
    return value


def validate_runner_attestation(
    attestation_path: Path, manifest_path: Path
) -> str:
    root = manifest_path.parent
    in_root_attestation = root / "runner-attestation.json"
    if os.path.lexists(in_root_attestation):
        validate_exact_file_set(
            root, ACCEPTED_BASELINE_FILES, "accepted baseline"
        )
        if attestation_path.absolute() != in_root_attestation.absolute():
            raise ValidationError(
                "accepted baseline must validate its own runner attestation"
            )
    else:
        validate_exact_file_set(
            root, PRE_ATTESTATION_FILES, "pending accepted baseline"
        )
    require_regular_file(attestation_path, "runner attestation")
    fingerprint = completed_manifest_fingerprint(
        manifest_path, require_deferred_handoff=True
    )
    attestation = read_json(attestation_path, "runner attestation")
    expected_fields = {
        "schema",
        "status",
        "run_id",
        "environment_fingerprint",
        "manifest_sha256",
        "summary_sha256",
        "host_disk_budget_sha256",
        "source_snapshot_evidence_sha256",
        "source_provenance_before_sha256",
        "source_provenance_after_sha256",
        "source_snapshot_sha256",
        "guest_source_snapshot_sha256",
        "source_provenance_sha256",
        "host_environment_sha256",
        "artifact_validation",
        "guest_noise_control_sha256",
        "guest_restoration_sha256",
        "suite_filesystem_settle_sha256",
        "host_governors",
        "host_cpu_shield",
        "cleanup",
    }
    if set(attestation) != expected_fields:
        raise ValidationError("runner attestation has an unexpected field set")
    if attestation.get("schema") != RUNNER_ATTESTATION_SCHEMA:
        raise ValidationError("unexpected runner attestation schema")
    if attestation.get("status") != "accepted":
        raise ValidationError("runner attestation is not accepted")
    if RUN_ID_RE.fullmatch(str(attestation.get("run_id", ""))) is None:
        raise ValidationError("runner attestation run ID is invalid")
    artifact_validation = attestation.get("artifact_validation")
    if (
        not isinstance(artifact_validation, dict)
        or set(artifact_validation) != {"status", "run_id", "sha256"}
        or artifact_validation.get("status") != "validated"
        or artifact_validation.get("run_id") != attestation.get("run_id")
    ):
        raise ValidationError("runner artifact-validation attestation is incomplete")
    require_sha256(
        artifact_validation.get("sha256"),
        "runner artifact-validation evidence digest",
    )
    if attestation.get("environment_fingerprint") != fingerprint:
        raise ValidationError("runner attestation fingerprint does not match manifest")
    if attestation.get("manifest_sha256") != file_sha256(
        manifest_path, "accepted baseline manifest"
    ):
        raise ValidationError("runner attestation manifest digest is stale")
    if attestation.get("summary_sha256") != file_sha256(
        root / "summary.tsv", "accepted baseline summary"
    ):
        raise ValidationError("runner attestation summary digest is stale")
    host_disk_path = root / "host-disk-budget.json"
    if attestation.get("host_disk_budget_sha256") != file_sha256(
        host_disk_path, "Host disk evidence"
    ):
        raise ValidationError("runner attestation Host disk evidence is stale")
    validate_host_disk_evidence(host_disk_path)
    cleanup = attestation.get("cleanup")
    required_cleanup = {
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
    }
    if cleanup != required_cleanup:
        raise ValidationError(f"runner cleanup attestation is incomplete: {cleanup}")
    manifest = read_json(manifest_path, "benchmark manifest")
    host = manifest["environment"]["host"]
    if attestation.get("host_environment_sha256") != canonical_sha256(host):
        raise ValidationError("runner attestation Host environment digest is stale")
    validate_attested_source(root, manifest, attestation)
    validate_attested_governors(root, host, attestation)
    if attestation.get("guest_noise_control_sha256") != manifest[
        "guest_noise_control"
    ]["sha256"]:
        raise ValidationError("runner attestation Guest noise-control digest is stale")
    restoration_path = root / "guest-restoration.json"
    if attestation.get("guest_restoration_sha256") != file_sha256(
        restoration_path, "Guest restoration evidence"
    ):
        raise ValidationError("runner attestation Guest restoration digest is stale")
    restoration = validate_guest_restoration(
        restoration_path,
        expected_run_id=str(attestation["run_id"]),
        expected_guest_noise_sha256=str(attestation["guest_noise_control_sha256"]),
    )
    if (
        host.get("vm_uuid") != restoration["vm"]["uuid_before"]
        or host.get("vm_uuid") != restoration["vm"]["uuid_after"]
        or host.get("clean_snapshot_dumpxml_sha256")
        != restoration["snapshot"]["dumpxml_before_sha256"]
        or host.get("clean_snapshot_dumpxml_sha256")
        != restoration["snapshot"]["dumpxml_after_sha256"]
    ):
        raise ValidationError(
            "runner Host environment and restored clean snapshot identity differ"
        )
    noise = read_json(root / "guest-noise-control.json", "Guest noise-control evidence")
    noise_handoff = noise.get("handoff")
    verification = restoration["handoff"]["pre_revert_state"]
    if not isinstance(noise_handoff, dict) or any(
        verification.get(verification_field) != noise_handoff.get(noise_field)
        for verification_field, noise_field in (
            ("handoff_seal_sha256", "seal_sha256"),
            ("selected_units", "selected_units"),
            ("created_runtime_masks", "created_runtime_masks"),
            (
                "sealed_full_projection_sha256",
                "quiesced_full_projection_sha256",
            ),
            ("observed_full_projection", "quiesced_full_projection"),
            ("package_activity", "package_activity"),
            ("gates", "gates"),
        )
    ):
        raise ValidationError(
            "Guest restoration pre-revert verification differs from the sealed handoff"
        )
    if attestation.get("suite_filesystem_settle_sha256") != manifest[
        "suite_filesystem_settle"
    ]["sha256"]:
        raise ValidationError("runner attestation suite-settle digest is stale")

    shield = attestation.get("host_cpu_shield")
    host_shield = host.get("host_cpu_shield")
    expected_shield_fields = {
        "before_sha256",
        "active_sha256",
        "pre_restore_sha256",
        "after_sha256",
        "exact_restore",
        "active_unchanged",
    }
    if (
        not isinstance(shield, dict)
        or set(shield) != expected_shield_fields
        or not isinstance(host_shield, dict)
    ):
        raise ValidationError("runner attestation Host CPU shield is missing")
    expected_before = canonical_pretty_sha256(host_shield.get("before"))
    expected_active = canonical_pretty_sha256(host_shield.get("active"))
    pre_restore_path = root / "host-cpu-shield.pre-restore.json"
    after_path = root / "host-cpu-shield.after.json"
    pre_restore_sha = file_sha256(
        pre_restore_path, "Host CPU shield pre-restore evidence"
    )
    after_sha = file_sha256(after_path, "Host CPU shield after evidence")
    if (
        shield.get("before_sha256") != expected_before
        or shield.get("active_sha256") != expected_active
        or shield.get("pre_restore_sha256") != pre_restore_sha
        or shield.get("after_sha256") != after_sha
        or shield.get("exact_restore") is not True
        or shield.get("active_unchanged") is not True
    ):
        raise ValidationError("runner attestation Host CPU shield is not exact")
    pre_restore = read_json(pre_restore_path, "Host CPU shield pre-restore evidence")
    after = read_json(after_path, "Host CPU shield after evidence")
    host_plan = host_shield.get("plan")
    if not isinstance(host_plan, dict):
        raise ValidationError("runner Host CPU shield plan is missing")
    validate_vm_active_inventory(
        pre_restore, host_plan, "Host CPU shield pre-restore evidence"
    )
    if after.get("schema") != HOST_CPU_SHIELD_STATE_SCHEMA:
        raise ValidationError("unexpected Host CPU shield after evidence schema")
    after_inventory = validate_machine_scope_inventory(
        after.get("machine_scope_inventory"),
        "Host CPU shield after evidence",
        require_available=True,
    )
    if after_inventory["scope_paths"] or after_inventory["cgroup_paths"]:
        raise ValidationError("Host CPU shield after machine.slice inventory is not empty")
    try:
        shield_validator = host_cpu_shield_module()
        shield_validator.validate_pre_restore_state(
            pre_restore,
            host_plan,
            host_shield.get("before"),
            host_shield.get("active"),
            # This evidence is captured while the formal VM is still active.
            # Stable CPU-control fields must match, but machine.slice is
            # expected to be populated until the later restore-ready phase.
            require_no_machine_population=False,
        )
        shield_validator.validate_state(
            "after", after, host_plan, host_shield.get("before")
        )
    except Exception as exc:
        raise ValidationError(
            f"Host CPU shield lifecycle evidence is invalid: {exc}"
        ) from exc
    return fingerprint


def validate_sysdig_runner_attestation(
    attestation_path: Path,
    result_dir: Path,
    provision_manifest_path: Path,
) -> str:
    """Validate the Host-issued Sysdig comparison attestation."""
    require_regular_file(attestation_path, "Sysdig runner attestation")
    root = attestation_path.parent
    in_result_attestation = result_dir / "runner-attestation.json"
    if os.path.lexists(in_result_attestation) and (
        attestation_path.absolute() != in_result_attestation.absolute()
    ):
        raise ValidationError(
            "accepted Sysdig series must validate its own runner attestation"
        )
    manifest = validate_sysdig_completed_result(
        result_dir,
        require_deferred_handoff=True,
        require_success_raw_removed=True,
    )
    provision_copy_path = result_dir / "sysdig-provision.json"
    provision_copy = validate_sysdig_provision_manifest_contract(
        read_json(provision_copy_path, "Sysdig comparison provision copy"),
        expected_kernel=manifest["environment"]["kernel"],
    )
    require_regular_file(provision_manifest_path, "Sysdig attested provision manifest")
    provision = validate_sysdig_provision_manifest_contract(
        read_json(provision_manifest_path, "Sysdig attested provision manifest"),
        expected_kernel=manifest["environment"]["kernel"],
    )
    if provision != provision_copy or provision_manifest_path.read_bytes() != provision_copy_path.read_bytes():
        raise ValidationError("Sysdig provision copy differs from the attested manifest")
    if provision_manifest_path.name == "manifest.json":
        validate_sysdig_provision_bundle(
            provision_manifest_path,
            expected_kernel=manifest["environment"]["kernel"],
        )
    attestation = read_json(attestation_path, "Sysdig runner attestation")
    expected_fields = {
        "schema",
        "status",
        "run_id",
        "environment_fingerprint",
        "manifest_sha256",
        "summary_sha256",
        "comparisons_sha256",
        "common_event_oracle_sha256",
        "raw_runs_sha256",
        "invariant_violations_sha256",
        "artifact_manifest_sha256",
        "guest_noise_control_sha256",
        "guest_egress_isolation_sha256",
        "guest_egress_isolation_pre_handoff_sha256",
        "suite_filesystem_settle_sha256",
        "host_disk_budget_sha256",
        "source_snapshot_evidence_sha256",
        "source_provenance_before_sha256",
        "source_provenance_after_sha256",
        "source_snapshot_sha256",
        "guest_source_snapshot_sha256",
        "source_provenance_sha256",
        "host_environment_sha256",
        "sysdig_provision",
        "guest_restoration_sha256",
        "host_governors",
        "host_cpu_shield",
        "raw_capture_cleanup",
        "cleanup",
    }
    if set(attestation) != expected_fields:
        raise ValidationError(
            "Sysdig runner attestation has an unexpected field set"
        )
    if (
        attestation.get("schema") != SYSDIG_RUNNER_ATTESTATION_SCHEMA
        or attestation.get("status") != "accepted"
        or RUN_ID_RE.fullmatch(str(attestation.get("run_id", ""))) is None
    ):
        raise ValidationError("Sysdig runner attestation identity is invalid")
    fingerprint = require_sha256(
        manifest.get("environment_fingerprint"),
        "Sysdig comparison environment fingerprint",
    )
    if attestation.get("environment_fingerprint") != fingerprint:
        raise ValidationError("Sysdig runner environment fingerprint is stale")
    validate_sysdig_build_dependency_materialization(
        result_dir,
        manifest,
        provision_copy,
        file_sha256(provision_copy_path, "Sysdig comparison provision copy"),
        str(manifest["source_snapshot_sha256"]),
        expected_run_id=str(attestation["run_id"]),
    )

    result_hashes = {
        "manifest_sha256": "manifest.json",
        "summary_sha256": "summary.tsv",
        "comparisons_sha256": "comparisons.tsv",
        "common_event_oracle_sha256": "common_event_oracle.tsv",
        "raw_runs_sha256": "raw_runs.tsv",
        "invariant_violations_sha256": "invariant_violations.tsv",
        "artifact_manifest_sha256": "artifact_manifest.json",
        "guest_noise_control_sha256": "guest-noise-control.json",
        "guest_egress_isolation_sha256": "guest-egress-isolation.json",
        "suite_filesystem_settle_sha256": "suite-filesystem-settle.json",
    }
    for field, name in result_hashes.items():
        if attestation.get(field) != file_sha256(
            result_dir / name, f"Sysdig comparison {name}"
        ):
            raise ValidationError(f"Sysdig runner attestation {name} is stale")

    egress_evidence, _egress_identity = validate_sysdig_egress_isolation(
        result_dir,
        manifest,
        expected_run_id=str(attestation["run_id"]),
    )
    egress_pre_handoff_path = root / "guest-egress-isolation.pre-handoff.json"
    validate_sysdig_egress_pre_handoff(
        egress_pre_handoff_path,
        result_dir / "guest-egress-isolation.json",
        expected_run_id=str(attestation["run_id"]),
    )
    if attestation.get("guest_egress_isolation_pre_handoff_sha256") != file_sha256(
        egress_pre_handoff_path,
        "Sysdig Guest egress-isolation pre-handoff evidence",
    ):
        raise ValidationError(
            "Sysdig Guest egress-isolation pre-handoff attestation is stale"
        )

    host_disk = root / "host-disk-budget.json"
    if attestation.get("host_disk_budget_sha256") != file_sha256(
        host_disk, "Sysdig Host disk evidence"
    ):
        raise ValidationError("Sysdig runner Host disk evidence is stale")
    validate_host_disk_evidence(host_disk)
    host = manifest["environment"]["host"]
    if attestation.get("host_environment_sha256") != canonical_sha256(host):
        raise ValidationError("Sysdig runner Host environment digest is stale")
    validate_attested_source(root, manifest, attestation)
    validate_attested_governors(root, host, attestation)

    provision_attestation = attestation.get("sysdig_provision")
    expected_provision_fields = {
        "manifest_sha256",
        "version",
        "source_commit",
        "binary_sha256",
        "kmod_sha256",
        "kmod_vermagic",
        "kmod_version",
        "kmod_api_version",
        "kmod_schema_version",
        "source_dependencies",
        "modern_bpf_enabled",
    }
    if (
        not isinstance(provision_attestation, dict)
        or set(provision_attestation) != expected_provision_fields
        or provision_attestation.get("manifest_sha256")
        != file_sha256(provision_manifest_path, "Sysdig provision manifest")
        or provision_attestation.get("version") != SYSDIG_VERSION
        or provision_attestation.get("source_commit") != SYSDIG_COMMIT
        or provision_attestation.get("binary_sha256")
        != provision["binary"]["sha256"]
        or provision_attestation.get("kmod_sha256")
        != provision["kmod"]["sha256"]
        or provision_attestation.get("kmod_vermagic")
        != provision["kmod"]["vermagic"]
        or provision_attestation.get("kmod_version")
        != provision["kmod"]["version"]
        or provision_attestation.get("kmod_api_version")
        != provision["kmod"]["api_version"]
        or provision_attestation.get("kmod_schema_version")
        != provision["kmod"]["schema_version"]
        or provision_attestation.get("source_dependencies")
        != provision["source_dependencies"]
        or provision_attestation.get("modern_bpf_enabled") is not True
    ):
        raise ValidationError("Sysdig runner provision attestation is stale")

    restoration_path = root / "guest-restoration.json"
    if attestation.get("guest_restoration_sha256") != file_sha256(
        restoration_path, "Sysdig Guest restoration evidence"
    ):
        raise ValidationError("Sysdig Guest restoration digest is stale")
    restoration = validate_guest_restoration(
        restoration_path,
        expected_run_id=str(attestation["run_id"]),
        expected_guest_noise_sha256=str(
            attestation["guest_noise_control_sha256"]
        ),
        expected_vm=SYSDIG_FORMAL_VM,
    )
    if (
        host.get("vm_uuid") != restoration["vm"]["uuid_before"]
        or host.get("vm_uuid") != restoration["vm"]["uuid_after"]
        or host.get("clean_snapshot_dumpxml_sha256")
        != restoration["snapshot"]["dumpxml_before_sha256"]
        or host.get("clean_snapshot_dumpxml_sha256")
        != restoration["snapshot"]["dumpxml_after_sha256"]
    ):
        raise ValidationError(
            "Sysdig Host environment and restored snapshot identity differ"
        )

    noise = read_json(
        result_dir / "guest-noise-control.json", "Sysdig Guest noise-control evidence"
    )
    noise_handoff = noise.get("handoff")
    verification = restoration["handoff"]["pre_revert_state"]
    if not isinstance(noise_handoff, dict) or any(
        verification.get(verification_field) != noise_handoff.get(noise_field)
        for verification_field, noise_field in (
            ("handoff_seal_sha256", "seal_sha256"),
            ("selected_units", "selected_units"),
            ("created_runtime_masks", "created_runtime_masks"),
            ("sealed_full_projection_sha256", "quiesced_full_projection_sha256"),
            ("observed_full_projection", "quiesced_full_projection"),
            ("package_activity", "package_activity"),
            ("gates", "gates"),
        )
    ):
        raise ValidationError(
            "Sysdig Guest restoration differs from the sealed handoff"
        )
    if (
        attestation.get("guest_noise_control_sha256")
        != manifest["guest_noise_control"]["sha256"]
        or attestation.get("suite_filesystem_settle_sha256")
        != manifest["suite_filesystem_settle"]["sha256"]
    ):
        raise ValidationError("Sysdig runtime evidence attestation is stale")

    artifact = validate_sysdig_artifact_inventory(
        result_dir,
        require_success_raw_removed=True,
    )
    raw_entries = [
        item
        for item in artifact["files"]
        if item.get("role") in {"nodrop-raw", "sysdig-scap"}
    ]
    removed_entries = [
        item
        for item in raw_entries
        if item.get("retained") == "removed-after-case-verification"
    ]
    expected_raw_cleanup = {
        "status": "removed-after-case-verification",
        "files": len(removed_entries),
        "bytes": sum(int(item["bytes"]) for item in removed_entries),
        "artifact_manifest_sha256": file_sha256(
            result_dir / "artifact_manifest.json", "Sysdig artifact manifest"
        ),
    }
    if (
        attestation.get("raw_capture_cleanup") != expected_raw_cleanup
        or len(removed_entries) != len(raw_entries)
    ):
        raise ValidationError("Sysdig raw-capture cleanup attestation is stale")

    cleanup = attestation.get("cleanup")
    expected_cleanup = {
        "guest_results": True,
        "guest_bpf": True,
        "guest_module": True,
        "guest_noise_control": "deferred-clean-snapshot",
        "guest_egress_isolation": "deferred-clean-snapshot",
        "handoff_verified": True,
        "host_governor": True,
        "host_cpu_shield": True,
        "host_disk": True,
        "vm_reverted": True,
        "host_safety": True,
        "sysdig_artifacts": True,
        "raw_captures": True,
    }
    if cleanup != expected_cleanup:
        raise ValidationError("Sysdig runner cleanup attestation is incomplete")

    shield = attestation.get("host_cpu_shield")
    host_shield = host.get("host_cpu_shield")
    expected_shield_fields = {
        "before_sha256",
        "active_sha256",
        "pre_restore_sha256",
        "after_sha256",
        "exact_restore",
        "active_unchanged",
    }
    if (
        not isinstance(shield, dict)
        or set(shield) != expected_shield_fields
        or not isinstance(host_shield, dict)
    ):
        raise ValidationError("Sysdig runner Host CPU shield is missing")
    pre_restore_path = root / "host-cpu-shield.pre-restore.json"
    after_path = root / "host-cpu-shield.after.json"
    if (
        shield.get("before_sha256")
        != canonical_pretty_sha256(host_shield.get("before"))
        or shield.get("active_sha256")
        != canonical_pretty_sha256(host_shield.get("active"))
        or shield.get("pre_restore_sha256")
        != file_sha256(pre_restore_path, "Sysdig Host shield pre-restore")
        or shield.get("after_sha256")
        != file_sha256(after_path, "Sysdig Host shield after")
        or shield.get("exact_restore") is not True
        or shield.get("active_unchanged") is not True
    ):
        raise ValidationError("Sysdig runner Host CPU shield is not exact")
    pre_restore = read_json(pre_restore_path, "Sysdig Host shield pre-restore")
    after = read_json(after_path, "Sysdig Host shield after")
    plan = host_shield.get("plan")
    if not isinstance(plan, dict):
        raise ValidationError("Sysdig Host CPU shield plan is missing")
    try:
        validate_vm_active_inventory(
            pre_restore, plan, "Sysdig Host shield pre-restore evidence"
        )
        if after.get("schema") != HOST_CPU_SHIELD_STATE_SCHEMA:
            raise ValidationError("unexpected Sysdig Host shield after schema")
        after_inventory = validate_machine_scope_inventory(
            after.get("machine_scope_inventory"),
            "Sysdig Host shield after evidence",
            require_available=True,
        )
        if after_inventory["scope_paths"] or after_inventory["cgroup_paths"]:
            raise ValidationError("Sysdig Host shield after inventory is not empty")
        shield_validator = host_cpu_shield_module()
        shield_validator.validate_pre_restore_state(
            pre_restore,
            plan,
            host_shield.get("before"),
            host_shield.get("active"),
            require_no_machine_population=False,
        )
        shield_validator.validate_state(
            "after", after, plan, host_shield.get("before")
        )
    except Exception as exc:
        raise ValidationError(
            f"Sysdig Host CPU shield lifecycle evidence is invalid: {exc}"
        ) from exc
    return fingerprint


def write_sysdig_runner_attestation(
    output_path: Path,
    result_dir: Path,
    provision_manifest_path: Path,
    evidence_root: Path,
    run_id: str,
) -> str:
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValidationError("Sysdig attestation run ID is invalid")
    if output_path.parent.resolve() != evidence_root.resolve():
        raise ValidationError("Sysdig attestation must be written beside Host evidence")
    manifest = validate_sysdig_completed_result(
        result_dir,
        require_success_raw_removed=True,
    )
    provision = validate_sysdig_provision_bundle(
        provision_manifest_path,
        expected_kernel=manifest["environment"]["kernel"],
        require_current_recipes=True,
    )
    provision_copy = result_dir / "sysdig-provision.json"
    if provision_manifest_path.read_bytes() != provision_copy.read_bytes():
        raise ValidationError("Sysdig provision changed during Guest transport")
    validate_sysdig_build_dependency_materialization(
        result_dir,
        manifest,
        provision,
        file_sha256(provision_copy, "Sysdig comparison provision copy"),
        str(manifest["source_snapshot_sha256"]),
        expected_run_id=run_id,
    )
    for name in SYSDIG_HOST_EVIDENCE_FILES:
        require_regular_file(evidence_root / name, f"Sysdig Host evidence {name}")
    source = read_json(evidence_root / "source-snapshot.json", "source snapshot")
    host = manifest["environment"]["host"]
    host_shield = host["host_cpu_shield"]
    artifact = validate_sysdig_artifact_inventory(
        result_dir,
        require_success_raw_removed=True,
    )
    raw_entries = [
        item
        for item in artifact["files"]
        if item.get("role") in {"nodrop-raw", "sysdig-scap"}
    ]
    selected_entries = [
        item
        for item in raw_entries
        if item.get("retained") == "removed-after-case-verification"
    ]
    if len(selected_entries) != len(raw_entries):
        raise ValidationError("Sysdig successful captures were not removed per case")
    validate_sysdig_egress_isolation(
        result_dir, manifest, expected_run_id=run_id
    )
    egress_pre_handoff_path = (
        evidence_root / "guest-egress-isolation.pre-handoff.json"
    )
    validate_sysdig_egress_pre_handoff(
        egress_pre_handoff_path,
        result_dir / "guest-egress-isolation.json",
        expected_run_id=run_id,
    )
    raw_cleanup = {
        "status": "removed-after-case-verification",
        "files": len(selected_entries),
        "bytes": sum(int(item["bytes"]) for item in selected_entries),
        "artifact_manifest_sha256": file_sha256(
            result_dir / "artifact_manifest.json", "Sysdig artifact manifest"
        ),
    }
    hashes = {
        field: file_sha256(result_dir / name, f"Sysdig comparison {name}")
        for field, name in {
            "manifest_sha256": "manifest.json",
            "summary_sha256": "summary.tsv",
            "comparisons_sha256": "comparisons.tsv",
            "common_event_oracle_sha256": "common_event_oracle.tsv",
            "raw_runs_sha256": "raw_runs.tsv",
            "invariant_violations_sha256": "invariant_violations.tsv",
            "artifact_manifest_sha256": "artifact_manifest.json",
            "guest_noise_control_sha256": "guest-noise-control.json",
            "guest_egress_isolation_sha256": "guest-egress-isolation.json",
            "suite_filesystem_settle_sha256": "suite-filesystem-settle.json",
        }.items()
    }
    attestation = {
        "schema": SYSDIG_RUNNER_ATTESTATION_SCHEMA,
        "status": "accepted",
        "run_id": run_id,
        "environment_fingerprint": manifest["environment_fingerprint"],
        **hashes,
        "guest_egress_isolation_pre_handoff_sha256": file_sha256(
            egress_pre_handoff_path,
            "Sysdig Guest egress-isolation pre-handoff evidence",
        ),
        "host_disk_budget_sha256": file_sha256(
            evidence_root / "host-disk-budget.json", "Sysdig Host disk evidence"
        ),
        "source_snapshot_evidence_sha256": file_sha256(
            evidence_root / "source-snapshot.json", "source snapshot evidence"
        ),
        "source_provenance_before_sha256": file_sha256(
            evidence_root / "source-provenance.before.json", "source provenance before"
        ),
        "source_provenance_after_sha256": file_sha256(
            evidence_root / "source-provenance.after.json", "source provenance after"
        ),
        "source_snapshot_sha256": source["source_snapshot_sha256"],
        "guest_source_snapshot_sha256": source["guest_source_snapshot_sha256"],
        "source_provenance_sha256": source["source_provenance_sha256"],
        "host_environment_sha256": canonical_sha256(host),
        "sysdig_provision": {
            "manifest_sha256": file_sha256(
                provision_manifest_path, "Sysdig provision manifest"
            ),
            "version": provision["version"],
            "source_commit": provision["source_commit"],
            "binary_sha256": provision["binary"]["sha256"],
            "kmod_sha256": provision["kmod"]["sha256"],
            "kmod_vermagic": provision["kmod"]["vermagic"],
            "kmod_version": provision["kmod"]["version"],
            "kmod_api_version": provision["kmod"]["api_version"],
            "kmod_schema_version": provision["kmod"]["schema_version"],
            "source_dependencies": provision["source_dependencies"],
            "modern_bpf_enabled": provision["modern_bpf_enabled"],
        },
        "guest_restoration_sha256": file_sha256(
            evidence_root / "guest-restoration.json", "Sysdig Guest restoration"
        ),
        "host_governors": {
            "before_sha256": file_sha256(
                evidence_root / "host-governors.before.tsv", "Host governors before"
            ),
            "active_sha256": file_sha256(
                evidence_root / "host-governors.active.tsv", "Host governors active"
            ),
            "pre_restore_sha256": file_sha256(
                evidence_root / "host-governors.pre-restore.tsv",
                "Host governors pre-restore",
            ),
            "after_sha256": file_sha256(
                evidence_root / "host-governors.after.tsv", "Host governors after"
            ),
            "exact_restore": True,
            "active_unchanged": True,
        },
        "host_cpu_shield": {
            "before_sha256": canonical_pretty_sha256(host_shield["before"]),
            "active_sha256": canonical_pretty_sha256(host_shield["active"]),
            "pre_restore_sha256": file_sha256(
                evidence_root / "host-cpu-shield.pre-restore.json",
                "Host shield pre-restore",
            ),
            "after_sha256": file_sha256(
                evidence_root / "host-cpu-shield.after.json", "Host shield after"
            ),
            "exact_restore": True,
            "active_unchanged": True,
        },
        "raw_capture_cleanup": raw_cleanup,
        "cleanup": {
            "guest_results": True,
            "guest_bpf": True,
            "guest_module": True,
            "guest_noise_control": "deferred-clean-snapshot",
            "guest_egress_isolation": "deferred-clean-snapshot",
            "handoff_verified": True,
            "host_governor": True,
            "host_cpu_shield": True,
            "host_disk": True,
            "vm_reverted": True,
            "host_safety": True,
            "sysdig_artifacts": True,
            "raw_captures": True,
        },
    }
    atomic_write_json(output_path, attestation)
    return validate_sysdig_runner_attestation(
        output_path,
        result_dir,
        provision_manifest_path,
    )


def accepted_sysdig_series_fingerprint(root: Path) -> str:
    require_plain_directory(root, "accepted Sysdig series")
    return validate_sysdig_runner_attestation(
        root / "runner-attestation.json",
        root,
        root / "sysdig-provision.json",
    )


def promote_staged_sysdig_series(
    stage: Path, target: Path, attestation_path: Path
) -> str:
    if os.path.lexists(target):
        raise ValidationError(f"Sysdig series target already exists: {target}")
    validate_plain_tree(stage, "pending Sysdig series")
    if os.path.lexists(stage / "runner-attestation.json"):
        raise ValidationError("pending Sysdig series already contains an attestation")
    fingerprint = validate_sysdig_runner_attestation(
        attestation_path, stage, stage / "sysdig-provision.json"
    )
    if target.name != fingerprint:
        raise ValidationError("Sysdig series target differs from attested fingerprint")
    destination = stage / "runner-attestation.json"
    try:
        shutil.copy2(attestation_path, destination, follow_symlinks=False)
        if destination.read_bytes() != attestation_path.read_bytes():
            raise ValidationError("Sysdig runner attestation changed while staging")
        accepted = accepted_sysdig_series_fingerprint(stage)
        if accepted != fingerprint:
            raise ValidationError("Sysdig series fingerprint changed during promotion")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    if stage.stat().st_dev != target.parent.stat().st_dev:
        raise ValidationError("Sysdig series stage and target are not on one filesystem")
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise ValidationError("renameat2(RENAME_NOREPLACE) is unavailable")
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    if renameat2(-100, os.fsencode(stage), -100, os.fsencode(target), 1) != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise ValidationError(f"Sysdig series target appeared during promotion: {target}")
        raise ValidationError(
            f"atomic no-replace Sysdig promotion failed: {os.strerror(error)}"
        )
    return fingerprint


def accepted_baseline_fingerprint(manifest_path: Path) -> str:
    completed_manifest_fingerprint(
        manifest_path, require_deferred_handoff=True
    )
    root = manifest_path.parent
    if not (root / "summary.tsv").is_file():
        raise ValidationError(f"accepted baseline summary is missing: {root}")
    return validate_runner_attestation(
        root / "runner-attestation.json", manifest_path
    )


def validate_accepted_run_target(
    target: Path, manifest_path: Path, attestation_path: Path
) -> tuple[str, str]:
    if target.parent.parent.name != "accepted-runs":
        raise ValidationError(
            "accepted run target must be accepted-runs/<commit>/<run_id>"
        )
    source_commit = require_git_commit(
        target.parent.name, "accepted run target source commit"
    )
    run_id = target.name
    if RUN_ID_RE.fullmatch(run_id) is None:
        raise ValidationError("accepted run target run ID is invalid")
    manifest = read_json(manifest_path, "accepted run manifest")
    repository = manifest.get("repository")
    if (
        not isinstance(repository, dict)
        or require_git_commit(
            repository.get("commit"), "accepted run manifest source commit"
        )
        != source_commit
        or repository.get("dirty") is not False
    ):
        raise ValidationError("accepted run manifest is not from its clean source commit")
    attestation = read_json(attestation_path, "accepted run attestation")
    if attestation.get("run_id") != run_id:
        raise ValidationError("accepted run target differs from its attested run ID")
    return source_commit, run_id


def accepted_run_fingerprint(root: Path) -> str:
    require_plain_directory(root, "accepted Lua run")
    manifest_path = root / "manifest.json"
    attestation_path = root / "runner-attestation.json"
    validate_accepted_run_target(root, manifest_path, attestation_path)
    return accepted_baseline_fingerprint(manifest_path)


def stage_baseline(
    source: Path, target: Path, stage: Path | None = None
) -> Path:
    validate_exact_file_set(source, GUEST_BASELINE_FILES, "Guest baseline source")
    completed_manifest_fingerprint(
        source / "manifest.json", require_deferred_handoff=True
    )
    if os.path.lexists(target):
        raise ValidationError(f"baseline target already exists: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    if stage is None:
        stage = Path(
            tempfile.mkdtemp(prefix=f".{target.name}.pending-", dir=target.parent)
        )
    else:
        if stage.parent.resolve() != target.parent.resolve() or not stage.name.startswith(
            f".{target.name}.pending-"
        ):
            raise ValidationError("baseline stage is not a target-local pending path")
        if os.path.lexists(stage):
            raise ValidationError(f"baseline stage already exists: {stage}")
        stage.mkdir()
    try:
        for name in sorted(GUEST_BASELINE_FILES):
            child = source / name
            destination = stage / name
            shutil.copy2(child, destination, follow_symlinks=False)
        validate_exact_file_set(stage, GUEST_BASELINE_FILES, "staged Guest baseline")
        for name in sorted(GUEST_BASELINE_FILES):
            if (source / name).read_bytes() != (stage / name).read_bytes():
                raise ValidationError(f"staged baseline changed while copying {name}")
        completed_manifest_fingerprint(stage / "manifest.json")
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return stage


def promote_staged_baseline(
    stage: Path, target: Path, attestation_path: Path
) -> str:
    validate_exact_file_set(
        stage, PRE_ATTESTATION_FILES, "pending accepted baseline"
    )
    if os.path.lexists(target):
        raise ValidationError(f"baseline target already exists: {target}")
    require_regular_file(attestation_path, "runner attestation")
    fingerprint = validate_runner_attestation(
        attestation_path, stage / "manifest.json"
    )
    destination = stage / "runner-attestation.json"
    try:
        destination.write_bytes(attestation_path.read_bytes())
        require_regular_file(destination, "staged runner attestation")
        if destination.read_bytes() != attestation_path.read_bytes():
            raise ValidationError("staged runner attestation changed while copying")
        validate_exact_file_set(stage, ACCEPTED_BASELINE_FILES, "accepted baseline")
        accepted_fingerprint = accepted_baseline_fingerprint(stage / "manifest.json")
        if accepted_fingerprint != fingerprint:
            raise ValidationError("accepted baseline fingerprint changed during promotion")
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    if stage.stat().st_dev != target.parent.stat().st_dev:
        raise ValidationError("baseline stage and target are not on one filesystem")
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = getattr(libc, "renameat2", None)
    if renameat2 is None:
        raise ValidationError("renameat2(RENAME_NOREPLACE) is unavailable")
    renameat2.argtypes = (
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    )
    renameat2.restype = ctypes.c_int
    if renameat2(
        -100,
        os.fsencode(stage),
        -100,
        os.fsencode(target),
        1,
    ) != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise ValidationError(f"baseline target appeared during promotion: {target}")
        raise ValidationError(
            f"atomic no-replace baseline promotion failed: {os.strerror(error)}"
        )
    return fingerprint


def promote_staged_accepted_run(
    stage: Path, target: Path, attestation_path: Path
) -> str:
    validate_accepted_run_target(target, stage / "manifest.json", attestation_path)
    fingerprint = promote_staged_baseline(stage, target, attestation_path)
    if accepted_run_fingerprint(target) != fingerprint:
        raise ValidationError("accepted run fingerprint changed during promotion")
    return fingerprint


def usage(program: str) -> str:
    return (
        f"usage: {program} MANIFEST | --completed-manifest MANIFEST | "
        "--environment HOST_JSON [--require-guest] [--expected-vm VM] | "
        "--runner-attestation ATTESTATION_JSON MANIFEST | "
        "--collected-run RESULT_DIR COMMIT DIRTY_0_OR_1 [BASELINE_DIR] | "
        "--validate-artifacts RESULT_DIR VALIDATION_JSON CLEANUP_JSON RUN_ID | "
        "--housekeep-raw RESULT_DIR VALIDATION_JSON CLEANUP_JSON RUN_ID | "
        "--sysdig-provision MANIFEST_JSON [EXPECTED_KERNEL] | "
        "--sysdig-completed RESULT_DIR [COMMIT DIRTY_0_OR_1] | "
        "--sysdig-runner-attestation ATTESTATION_JSON RESULT_DIR "
        "PROVISION_MANIFEST_JSON | "
        "--sysdig-egress-pre-handoff VERIFICATION_JSON EVIDENCE_JSON RUN_ID | "
        "--write-sysdig-attestation OUTPUT RESULT_DIR PROVISION_MANIFEST "
        "EVIDENCE_ROOT RUN_ID accepted | "
        "--sysdig-series-stage SOURCE TARGET EVIDENCE_ROOT [STAGE] | "
        "--sysdig-series-publish STAGE TARGET ATTESTATION | "
        "--sysdig-accepted SERIES_DIR | "
        "--accepted-run RUN_DIR | "
        "--stage SOURCE_DIR TARGET_DIR [STAGE_DIR] | "
        "--promote STAGE_DIR TARGET_DIR ATTESTATION_JSON | "
        "--accepted-run-promote STAGE_DIR TARGET_DIR ATTESTATION_JSON"
    )


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 2 and not argv[1].startswith("--"):
            print(accepted_baseline_fingerprint(Path(argv[1])))
            return 0
        if len(argv) == 3 and argv[1] == "--completed-manifest":
            print(completed_manifest_fingerprint(Path(argv[2])))
            return 0
        if len(argv) >= 3 and argv[1] == "--environment":
            require_guest = False
            expected_vm = FORMAL_VM
            index = 3
            while index < len(argv):
                if argv[index] == "--require-guest":
                    require_guest = True
                    index += 1
                elif argv[index] == "--expected-vm" and index + 1 < len(argv):
                    expected_vm = argv[index + 1]
                    index += 2
                else:
                    raise ValidationError(usage(argv[0]))
            if expected_vm not in (FORMAL_VM, SYSDIG_FORMAL_VM):
                raise ValidationError(f"unsupported formal VM: {expected_vm}")
            mark_environment(
                Path(argv[2]),
                require_guest=require_guest,
                expected_vm=expected_vm,
            )
            print("PASS")
            return 0
        if len(argv) == 4 and argv[1] == "--runner-attestation":
            print(
                validate_runner_attestation(Path(argv[2]), Path(argv[3]))
            )
            return 0
        if len(argv) in (5, 6) and argv[1] == "--collected-run":
            if argv[4] not in ("0", "1"):
                raise ValidationError("collected-run dirty state must be 0 or 1")
            print(
                collected_formal_result_fingerprint(
                    Path(argv[2]),
                    argv[3],
                    argv[4] == "1",
                    Path(argv[5]) if len(argv) == 6 else None,
                )
            )
            return 0
        if len(argv) == 6 and argv[1] == "--validate-artifacts":
            validate_collected_artifacts(
                Path(argv[2]), Path(argv[3]), Path(argv[4]), argv[5]
            )
            print("PASS")
            return 0
        if len(argv) == 6 and argv[1] == "--housekeep-raw":
            payload = housekeep_raw_captures(
                Path(argv[2]), Path(argv[3]), Path(argv[4]), argv[5]
            )
            print(payload["status"])
            return 0
        if len(argv) in (3, 4) and argv[1] == "--sysdig-provision":
            value = validate_sysdig_provision_bundle(
                Path(argv[2]),
                expected_kernel=argv[3] if len(argv) == 4 else None,
                require_current_recipes=True,
            )
            print(value["kernel_release"])
            return 0
        if len(argv) in (3, 5) and argv[1] == "--sysdig-completed":
            expected_commit = None
            expected_dirty = None
            if len(argv) == 5:
                if argv[4] not in ("0", "1"):
                    raise ValidationError(
                        "Sysdig completed dirty state must be 0 or 1"
                    )
                expected_commit = argv[3]
                expected_dirty = argv[4] == "1"
            value = validate_sysdig_completed_result(
                Path(argv[2]),
                expected_commit=expected_commit,
                expected_dirty=expected_dirty,
            )
            print(value["environment_fingerprint"])
            return 0
        if len(argv) == 5 and argv[1] == "--sysdig-runner-attestation":
            print(
                validate_sysdig_runner_attestation(
                    Path(argv[2]), Path(argv[3]), Path(argv[4])
                )
            )
            return 0
        if len(argv) == 5 and argv[1] == "--sysdig-egress-pre-handoff":
            validate_sysdig_egress_pre_handoff(
                Path(argv[2]), Path(argv[3]), expected_run_id=argv[4]
            )
            print("PASS")
            return 0
        if len(argv) == 8 and argv[1] == "--write-sysdig-attestation":
            if argv[7] != "accepted":
                raise ValidationError("invalid Sysdig attestation phase")
            print(
                write_sysdig_runner_attestation(
                    Path(argv[2]),
                    Path(argv[3]),
                    Path(argv[4]),
                    Path(argv[5]),
                    argv[6],
                )
            )
            return 0
        if len(argv) in (5, 6) and argv[1] == "--sysdig-series-stage":
            print(
                stage_sysdig_series(
                    Path(argv[2]),
                    Path(argv[3]),
                    Path(argv[4]),
                    Path(argv[5]) if len(argv) == 6 else None,
                )
            )
            return 0
        if len(argv) == 5 and argv[1] == "--sysdig-series-publish":
            print(
                promote_staged_sysdig_series(
                    Path(argv[2]), Path(argv[3]), Path(argv[4])
                )
            )
            return 0
        if len(argv) == 3 and argv[1] == "--sysdig-accepted":
            print(accepted_sysdig_series_fingerprint(Path(argv[2])))
            return 0
        if len(argv) == 3 and argv[1] == "--accepted-run":
            print(accepted_run_fingerprint(Path(argv[2])))
            return 0
        if len(argv) in (4, 5) and argv[1] == "--stage":
            print(
                stage_baseline(
                    Path(argv[2]),
                    Path(argv[3]),
                    Path(argv[4]) if len(argv) == 5 else None,
                )
            )
            return 0
        if len(argv) == 5 and argv[1] == "--promote":
            print(
                promote_staged_baseline(
                    Path(argv[2]), Path(argv[3]), Path(argv[4])
                )
            )
            return 0
        if len(argv) == 5 and argv[1] == "--accepted-run-promote":
            print(
                promote_staged_accepted_run(
                    Path(argv[2]), Path(argv[3]), Path(argv[4])
                )
            )
            return 0
        raise ValidationError(usage(argv[0]))
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
