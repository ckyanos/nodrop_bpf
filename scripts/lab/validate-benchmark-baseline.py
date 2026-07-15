#!/usr/bin/env python3
"""Validate formal benchmark evidence and atomically promote baselines."""

from __future__ import annotations

import csv
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
from typing import Any


SHA256_RE = re.compile(r"[0-9a-f]{64}")
GIT_COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}")
FORMAL_VM = "nodrop-perf-68"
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
    environment: dict[str, Any], *, require_guest: bool = True
) -> None:
    if environment.get("schema") != "nodrop.benchmark.host-environment/v1":
        raise ValidationError("unexpected Host environment schema")
    if environment.get("vm") != FORMAL_VM:
        raise ValidationError(f"formal benchmark VM must be {FORMAL_VM}")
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


def mark_environment(path: Path, *, require_guest: bool) -> None:
    value = read_json(path, "Host environment evidence")
    validate_formal_environment(value, require_guest=require_guest)
    value["formal_validation"] = "passed" if require_guest else "host-passed"
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temporary.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temporary, path)


def validate_runtime_evidence(
    root: Path, manifest: dict[str, Any], *, require_deferred_handoff: bool = False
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
                expected_vm=FORMAL_VM,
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
        vm.get("name") != FORMAL_VM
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
            vm=FORMAL_VM,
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


def usage(program: str) -> str:
    return (
        f"usage: {program} MANIFEST | --completed-manifest MANIFEST | "
        "--environment HOST_JSON [--require-guest] | "
        "--runner-attestation ATTESTATION_JSON MANIFEST | "
        "--collected-run RESULT_DIR COMMIT DIRTY_0_OR_1 [BASELINE_DIR] | "
        "--validate-artifacts RESULT_DIR VALIDATION_JSON CLEANUP_JSON RUN_ID | "
        "--housekeep-raw RESULT_DIR VALIDATION_JSON CLEANUP_JSON RUN_ID | "
        "--stage SOURCE_DIR TARGET_DIR [STAGE_DIR] | "
        "--promote STAGE_DIR TARGET_DIR ATTESTATION_JSON"
    )


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 2 and not argv[1].startswith("--"):
            print(accepted_baseline_fingerprint(Path(argv[1])))
            return 0
        if len(argv) == 3 and argv[1] == "--completed-manifest":
            print(completed_manifest_fingerprint(Path(argv[2])))
            return 0
        if len(argv) in (3, 4) and argv[1] == "--environment":
            require_guest = len(argv) == 4 and argv[3] == "--require-guest"
            if len(argv) == 4 and not require_guest:
                raise ValidationError(usage(argv[0]))
            mark_environment(Path(argv[2]), require_guest=require_guest)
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
        raise ValidationError(usage(argv[0]))
    except ValidationError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
