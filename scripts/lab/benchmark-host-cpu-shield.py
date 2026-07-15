#!/usr/bin/env python3
"""Plan, capture, validate, and restore formal Host CPU shielding state."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable
import xml.etree.ElementTree as ET


PLAN_SCHEMA = "nodrop.benchmark.host-cpu-shield-plan/v2"
STATE_SCHEMA = "nodrop.benchmark.host-cpu-shield-state/v2"
BACKUP_SCHEMA = "nodrop.benchmark.host-cpu-shield-runtime-backup/v1"
SETTLE_SCHEMA = "nodrop.benchmark.host-cpu-shield-settle/v1"
SETTLE_ATTEMPT_HISTORY_LIMIT = 256
SYSTEMCTL_TIMEOUT_SEC = 5.0
SYSTEMCTL_TIMEOUT_MAX_SEC = 60.0
TARGET_UNITS = ("init.scope", "system.slice", "user.slice")
PROTECTED_UNIT = "machine.slice"
ALL_UNITS = (*TARGET_UNITS, PROTECTED_UNIT)
DROPIN_NAME = "50-AllowedCPUs.conf"


class ShieldError(RuntimeError):
    """Host CPU shielding evidence does not satisfy the formal contract."""


def parse_cpu_list(value: str, *, allow_empty: bool = False) -> list[int]:
    text = value.strip()
    if not text:
        if allow_empty:
            return []
        raise ShieldError("CPU list is empty")
    cpus: set[int] = set()
    for item in text.replace(",", " ").split():
        if "-" in item:
            fields = item.split("-", 1)
            if len(fields) != 2 or not all(field.isdigit() for field in fields):
                raise ShieldError(f"invalid CPU range: {item!r}")
            first, last = (int(field) for field in fields)
            if last < first:
                raise ShieldError(f"descending CPU range: {item!r}")
            cpus.update(range(first, last + 1))
        else:
            if not item.isdigit():
                raise ShieldError(f"invalid CPU index: {item!r}")
            cpus.add(int(item))
    if not cpus and not allow_empty:
        raise ShieldError("CPU list is empty")
    return sorted(cpus)


def format_cpu_list(cpus: Iterable[int]) -> str:
    values = sorted(set(cpus))
    if not values:
        return ""
    ranges: list[str] = []
    first = previous = values[0]
    for current in values[1:]:
        if current == previous + 1:
            previous = current
            continue
        ranges.append(str(first) if first == previous else f"{first}-{previous}")
        first = previous = current
    ranges.append(str(first) if first == previous else f"{first}-{previous}")
    return ",".join(ranges)


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def write_json_atomic(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.tmp-", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(canonical_json(value))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def read_json(path: Path, label: str) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ShieldError(f"cannot read {label} {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise ShieldError(f"{label} is not a JSON object: {path}")
    return value


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def require_cpu_array(
    value: object, label: str, *, allow_empty: bool = False
) -> list[int]:
    if not isinstance(value, list):
        raise ShieldError(f"{label} is not a CPU array")
    cpus: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or item < 0:
            raise ShieldError(f"{label} contains an invalid CPU: {item!r}")
        cpus.append(item)
    if cpus != sorted(set(cpus)):
        raise ShieldError(f"{label} is not sorted and unique: {cpus}")
    if not cpus and not allow_empty:
        raise ShieldError(f"{label} is empty")
    return cpus


def cpu_sysfs_list(root: Path, name: str) -> list[int]:
    try:
        return parse_cpu_list((root / name).read_text(encoding="ascii"))
    except OSError as exc:
        raise ShieldError(f"cannot read Host CPU {name} list: {exc}") from exc


def validate_vm_name(value: object, *, required: bool) -> str | None:
    if value is None and not required:
        return None
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value
    ):
        raise ShieldError(f"invalid formal VM name: {value!r}")
    return value


def systemd_escape_vm_name(value: str) -> str:
    name = validate_vm_name(value, required=True)
    assert name is not None
    escaped: list[str] = []
    for byte in name.encode("utf-8"):
        character = chr(byte)
        if character.isascii() and (character.isalnum() or character in "_."):
            escaped.append(character)
        else:
            escaped.append(f"\\x{byte:02x}")
    return "".join(escaped)


def plan_state(
    domain_xml_path: Path,
    cpu_sysfs_root: Path,
    expected_housekeeping: str | None,
) -> dict[str, Any]:
    try:
        domain = ET.fromstring(domain_xml_path.read_bytes())
    except (OSError, ET.ParseError) as exc:
        raise ShieldError(f"cannot parse domain XML {domain_xml_path}: {exc}") from exc

    name_element = domain.find("name")
    vm_name = validate_vm_name(
        (name_element.text or "").strip() if name_element is not None else None,
        required=True,
    )
    assert vm_name is not None

    vcpu = domain.find("vcpu")
    if vcpu is None or not (vcpu.text or "").strip().isdigit():
        raise ShieldError("domain XML has no valid vCPU count")
    if vcpu.get("placement", "") != "static":
        raise ShieldError("formal VM requires static vCPU placement")
    vcpu_count = int((vcpu.text or "0").strip())
    if vcpu_count <= 0:
        raise ShieldError("domain XML vCPU count must be positive")

    pins: dict[str, list[int]] = {}
    for element in domain.findall("./cputune/vcpupin"):
        vcpu_id = element.get("vcpu", "")
        if not vcpu_id.isdigit() or vcpu_id in pins:
            raise ShieldError(f"invalid or duplicate vCPU pin: {vcpu_id!r}")
        cpus = parse_cpu_list(element.get("cpuset", ""))
        if len(cpus) != 1:
            raise ShieldError(f"vCPU {vcpu_id} must be pinned to exactly one CPU")
        pins[vcpu_id] = cpus
    expected_vcpus = {str(index) for index in range(vcpu_count)}
    if set(pins) != expected_vcpus:
        raise ShieldError(
            "domain XML must contain exactly one pin for every vCPU: "
            f"expected={sorted(expected_vcpus)} actual={sorted(pins)}"
        )

    pins_by_vcpu = [pins[str(index)][0] for index in range(vcpu_count)]
    if len(set(pins_by_vcpu)) != len(pins_by_vcpu):
        raise ShieldError(f"formal VM vCPU pins overlap: {pins_by_vcpu}")
    pinned = sorted(pins_by_vcpu)
    online = cpu_sysfs_list(cpu_sysfs_root, "online")
    if not set(pinned).issubset(online):
        raise ShieldError(
            f"vCPU pins include offline CPUs: pins={pinned} online={online}"
        )

    emulator = domain.find("./cputune/emulatorpin")
    if emulator is None:
        raise ShieldError("formal VM has no emulator pin")
    emulator_cpus = parse_cpu_list(emulator.get("cpuset", ""))
    if set(emulator_cpus) & set(pinned):
        raise ShieldError("VM emulator pin overlaps benchmark vCPU pins")

    housekeeping = sorted(set(online) - set(pinned))
    if not housekeeping:
        raise ShieldError("vCPU pins leave no Host housekeeping CPU")
    if not set(emulator_cpus).issubset(housekeeping):
        raise ShieldError("VM emulator pin is not contained in Host housekeeping CPUs")
    if expected_housekeeping is not None:
        expected = parse_cpu_list(expected_housekeeping)
        if housekeeping != expected:
            raise ShieldError(
                "derived Host housekeeping CPUs differ from the formal contract: "
                f"derived={format_cpu_list(housekeeping)} "
                f"expected={format_cpu_list(expected)}"
            )

    siblings: dict[str, list[int]] = {}
    topology_complete = True
    for cpu in online:
        path = cpu_sysfs_root / f"cpu{cpu}" / "topology" / "thread_siblings_list"
        try:
            siblings[str(cpu)] = parse_cpu_list(path.read_text(encoding="ascii"))
        except (OSError, ShieldError):
            topology_complete = False
            siblings[str(cpu)] = []
    physical_core_isolation: bool | None
    if topology_complete:
        physical_core_isolation = all(
            not (set(siblings[str(cpu)]) - {cpu}) & set(housekeeping)
            for cpu in pinned
        )
    else:
        physical_core_isolation = None

    return {
        "schema": PLAN_SCHEMA,
        "target_units": list(TARGET_UNITS),
        "protected_unit": PROTECTED_UNIT,
        "vm_name": vm_name,
        "online_cpus": online,
        "vm_vcpu_pins": {key: pins[key] for key in sorted(pins, key=int)},
        "vm_vcpu_cpus": pinned,
        "vm_emulator_cpus": emulator_cpus,
        "housekeeping_cpus": housekeeping,
        "housekeeping_cpus_text": format_cpu_list(housekeeping),
        "thread_siblings": siblings,
        "topology_complete": topology_complete,
        "logical_vcpu_shielding": True,
        "physical_core_isolation": physical_core_isolation,
    }


def validate_plan(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("schema") != PLAN_SCHEMA:
        raise ShieldError("unexpected Host CPU shield plan schema")
    if value.get("target_units") != list(TARGET_UNITS):
        raise ShieldError("Host CPU shield target units changed")
    if value.get("protected_unit") != PROTECTED_UNIT:
        raise ShieldError("machine.slice is not the protected unit")
    validate_vm_name(value.get("vm_name"), required=True)
    online = require_cpu_array(value.get("online_cpus"), "online CPUs")
    pinned = require_cpu_array(value.get("vm_vcpu_cpus"), "VM vCPU CPUs")
    housekeeping = require_cpu_array(
        value.get("housekeeping_cpus"), "housekeeping CPUs"
    )
    emulator = require_cpu_array(value.get("vm_emulator_cpus"), "emulator CPUs")
    if set(pinned) & set(housekeeping):
        raise ShieldError("VM vCPU pins overlap Host housekeeping CPUs")
    if sorted(set(pinned) | set(housekeeping)) != online:
        raise ShieldError("VM pins and housekeeping CPUs do not partition online CPUs")
    if not set(emulator).issubset(housekeeping):
        raise ShieldError("VM emulator CPUs are outside Host housekeeping CPUs")
    if value.get("housekeeping_cpus_text") != format_cpu_list(housekeeping):
        raise ShieldError("Host housekeeping CPU text is not canonical")
    pins = value.get("vm_vcpu_pins")
    expected_pin_keys = {str(index) for index in range(len(pinned))}
    flattened_pins: list[int] = []
    if not isinstance(pins, dict) or set(pins) != expected_pin_keys:
        raise ShieldError("VM vCPU pin map has an unexpected vCPU set")
    for vcpu_id in sorted(pins, key=int):
        values = require_cpu_array(pins[vcpu_id], f"vCPU {vcpu_id} pin")
        if len(values) != 1:
            raise ShieldError(f"vCPU {vcpu_id} must have exactly one Host CPU")
        flattened_pins.extend(values)
    if sorted(flattened_pins) != pinned:
        raise ShieldError("VM vCPU pin map does not match its flattened CPU list")
    return value


def validate_systemctl_timeout(timeout_sec: float) -> float:
    if (
        isinstance(timeout_sec, bool)
        or not isinstance(timeout_sec, (int, float))
        or not 0 < float(timeout_sec) <= SYSTEMCTL_TIMEOUT_MAX_SEC
    ):
        raise ShieldError(
            "systemctl timeout must be greater than 0 and at most "
            f"{SYSTEMCTL_TIMEOUT_MAX_SEC:g}s"
        )
    return float(timeout_sec)


def systemctl_timeout_for_deadline(
    timeout_sec: float,
    deadline: float | None,
    *,
    label: str,
) -> float:
    configured = validate_systemctl_timeout(timeout_sec)
    if deadline is None:
        return configured
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ShieldError(f"{label} exceeded the settle deadline")
    return min(configured, remaining)


def run_systemctl_command(
    systemctl: str,
    arguments: list[str],
    *,
    timeout_sec: float,
    label: str,
) -> subprocess.CompletedProcess[str]:
    timeout = validate_systemctl_timeout(timeout_sec)
    try:
        return subprocess.run(
            [systemctl, *arguments],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ShieldError(f"{label} timed out after {timeout:g}s") from exc


def systemctl_show(
    systemctl: str,
    unit: str,
    *,
    timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> dict[str, str]:
    command = [
        systemctl,
        "show",
        "--no-pager",
        "--property=AllowedCPUs",
        "--property=EffectiveCPUs",
        "--property=ControlGroup",
        "--property=LoadState",
        unit,
    ]
    result = run_systemctl_command(
        command[0],
        command[1:],
        timeout_sec=timeout_sec,
        label=f"systemctl show for {unit}",
    )
    if result.returncode != 0:
        raise ShieldError(
            f"systemctl show failed for {unit}: "
            f"{result.stderr.strip() or f'exit {result.returncode}'}"
        )
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        name, separator, value = line.partition("=")
        if separator:
            values[name] = value
    required = {"AllowedCPUs", "EffectiveCPUs", "ControlGroup", "LoadState"}
    if set(values) != required:
        raise ShieldError(
            f"incomplete systemctl state for {unit}: {sorted(values)}"
        )
    if values["LoadState"] != "loaded":
        raise ShieldError(f"Host CPU shield unit is not loaded: {unit}")
    return values


def read_pseudo_file(path: Path) -> str:
    try:
        return path.read_text(encoding="ascii").rstrip("\n")
    except OSError as exc:
        raise ShieldError(f"cannot read cgroup field {path}: {exc}") from exc


def cgroup_events_state(cgroup: Path) -> dict[str, Any]:
    path = cgroup / "cgroup.events"
    try:
        content = path.read_text(encoding="ascii")
    except FileNotFoundError:
        # Synthetic unit tests and non-cgroup-v2 diagnostic roots may not
        # expose cgroup.events.  Preserve that absence explicitly; the live
        # apply capability gate rejects unavailable population evidence.
        return {"available": False, "populated": None}
    except OSError as exc:
        raise ShieldError(f"cannot read cgroup field {path}: {exc}") from exc

    values: dict[str, str] = {}
    for line in content.splitlines():
        fields = line.split()
        if len(fields) != 2 or fields[0] in values:
            raise ShieldError(f"malformed cgroup.events field in {path}: {line!r}")
        values[fields[0]] = fields[1]
    populated = values.get("populated")
    if populated not in {"0", "1"}:
        raise ShieldError(f"cgroup.events has no valid populated field: {path}")
    return {"available": True, "populated": int(populated)}


def filesystem_entry(path: Path) -> dict[str, Any]:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return {"exists": False, "kind": "missing"}
    mode = stat.S_IMODE(metadata.st_mode)
    base: dict[str, Any] = {
        "exists": True,
        "mode": mode,
        "uid": metadata.st_uid,
        "gid": metadata.st_gid,
    }
    if stat.S_ISREG(metadata.st_mode):
        content = path.read_bytes()
        return {
            **base,
            "kind": "regular",
            "size": len(content),
            "sha256": sha256_bytes(content),
        }
    if stat.S_ISDIR(metadata.st_mode):
        return {**base, "kind": "directory"}
    if stat.S_ISLNK(metadata.st_mode):
        return {**base, "kind": "symlink", "target": os.readlink(path)}
    return {**base, "kind": "other"}


def runtime_control_state(root: Path, unit: str) -> dict[str, Any]:
    directory_relative = f"{unit}.d"
    dropin_relative = f"{directory_relative}/{DROPIN_NAME}"
    return {
        "directory_path": directory_relative,
        "directory": filesystem_entry(root / directory_relative),
        "dropin_path": dropin_relative,
        "dropin": filesystem_entry(root / dropin_relative),
    }


def safe_cgroup_path(root: Path, control_group: str) -> Path:
    if not control_group.startswith("/") or ".." in Path(control_group).parts:
        raise ShieldError(f"unsafe systemd ControlGroup path: {control_group!r}")
    return root / control_group.lstrip("/")


def cgroup_relative(root: Path, path: Path) -> str:
    relative = path.relative_to(root)
    return "/" if relative == Path(".") else f"/{relative.as_posix()}"


def scan_cpuset_controller_topology(root: Path) -> dict[str, Any]:
    subtree_root = root / "cgroup.subtree_control"
    if not subtree_root.exists():
        return {
            "available": False,
            "cpuset_enabled_subtrees": [],
            "cpuset_nodes_checked": 0,
            "cpuset_node_paths_sha256": None,
            "incomplete_interface_paths": [],
            "non_default_cpuset": [],
        }

    enabled: list[str] = []
    checked_paths: list[str] = []
    incomplete: list[str] = []
    non_default: list[dict[str, Any]] = []
    for current, directories, _files in os.walk(root):
        directories.sort()
        cgroup = Path(current)
        relative = cgroup_relative(root, cgroup)
        subtree = cgroup / "cgroup.subtree_control"
        if subtree.exists():
            controllers = read_pseudo_file(subtree).split()
            if "cpuset" in controllers:
                enabled.append(relative)

        cpus_path = cgroup / "cpuset.cpus"
        if not cpus_path.exists():
            continue
        checked_paths.append(relative)
        required = {
            "cpus": cpus_path,
            "mems": cgroup / "cpuset.mems",
            "exclusive": cgroup / "cpuset.cpus.exclusive",
            "partition": cgroup / "cpuset.cpus.partition",
        }
        missing = [name for name, path in required.items() if not path.exists()]
        if missing:
            incomplete.append(relative)
            continue
        fields = {name: read_pseudo_file(path) for name, path in required.items()}
        if (
            fields["cpus"].strip()
            or fields["mems"].strip()
            or fields["exclusive"].strip()
            or fields["partition"].strip() != "member"
        ):
            non_default.append({"path": relative, **fields})

    checked_paths.sort()
    return {
        "available": True,
        "cpuset_enabled_subtrees": sorted(enabled),
        "cpuset_nodes_checked": len(checked_paths),
        "cpuset_node_paths_sha256": sha256_bytes(
            ("\n".join(checked_paths) + "\n").encode("utf-8")
        ),
        "incomplete_interface_paths": sorted(incomplete),
        "non_default_cpuset": sorted(non_default, key=lambda item: item["path"]),
    }


def machine_scope_paths_sha256(paths: list[str]) -> str:
    return sha256_bytes(("\n".join(paths) + "\n").encode("utf-8"))


def scan_machine_scope_inventory(root: Path) -> dict[str, Any]:
    machine = root / "machine.slice"
    try:
        metadata = machine.stat()
    except FileNotFoundError:
        return {
            "available": False,
            "scope_paths": [],
            "cgroup_paths": [],
            "cgroup_paths_sha256": None,
        }
    except OSError as exc:
        raise ShieldError(f"cannot inspect machine.slice inventory: {exc}") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise ShieldError("machine.slice cgroup inventory root is not a directory")

    paths: list[str] = []

    def walk_error(exc: OSError) -> None:
        raise ShieldError(f"cannot scan machine.slice inventory: {exc}") from exc

    for current, directories, _files in os.walk(machine, onerror=walk_error):
        directories.sort()
        base = Path(current)
        paths.extend(cgroup_relative(root, base / name) for name in directories)
    paths.sort()
    scopes = [
        path for path in paths if Path(path).parent == Path("/machine.slice")
    ]
    return {
        "available": True,
        "scope_paths": scopes,
        "cgroup_paths": paths,
        "cgroup_paths_sha256": machine_scope_paths_sha256(paths),
    }


def capture_state(
    systemctl: str,
    cgroup_root: Path,
    runtime_control_root: Path,
    cpu_sysfs_root: Path,
    *,
    systemctl_timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
    deadline: float | None = None,
) -> dict[str, Any]:
    units: dict[str, Any] = {}
    for unit in ALL_UNITS:
        shown = systemctl_show(
            systemctl,
            unit,
            timeout_sec=systemctl_timeout_for_deadline(
                systemctl_timeout_sec,
                deadline,
                label=f"capturing Host CPU state for {unit}",
            ),
        )
        cgroup = safe_cgroup_path(cgroup_root, shown["ControlGroup"])
        allowed_raw = shown["AllowedCPUs"]
        effective_raw = shown["EffectiveCPUs"]
        cpuset_raw = read_pseudo_file(cgroup / "cpuset.cpus")
        cpuset_effective_raw = read_pseudo_file(cgroup / "cpuset.cpus.effective")
        units[unit] = {
            "load_state": shown["LoadState"],
            "control_group": shown["ControlGroup"],
            "cgroup_events": cgroup_events_state(cgroup),
            "allowed_cpus_raw": allowed_raw,
            "allowed_cpus_unset": allowed_raw.strip() == "",
            "allowed_cpus": parse_cpu_list(allowed_raw, allow_empty=True),
            "effective_cpus_raw": effective_raw,
            "effective_cpus": parse_cpu_list(effective_raw),
            "cpuset_cpus_raw": cpuset_raw,
            "cpuset_cpus": parse_cpu_list(cpuset_raw, allow_empty=True),
            "cpuset_cpus_effective_raw": cpuset_effective_raw,
            "cpuset_cpus_effective": parse_cpu_list(cpuset_effective_raw),
            "runtime_control": runtime_control_state(runtime_control_root, unit),
        }
    return {
        "schema": STATE_SCHEMA,
        "target_units": list(TARGET_UNITS),
        "protected_unit": PROTECTED_UNIT,
        "online_cpus": cpu_sysfs_list(cpu_sysfs_root, "online"),
        "machine_scope_inventory": scan_machine_scope_inventory(cgroup_root),
        "controller_topology": scan_cpuset_controller_topology(cgroup_root),
        "units": units,
    }


def validate_machine_scope_inventory(value: object) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "available",
        "scope_paths",
        "cgroup_paths",
        "cgroup_paths_sha256",
    }:
        raise ShieldError("Host machine.slice scope inventory is invalid")
    available = value["available"]
    scopes = value["scope_paths"]
    paths = value["cgroup_paths"]
    digest = value["cgroup_paths_sha256"]
    for label, items in (("scope", scopes), ("cgroup", paths)):
        if not isinstance(items, list) or not all(
            isinstance(path, str)
            and path.startswith("/machine.slice/")
            and Path(path).as_posix() == path
            and ".." not in Path(path).parts
            for path in items
        ):
            raise ShieldError(f"Host machine.slice {label} paths are invalid")
        if items != sorted(set(items)):
            raise ShieldError(
                f"Host machine.slice {label} paths are not sorted and unique"
            )
    if available is False:
        if scopes or paths or digest is not None:
            raise ShieldError("Unavailable machine.slice inventory contains evidence")
        return value
    if available is not True:
        raise ShieldError("Host machine.slice inventory availability is invalid")
    if (
        not isinstance(digest, str)
        or digest != machine_scope_paths_sha256(paths)
    ):
        raise ShieldError("Host machine.slice cgroup-path digest is invalid")
    expected_scopes = [
        path for path in paths if Path(path).parent == Path("/machine.slice")
    ]
    if scopes != expected_scopes:
        raise ShieldError("Host machine.slice direct-scope inventory is inconsistent")
    path_set = set(paths)
    for path in paths:
        parent = Path(path).parent
        while parent != Path("/machine.slice"):
            if parent.as_posix() not in path_set:
                raise ShieldError(
                    "Host machine.slice inventory omits a parent cgroup for " + path
                )
            parent = parent.parent
    return value


def validate_state_shape(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("schema") != STATE_SCHEMA:
        raise ShieldError("unexpected Host CPU shield state schema")
    if value.get("target_units") != list(TARGET_UNITS):
        raise ShieldError("Host CPU shield state target units changed")
    if value.get("protected_unit") != PROTECTED_UNIT:
        raise ShieldError("Host CPU shield state does not protect machine.slice")
    require_cpu_array(value.get("online_cpus"), "state online CPUs")
    validate_machine_scope_inventory(value.get("machine_scope_inventory"))
    topology = value.get("controller_topology")
    if not isinstance(topology, dict):
        raise ShieldError("Host cpuset controller topology evidence is missing")
    topology_available = topology.get("available")
    enabled = topology.get("cpuset_enabled_subtrees")
    checked = topology.get("cpuset_nodes_checked")
    paths_sha256 = topology.get("cpuset_node_paths_sha256")
    incomplete = topology.get("incomplete_interface_paths")
    non_default = topology.get("non_default_cpuset")
    if not isinstance(enabled, list) or not all(
        isinstance(path, str) and path.startswith("/") for path in enabled
    ):
        raise ShieldError("Host cpuset enabled-subtree evidence is invalid")
    if enabled != sorted(set(enabled)):
        raise ShieldError("Host cpuset enabled-subtree paths are not sorted and unique")
    if isinstance(checked, bool) or not isinstance(checked, int) or checked < 0:
        raise ShieldError("Host cpuset checked-node count is invalid")
    if not isinstance(incomplete, list) or not all(
        isinstance(path, str) and path.startswith("/") for path in incomplete
    ):
        raise ShieldError("Host cpuset incomplete-interface evidence is invalid")
    if incomplete != sorted(set(incomplete)):
        raise ShieldError("Host cpuset incomplete-interface paths are not canonical")
    if not isinstance(non_default, list):
        raise ShieldError("Host non-default cpuset evidence is invalid")
    seen_non_default: set[str] = set()
    for item in non_default:
        if not isinstance(item, dict) or set(item) != {
            "path",
            "cpus",
            "mems",
            "exclusive",
            "partition",
        }:
            raise ShieldError("Host non-default cpuset entry is invalid")
        path = item["path"]
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or path in seen_non_default
        ):
            raise ShieldError("Host non-default cpuset path is invalid")
        seen_non_default.add(path)
        if not all(isinstance(item[field], str) for field in item if field != "path"):
            raise ShieldError(f"Host non-default cpuset fields are invalid for {path}")
    if [item["path"] for item in non_default] != sorted(seen_non_default):
        raise ShieldError("Host non-default cpuset entries are not sorted")
    if topology_available is True:
        if (
            not isinstance(paths_sha256, str)
            or len(paths_sha256) != 64
            or any(character not in "0123456789abcdef" for character in paths_sha256)
        ):
            raise ShieldError("Host cpuset node-path digest is invalid")
    elif topology_available is False:
        if (
            enabled
            or checked != 0
            or paths_sha256 is not None
            or incomplete
            or non_default
        ):
            raise ShieldError("Unavailable Host cpuset topology contains evidence")
    else:
        raise ShieldError("Host cpuset topology availability is invalid")
    units = value.get("units")
    if not isinstance(units, dict) or set(units) != set(ALL_UNITS):
        raise ShieldError("Host CPU shield state has an unexpected unit set")
    for unit in ALL_UNITS:
        item = units[unit]
        if not isinstance(item, dict) or item.get("load_state") != "loaded":
            raise ShieldError(f"invalid Host CPU shield state for {unit}")
        control_group = item.get("control_group")
        if not isinstance(control_group, str) or not control_group.startswith("/"):
            raise ShieldError(f"invalid Host CPU shield cgroup for {unit}")
        events = item.get("cgroup_events")
        if not isinstance(events, dict):
            raise ShieldError(f"{unit} cgroup.events evidence is missing")
        available = events.get("available")
        populated = events.get("populated")
        if available is True:
            if (
                isinstance(populated, bool)
                or not isinstance(populated, int)
                or populated not in {0, 1}
            ):
                raise ShieldError(f"{unit} cgroup.events populated is invalid")
        elif available is False:
            if populated is not None:
                raise ShieldError(
                    f"{unit} unavailable cgroup.events has a populated value"
                )
        else:
            raise ShieldError(f"{unit} cgroup.events availability is invalid")
        allowed = require_cpu_array(
            item.get("allowed_cpus"), f"{unit} AllowedCPUs", allow_empty=True
        )
        effective = require_cpu_array(
            item.get("effective_cpus"), f"{unit} EffectiveCPUs"
        )
        cpuset = require_cpu_array(
            item.get("cpuset_cpus"), f"{unit} cpuset.cpus", allow_empty=True
        )
        cpuset_effective = require_cpu_array(
            item.get("cpuset_cpus_effective"),
            f"{unit} cpuset.cpus.effective",
        )
        raw_fields = (
            ("allowed_cpus_raw", allowed, True),
            ("effective_cpus_raw", effective, False),
            ("cpuset_cpus_raw", cpuset, True),
            ("cpuset_cpus_effective_raw", cpuset_effective, False),
        )
        for raw_name, parsed, allow_empty in raw_fields:
            raw_value = item.get(raw_name)
            if not isinstance(raw_value, str):
                raise ShieldError(f"{unit} {raw_name} is not text")
            if parse_cpu_list(raw_value, allow_empty=allow_empty) != parsed:
                raise ShieldError(f"{unit} {raw_name} differs from parsed CPUs")
        if item.get("allowed_cpus_unset") is not (allowed == []):
            raise ShieldError(f"{unit} AllowedCPUs unset marker is inconsistent")
        if allowed:
            if allowed != cpuset:
                raise ShieldError(f"{unit} AllowedCPUs differs from cpuset.cpus")
        elif cpuset not in ([], effective):
            raise ShieldError(
                f"{unit} inherited AllowedCPUs requires an empty cpuset.cpus "
                "or an explicit copy of the effective CPUs"
            )
        if effective != cpuset_effective:
            raise ShieldError(
                f"{unit} EffectiveCPUs differs from cgroup effective CPUs"
            )
        runtime = item.get("runtime_control")
        if not isinstance(runtime, dict):
            raise ShieldError(f"{unit} runtime-control evidence is missing")
        if runtime.get("directory_path") != f"{unit}.d":
            raise ShieldError(f"{unit} runtime-control directory path changed")
        if runtime.get("dropin_path") != f"{unit}.d/{DROPIN_NAME}":
            raise ShieldError(f"{unit} runtime-control drop-in path changed")
        directory = runtime.get("directory")
        dropin = runtime.get("dropin")
        if not isinstance(directory, dict) or not isinstance(dropin, dict):
            raise ShieldError(f"{unit} runtime-control filesystem state is invalid")
        if directory.get("exists") and directory.get("kind") != "directory":
            raise ShieldError(f"{unit} runtime-control directory is not a directory")
        if dropin.get("exists") and dropin.get("kind") != "regular":
            raise ShieldError(f"{unit} runtime-control drop-in is not a regular file")
    return value


def controller_topology_identity(
    state: dict[str, Any], *, include_node_set: bool
) -> dict[str, Any]:
    topology = validate_state_shape(state)["controller_topology"]
    keys = [
        "available",
        "cpuset_enabled_subtrees",
        "incomplete_interface_paths",
    ]
    if include_node_set:
        keys.extend(("cpuset_nodes_checked", "cpuset_node_paths_sha256"))
    return {key: topology[key] for key in keys}


def controller_topology_for_semantic_comparison(
    topology: dict[str, Any],
) -> dict[str, Any]:
    """Return the safety-relevant topology without transient default nodes."""
    return {
        key: value
        for key, value in topology.items()
        if key not in {"cpuset_nodes_checked", "cpuset_node_paths_sha256"}
    }


def state_for_restored_comparison(value: dict[str, Any]) -> dict[str, Any]:
    """Compare restored semantics while retaining node-set churn as evidence."""
    state = validate_state_shape(value)
    return {
        **state,
        "controller_topology": controller_topology_for_semantic_comparison(
            state["controller_topology"]
        ),
    }


def unit_without_runtime_or_population(item: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in item.items()
        if key not in {"cgroup_events", "runtime_control"}
    }


def sticky_inherited_target_state(
    before_item: dict[str, Any], active_item: dict[str, Any]
) -> dict[str, Any]:
    """Model systemd-cleared AllowedCPUs with a not-yet-recycled live mask."""
    sticky = unit_without_runtime_or_population(active_item)
    for key in ("allowed_cpus_raw", "allowed_cpus_unset", "allowed_cpus"):
        sticky[key] = before_item[key]
    return sticky


def validate_restore_progress_state(
    state: dict[str, Any],
    plan: dict[str, Any],
    before: dict[str, Any],
    active: dict[str, Any],
) -> None:
    """Accept only active, restored, or owned sticky-cpuset target states."""
    state = validate_state_shape(state)
    before = validate_state_shape(before)
    active = validate_state_shape(active)
    plan = validate_plan(plan)
    validate_state("active", active, plan, before)

    if state["online_cpus"] != plan["online_cpus"]:
        raise ShieldError("restore-ready Host online CPUs differ from the plan")
    if controller_topology_identity(
        state, include_node_set=False
    ) != controller_topology_identity(before, include_node_set=False):
        raise ShieldError(
            "restore-ready cpuset enabled-controller topology drifted"
        )

    machine = {
        key: value
        for key, value in state["units"][PROTECTED_UNIT].items()
        if key != "cgroup_events"
    }
    machine_before = {
        key: value
        for key, value in before["units"][PROTECTED_UNIT].items()
        if key != "cgroup_events"
    }
    if machine != machine_before:
        raise ShieldError("restore-ready machine.slice CPU state differs from before")

    for unit in TARGET_UNITS:
        current_item = state["units"][unit]
        before_item = before["units"][unit]
        active_item = active["units"][unit]
        current_cpu_state = unit_without_runtime_or_population(current_item)
        allowed_cpu_states = (
            unit_without_runtime_or_population(before_item),
            unit_without_runtime_or_population(active_item),
            sticky_inherited_target_state(before_item, active_item),
        )
        if current_cpu_state not in allowed_cpu_states:
            raise ShieldError(
                f"restore-ready {unit} is neither active, restored, nor an "
                "owned sticky-cpuset intermediate state"
            )
        if current_item["runtime_control"] not in (
            before_item["runtime_control"],
            active_item["runtime_control"],
        ):
            raise ShieldError(
                f"restore-ready {unit} runtime-control state is not owned"
            )


def vm_scope_for_path(path: str, vm_name: str) -> str | None:
    machine_prefix = "/machine.slice/"
    if not path.startswith(machine_prefix):
        return None
    component = path[len(machine_prefix) :].split("/", 1)[0]
    prefix = "machine-qemu\\x2d"
    suffix = f"\\x2d{systemd_escape_vm_name(vm_name)}.scope"
    if not component.startswith(prefix) or not component.endswith(suffix):
        return None
    identifier = component[len(prefix) : len(component) - len(suffix)]
    if not identifier.isdigit():
        return None
    return f"{machine_prefix}{component}"


def live_vm_scope_paths(cgroup_root: Path, vm_name: str) -> list[str]:
    machine = cgroup_root / "machine.slice"
    try:
        children = list(machine.iterdir())
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ShieldError(f"cannot inspect machine.slice scopes: {exc}") from exc
    scopes: list[str] = []
    for child in children:
        relative = f"/machine.slice/{child.name}"
        if vm_scope_for_path(relative, vm_name) == relative:
            scopes.append(relative)
    return sorted(scopes)


def expected_vm_inventory_paths(
    plan: dict[str, Any], vm_scope: str
) -> list[str]:
    libvirt_path = f"{vm_scope}/libvirt"
    return sorted(
        [
            vm_scope,
            libvirt_path,
            f"{libvirt_path}/emulator",
            *[
                f"{libvirt_path}/vcpu{vcpu_id}"
                for vcpu_id in sorted(plan["vm_vcpu_pins"], key=int)
            ],
        ]
    )


def inventory_without_vm_scope(
    inventory: dict[str, Any], vm_scope: str
) -> dict[str, Any]:
    checked = validate_machine_scope_inventory(inventory)
    prefix = f"{vm_scope}/"
    paths = [
        path
        for path in checked["cgroup_paths"]
        if path != vm_scope and not path.startswith(prefix)
    ]
    scopes = [path for path in checked["scope_paths"] if path != vm_scope]
    return {
        "available": checked["available"],
        "scope_paths": scopes,
        "cgroup_paths": paths,
        "cgroup_paths_sha256": machine_scope_paths_sha256(paths),
    }


def state_for_active_comparison(
    value: dict[str, Any],
    *,
    vm_scope: str | None = None,
    dynamic_enabled: set[str] | None = None,
) -> dict[str, Any]:
    state = validate_state_shape(value)
    units = {
        unit: {
            key: item
            for key, item in state["units"][unit].items()
            if key != "cgroup_events"
        }
        for unit in ALL_UNITS
    }
    topology = dict(state["controller_topology"])
    topology.pop("cpuset_nodes_checked")
    topology.pop("cpuset_node_paths_sha256")
    if vm_scope is not None:
        libvirt_prefix = f"{vm_scope}/libvirt/"
        topology["non_default_cpuset"] = [
            item
            for item in topology["non_default_cpuset"]
            if not item["path"].startswith(libvirt_prefix)
        ]
    if dynamic_enabled:
        topology["cpuset_enabled_subtrees"] = [
            path
            for path in topology["cpuset_enabled_subtrees"]
            if path not in dynamic_enabled
        ]
    inventory = dict(state["machine_scope_inventory"])
    if vm_scope is not None:
        inventory = inventory_without_vm_scope(inventory, vm_scope)
    return {
        "schema": state["schema"],
        "target_units": state["target_units"],
        "protected_unit": state["protected_unit"],
        "online_cpus": state["online_cpus"],
        "machine_scope_inventory": inventory,
        "controller_topology": topology,
        "units": units,
    }


def validate_controller_safety(
    state: dict[str, Any],
    *,
    require_no_machine_population: bool,
    plan: dict[str, Any] | None = None,
    baseline_enabled: list[str] | None = None,
) -> tuple[str | None, set[str]]:
    state = validate_state_shape(state)
    topology = state["controller_topology"]
    inventory = state["machine_scope_inventory"]
    if topology["available"] is not True:
        raise ShieldError("Host cpuset controller topology is unavailable")
    if inventory["available"] is not True:
        raise ShieldError("Host machine.slice scope inventory is unavailable")
    if "/" not in topology["cpuset_enabled_subtrees"]:
        raise ShieldError("Host root cgroup does not delegate the cpuset controller")
    if topology["incomplete_interface_paths"]:
        raise ShieldError(
            "Host cpuset interfaces are incomplete: "
            + ", ".join(topology["incomplete_interface_paths"])
        )

    target_paths = {
        state["units"][unit]["control_group"]: state["units"][unit]
        for unit in TARGET_UNITS
    }
    seen_target_masks: set[str] = set()
    non_target_entries: list[dict[str, Any]] = []
    for entry in topology["non_default_cpuset"]:
        path = entry["path"]
        target = target_paths.get(path)
        if target is None:
            non_target_entries.append(entry)
            continue
        if (
            entry["mems"].strip()
            or entry["exclusive"].strip()
            or entry["partition"].strip() != "member"
        ):
            raise ShieldError(f"target cgroup has unsafe cpuset state: {path}")
        if parse_cpu_list(entry["cpus"], allow_empty=True) != target["cpuset_cpus"]:
            raise ShieldError(
                f"target cpuset topology disagrees with unit state: {path}"
            )
        seen_target_masks.add(path)

    expected_target_masks = {
        item["control_group"]
        for item in (state["units"][unit] for unit in TARGET_UNITS)
        if item["cpuset_cpus"]
    }
    if seen_target_masks != expected_target_masks:
        raise ShieldError(
            "Host cpuset topology does not account for every target mask"
        )

    machine_events = state["units"][PROTECTED_UNIT]["cgroup_events"]
    if machine_events["available"] is not True:
        raise ShieldError("machine.slice populated evidence is unavailable")
    for unit in TARGET_UNITS:
        events = state["units"][unit]["cgroup_events"]
        if events["available"] is not True:
            raise ShieldError(
                "cannot prove Host cpuset restoration without populated "
                f"evidence: {unit}"
            )
    if plan is None:
        if inventory["cgroup_paths"]:
            raise ShieldError(
                "machine.slice contains an unexpected cgroup: "
                + inventory["cgroup_paths"][0]
            )
        if non_target_entries:
            raise ShieldError(
                "non-target cgroup has non-default cpuset state: "
                + non_target_entries[0]["path"]
            )
        if require_no_machine_population and machine_events["populated"] != 0:
            raise ShieldError(
                "machine.slice is populated; refusing Host cpuset controller reset"
            )
        if machine_events["populated"] != 0:
            raise ShieldError("machine.slice is populated without a VM scope contract")
        return None, set()

    plan = validate_plan(plan)
    vm_name = validate_vm_name(plan.get("vm_name"), required=True)
    assert vm_name is not None
    if baseline_enabled is None:
        raise ShieldError("VM-active validation lacks baseline controller evidence")
    baseline_set = set(baseline_enabled)
    enabled_set = set(topology["cpuset_enabled_subtrees"])
    candidate_scopes = [
        path
        for path in inventory["scope_paths"]
        if vm_scope_for_path(path, vm_name) == path
    ]
    if machine_events["populated"] == 0 and not non_target_entries:
        if inventory["cgroup_paths"]:
            raise ShieldError(
                "machine.slice is empty but its cgroup inventory is not empty"
            )
        if enabled_set != baseline_set:
            raise ShieldError(
                "machine.slice is empty but dynamic cpuset controllers remain enabled"
            )
        return None, set()
    if machine_events["populated"] != 1:
        raise ShieldError("VM-active CPU evidence requires populated machine.slice")
    if len(inventory["scope_paths"]) != 1 or len(candidate_scopes) != 1:
        raise ShieldError(
            "VM-active CPU evidence must contain exactly one matching libvirt scope"
        )
    vm_scope = candidate_scopes[0]
    libvirt_path = f"{vm_scope}/libvirt"
    expected_inventory = expected_vm_inventory_paths(plan, vm_scope)
    if inventory["cgroup_paths"] != expected_inventory:
        raise ShieldError(
            "VM-active machine.slice inventory differs from the libvirt contract: "
            f"expected={expected_inventory} "
            f"actual={inventory['cgroup_paths']}"
        )
    expected_vm_enabled = {"/machine.slice", vm_scope, libvirt_path}
    if enabled_set != baseline_set | expected_vm_enabled:
        unexpected = sorted(enabled_set - baseline_set - expected_vm_enabled)
        missing = sorted(expected_vm_enabled - enabled_set)
        raise ShieldError(
            "VM-active cpuset controller paths differ from the libvirt contract: "
            f"unexpected={unexpected} missing={missing}"
        )

    expected_entries = {
        f"{libvirt_path}/emulator": plan["vm_emulator_cpus"],
        **{
            f"{libvirt_path}/vcpu{vcpu_id}": cpus
            for vcpu_id, cpus in plan["vm_vcpu_pins"].items()
        },
    }
    actual_entries = {entry["path"]: entry for entry in non_target_entries}
    outside_scope = sorted(set(actual_entries) - set(expected_entries))
    if outside_scope:
        raise ShieldError(
            "VM-active evidence contains a non-target cpuset outside the "
            f"expected libvirt layout: {outside_scope[0]}"
        )
    if set(actual_entries) != set(expected_entries):
        raise ShieldError(
            "VM-active libvirt cpuset entries are incomplete or unexpected: "
            f"expected={sorted(expected_entries)} actual={sorted(actual_entries)}"
        )
    for path, expected_cpus in expected_entries.items():
        entry = actual_entries[path]
        if (
            entry["mems"].strip()
            or entry["exclusive"].strip()
            or entry["partition"].strip() != "member"
        ):
            raise ShieldError(f"VM-active libvirt cpuset metadata is unsafe: {path}")
        actual_cpus = parse_cpu_list(entry["cpus"], allow_empty=True)
        if actual_cpus != expected_cpus:
            raise ShieldError(
                f"VM-active libvirt CPU mask mismatch for {path}: "
                f"expected={format_cpu_list(expected_cpus)} "
                f"actual={format_cpu_list(actual_cpus)}"
            )

    if require_no_machine_population:
        raise ShieldError(
            "VM-active libvirt scope is incompatible with no-machine-population"
        )
    return vm_scope, expected_vm_enabled - baseline_set


def before_requires_controller_reset(before: dict[str, Any]) -> bool:
    state = validate_state_shape(before)
    return any(
        state["units"][unit]["allowed_cpus_unset"]
        and state["units"][unit]["cpuset_cpus"] == []
        for unit in TARGET_UNITS
    )


def validate_live_controller_evidence(
    state: dict[str, Any],
    cgroup_root: Path,
    *,
    require_no_machine_population: bool,
) -> None:
    state = validate_state_shape(state)
    if scan_machine_scope_inventory(cgroup_root) != state["machine_scope_inventory"]:
        raise ShieldError("Host machine.slice inventory changed after capture")
    live_topology = scan_cpuset_controller_topology(cgroup_root)
    if controller_topology_for_semantic_comparison(
        live_topology
    ) != controller_topology_for_semantic_comparison(
        state["controller_topology"]
    ):
        raise ShieldError(
            "Host cpuset enabled-controller, interface, or non-default-mask "
            "topology changed after capture"
        )
    if require_no_machine_population:
        machine = state["units"][PROTECTED_UNIT]
        live_events = cgroup_events_state(
            safe_cgroup_path(cgroup_root, machine["control_group"])
        )
        if (
            live_events.get("available") is not True
            or live_events.get("populated") != 0
        ):
            raise ShieldError(
                "machine.slice became populated after Host CPU shield capture"
            )


def validate_state(
    phase: str,
    evidence: dict[str, Any],
    plan: dict[str, Any],
    before: dict[str, Any] | None,
) -> str:
    state = validate_state_shape(evidence)
    plan = validate_plan(plan)
    if state["online_cpus"] != plan["online_cpus"]:
        raise ShieldError("Host online CPUs changed during CPU shielding")
    machine = state["units"][PROTECTED_UNIT]
    if not set(plan["vm_vcpu_cpus"]).issubset(machine["effective_cpus"]):
        raise ShieldError("machine.slice cannot execute on every VM vCPU pin")

    if phase == "before":
        pass
    elif phase == "active":
        if before is None:
            raise ShieldError("active CPU shield verification requires before evidence")
        before = validate_state_shape(before)
        expected = plan["housekeeping_cpus"]
        for unit in TARGET_UNITS:
            item = state["units"][unit]
            for field in (
                "allowed_cpus",
                "effective_cpus",
                "cpuset_cpus",
                "cpuset_cpus_effective",
            ):
                if item[field] != expected:
                    raise ShieldError(
                        f"{unit} {field} does not equal Host housekeeping CPUs"
                    )
        machine = {
            key: item
            for key, item in state["units"][PROTECTED_UNIT].items()
            if key != "cgroup_events"
        }
        machine_before = {
            key: item
            for key, item in before["units"][PROTECTED_UNIT].items()
            if key != "cgroup_events"
        }
        if machine != machine_before:
            raise ShieldError(
                "machine.slice changed while Host CPU shielding was active"
            )
        if controller_topology_identity(
            state, include_node_set=False
        ) != controller_topology_identity(before, include_node_set=False):
            raise ShieldError("Host cpuset controller topology changed during apply")
        if state["controller_topology"]["available"] is True:
            validate_controller_safety(
                state, require_no_machine_population=False
            )
    elif phase == "after":
        if before is None:
            raise ShieldError("after CPU shield verification requires before evidence")
        before = validate_state_shape(before)
        if state_for_restored_comparison(
            state
        ) != state_for_restored_comparison(before):
            raise ShieldError(
                "Host CPU shield after-state differs from before-state semantics"
            )
    else:
        raise ShieldError(f"unsupported Host CPU shield phase: {phase}")
    return sha256_bytes(canonical_json(state))


def validate_exact_restore_capability(
    before: dict[str, Any],
    plan: dict[str, Any],
    *,
    require_no_machine_population: bool,
) -> str:
    state = validate_state_shape(before)
    validate_state("before", state, plan, None)
    validate_controller_safety(
        state, require_no_machine_population=require_no_machine_population
    )
    return sha256_bytes(canonical_json(state))


def validate_pre_restore_state(
    evidence: dict[str, Any],
    plan: dict[str, Any],
    before: dict[str, Any],
    active: dict[str, Any],
    *,
    require_no_machine_population: bool,
) -> str:
    state = validate_state_shape(evidence)
    before = validate_state_shape(before)
    active = validate_state_shape(active)
    plan = validate_plan(plan)
    validate_vm_name(plan.get("vm_name"), required=True)
    validate_state("active", active, plan, before)
    if state["online_cpus"] != plan["online_cpus"]:
        raise ShieldError("Host online CPUs changed before CPU shield restoration")
    vm_scope, dynamic_enabled = validate_controller_safety(
        state,
        require_no_machine_population=require_no_machine_population,
        plan=plan,
        baseline_enabled=active["controller_topology"][
            "cpuset_enabled_subtrees"
        ],
    )
    if state_for_active_comparison(
        state,
        vm_scope=vm_scope,
        dynamic_enabled=dynamic_enabled,
    ) != state_for_active_comparison(active):
        raise ShieldError("Host CPU shield drifted before restoration")
    return sha256_bytes(canonical_json(state))


def validate_restore_ready_state(
    evidence: dict[str, Any],
    plan: dict[str, Any],
    before: dict[str, Any],
    active: dict[str, Any],
) -> str:
    state = validate_state_shape(evidence)
    before = validate_state_shape(before)
    active = validate_state_shape(active)
    plan = validate_plan(plan)
    vm_name = validate_vm_name(plan.get("vm_name"), required=True)
    assert vm_name is not None

    machine_events = state["units"][PROTECTED_UNIT]["cgroup_events"]
    if machine_events["available"] is not True:
        raise ShieldError("restore-ready machine.slice population is unavailable")
    if machine_events["populated"] != 0:
        raise ShieldError("restore-ready machine.slice is still populated")

    topology = state["controller_topology"]
    possible_scope_paths = topology["cpuset_enabled_subtrees"] + [
        entry["path"] for entry in topology["non_default_cpuset"]
    ]
    lingering_scopes = sorted(
        {
            scope
            for path in possible_scope_paths
            if (scope := vm_scope_for_path(path, vm_name)) is not None
        }
    )
    if lingering_scopes:
        raise ShieldError(
            "restore-ready libvirt scope still exists: "
            + ", ".join(lingering_scopes)
        )

    validate_restore_progress_state(state, plan, before, active)
    validate_controller_safety(
        state, require_no_machine_population=True
    )
    return sha256_bytes(canonical_json(state))


def validate_controller_reset_ready_state(
    evidence: dict[str, Any],
    plan: dict[str, Any],
    before: dict[str, Any],
    active: dict[str, Any],
) -> str:
    state = validate_state_shape(evidence)
    before = validate_state_shape(before)
    active = validate_state_shape(active)
    plan = validate_plan(plan)
    vm_name = validate_vm_name(plan.get("vm_name"), required=True)
    assert vm_name is not None
    if state["online_cpus"] != plan["online_cpus"]:
        raise ShieldError("reset-ready Host online CPUs differ from the plan")

    machine = state["units"][PROTECTED_UNIT]
    if machine["cgroup_events"].get("available") is not True:
        raise ShieldError("reset-ready machine.slice population is unavailable")
    if machine["cgroup_events"].get("populated") != 0:
        raise ShieldError("reset-ready machine.slice is still populated")
    validate_restore_progress_state(state, plan, before, active)

    topology = state["controller_topology"]
    possible_scope_paths = topology["cpuset_enabled_subtrees"] + [
        entry["path"] for entry in topology["non_default_cpuset"]
    ]
    if any(vm_scope_for_path(path, vm_name) is not None for path in possible_scope_paths):
        raise ShieldError("reset-ready libvirt scope is still represented in cpuset state")
    validate_controller_safety(
        state, require_no_machine_population=True
    )
    return sha256_bytes(canonical_json(state))


def settle_status_path(output: Path) -> Path:
    if output.suffix == ".json":
        return output.with_name(f"{output.stem}.settle.json")
    return output.with_name(f"{output.name}.settle.json")


def write_settle_status(
    output: Path,
    *,
    mode: str,
    status: str,
    attempts: int,
    attempt_history: list[dict[str, Any]],
    last_error: str | None,
    last_state: dict[str, Any] | None,
) -> None:
    if len(attempt_history) > SETTLE_ATTEMPT_HISTORY_LIMIT:
        raise ShieldError("Host CPU shield settle attempt history exceeded its limit")
    write_json_atomic(
        settle_status_path(output),
        {
            "schema": SETTLE_SCHEMA,
            "mode": mode,
            "status": status,
            "attempts": attempts,
            "attempt_history": attempt_history,
            "last_error": last_error,
            "state_file": output.name,
            "state_sha256": (
                sha256_bytes(canonical_json(last_state))
                if last_state is not None
                else None
            ),
        },
    )


def settle_restore_ready_state(
    output: Path,
    plan: dict[str, Any],
    before: dict[str, Any],
    active: dict[str, Any],
    systemctl: str,
    cgroup_root: Path,
    runtime_control_root: Path,
    cpu_sysfs_root: Path,
    *,
    timeout_sec: float,
    interval_ms: int,
    mode: str = "restore-ready",
    systemctl_timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> str:
    if not 0 < timeout_sec <= 10:
        raise ShieldError(
            "restore-ready timeout must be greater than 0 and at most 10s"
        )
    if not 50 <= interval_ms <= 1000:
        raise ShieldError("restore-ready interval must be between 50 and 1000ms")
    if mode not in {"restore-ready", "reset-ready"}:
        raise ShieldError(f"unsupported Host CPU shield settle mode: {mode}")
    validate_systemctl_timeout(systemctl_timeout_sec)

    started_at = time.monotonic()
    deadline = started_at + timeout_sec
    attempts = 0
    attempt_history: list[dict[str, Any]] = []
    last_error: str | None = "no state captured"
    last_state: dict[str, Any] | None = None
    checked_plan = validate_plan(plan)
    while True:
        attempts += 1
        attempt_state: dict[str, Any] | None = None
        digest: str | None = None
        try:
            state = capture_state(
                systemctl,
                cgroup_root,
                runtime_control_root,
                cpu_sysfs_root,
                systemctl_timeout_sec=systemctl_timeout_sec,
                deadline=deadline,
            )
            write_json_atomic(output, state)
            attempt_state = state
            last_state = state
            try:
                validate_live_controller_evidence(
                    state,
                    cgroup_root,
                    require_no_machine_population=True,
                )
            except ShieldError as exc:
                last_error = str(exc)
            else:
                try:
                    digest = (
                        validate_restore_ready_state(
                            state, checked_plan, before, active
                        )
                        if mode == "restore-ready"
                        else validate_controller_reset_ready_state(
                            state, checked_plan, before, active
                        )
                    )
                    last_error = None
                except ShieldError as exc:
                    last_error = str(exc)
        except (OSError, ShieldError) as exc:
            last_error = f"capture failed: {exc}"

        completed_at = time.monotonic()
        if completed_at >= deadline:
            digest = None
            deadline_error = (
                f"{mode} state did not become valid before the absolute deadline"
            )
            last_error = (
                deadline_error
                if last_error is None
                else f"{last_error}; {deadline_error}"
            )
        attempt_history.append(
            {
                "attempt": attempts,
                "elapsed_ms": max(0, int((completed_at - started_at) * 1000)),
                "error": last_error,
                "state_sha256": (
                    sha256_bytes(canonical_json(attempt_state))
                    if attempt_state is not None
                    else None
                ),
            }
        )
        if len(attempt_history) > SETTLE_ATTEMPT_HISTORY_LIMIT:
            raise ShieldError(
                "Host CPU shield settle attempt history exceeded its limit"
            )
        if digest is not None:
            write_settle_status(
                output,
                mode=mode,
                status="settled",
                attempts=attempts,
                attempt_history=attempt_history,
                last_error=None,
                last_state=last_state,
            )
            return digest
        remaining = deadline - completed_at
        if remaining <= 0:
            write_settle_status(
                output,
                mode=mode,
                status="timeout",
                attempts=attempts,
                attempt_history=attempt_history,
                last_error=last_error,
                last_state=last_state,
            )
            raise ShieldError(
                "restore-ready state did not settle within "
                f"{timeout_sec:g}s after {attempts} attempts; "
                f"last_error={last_error}; evidence={output}"
            )
        time.sleep(min(interval_ms / 1000.0, remaining))


def backup_runtime_control(
    state: dict[str, Any], runtime_control_root: Path, backup_dir: Path
) -> None:
    validate_state_shape(state)
    if backup_dir.exists():
        raise ShieldError(f"Host CPU shield backup already exists: {backup_dir}")
    backup_dir.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{backup_dir.name}.tmp-", dir=backup_dir.parent)
    )
    manifest: dict[str, Any] = {"schema": BACKUP_SCHEMA, "units": {}}
    try:
        for unit in TARGET_UNITS:
            runtime = state["units"][unit]["runtime_control"]
            dropin = runtime["dropin"]
            if dropin["exists"] and dropin["kind"] != "regular":
                raise ShieldError(
                    f"cannot safely back up non-regular runtime drop-in for {unit}"
                )
            filename: str | None = None
            if dropin["exists"]:
                filename = f"{unit}.{DROPIN_NAME}"
                source = runtime_control_root / runtime["dropin_path"]
                content = source.read_bytes()
                if sha256_bytes(content) != dropin["sha256"]:
                    raise ShieldError(
                        f"runtime drop-in changed while backing up {unit}"
                    )
                (temporary / filename).write_bytes(content)
            manifest["units"][unit] = {
                "backup_file": filename,
                "runtime_control": runtime,
            }
        write_json_atomic(temporary / "manifest.json", manifest)
        os.replace(temporary, backup_dir)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def call_systemctl(
    systemctl: str,
    arguments: list[str],
    *,
    timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
    label: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return run_systemctl_command(
        systemctl,
        arguments,
        timeout_sec=timeout_sec,
        label=label or f"systemctl {arguments[0] if arguments else 'command'}",
    )


def run_systemctl(
    systemctl: str,
    arguments: list[str],
    label: str,
    *,
    timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> None:
    result = call_systemctl(
        systemctl, arguments, timeout_sec=timeout_sec, label=label
    )
    if result.returncode != 0:
        raise ShieldError(
            f"{label} failed: {result.stderr.strip() or f'exit {result.returncode}'}"
        )


def apply_live(
    plan: dict[str, Any],
    systemctl: str,
    before: dict[str, Any] | None = None,
    *,
    require_no_machine_population: bool = False,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    systemctl_timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> None:
    plan = validate_plan(plan)
    if before is not None:
        validate_exact_restore_capability(
            before,
            plan,
            require_no_machine_population=require_no_machine_population,
        )
        validate_live_controller_evidence(
            before,
            cgroup_root,
            require_no_machine_population=require_no_machine_population,
        )
    assignment = f"AllowedCPUs={plan['housekeeping_cpus_text']}"
    for unit in TARGET_UNITS:
        run_systemctl(
            systemctl,
            ["set-property", "--runtime", unit, assignment],
            f"setting Host CPU shield on {unit}",
            timeout_sec=systemctl_timeout_sec,
        )


def write_subtree_controller(path: Path, controller: str, enabled: bool) -> None:
    current = read_pseudo_file(path).split()
    if (controller in current) is enabled:
        return
    token = f"{'+' if enabled else '-'}{controller}"
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
        try:
            os.write(descriptor, token.encode("ascii"))
        finally:
            os.close(descriptor)
    except OSError as exc:
        action = "enable" if enabled else "disable"
        raise ShieldError(f"cannot {action} {controller} in {path}: {exc}") from exc
    updated = read_pseudo_file(path).split()
    if (controller in updated) is not enabled:
        action = "enabled" if enabled else "disabled"
        raise ShieldError(f"{controller} was not {action} in {path}")


def restore_cpuset_controller_topology(
    before: dict[str, Any],
    current: dict[str, Any],
    cgroup_root: Path,
    *,
    require_no_machine_population: bool,
) -> None:
    before = validate_state_shape(before)
    current = validate_state_shape(current)
    if not before_requires_controller_reset(before):
        return
    validate_controller_safety(
        current, require_no_machine_population=require_no_machine_population
    )
    validate_live_controller_evidence(
        current,
        cgroup_root,
        require_no_machine_population=require_no_machine_population,
    )
    if controller_topology_identity(
        current, include_node_set=False
    ) != controller_topology_identity(before, include_node_set=False):
        raise ShieldError(
            "Host cpuset controller topology changed before exact restoration"
        )

    enabled = before["controller_topology"]["cpuset_enabled_subtrees"]
    controls = {
        relative: safe_cgroup_path(cgroup_root, relative)
        / "cgroup.subtree_control"
        for relative in enabled
    }
    failures: list[str] = []
    try:
        for relative in sorted(
            enabled, key=lambda item: len(Path(item).parts), reverse=True
        ):
            try:
                write_subtree_controller(controls[relative], "cpuset", False)
            except ShieldError as exc:
                failures.append(str(exc))
                break
    finally:
        for relative in sorted(enabled, key=lambda item: len(Path(item).parts)):
            try:
                write_subtree_controller(controls[relative], "cpuset", True)
            except ShieldError as exc:
                failures.append(str(exc))
    if failures:
        raise ShieldError("; ".join(failures))


def inherited_state_restored(
    unit: str,
    before_item: dict[str, Any],
    systemctl: str,
    cgroup_root: Path,
    *,
    systemctl_timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> bool:
    shown = systemctl_show(
        systemctl, unit, timeout_sec=systemctl_timeout_sec
    )
    if shown["ControlGroup"] != before_item["control_group"]:
        return False
    if shown["AllowedCPUs"].strip():
        return False
    cgroup = safe_cgroup_path(cgroup_root, shown["ControlGroup"])
    cpuset = parse_cpu_list(read_pseudo_file(cgroup / "cpuset.cpus"), allow_empty=True)
    effective = parse_cpu_list(read_pseudo_file(cgroup / "cpuset.cpus.effective"))
    expected = before_item["cpuset_cpus"]
    return cpuset == expected and effective == before_item["effective_cpus"]


def restore_inherited_state(
    unit: str,
    before_item: dict[str, Any],
    systemctl: str,
    cgroup_root: Path,
    *,
    systemctl_timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> None:
    if before_item["cpuset_cpus"]:
        saved = format_cpu_list(before_item["cpuset_cpus"])
        run_systemctl(
            systemctl,
            ["set-property", "--runtime", unit, f"AllowedCPUs={saved}"],
            f"restoring saved Host CPU set on {unit}",
            timeout_sec=systemctl_timeout_sec,
        )
    result = call_systemctl(
        systemctl,
        ["set-property", "--runtime", unit, "AllowedCPUs="],
        timeout_sec=systemctl_timeout_sec,
        label=f"clearing Host CPU shield on {unit}",
    )
    if inherited_state_restored(
        unit,
        before_item,
        systemctl,
        cgroup_root,
        systemctl_timeout_sec=systemctl_timeout_sec,
    ):
        # Linux 6.8 may return ENOSPC while clearing cpuset.cpus on a populated
        # cgroup after systemd has already cleared the property.  Accept only
        # the exact saved live cpuset representation, including an empty one
        # recreated by the guarded controller reset.
        return
    detail = result.stderr.strip()
    if not detail:
        detail = (
            f"exit {result.returncode}"
            if result.returncode != 0
            else "systemctl succeeded but the saved live state was not restored"
        )
    raise ShieldError(
        f"restoring inherited Host CPU state on {unit} failed: {detail}"
    )


def restore_live(
    before: dict[str, Any],
    systemctl: str,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    *,
    systemctl_timeout_sec: float = SYSTEMCTL_TIMEOUT_SEC,
) -> None:
    before = validate_state_shape(before)
    failures: list[str] = []
    for unit in TARGET_UNITS:
        item = before["units"][unit]
        raw = item["allowed_cpus_raw"]
        try:
            if item["allowed_cpus_unset"]:
                restore_inherited_state(
                    unit,
                    item,
                    systemctl,
                    cgroup_root,
                    systemctl_timeout_sec=systemctl_timeout_sec,
                )
            else:
                run_systemctl(
                    systemctl,
                    ["set-property", "--runtime", unit, f"AllowedCPUs={raw}"],
                    f"restoring Host CPU shield property on {unit}",
                    timeout_sec=systemctl_timeout_sec,
                )
        except ShieldError as exc:
            failures.append(str(exc))
    if failures:
        raise ShieldError("; ".join(failures))


def restore_metadata(path: Path, evidence: dict[str, Any]) -> None:
    os.chown(path, int(evidence["uid"]), int(evidence["gid"]))
    os.chmod(path, int(evidence["mode"]))


def restore_regular_file(
    target: Path, evidence: dict[str, Any], backup: Path
) -> None:
    content = backup.read_bytes()
    if sha256_bytes(content) != evidence.get("sha256"):
        raise ShieldError(f"Host CPU shield backup digest mismatch: {backup}")
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.restore-", dir=target.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        restore_metadata(temporary, evidence)
        os.replace(temporary, target)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def remove_dropin(path: Path) -> None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISDIR(metadata.st_mode):
        raise ShieldError(f"refusing to remove unexpected drop-in directory: {path}")
    path.unlink()


def restore_runtime_control(
    before: dict[str, Any], runtime_control_root: Path, backup_dir: Path
) -> None:
    before = validate_state_shape(before)
    manifest = read_json(backup_dir / "manifest.json", "runtime-control backup")
    if manifest.get("schema") != BACKUP_SCHEMA:
        raise ShieldError("unexpected Host CPU shield backup schema")
    entries = manifest.get("units")
    if not isinstance(entries, dict) or set(entries) != set(TARGET_UNITS):
        raise ShieldError("Host CPU shield backup has an unexpected unit set")

    failures: list[str] = []
    for unit in TARGET_UNITS:
        try:
            expected = before["units"][unit]["runtime_control"]
            entry = entries[unit]
            if not isinstance(entry, dict) or entry.get("runtime_control") != expected:
                raise ShieldError(f"runtime-control backup metadata changed for {unit}")
            directory = runtime_control_root / expected["directory_path"]
            dropin = runtime_control_root / expected["dropin_path"]
            directory_before = expected["directory"]
            dropin_before = expected["dropin"]

            if directory_before["exists"]:
                if directory.exists() and not directory.is_dir():
                    raise ShieldError(
                        f"runtime-control path is no longer a directory: {directory}"
                    )
                directory.mkdir(parents=True, exist_ok=True)
            if dropin_before["exists"]:
                backup_name = entry.get("backup_file")
                if (
                    not isinstance(backup_name, str)
                    or Path(backup_name).name != backup_name
                ):
                    raise ShieldError(
                        f"runtime-control backup file is invalid for {unit}"
                    )
                restore_regular_file(
                    dropin, dropin_before, backup_dir / backup_name
                )
            else:
                remove_dropin(dropin)

            if directory_before["exists"]:
                restore_metadata(directory, directory_before)
            else:
                try:
                    directory.rmdir()
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    raise ShieldError(
                        f"runtime-control directory did not return to absent state: "
                        f"{directory}: {exc}"
                    ) from exc
        except (OSError, ShieldError) as exc:
            failures.append(f"{unit}: {exc}")
    if failures:
        raise ShieldError("; ".join(failures))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    plan = subparsers.add_parser("plan", help="derive the formal Host CPU plan")
    plan.add_argument("--domain-xml", type=Path, required=True)
    plan.add_argument(
        "--cpu-sysfs-root",
        type=Path,
        default=Path("/sys/devices/system/cpu"),
    )
    plan.add_argument("--expected-housekeeping")
    plan.add_argument("--output", type=Path, required=True)

    capture = subparsers.add_parser("capture", help="capture canonical Host CPU state")
    capture.add_argument("--systemctl", default="systemctl")
    capture.add_argument(
        "--systemctl-timeout-sec", type=float, default=SYSTEMCTL_TIMEOUT_SEC
    )
    capture.add_argument("--cgroup-root", type=Path, default=Path("/sys/fs/cgroup"))
    capture.add_argument(
        "--runtime-control-root",
        type=Path,
        default=Path("/run/systemd/system.control"),
    )
    capture.add_argument(
        "--cpu-sysfs-root",
        type=Path,
        default=Path("/sys/devices/system/cpu"),
    )
    capture.add_argument("--backup-dir", type=Path)
    capture.add_argument("--output", type=Path, required=True)

    verify = subparsers.add_parser("verify", help="verify before/active/after state")
    verify.add_argument("--phase", choices=("before", "active", "after"), required=True)
    verify.add_argument("--evidence", type=Path, required=True)
    verify.add_argument("--plan", type=Path, required=True)
    verify.add_argument("--before", type=Path)

    capability = subparsers.add_parser(
        "verify-capability", help="verify exact Host CPU restoration capability"
    )
    capability.add_argument("--before", type=Path, required=True)
    capability.add_argument("--plan", type=Path, required=True)
    capability.add_argument(
        "--require-no-machine-population", action="store_true"
    )

    pre_restore = subparsers.add_parser(
        "verify-pre-restore",
        help="verify that the active Host CPU shield did not drift",
    )
    pre_restore.add_argument("--evidence", type=Path, required=True)
    pre_restore.add_argument("--before", type=Path, required=True)
    pre_restore.add_argument("--active", type=Path, required=True)
    pre_restore.add_argument("--plan", type=Path, required=True)
    pre_restore.add_argument(
        "--require-no-machine-population", action="store_true"
    )

    settle = subparsers.add_parser(
        "settle-restore-ready",
        help="poll until the stopped VM cpuset topology is safe to restore",
    )
    settle.add_argument("--output", type=Path, required=True)
    settle.add_argument("--plan", type=Path, required=True)
    settle.add_argument("--before", type=Path, required=True)
    settle.add_argument("--active", type=Path, required=True)
    settle.add_argument("--systemctl", default="systemctl")
    settle.add_argument(
        "--systemctl-timeout-sec", type=float, default=SYSTEMCTL_TIMEOUT_SEC
    )
    settle.add_argument(
        "--cgroup-root", type=Path, default=Path("/sys/fs/cgroup")
    )
    settle.add_argument(
        "--runtime-control-root",
        type=Path,
        default=Path("/run/systemd/system.control"),
    )
    settle.add_argument(
        "--cpu-sysfs-root",
        type=Path,
        default=Path("/sys/devices/system/cpu"),
    )
    settle.add_argument("--timeout-sec", type=float, default=10.0)
    settle.add_argument("--interval-ms", type=int, default=100)
    settle.add_argument(
        "--mode",
        choices=("restore-ready", "reset-ready"),
        default="restore-ready",
    )

    mask = subparsers.add_parser("mask", help="print the canonical housekeeping mask")
    mask.add_argument("--plan", type=Path, required=True)

    apply_command = subparsers.add_parser(
        "apply-live", help="apply live slice properties"
    )
    apply_command.add_argument("--plan", type=Path, required=True)
    apply_command.add_argument("--before", type=Path, required=True)
    apply_command.add_argument("--systemctl", default="systemctl")
    apply_command.add_argument(
        "--systemctl-timeout-sec", type=float, default=SYSTEMCTL_TIMEOUT_SEC
    )
    apply_command.add_argument(
        "--cgroup-root", type=Path, default=Path("/sys/fs/cgroup")
    )
    apply_command.add_argument(
        "--require-no-machine-population", action="store_true"
    )

    restore_topology = subparsers.add_parser(
        "restore-controller-topology",
        help="recreate the saved empty cpuset representation when required",
    )
    restore_topology.add_argument("--before", type=Path, required=True)
    restore_topology.add_argument("--current", type=Path, required=True)
    restore_topology.add_argument(
        "--cgroup-root", type=Path, default=Path("/sys/fs/cgroup")
    )
    restore_topology.add_argument(
        "--require-no-machine-population", action="store_true"
    )

    restore = subparsers.add_parser(
        "restore-live", help="restore live slice properties"
    )
    restore.add_argument("--before", type=Path, required=True)
    restore.add_argument("--systemctl", default="systemctl")
    restore.add_argument(
        "--systemctl-timeout-sec", type=float, default=SYSTEMCTL_TIMEOUT_SEC
    )
    restore.add_argument(
        "--cgroup-root", type=Path, default=Path("/sys/fs/cgroup")
    )

    restore_control = subparsers.add_parser(
        "restore-runtime-control", help="restore exact runtime-control files"
    )
    restore_control.add_argument("--before", type=Path, required=True)
    restore_control.add_argument("--backup-dir", type=Path, required=True)
    restore_control.add_argument(
        "--runtime-control-root",
        type=Path,
        default=Path("/run/systemd/system.control"),
    )

    reload_command = subparsers.add_parser(
        "daemon-reload", help="reload systemd after exact drop-in restoration"
    )
    reload_command.add_argument("--systemctl", default="systemctl")
    reload_command.add_argument(
        "--systemctl-timeout-sec", type=float, default=SYSTEMCTL_TIMEOUT_SEC
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "restore-controller-topology":
        def interrupted(signum: int, _frame: object) -> None:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            raise ShieldError(
                f"Host cpuset controller restoration interrupted by signal {signum}"
            )

        signal.signal(signal.SIGINT, interrupted)
        signal.signal(signal.SIGTERM, interrupted)
    try:
        if args.command == "plan":
            value = plan_state(
                args.domain_xml, args.cpu_sysfs_root, args.expected_housekeeping
            )
            write_json_atomic(args.output, value)
        elif args.command == "capture":
            value = capture_state(
                args.systemctl,
                args.cgroup_root,
                args.runtime_control_root,
                args.cpu_sysfs_root,
                systemctl_timeout_sec=args.systemctl_timeout_sec,
            )
            if args.backup_dir is not None:
                backup_runtime_control(
                    value, args.runtime_control_root, args.backup_dir
                )
            write_json_atomic(args.output, value)
        elif args.command == "verify":
            evidence = read_json(args.evidence, "Host CPU shield evidence")
            plan = read_json(args.plan, "Host CPU shield plan")
            before = (
                read_json(args.before, "Host CPU shield before evidence")
                if args.before is not None
                else None
            )
            print(validate_state(args.phase, evidence, plan, before))
        elif args.command == "verify-capability":
            print(
                validate_exact_restore_capability(
                    read_json(args.before, "Host CPU shield before evidence"),
                    read_json(args.plan, "Host CPU shield plan"),
                    require_no_machine_population=args.require_no_machine_population,
                )
            )
        elif args.command == "verify-pre-restore":
            print(
                validate_pre_restore_state(
                    read_json(args.evidence, "Host CPU shield pre-restore evidence"),
                    read_json(args.plan, "Host CPU shield plan"),
                    read_json(args.before, "Host CPU shield before evidence"),
                    read_json(args.active, "Host CPU shield active evidence"),
                    require_no_machine_population=args.require_no_machine_population,
                )
            )
        elif args.command == "settle-restore-ready":
            print(
                settle_restore_ready_state(
                    args.output,
                    read_json(args.plan, "Host CPU shield plan"),
                    read_json(args.before, "Host CPU shield before evidence"),
                    read_json(args.active, "Host CPU shield active evidence"),
                    args.systemctl,
                    args.cgroup_root,
                    args.runtime_control_root,
                    args.cpu_sysfs_root,
                    timeout_sec=args.timeout_sec,
                    interval_ms=args.interval_ms,
                    mode=args.mode,
                    systemctl_timeout_sec=args.systemctl_timeout_sec,
                )
            )
        elif args.command == "mask":
            plan = validate_plan(read_json(args.plan, "Host CPU shield plan"))
            print(plan["housekeeping_cpus_text"])
        elif args.command == "apply-live":
            apply_live(
                read_json(args.plan, "Host CPU shield plan"),
                args.systemctl,
                read_json(args.before, "Host CPU shield before evidence"),
                require_no_machine_population=args.require_no_machine_population,
                cgroup_root=args.cgroup_root,
                systemctl_timeout_sec=args.systemctl_timeout_sec,
            )
        elif args.command == "restore-controller-topology":
            restore_cpuset_controller_topology(
                read_json(args.before, "Host CPU shield before evidence"),
                read_json(args.current, "Host CPU shield current evidence"),
                args.cgroup_root,
                require_no_machine_population=args.require_no_machine_population,
            )
        elif args.command == "restore-live":
            restore_live(
                read_json(args.before, "Host CPU shield before evidence"),
                args.systemctl,
                args.cgroup_root,
                systemctl_timeout_sec=args.systemctl_timeout_sec,
            )
        elif args.command == "restore-runtime-control":
            restore_runtime_control(
                read_json(args.before, "Host CPU shield before evidence"),
                args.runtime_control_root,
                args.backup_dir,
            )
        elif args.command == "daemon-reload":
            run_systemctl(
                args.systemctl,
                ["daemon-reload"],
                "systemd daemon-reload",
                timeout_sec=args.systemctl_timeout_sec,
            )
        else:  # pragma: no cover - argparse prevents this path
            raise ShieldError(f"unsupported command: {args.command}")
    except (OSError, ShieldError) as exc:
        print(f"Host CPU shield error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
