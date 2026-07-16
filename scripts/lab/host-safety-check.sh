#!/usr/bin/env bash
set -euo pipefail

fail()
{
	echo "host safety check failed: $*" >&2
	exit 1
}

[[ -c /dev/kvm ]] || fail "/dev/kvm is unavailable"
command -v virsh >/dev/null 2>&1 || fail "virsh is unavailable"
command -v bpftool >/dev/null 2>&1 || fail "bpftool is unavailable"
command -v lsmod >/dev/null 2>&1 || fail "lsmod is unavailable"
command -v ps >/dev/null 2>&1 || fail "ps is unavailable"
command -v python3 >/dev/null 2>&1 || fail "python3 is unavailable"

module_inventory="$(lsmod)" || fail "kernel module inventory is unavailable"
while read -r module _; do
	case "${module}" in
	nodrop_bpf|nodrop_hybrid|notamper|scap|scap_*|sysdig|sysdig_*)
		fail "capture module is loaded on the physical host: ${module}"
		;;
	esac
done <<<"${module_inventory}"

[[ ! -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf exists on the physical host"

process_inventory="$(ps -eo pid=,comm=,args=)" || fail "process inventory is unavailable"
if ! python3 -c '
import os
import re
import sys

bad = []
for raw in sys.stdin:
    parts = raw.strip().split(None, 2)
    if len(parts) < 2:
        continue
    pid, comm = parts[:2]
    args = parts[2] if len(parts) == 3 else ""
    argv0 = args.split(None, 1)[0] if args else ""
    identities = {comm, os.path.basename(argv0)}

    reason = ""
    if any(name == "nodrop_bpf_collector" or name.startswith("nodrop_bpf_col")
           for name in identities):
        reason = "NoDrop collector"
    elif "nodrop" in identities and re.search(r"(?:^|\s)--live(?:\s|$)", args):
        reason = "NoDrop live collector"
    elif identities.intersection({"nodrop_bpf", "nodrop_bpf_ctl"}) and re.search(
            r"(?:^|\s)(?:load|start)(?:\s|$)", args):
        reason = "NoDrop control transition"
    elif identities.intersection({"sysdig", "csysdig"}):
        reason = "Sysdig capture process"
    elif any(name == "scap" or name.startswith("scap-") or name.startswith("scap_")
             for name in identities):
        reason = "scap capture process"

    if reason:
        bad.append(f"pid={pid} comm={comm} reason={reason}")

if bad:
    print("capture processes found on host: " + "; ".join(bad), file=sys.stderr)
    raise SystemExit(1)
' <<<"${process_inventory}"; then
	fail "NoDrop/Sysdig collector or runtime process is active on the physical host"
fi

inventory_dir="$(mktemp -d -t nodrop-host-safety.XXXXXX)"
trap 'rm -rf -- "${inventory_dir}"' EXIT
bpftool -j -p prog show >"${inventory_dir}/programs.json" || \
	fail "BPF program inventory is unavailable"
bpftool -j -p map show >"${inventory_dir}/maps.json" || \
	fail "BPF map inventory is unavailable"

if ! python3 - "${inventory_dir}/programs.json" "${inventory_dir}/maps.json" <<'PY'
import json
import re
import sys
from pathlib import Path


def load_inventory(path: str, kind: str) -> list[dict]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit(f"invalid BPF {kind} inventory: {exc}") from exc
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise SystemExit(f"invalid BPF {kind} inventory shape")
    return value


def owned_label(value: object) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", str(value).lower()).strip("_")
    return re.search(r"(?:^|_)(?:nodrop|nod_bpf|notamper|sysdig|scap|pman)(?:_|$)", normalized) is not None


def entry_labels(entry: dict) -> list[str]:
    labels = [str(entry.get("name", ""))]
    pinned = entry.get("pinned", [])
    if isinstance(pinned, str):
        labels.append(pinned)
    elif isinstance(pinned, list):
        labels.extend(str(value) for value in pinned)
    return labels


programs = load_inventory(sys.argv[1], "program")
maps = load_inventory(sys.argv[2], "map")

signature_sources = {
    "syscall_enter_tail_table",
    "syscall_exit_tail_table",
    "syscall_exit_extra_tail_table",
    "interesting_syscalls_table_64bit",
    "capture_settings",
    "auxiliary_maps",
    "counter_maps",
    "ringbuf_maps",
}
signature_aliases = {
    alias: source
    for source in signature_sources
    for alias in (source, source[:15])
}
owned_map_ids = set()
signature_map_ids = set()
signature_families = set()
map_facts = []
for entry in maps:
    map_id = entry.get("id")
    name = str(entry.get("name", "")).lower()
    labels = entry_labels(entry)
    directly_owned = any(owned_label(label) for label in labels)
    signature_family = signature_aliases.get(name)
    if isinstance(map_id, int) and directly_owned:
        owned_map_ids.add(map_id)
    if signature_family is not None:
        signature_families.add(signature_family)
    if isinstance(map_id, int) and signature_family is not None:
        signature_map_ids.add(map_id)
    map_facts.append((entry, name, directly_owned, signature_family))

modern_sysdig_signature = len(signature_families) >= 3
bad_maps = []
for entry, name, directly_owned, signature_family in map_facts:
    reasons = []
    if directly_owned:
        reasons.append("owned name or pin")
    if modern_sysdig_signature and signature_family is not None:
        reasons.append("modern Sysdig/scap map signature")
    if reasons:
        bad_maps.append(
            f"id={entry.get('id', '?')} name={name or '<unnamed>'} "
            f"({', '.join(reasons)})"
        )

bad_programs = []
for entry in programs:
    name = str(entry.get("name", ""))
    labels = entry_labels(entry)
    map_ids = {value for value in entry.get("map_ids", []) if isinstance(value, int)}
    reasons = []
    if any(owned_label(label) for label in labels):
        reasons.append("owned name or pin")
    if map_ids & owned_map_ids:
        reasons.append("owned map")
    if modern_sysdig_signature and map_ids & signature_map_ids:
        reasons.append("modern Sysdig/scap map signature")
    if reasons:
        bad_programs.append(
            f"id={entry.get('id', '?')} name={name or '<unnamed>'} "
            f"({', '.join(reasons)})"
        )

if bad_maps:
    print("NoDrop/Sysdig/scap BPF maps found on host: " + "; ".join(bad_maps), file=sys.stderr)
if bad_programs:
    print(
        "NoDrop/Sysdig/scap BPF programs found on host: " + "; ".join(bad_programs),
        file=sys.stderr,
    )
if bad_maps or bad_programs:
    raise SystemExit(1)
PY
then
	fail "NoDrop/Sysdig/scap BPF ownership is not clean"
fi

echo "PASS: physical host has no active NoDrop/Sysdig/scap kernel runtime"
