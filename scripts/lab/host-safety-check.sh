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

for module in nodrop_bpf nodrop_hybrid notamper; do
	if lsmod | awk '{print $1}' | grep -qx "${module}"; then
		fail "experimental module is loaded on the physical host: ${module}"
	fi
done

[[ ! -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf exists on the physical host"

if pgrep -af '[n]odrop(_bpf_collector)? .*--live|[n]odrop_bpf (load|start)' >/dev/null 2>&1; then
	fail "NoDrop collector/runtime process is active on the physical host"
fi

if bpftool -j prog show | python3 -c '
import json, sys
objects = json.load(sys.stdin)
bad = [o.get("name", "") for o in objects
       if any(token in o.get("name", "").lower()
              for token in ("nodrop", "nod_bpf", "notamper"))]
if bad:
    print("project BPF programs found on host: " + ", ".join(sorted(set(bad))), file=sys.stderr)
    raise SystemExit(1)
'; then
	:
else
	fail "project BPF ownership is not clean"
fi

echo "PASS: physical host has no active NoDrop/NoTamper kernel runtime"
