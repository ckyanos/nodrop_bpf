#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-bpf-stall-policy-target}"
TARGET_UID="${TARGET_UID:-$(id -u)}"
TIMEOUT_SEC="${TIMEOUT_SEC:-15}"
ARTIFACT_JSON="${ARTIFACT_JSON:-/tmp/nodrop-bpf-stall-policy-smoke.json}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"
STALL_REASON=9
STALL_FAMILY_FD=1

target_pid=""
nodrop_pid=""
tid_file=""
inserted_module=0
dmesg_since=""

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

cleanup()
{
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
	fi
	if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
		kill -CONT "${target_pid}" 2>/dev/null || true
		kill "${target_pid}" 2>/dev/null || true
		wait "${target_pid}" 2>/dev/null || true
	fi
	[[ -n "${tid_file}" ]] && rm -f "${tid_file}"
	rm -f "${TARGET_BIN}"
	if [[ "${inserted_module}" == "1" ]]; then
		for _ in $(seq 1 5); do
			rmmod nodrop_bpf 2>/dev/null && break
			sleep 0.2
		done
	fi
}
trap cleanup EXIT

json_num()
{
	local key="$1"
	local input="$2"

	printf '%s\n' "${input}" |
		sed -n "s/.*\"${key}\":\\([0-9][0-9]*\\).*/\\1/p" |
		head -n1
}

wait_stopped()
{
	local pid="$1"
	local state=""

	for _ in $(seq 1 50); do
		state="$(awk '{print $3}' "/proc/${pid}/stat" 2>/dev/null || true)"
		[[ "${state}" == "T" ]] && return 0
		sleep 0.05
	done
	return 1
}

wait_gate()
{
	for _ in $(seq 1 100); do
		if "${CTL_BIN}" status --json 2>/dev/null |
			grep -q '"enabled":1.*"nodrop_bpf_gate":1'; then
			return 0
		fi
		if [[ -n "${nodrop_pid}" ]] && ! kill -0 "${nodrop_pid}" 2>/dev/null; then
			return 1
		fi
		sleep 0.05
	done
	return 1
}

tid_for_role()
{
	local role="$1"
	awk -v role="${role}" '$1 == role { print $2; exit }' "${tid_file}"
}

status_json()
{
	"${CTL_BIN}" status --json
}

cd "${ROOT_DIR}"

cmake --build "${BUILD_DIR}" --target bpf nodrop_bpf_kmodule nodrop_bpf_ctl nodrop -j"$(nproc)" >/dev/null
cc -O2 -Wall -Wextra -pthread \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_threadlet_stall_policy_target.c" \
	-o "${TARGET_BIN}"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf kernel module: ${NODROP_BPF_KO}"

if lsmod | awk '{print $1}' | grep -qx nodrop_bpf; then
	if [[ "${NODROP_BPF_ALLOW_MODULE_RELOAD}" == "1" ]]; then
		rmmod nodrop_bpf
		insmod "${NODROP_BPF_KO}"
		inserted_module=1
	fi
else
	insmod "${NODROP_BPF_KO}"
	inserted_module=1
fi

dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"
tid_file="$(mktemp /tmp/nodrop-bpf-stall-policy-tids.XXXXXX)"
"${TARGET_BIN}" "${tid_file}" >/tmp/nodrop-bpf-stall-policy-target.log 2>&1 &
target_pid=$!
wait_stopped "${target_pid}" || fail "target did not stop before capture"
stall_tid="$(tid_for_role stall)"
[[ -n "${stall_tid}" ]] || fail "missing stall worker tid"

timeout "${TIMEOUT_SEC}s" "${NODROP_BIN}" \
	--live \
	--pid "${target_pid}" \
	--uid "${TARGET_UID}" \
	--duration-sec 0 \
	--stats-interval-sec 0 \
	--data-snaplen 0 \
	--resource-aware >/tmp/nodrop-bpf-stall-policy-nodrop.log 2>&1 &
nodrop_pid=$!
wait_gate || {
	cat /tmp/nodrop-bpf-stall-policy-nodrop.log >&2 || true
	fail "nodrop gate did not become ready"
}

kill -CONT "${target_pid}"
ready=0
snapshot_file="$(mktemp /tmp/nodrop-bpf-stall-policy-snapshot.XXXXXX.json)"
status_file="$(mktemp /tmp/nodrop-bpf-stall-policy-status.XXXXXX.json)"
for _ in $(seq 1 160); do
	"${CTL_BIN}" resource-snapshot --json >"${snapshot_file}" || true
	status="$(status_json)"
	printf '%s\n' "${status}" >"${status_file}"
if python3 - "${snapshot_file}" "${stall_tid}" "${STALL_REASON}" "${STALL_FAMILY_FD}" <<'PY'
import json
import sys

snapshot_path, tid_s, reason_s, family_s = sys.argv[1:5]
tid = int(tid_s)
reason = int(reason_s)
family = int(family_s)
with open(snapshot_path, "r", encoding="utf-8") as f:
    snap = json.load(f)
entries = {entry.get("tid"): entry for entry in snap.get("entries", [])}
entry = entries.get(tid)
if not entry:
    raise SystemExit(1)
if entry.get("stall_hint_valid") != 1:
    raise SystemExit(1)
if entry.get("stall_family") != family:
    raise SystemExit(1)
if entry.get("stall_latency_ns", 0) < 5000000:
    raise SystemExit(1)
if entry.get("policy_reason") != reason and entry.get("last_policy_reason") != reason:
    raise SystemExit(1)
if entry.get("flush_stall_pressure_count", 0) <= 0:
    raise SystemExit(1)
if entry.get("hint_valid", 0) != 0:
    raise SystemExit(1)
if entry.get("flush_resource_pressure_count", 0) != 0:
    raise SystemExit(1)
if entry.get("flush_cost_pressure_count", 0) != 0:
    raise SystemExit(1)
if entry.get("flush_cgroup_fairness_count", 0) != 0:
    raise SystemExit(1)
if entry.get("flush_sched_pressure_count", 0) != 0:
    raise SystemExit(1)
if entry.get("event_rate", 0) >= 640 or entry.get("bytes_rate", 0) >= 640 * 1024:
    raise SystemExit(1)
PY
	then
		stall_hint_seen="$(json_num stall_hint_seen "${status}")"
		flush_stall_pressure="$(json_num flush_stall_pressure "${status}")"
		dropped="$(json_num dropped "${status}")"
		stall_hint_seen="${stall_hint_seen:-0}"
		flush_stall_pressure="${flush_stall_pressure:-0}"
		dropped="${dropped:-0}"
		if [[ "${stall_hint_seen}" -le 0 ]]; then
			continue
		fi
		if [[ "${flush_stall_pressure}" -le 0 ]]; then
			continue
		fi
		if [[ "${dropped}" -ne 0 ]]; then
			fail "stall workload dropped events: ${status}"
		fi
		ready=1
		break
	fi
	sleep 0.05
done
[[ "${ready}" == "1" ]] || {
	cat "${snapshot_file}" >&2 || true
	cat "${status_file}" >&2 || true
	fail "stall pressure policy did not become visible"
}

wait "${target_pid}" || fail "target exited with error"
target_pid=""
if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
	kill "${nodrop_pid}" 2>/dev/null || true
	wait "${nodrop_pid}" 2>/dev/null || true
	nodrop_pid=""
fi

python3 - "${snapshot_file}" "${status_file}" "${tid_file}" "${ARTIFACT_JSON}" "${stall_tid}" <<'PY'
import json
import sys

snapshot_path, status_path, tid_path, out_path, stall_tid_s = sys.argv[1:6]
stall_tid = int(stall_tid_s)
with open(snapshot_path, "r", encoding="utf-8") as f:
    snap = json.load(f)
with open(status_path, "r", encoding="utf-8") as f:
    status = json.load(f)
roles = {}
with open(tid_path, "r", encoding="utf-8") as f:
    for line in f:
        parts = line.split()
        if len(parts) == 2:
            roles[parts[0]] = int(parts[1])
entries = {entry.get("tid"): entry for entry in snap.get("entries", [])}
entry = entries[stall_tid]
artifact = {
    "assertion": (
        "Low-rate blocking pipe reads trigger stall-driven threadlet policy for one "
        "Linux TID without event-rate or byte-rate resource pressure"
    ),
    "role_tids": roles,
    "stall_entry": entry,
    "snapshot": {key: value for key, value in snap.items() if key != "entries"},
    "status": status,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(artifact, f, sort_keys=True)
    f.write("\n")
PY

rm -f "${snapshot_file}" "${status_file}"

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: nodrop_bpf threadlet stall policy smoke verified"
echo "artifact: ${ARTIFACT_JSON}"
