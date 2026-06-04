#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-bpf-resource-per-tid-target}"
TARGET_UID="${TARGET_UID:-$(id -u)}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"
ARTIFACT_JSON="${ARTIFACT_JSON:-/tmp/nodrop-bpf-resource-per-tid-smoke.json}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"

json_num()
{
	local key="$1"
	local input="$2"

	printf '%s\n' "${input}" |
		sed -n "s/.*\"${key}\":\\([0-9][0-9]*\\).*/\\1/p" |
		head -n1
}

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

target_pid=""
nodrop_pid=""
tid_file=""
inserted_module=0
all_snapshot="{}"
high_tgid=0
high_tid=0
high_idle_tid=0
high_status="{}"
low_tgid=0
low_tid=0
low_idle_tid=0
low_status="{}"
cost_tgid=0
cost_tid=0
cost_idle_tid=0
cost_status="{}"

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
		rmmod nodrop_bpf 2>/dev/null || true
	fi
}
trap cleanup EXIT

status_json()
{
	"${CTL_BIN}" status --json
}

wait_stopped()
{
	local pid="$1"
	local state=""

	for _ in $(seq 1 50); do
		state="$(awk '/^State:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || true)"
		[[ "${state}" == "T" ]] && return 0
		sleep 0.1
	done
	return 1
}

wait_gate()
{
	local json=""
	local enabled=""
	local gate=""

	for _ in $(seq 1 80); do
		json="$(status_json || true)"
		enabled="$(json_num enabled "${json}")"
		gate="$(json_num nodrop_bpf_gate "${json}")"
		if [[ "${enabled:-0}" -eq 1 && "${gate:-0}" -eq 1 ]]; then
			return 0
		fi
		sleep 0.1
	done
	echo "${json}" >&2
	return 1
}

wait_counter_gt()
{
	local key="$1"
	local min="$2"
	local json=""
	local value=""

	for _ in $(seq 1 80); do
		json="$(status_json || true)"
		value="$(json_num "${key}" "${json}")"
		if [[ "${value:-0}" -gt "${min}" ]]; then
			printf '%s\n' "${json}"
			return 0
		fi
		sleep 0.1
	done
	echo "${json}" >&2
	return 1
}

tid_for_role()
{
	local role="$1"

	awk -v role="${role}" '$1 == role {print $2; exit}' "${tid_file}"
}

write_artifact()
{
	printf '{\n'
	printf '  "schema": "nodrop_bpf_threadlet_resource_per_tid_smoke.v2",\n'
	printf '  "target": "scripts/tests/nodrop_bpf_threadlet_resource_per_tid_target.c",\n'
	printf '  "assertion": "one TGID is traced with a selected Linux TID; high and cost TIDs trigger policy while the low TID does not",\n'
	printf '  "simultaneous": %s,\n' "${all_snapshot}"
	printf '  "cases": {\n'
	printf '    "high": {\n'
	printf '      "tgid": %s,\n' "${high_tgid}"
	printf '      "selected_tid": %s,\n' "${high_tid}"
	printf '      "idle_sibling_tid": %s,\n' "${high_idle_tid}"
	printf '      "expected": "hint_seen>0, flush_resource_pressure>0, resource_pressure_threads>0, dropped=0",\n'
	printf '      "status": %s\n' "${high_status}"
	printf '    },\n'
	printf '    "low": {\n'
	printf '      "tgid": %s,\n' "${low_tgid}"
	printf '      "selected_tid": %s,\n' "${low_tid}"
	printf '      "idle_sibling_tid": %s,\n' "${low_idle_tid}"
	printf '      "expected": "threadlet_seen>0, hint_seen=0, hint_applied=0, no resource/cost/cgroup policy decisions, dropped=0",\n'
	printf '      "status": %s\n' "${low_status}"
	printf '    },\n'
	printf '    "cost": {\n'
	printf '      "tgid": %s,\n' "${cost_tgid}"
	printf '      "selected_tid": %s,\n' "${cost_tid}"
	printf '      "idle_sibling_tid": %s,\n' "${cost_idle_tid}"
	printf '      "expected": "hint_seen>0, flush_cost_pressure>0, dropped=0",\n'
	printf '      "status": %s\n' "${cost_status}"
	printf '    }\n'
	printf '  }\n'
	printf '}\n'
}

start_target()
{
	tid_file="$(mktemp /tmp/nodrop-bpf-resource-per-tid.XXXXXX.tids)"
	"${TARGET_BIN}" "${tid_file}" >/tmp/nodrop-bpf-resource-per-tid-target.log 2>&1 &
	target_pid=$!
	wait_stopped "${target_pid}" || fail "target did not stop before capture"
	for role in high low cost idle; do
		[[ -n "$(tid_for_role "${role}")" ]] || fail "missing ${role} tid in ${tid_file}"
	done
}

start_nodrop_tid()
{
	local tid="$1"
	local snaplen="${2:-80}"
	local args=(
		"${NODROP_BIN}"
		--live
		--pid "${target_pid}"
		--tid "${tid}"
		--uid "${TARGET_UID}"
		--duration-sec 0
		--stats-interval-sec 0
		--data-snaplen "${snaplen}"
		--resource-aware
	)

	timeout "${TIMEOUT_SEC}s" "${args[@]}" >/tmp/nodrop-bpf-resource-per-tid-nodrop.log 2>&1 &
	nodrop_pid=$!
	wait_gate || {
		cat /tmp/nodrop-bpf-resource-per-tid-nodrop.log >&2 || true
		fail "nodrop gate did not become ready"
	}
}

start_nodrop_all_tids()
{
	local snaplen="${1:-80}"
	local args=(
		"${NODROP_BIN}"
		--live
		--pid "${target_pid}"
		--uid "${TARGET_UID}"
		--duration-sec 0
		--stats-interval-sec 0
		--data-snaplen "${snaplen}"
		--resource-aware
	)

	timeout "${TIMEOUT_SEC}s" "${args[@]}" >/tmp/nodrop-bpf-resource-per-tid-nodrop.log 2>&1 &
	nodrop_pid=$!
	wait_gate || {
		cat /tmp/nodrop-bpf-resource-per-tid-nodrop.log >&2 || true
		fail "nodrop gate did not become ready"
	}
}

finish_case()
{
	if [[ -n "${target_pid}" ]]; then
		kill -CONT "${target_pid}" 2>/dev/null || true
		wait "${target_pid}" || fail "target exited with error"
		target_pid=""
	fi
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
		nodrop_pid=""
	fi
	[[ -n "${tid_file}" ]] && rm -f "${tid_file}"
	tid_file=""
}

run_all_tid_snapshot()
{
	local map_json=""
	local kmodule_json=""
	local status_file=""
	local snapshot_file=""
	local json=""
	local ready=0

	command -v bpftool >/dev/null 2>&1 ||
		fail "bpftool is required for simultaneous per-TID map snapshot"

	start_target
	start_nodrop_all_tids 80
	kill -CONT "${target_pid}"
	kmodule_json="$(mktemp /tmp/nodrop-bpf-resource-kmodule.XXXXXX.json)"
	for _ in $(seq 1 80); do
		"${CTL_BIN}" resource-snapshot --json >"${kmodule_json}" || true
		if python3 - "${tid_file}" "${kmodule_json}" <<'PY'
import json
import sys

tid_path, snapshot_path = sys.argv[1:3]
roles = {}
with open(tid_path, "r", encoding="utf-8") as f:
    for line in f:
        parts = line.split()
        if len(parts) == 2:
            roles[parts[0]] = int(parts[1])
with open(snapshot_path, "r", encoding="utf-8") as f:
    snapshot = json.load(f)
entries = {entry["tid"]: entry for entry in snapshot.get("entries", [])}
try:
    high = entries[roles["high"]]
    cost = entries[roles["cost"]]
    low = entries[roles["low"]]
except KeyError:
    raise SystemExit(1)
if high.get("hint_valid") != 1 or high.get("pressure_level", 0) < 1:
    raise SystemExit(1)
if cost.get("hint_valid") != 1 or cost.get("pressure_level", 0) < 1:
    raise SystemExit(1)
if low.get("buffer_nevents", 0) <= 0 or low.get("pressure_level", 0) != 0:
    raise SystemExit(1)
if snapshot.get("runtime_state") != 2 or snapshot.get("resource_aware") != 1:
    raise SystemExit(1)
PY
		then
			ready=1
			break
		fi
		sleep 0.05
	done
	[[ "${ready}" -eq 1 ]] || fail "kmodule per-TID snapshot did not become ready"
	sleep 0.2
	kill -STOP "${target_pid}"
	wait_stopped "${target_pid}" || fail "all-tid target did not stop for final snapshot"
	kill -0 "${target_pid}" 2>/dev/null ||
		fail "all-tid target exited before map snapshot"

	map_json="$(mktemp /tmp/nodrop-bpf-resource-map.XXXXXX.json)"
	status_file="$(mktemp /tmp/nodrop-bpf-resource-status.XXXXXX.json)"
	snapshot_file="$(mktemp /tmp/nodrop-bpf-resource-snapshot.XXXXXX.json)"
	bpftool -j map dump name resource_state >"${map_json}" ||
		fail "failed to dump resource_state BPF map"
	"${CTL_BIN}" resource-snapshot --json >"${kmodule_json}" ||
		fail "failed to dump kmodule resource snapshot"
	json="$(status_json)"
	printf '%s\n' "${json}" >"${status_file}"

	python3 - "${tid_file}" "${map_json}" "${kmodule_json}" "${status_file}" "${snapshot_file}" <<'PY'
import json
import sys

tid_path, map_path, kmodule_path, status_path, out_path = sys.argv[1:6]

roles = {}
with open(tid_path, "r", encoding="utf-8") as f:
    for line in f:
        parts = line.split()
        if len(parts) == 2:
            roles[parts[0]] = int(parts[1])

required = {"high", "low", "cost", "idle"}
missing = sorted(required - set(roles))
if missing:
    raise SystemExit(f"missing role tids: {missing}")

with open(map_path, "r", encoding="utf-8") as f:
    raw_entries = json.load(f)
with open(kmodule_path, "r", encoding="utf-8") as f:
    kmodule_snapshot = json.load(f)
with open(status_path, "r", encoding="utf-8") as f:
    status = json.load(f)

entries = {}
for entry in raw_entries:
    formatted = entry.get("formatted") or {}
    key = formatted.get("key")
    value = formatted.get("value")
    if isinstance(key, int) and isinstance(value, dict):
        entries[key] = value
kmodule_entries = {
    entry.get("tid"): entry
    for entry in kmodule_snapshot.get("entries", [])
    if isinstance(entry.get("tid"), int)
}

def fail(msg):
    raise SystemExit(msg)

def state_for(role):
    tid = roles[role]
    state = entries.get(tid)
    if state is None:
        fail(f"missing resource_state entry for {role} tid={tid}")
    return state

states = {role: state_for(role) for role in ("high", "low", "cost", "idle")}
kmodule_states = {}
for role in ("high", "low", "cost", "idle"):
    tid = roles[role]
    state = kmodule_entries.get(tid)
    if state is None:
        fail(f"missing kmodule snapshot entry for {role} tid={tid}")
    kmodule_states[role] = state

if states["high"].get("pressure_level", 0) < 1:
    fail(f"high tid did not show pressure: {states['high']}")
if states["cost"].get("pressure_level", 0) < 1:
    fail(f"cost tid did not show pressure: {states['cost']}")
if states["low"].get("pressure_level", 0) != 0:
    fail(f"low tid unexpectedly pressured: {states['low']}")
if states["low"].get("last_hint_ns", 0) != 0:
    fail(f"low tid unexpectedly generated a hint: {states['low']}")
if states["idle"].get("pressure_level", 0) != 0:
    fail(f"idle tid unexpectedly pressured: {states['idle']}")
for role in ("high", "low", "cost", "idle"):
    if states[role].get("last_sched_hint_ns", 0) <= 0:
        fail(f"{role} BPF state did not emit scheduler hint: {states[role]}")
if kmodule_snapshot.get("runtime_state") != 2:
    fail(f"kmodule snapshot was not recording: {kmodule_snapshot}")
if kmodule_snapshot.get("resource_aware") != 1:
    fail(f"kmodule snapshot was not resource-aware: {kmodule_snapshot}")
if kmodule_snapshot.get("dropped", 0) != 0:
    fail(f"kmodule snapshot dropped events: {kmodule_snapshot}")
if kmodule_snapshot.get("invariant_violation", 0) != 0:
    fail(f"kmodule invariant violation: {kmodule_snapshot}")
high_k = kmodule_states["high"]
cost_k = kmodule_states["cost"]
low_k = kmodule_states["low"]
idle_k = kmodule_states["idle"]
if high_k.get("hint_valid") != 1 or high_k.get("pressure_level", 0) < 1:
    fail(f"high kmodule snapshot did not show pressure: {high_k}")
if high_k.get("last_policy_reason") not in (5, 7):
    fail(f"high kmodule policy reason was not resource/cgroup pressure: {high_k}")
if high_k.get("last_policy_watermark_bytes", 0) <= 0:
    fail(f"high kmodule policy watermark missing: {high_k}")
if high_k.get("policy_applied_count", 0) <= 0:
    fail(f"high kmodule policy was not applied: {high_k}")
if cost_k.get("hint_valid") != 1 or cost_k.get("pressure_level", 0) < 1:
    fail(f"cost kmodule snapshot did not show pressure: {cost_k}")
if cost_k.get("last_policy_reason") != 6:
    fail(f"cost kmodule policy reason was not cost pressure: {cost_k}")
if cost_k.get("last_policy_event_budget", 0) <= 0:
    fail(f"cost kmodule policy budget missing: {cost_k}")
if cost_k.get("flush_cost_pressure_count", 0) <= 0:
    fail(f"cost kmodule cost counter missing: {cost_k}")
if low_k.get("buffer_nevents", 0) <= 0:
    fail(f"low kmodule entry did not prove captured events: {low_k}")
if low_k.get("hint_valid") != 0 or low_k.get("pressure_level", 0) != 0:
    fail(f"low kmodule snapshot unexpectedly pressured: {low_k}")
if low_k.get("last_policy_reason") not in (0, 4):
    fail(f"low kmodule policy reason unexpected: {low_k}")
if low_k.get("policy_applied_count", 0) != 0:
    fail(f"low kmodule policy counter unexpectedly changed: {low_k}")
if idle_k.get("pressure_level", 0) != 0:
    fail(f"idle kmodule snapshot unexpectedly pressured: {idle_k}")
if idle_k.get("policy_applied_count", 0) != 0:
    fail(f"idle kmodule policy counter unexpectedly changed: {idle_k}")
for role, state in kmodule_states.items():
    if state.get("sched_hint_valid") != 1:
        fail(f"{role} kmodule snapshot missing scheduler hint: {state}")
    if state.get("sched_oncpu_ns", 0) + state.get("sched_offcpu_ns", 0) <= 0:
        fail(f"{role} kmodule scheduler time stayed zero: {state}")
if low_k.get("sched_switch_count", 0) + low_k.get("sched_wakeup_count", 0) <= 0:
    fail(f"low kmodule scheduler counters stayed zero: {low_k}")
if status.get("enabled") != 1 or status.get("resource_aware") != 1:
    fail(f"status was not live/resource-aware during snapshot: {status}")
if status.get("hint_seen", 0) <= 0 or status.get("hint_applied", 0) <= 0:
    fail(f"threadlet did not ingest/apply hints during all-tid snapshot: {status}")
if status.get("resource_pressure_threads", 0) < 2:
    fail(f"expected at least high and cost pressure threads: {status}")
if status.get("dropped", 0) != 0:
    fail(f"all-tid snapshot dropped events: {status}")

snapshot = {
    "assertion": (
        "one live capture without --tid records BPF and kmodule per-TID "
        "resource/policy/scheduler state; high and cost are pressured while low and idle remain normal"
    ),
    "tgid": status.get("target_pid", 0),
    "role_tids": roles,
    "bpf_role_states": states,
    "kmodule_role_states": kmodule_states,
    "kmodule_snapshot": {
        key: value for key, value in kmodule_snapshot.items() if key != "entries"
    },
    "status": status,
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(snapshot, f, sort_keys=True)
    f.write("\n")
PY
	all_snapshot="$(cat "${snapshot_file}")"
	rm -f "${map_json}" "${kmodule_json}" "${status_file}" "${snapshot_file}"
	finish_case
}

run_high_tid_positive()
{
	local tid=""
	local json=""

	start_target
	tid="$(tid_for_role high)"
	high_tgid="${target_pid}"
	high_tid="${tid}"
	high_idle_tid="$(tid_for_role idle)"
	start_nodrop_tid "${tid}" 0
	kill -CONT "${target_pid}"
	json="$(wait_counter_gt flush_resource_pressure 0)" ||
		fail "high tid did not trigger resource pressure"
	[[ "$(json_num hint_seen "${json}")" -gt 0 ]] || fail "high tid hint_seen stayed zero: ${json}"
	[[ "$(json_num resource_pressure_threads "${json}")" -gt 0 ]] ||
		fail "high tid pressure gauge stayed zero: ${json}"
	[[ "$(json_num dropped "${json}")" -eq 0 ]] || fail "high tid dropped events: ${json}"
	high_status="${json}"
	finish_case
}

run_low_tid_negative()
{
	local tid=""
	local json=""

	start_target
	tid="$(tid_for_role low)"
	low_tgid="${target_pid}"
	low_tid="${tid}"
	low_idle_tid="$(tid_for_role idle)"
	start_nodrop_tid "${tid}" 0
	kill -CONT "${target_pid}"
	json="$(wait_counter_gt threadlet_seen 0)" ||
		fail "low tid did not produce any captured events"
	sleep 1
	kill -0 "${target_pid}" 2>/dev/null ||
		fail "low tid target exited before negative status sample"
	json="$(status_json)"
	[[ "$(json_num enabled "${json}")" -eq 1 ]] ||
		fail "low tid status was reset before assertion: ${json}"
	[[ "$(json_num threadlet_seen "${json}")" -gt 0 ]] ||
		fail "low tid status lost captured events before assertion: ${json}"
	for key in hint_seen hint_applied flush_resource_pressure \
		   flush_cost_pressure flush_cgroup_fairness flush_sched_pressure \
		   resource_pressure_threads; do
		[[ "$(json_num "${key}" "${json}")" -eq 0 ]] ||
			fail "low tid unexpectedly triggered ${key}: ${json}"
	done
	[[ "$(json_num dropped "${json}")" -eq 0 ]] || fail "low tid dropped events: ${json}"
	low_status="${json}"
	finish_case
}

run_cost_tid_positive()
{
	local tid=""
	local json=""

	start_target
	tid="$(tid_for_role cost)"
	cost_tgid="${target_pid}"
	cost_tid="${tid}"
	cost_idle_tid="$(tid_for_role idle)"
	start_nodrop_tid "${tid}" 80
	kill -CONT "${target_pid}"
	json="$(wait_counter_gt flush_cost_pressure 0)" ||
		fail "cost tid did not trigger cost pressure"
	[[ "$(json_num hint_seen "${json}")" -gt 0 ]] || fail "cost tid hint_seen stayed zero: ${json}"
	[[ "$(json_num dropped "${json}")" -eq 0 ]] || fail "cost tid dropped events: ${json}"
	cost_status="${json}"
	finish_case
}

cd "${ROOT_DIR}"

cmake --build "${BUILD_DIR}" --target bpf nodrop_bpf_kmodule -j"$(nproc)" >/dev/null
cc -O2 -Wall -Wextra -pthread \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_threadlet_resource_per_tid_target.c" \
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

[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

run_all_tid_snapshot
run_high_tid_positive
run_low_tid_negative
run_cost_tid_positive

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

write_artifact >"${ARTIFACT_JSON}"
echo "PASS: nodrop_bpf threadlet resource per-TID smoke verified"
echo "artifact: ${ARTIFACT_JSON}"
