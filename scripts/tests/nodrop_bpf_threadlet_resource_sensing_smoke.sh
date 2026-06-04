#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-bpf-resource-sensing-target}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
TARGET_UID="${TARGET_UID:-$(id -u)}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
NODROP_BPF_RESOURCE_RUN_CGROUP="${NODROP_BPF_RESOURCE_RUN_CGROUP:-1}"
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
inserted_module=0
cg_root=""
cg_high=""
cg_low=""
cg_high1_pid=""
cg_high2_pid=""
cg_low_pid=""
cg_marker_file=""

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
	for pid in "${cg_high1_pid}" "${cg_high2_pid}" "${cg_low_pid}"; do
		if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
			kill -CONT "${pid}" 2>/dev/null || true
			kill "${pid}" 2>/dev/null || true
			wait "${pid}" 2>/dev/null || true
		fi
	done
	[[ -n "${cg_high}" ]] && rmdir "${cg_high}" 2>/dev/null || true
	[[ -n "${cg_low}" ]] && rmdir "${cg_low}" 2>/dev/null || true
	[[ -n "${cg_root}" ]] && rmdir "${cg_root}" 2>/dev/null || true
	[[ -z "${cg_marker_file}" ]] || rm -f "${cg_marker_file}"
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

assert_no_sched_links()
{
	if ! command -v bpftool >/dev/null 2>&1; then
		return 0
	fi
	if bpftool link show | rg -q 'handle_sched|sched_switch|sched_wakeup'; then
		bpftool link show >&2 || true
		fail "scheduler sensing links were attached without --resource-aware"
	fi
}

start_target()
{
	local mode="$1"

	"${TARGET_BIN}" "${mode}" >/tmp/nodrop-bpf-resource-target.log 2>&1 &
	target_pid=$!
	wait_stopped "${target_pid}" || fail "target did not stop before capture"
}

start_nodrop()
{
	local resource="$1"
	local args=(
		"${NODROP_BIN}"
		--live
		--pid "${target_pid}"
		--uid "${TARGET_UID}"
		--duration-sec 0
		--stats-interval-sec 0
		--data-snaplen 80
	)

	if [[ "${resource}" == "1" ]]; then
		args+=(--resource-aware)
	fi

	timeout "${TIMEOUT_SEC}s" "${args[@]}" >/tmp/nodrop-bpf-resource-nodrop.log 2>&1 &
	nodrop_pid=$!
	wait_gate || {
		cat /tmp/nodrop-bpf-resource-nodrop.log >&2 || true
		fail "nodrop gate did not become ready"
	}
}

start_nodrop_comm()
{
	local comm="$1"
	local args=(
		"${NODROP_BIN}"
		--live
		--comm "${comm}"
		--uid "${TARGET_UID}"
		--duration-sec 0
		--stats-interval-sec 0
		--data-snaplen 80
		--resource-aware
	)

	timeout "${TIMEOUT_SEC}s" "${args[@]}" >/tmp/nodrop-bpf-resource-nodrop.log 2>&1 &
	nodrop_pid=$!
	wait_gate || {
		cat /tmp/nodrop-bpf-resource-nodrop.log >&2 || true
		fail "nodrop gate did not become ready"
	}
}

finish_case()
{
	if [[ -n "${target_pid}" ]]; then
		wait "${target_pid}" || fail "target exited with error"
		target_pid=""
	fi
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
		nodrop_pid=""
	fi
}

run_baseline_disabled()
{
	local json=""

	start_target storm_long
	start_nodrop 0
	assert_no_sched_links
	kill -CONT "${target_pid}"
	json="$(wait_counter_gt threadlet_seen 0)" || fail "baseline did not capture events"
	sleep 2
	json="$(status_json)"

	[[ "$(json_num resource_aware "${json}")" -eq 0 ]] || fail "resource_aware was enabled in baseline: ${json}"
	for key in hint_generated hint_seen hint_dropped hint_applied hint_expired \
		   sched_hint_seen sched_hint_dropped stall_hint_seen stall_hint_dropped \
		   flush_resource_pressure flush_cost_pressure flush_cgroup_fairness \
		   flush_sched_pressure flush_stall_pressure \
		   resource_pressure_threads resource_pressure_cgroups \
		   resource_watermark_bytes; do
		[[ "$(json_num "${key}" "${json}")" -eq 0 ]] ||
			fail "baseline ${key} was nonzero: ${json}"
	done
	finish_case
}

run_resource_pressure()
{
	local json=""

	start_target storm
	start_nodrop 1
	kill -CONT "${target_pid}"
	json="$(wait_counter_gt flush_resource_pressure 0)" ||
		fail "resource pressure flush did not fire"
	[[ "$(json_num hint_seen "${json}")" -gt 0 ]] || fail "hint_seen stayed zero: ${json}"
	[[ "$(json_num hint_applied "${json}")" -gt 0 ]] || fail "hint_applied stayed zero: ${json}"
	[[ "$(json_num dropped "${json}")" -eq 0 ]] || fail "resource pressure dropped events: ${json}"
	finish_case
}

run_cost_pressure()
{
	local json=""

	start_target cost
	start_nodrop 1
	kill -CONT "${target_pid}"
	json="$(wait_counter_gt flush_cost_pressure 0)" ||
		fail "cost pressure flush did not fire"
	[[ "$(json_num hint_seen "${json}")" -gt 0 ]] || fail "cost hint_seen stayed zero: ${json}"
	[[ "$(json_num dropped "${json}")" -eq 0 ]] || fail "cost pressure dropped events: ${json}"
	finish_case
}

run_decay()
{
	local json=""

	start_target decay
	start_nodrop 1
	kill -CONT "${target_pid}"
	wait_counter_gt hint_seen 0 >/dev/null ||
		fail "decay workload did not generate hints"
	sleep 3
	json="$(status_json)"
	[[ "$(json_num hint_expired "${json}")" -gt 0 ]] ||
		fail "pressure hint did not expire after TTL: ${json}"
	[[ "$(json_num resource_pressure_threads "${json}")" -eq 0 ]] ||
		fail "resource pressure thread gauge stayed high after TTL: ${json}"
	finish_case
}

start_cgroup_target()
{
	local mode="$1"
	local cgroup_dir="$2"
	local out_var="$3"
	local pid=""

	"${TARGET_BIN}" "${mode}" >/tmp/nodrop-bpf-resource-cgroup-${mode}.log 2>&1 &
	pid=$!
	wait_stopped "${pid}" || fail "cgroup ${mode} target did not stop before capture"
	printf '%s\n' "${pid}" >"${cgroup_dir}/cgroup.procs" ||
		fail "failed to move pid ${pid} into ${cgroup_dir}"
	printf -v "${out_var}" '%s' "${pid}"
}

wait_cgroup_targets()
{
	for pid in "${cg_high1_pid}" "${cg_high2_pid}" "${cg_low_pid}"; do
		if [[ -n "${pid}" ]]; then
			kill -CONT "${pid}" 2>/dev/null || true
			wait "${pid}" || fail "cgroup target ${pid} exited with error"
		fi
	done
	cg_high1_pid=""
	cg_high2_pid=""
	cg_low_pid=""
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
		nodrop_pid=""
	fi
}

run_optional_cgroup()
{
	local event_logs=()
	local low_pid_for_buf=""
	local snapshot_file=""
	local status=""
	local ready=0

	if [[ "${NODROP_BPF_RESOURCE_RUN_CGROUP}" != "1" ]]; then
		echo "SKIP: cgroup smoke disabled"
		return 0
	fi
	if [[ "$(id -u)" -ne 0 || ! -w /sys/fs/cgroup || ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
		echo "SKIP: cgroup v2 is not writable"
		return 0
	fi

	cg_root="/sys/fs/cgroup/nodrop-bpf-resource-$RANDOM-$$"
	cg_high="${cg_root}/high"
	cg_low="${cg_root}/low"
	mkdir "${cg_root}" "${cg_high}" "${cg_low}" ||
		fail "failed to create cgroup smoke directories"

	start_cgroup_target storm_long "${cg_high}" cg_high1_pid
	start_cgroup_target storm_long "${cg_high}" cg_high2_pid
	start_cgroup_target low_long "${cg_low}" cg_low_pid
	cg_marker_file="$(mktemp /tmp/nodrop-bpf-resource-cgroup-buf.XXXXXX)"
	start_nodrop_comm ndcg_resource
	kill -CONT "${cg_high1_pid}" "${cg_high2_pid}" "${cg_low_pid}"

	snapshot_file="$(mktemp /tmp/nodrop-bpf-resource-cgroup.XXXXXX.json)"
	for _ in $(seq 1 100); do
		"${CTL_BIN}" resource-snapshot --json >"${snapshot_file}" || true
		if python3 - "${snapshot_file}" "${cg_high1_pid}" "${cg_high2_pid}" "${cg_low_pid}" <<'PY'
import json
import sys

path, high1_tid, high2_tid, low_tid = sys.argv[1:5]
with open(path, "r", encoding="utf-8") as f:
    snap = json.load(f)
entries = {entry.get("tid"): entry for entry in snap.get("entries", [])}
try:
    high1 = entries[int(high1_tid)]
    high2 = entries[int(high2_tid)]
    low = entries[int(low_tid)]
except KeyError:
    raise SystemExit(1)
if snap.get("runtime_state") != 2 or snap.get("resource_aware") != 1:
    raise SystemExit(1)
if snap.get("dropped", 0) != 0:
    raise SystemExit(1)
if high1.get("cgroup_id", 0) == 0 or high1.get("cgroup_id") != high2.get("cgroup_id"):
    raise SystemExit(1)
if high1.get("pressure_level", 0) < 1 or high2.get("pressure_level", 0) < 1:
    raise SystemExit(1)
if high1.get("cgroup_pressure", 0) + high2.get("cgroup_pressure", 0) <= 0:
    raise SystemExit(1)
if high1.get("flush_cgroup_fairness_count", 0) + high2.get("flush_cgroup_fairness_count", 0) <= 0:
    raise SystemExit(1)
if low.get("buffer_nevents", 0) <= 0:
    raise SystemExit(1)
if low.get("pressure_level", 0) != 0 or low.get("policy_applied_count", 0) != 0:
    raise SystemExit(1)
PY
		then
			ready=1
			break
		fi
		sleep 0.05
	done
	[[ "${ready}" -eq 1 ]] || {
		cat "${snapshot_file}" >&2 || true
		fail "cgroup snapshot did not show isolated high/low cgroup policy"
	}
	status="$(status_json)"
	[[ "$(json_num flush_cgroup_fairness "${status}")" -gt 0 ]] ||
		fail "cgroup fairness counter stayed zero: ${status}"
	[[ "$(json_num resource_pressure_cgroups "${status}")" -gt 0 ]] ||
		fail "resource_pressure_cgroups stayed zero: ${status}"
	[[ "$(json_num dropped "${status}")" -eq 0 ]] ||
		fail "cgroup smoke dropped events: ${status}"
	low_pid_for_buf="${cg_low_pid}"
	wait_cgroup_targets
	mapfile -t event_logs < <(
		find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' \
			-newer "${cg_marker_file}" -printf '%T@ %p\n' |
			sort -n |
			awk '{print $2}'
	)
	[[ "${#event_logs[@]}" -gt 0 ]] ||
		fail "no new .buf files found under ${STORE_DIR} for cgroup smoke"
	for event_log in "${event_logs[@]}"; do
		[[ -s "${event_log}" ]] || fail "generated .buf is empty: ${event_log}"
	done
	if ! rg -q "^[0-9]+ ${low_pid_for_buf} \\([0-9]+\\): write\\(" "${event_logs[@]}"; then
		printf 'new .buf files:\n' >&2
		printf '%s\n' "${event_logs[@]}" >&2
		fail "low-pressure cgroup write event not found in generated .buf files"
	fi
	rm -f "${cg_marker_file}"
	cg_marker_file=""
	rm -f "${snapshot_file}"
	rmdir "${cg_high}" "${cg_low}" "${cg_root}" 2>/dev/null || true
	cg_high=""
	cg_low=""
	cg_root=""
}

cd "${ROOT_DIR}"

cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null
cc -O2 -Wall -Wextra \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_threadlet_resource_sensing_target.c" \
	-o "${TARGET_BIN}"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf kernel module: ${NODROP_BPF_KO}"

if lsmod | awk '{print $1}' | grep -qx nodrop_bpf; then
	if [[ "${NODROP_BPF_ALLOW_MODULE_RELOAD}" == "1" ]]; then
		rmmod nodrop_bpf
		cmake --build "${BUILD_DIR}" --target nodrop_bpf_kmodule -j"$(nproc)" >/dev/null
		insmod "${NODROP_BPF_KO}"
		inserted_module=1
	fi
else
	cmake --build "${BUILD_DIR}" --target nodrop_bpf_kmodule -j"$(nproc)" >/dev/null
	insmod "${NODROP_BPF_KO}"
	inserted_module=1
fi

[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

run_baseline_disabled
run_resource_pressure
run_cost_pressure
run_decay
run_optional_cgroup

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: nodrop_bpf threadlet resource sensing smoke verified"
