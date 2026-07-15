#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
EVIDENCE_DIR="${MONITOR_MT_EVIDENCE_DIR:-/tmp/nodrop-monitor-mt-smoke}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-${BUILD_DIR}/scripts/tests/nodrop_monitor_mt_target}"
MONITOR_BIN="${MONITOR_BIN:-${BUILD_DIR}/monitor/monitor}"
MONITOR_PROC_PATH="/proc/nodrop"
CONTROL_PROC_PATH="/proc/nodrop_bpf"
LUA_POLICY="${LUA_POLICY:-${ROOT_DIR}/scripts/lua/syscall_count.lua}"
TARGET_UID="${TARGET_UID:-1000}"
ROUNDS="${MONITOR_MT_ROUNDS:-8}"
WRITES="${MONITOR_MT_WRITES:-128}"
PKEY_SLOTS=16
TIMEOUT_SEC="${MONITOR_MT_TIMEOUT_SEC:-45}"
READY_TIMEOUT_SEC="${MONITOR_MT_READY_TIMEOUT_SEC:-15}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
CHECKER="${ROOT_DIR}/scripts/tests/check_monitor_mt_smoke.py"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG:|WARNING:|invalid opcode|segfault|Segmentation fault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size|cannot allocate policy state|Cannot open log file}"
MONITOR_BAD_RE="${MONITOR_BAD_RE:-cannot allocate policy state|Cannot open log file|segfault|Segmentation fault|core dumped}"

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

require_positive_integer()
{
	local name="$1"
	local value="$2"

	[[ "${value}" =~ ^[1-9][0-9]*$ ]] || fail "${name} must be a positive integer"
}

json_gate_ready()
{
	python3 - "$1" "$2" "$3" <<'PY'
import json
import sys

path, mode, target_comm = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    status = json.load(stream)
core = all(int(status.get(key, 0)) == 1 for key in (
    "enabled", "kfunc_ready", "threadlet_ready", "nodrop_bpf_gate"
))
if not core:
    raise SystemExit(1)
if int(status.get("mode", 0)) != 3 or int(status.get("target_pid", -1)) != 0:
    raise SystemExit(1)
if status.get("target_comm") != target_comm:
    raise SystemExit(1)
if mode == "lua":
    if int(status.get("lua_enabled", 0)) != 1:
        raise SystemExit(1)
    if int(status.get("lua_ready", 0)) != 0 or status.get("lua_state") != "pending":
        raise SystemExit(1)
PY
}

wait_initial_stop()
{
	local pid="$1"
	local output="$2"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		local state

		state="$(awk '/^State:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || true)"
		if [[ "${state}" == "T" ]] && grep -q '^ready pid=' "${output}"; then
			return 0
		fi
		if [[ -z "${state}" || "${state}" == "Z" ]]; then
			return 1
		fi
		sleep 0.02
	done
	return 1
}

wait_workload_stop()
{
	local pid="$1"
	local output="$2"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		local state

		state="$(awk '/^State:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || true)"
		if [[ "${state}" == "T" ]] && grep -q '^complete rounds=' "${output}"; then
			return 0
		fi
		if [[ -z "${state}" || "${state}" == "Z" ]]; then
			return 1
		fi
		sleep 0.02
	done
	return 1
}

expected_worker_threads()
{
	local paired=$((ROUNDS * 2))

	if (( paired > PKEY_SLOTS )); then
		echo "${paired}"
	else
		echo "$((PKEY_SLOTS + 1))"
	fi
}

snapshot_process_state()
{
	local pid="$1"
	local prefix="$2"
	local fd_path
	local target

	cat "/proc/${pid}/maps" >"${prefix}.maps"
	cat "/proc/${pid}/status" >"${prefix}.status"
	: >"${prefix}.fds"
	for fd_path in "/proc/${pid}/fd/"*; do
		[[ -e "${fd_path}" || -L "${fd_path}" ]] || continue
		target="$(readlink "${fd_path}" 2>/dev/null || true)"
		printf '%s\t%s\n' "${fd_path##*/}" "${target}" >>"${prefix}.fds"
	done
	sort -n -o "${prefix}.fds" "${prefix}.fds"
}

process_lifecycle_clean()
{
	local pid="$1"
	local fd_path
	local target

	[[ -r "/proc/${pid}/maps" && -r "/proc/${pid}/status" ]] || return 1
	awk '
		$1 == "State:" { state = $2 }
		$1 == "Threads:" { threads = $2 }
		END { exit !(state == "T" && threads == 1) }
	' "/proc/${pid}/status" || return 1
	grep -Fq -- "${MONITOR_BIN}" "/proc/${pid}/maps" && return 1
	awk -v path="${MONITOR_PROC_PATH}" \
		'NF >= 6 && $6 == path { found = 1 } END { exit !found }' \
		"/proc/${pid}/maps" && return 1
	awk -v path="${CONTROL_PROC_PATH}" \
		'NF >= 6 && $6 == path { found = 1 } END { exit !found }' \
		"/proc/${pid}/maps" && return 1
	for fd_path in "/proc/${pid}/fd/"*; do
		[[ -e "${fd_path}" || -L "${fd_path}" ]] || continue
		target="$(readlink "${fd_path}" 2>/dev/null || true)"
		if [[ "${target}" == "${MONITOR_PROC_PATH}" ||
		      "${target}" == "${MONITOR_PROC_PATH} (deleted)" ||
		      "${target}" == "${CONTROL_PROC_PATH}" ||
		      "${target}" == "${CONTROL_PROC_PATH} (deleted)" ]]; then
			return 1
		fi
	done
	return 0
}

wait_lifecycle_cleanup()
{
	local pid="$1"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		if process_lifecycle_clean "${pid}"; then
			return 0
		fi
		if [[ ! -r "/proc/${pid}/status" ]]; then
			return 1
		fi
		sleep 0.02
	done
	return 1
}

wait_settled_status()
{
	local mode="$1"
	local status_path="$2"
	local case_dir="$3"
	local collector_pid="$4"
	local collector_child_pid="$5"
	local target_comm="$6"
	local candidate="${case_dir}/status.settle-candidate.json"
	local previous="${case_dir}/status.settle-previous.json"
	local attempts=$((READY_TIMEOUT_SEC * 10))

	rm -f "${candidate}" "${previous}" "${status_path}"
	for ((attempt = 0; attempt < attempts; ++attempt)); do
		if ! kill -0 "${collector_pid}" 2>/dev/null ||
		   ! kill -0 "${collector_child_pid}" 2>/dev/null; then
			return 1
		fi
		"${CTL_BIN}" status --json >"${candidate}" 2>/dev/null || true
		if [[ -s "${candidate}" ]] &&
		   python3 "${CHECKER}" --status-only --settled --mode "${mode}" \
			--rounds "${ROUNDS}" --writes "${WRITES}" \
			--pkey-slots "${PKEY_SLOTS}" --status "${candidate}" \
			--target-comm "${target_comm}" \
			>/dev/null 2>&1; then
			if [[ -f "${previous}" ]] && cmp -s "${previous}" "${candidate}"; then
				mv "${candidate}" "${status_path}"
				rm -f "${previous}"
				return 0
			fi
			cp -a "${candidate}" "${previous}"
		else
			rm -f "${previous}"
		fi
		sleep 0.1
	done
	return 1
}

wait_timeout_child()
{
	local parent_pid="$1"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		local child_pid=""

		if [[ -r "/proc/${parent_pid}/task/${parent_pid}/children" ]]; then
			read -r child_pid _ <"/proc/${parent_pid}/task/${parent_pid}/children" || true
		fi
		if [[ "${child_pid}" =~ ^[1-9][0-9]*$ ]] &&
		   kill -0 "${child_pid}" 2>/dev/null; then
			echo "${child_pid}"
			return 0
		fi
		if ! kill -0 "${parent_pid}" 2>/dev/null; then
			return 1
		fi
		sleep 0.02
	done
	return 1
}

copy_case_artifacts()
{
	local case_dir="$1"
	local list

	for list in buf analysis; do
		mkdir -p "${case_dir}/${list}"
		while IFS= read -r path; do
			[[ -z "${path}" || ! -f "${path}" ]] || cp -a "${path}" "${case_dir}/${list}/"
		done <"${case_dir}/${list}.list"
	done
}

target_pid=""
nodrop_pid=""
nodrop_child_pid=""
current_marker=""
module_owned=0
initial_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
initial_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
initial_taint="$(< /proc/sys/kernel/tainted)"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

cleanup()
{
	local original_rc=$?
	local cleanup_rc=0
	local final_module
	local final_collectors
	local final_taint

	trap - EXIT
	set +e
	mkdir -p "${EVIDENCE_DIR}"
	if [[ -n "${nodrop_child_pid}" ]] &&
	   kill -0 "${nodrop_child_pid}" 2>/dev/null; then
		kill -TERM "${nodrop_child_pid}" 2>/dev/null
	elif [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill -TERM "${nodrop_pid}" 2>/dev/null
	fi
	if [[ -n "${nodrop_pid}" ]]; then
		wait "${nodrop_pid}" 2>/dev/null
	fi
	nodrop_child_pid=""
	nodrop_pid=""
	if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
		kill -CONT "${target_pid}" 2>/dev/null
		kill "${target_pid}" 2>/dev/null
		wait "${target_pid}" 2>/dev/null
	fi
	[[ -z "${current_marker}" ]] || rm -f "${current_marker}"
	if [[ "${module_owned}" == "1" ]]; then
		rmmod nodrop_bpf 2>"${EVIDENCE_DIR}/rmmod.stderr" || cleanup_rc=1
	fi
	final_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
	final_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
	final_taint="$(< /proc/sys/kernel/tainted)"
	dmesg --since "${dmesg_since}" >"${EVIDENCE_DIR}/dmesg.delta.log" 2>&1
	if grep -Eiq "${DMESG_BAD_RE}" "${EVIDENCE_DIR}/dmesg.delta.log"; then
		echo "FAIL: dmesg contains a monitor/kernel failure" >&2
		grep -Ein "${DMESG_BAD_RE}" "${EVIDENCE_DIR}/dmesg.delta.log" >&2
		cleanup_rc=1
	fi
	{
		echo "initial_module=${initial_module:-absent}"
		echo "final_module=${final_module:-absent}"
		echo "initial_collector_pids=${initial_collectors:-none}"
		echo "final_collector_pids=${final_collectors:-none}"
		echo "initial_taint=${initial_taint}"
		echo "final_taint=${final_taint}"
	} >"${EVIDENCE_DIR}/lifecycle.txt"
	if [[ -n "${final_module}" || -e /proc/nodrop_bpf ]]; then
		echo "FAIL: nodrop_bpf module/control state was not restored" >&2
		cleanup_rc=1
	fi
	if [[ "${final_collectors}" != "${initial_collectors}" ]]; then
		echo "FAIL: collector process state was not restored" >&2
		cleanup_rc=1
	fi
	if [[ "${original_rc}" -eq 0 && "${cleanup_rc}" -ne 0 ]]; then
		original_rc="${cleanup_rc}"
	fi
	if [[ "${original_rc}" -eq 0 ]]; then
		echo "PASS: same-process multi-thread raw/Lua monitor regression verified"
		echo "evidence=${EVIDENCE_DIR}"
	fi
	exit "${original_rc}"
}
trap cleanup EXIT

run_case()
{
	local mode="$1"
	local case_dir="${EVIDENCE_DIR}/${mode}"
	local target_log="${case_dir}/target.log"
	local nodrop_log="${case_dir}/nodrop.log"
	local status_path="${case_dir}/status.settled.json"
	local worker_status="${case_dir}/status.workers.json"
	local pre_status="${case_dir}/pre-status.json"
	local buf_list="${case_dir}/buf.list"
	local analysis_list="${case_dir}/analysis.list"
	local expected_threads
	local target_comm
	local target_rc
	local nodrop_rc
	local ready=0
	local -a nodrop_args

	mkdir -p "${case_dir}"
	expected_threads="$(expected_worker_threads)"
	: >"${buf_list}"
	: >"${analysis_list}"
	current_marker="$(mktemp "/tmp/nodrop-monitor-mt-${mode}.XXXXXX")"

	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${TARGET_BIN}" --rounds "${ROUNDS}" --writes "${WRITES}" \
		>"${target_log}" 2>&1 &
	target_pid=$!
	if ! wait_initial_stop "${target_pid}" "${target_log}"; then
		cat "${target_log}" >&2
		fail "${mode} target did not reach the initial synchronized stop"
	fi
	target_comm="$(tr -d '\n' <"/proc/${target_pid}/comm")"
	[[ -n "${target_comm}" ]] || fail "${mode} target comm is empty"
	snapshot_process_state "${target_pid}" "${case_dir}/initial"

	nodrop_args=(
		--live
		--comm "${target_comm}"
		--uid "${TARGET_UID}"
		--duration-sec 0
		--stats-interval-sec 0
	)
	if [[ "${mode}" == "lua" ]]; then
		nodrop_args+=(--script "${LUA_POLICY}")
	fi
	timeout --signal=TERM --kill-after=2 "${TIMEOUT_SEC}s" \
		"${NODROP_BIN}" "${nodrop_args[@]}" >"${nodrop_log}" 2>&1 &
	nodrop_pid=$!
	if ! nodrop_child_pid="$(wait_timeout_child "${nodrop_pid}")"; then
		cat "${nodrop_log}" >&2 || true
		fail "${mode} collector child did not start"
	fi

	for ((attempt = 0; attempt < READY_TIMEOUT_SEC * 10; ++attempt)); do
		if ! kill -0 "${nodrop_pid}" 2>/dev/null; then
			break
		fi
		"${CTL_BIN}" status --json >"${pre_status}" 2>/dev/null || true
		if [[ -s "${pre_status}" ]] &&
		   json_gate_ready "${pre_status}" "${mode}" "${target_comm}"; then
			ready=1
			break
		fi
		sleep 0.1
	done
	if [[ "${ready}" != "1" ]]; then
		cat "${nodrop_log}" >&2
		fail "${mode} capture did not reach the ready gate"
	fi

	kill -CONT "${target_pid}"
	if ! wait_workload_stop "${target_pid}" "${target_log}"; then
		cat "${target_log}" >&2
		fail "${mode} target exited or timed out before the post-workload stop"
	fi
	if ! wait_lifecycle_cleanup "${target_pid}"; then
		snapshot_process_state "${target_pid}" "${case_dir}/post-workers" || true
		cat "${case_dir}/post-workers.maps" >&2 || true
		cat "${case_dir}/post-workers.fds" >&2 || true
		fail "${mode} worker monitor mappings or proc fd were not reclaimed"
	fi
	snapshot_process_state "${target_pid}" "${case_dir}/post-workers"

	ready=0
	for ((attempt = 0; attempt < READY_TIMEOUT_SEC * 10; ++attempt)); do
		find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' \
			-newer "${current_marker}" -print | sort >"${buf_list}"
		find "${STORE_DIR}" -maxdepth 1 -type f -name '*.analysis.jsonl' \
			-newer "${current_marker}" -print | sort >"${analysis_list}"
		"${CTL_BIN}" status --json >"${worker_status}" 2>/dev/null || true
		buf_count="$(wc -l <"${buf_list}")"
		analysis_count="$(wc -l <"${analysis_list}")"
		if [[ "${buf_count}" -eq "${expected_threads}" ]] &&
		   [[ ( "${mode}" == "raw" && "${analysis_count}" -eq 0 ) ||
		      ( "${mode}" == "lua" && "${analysis_count}" -eq "${expected_threads}" ) ]] &&
		   python3 "${CHECKER}" --status-only --mode "${mode}" \
			--rounds "${ROUNDS}" --writes "${WRITES}" \
			--pkey-slots "${PKEY_SLOTS}" --status "${worker_status}" \
			--target-comm "${target_comm}" \
			>/dev/null 2>&1; then
			ready=1
			break
		fi
		sleep 0.1
	done
	if [[ "${ready}" != "1" ]]; then
		cat "${target_log}" >&2
		cat "${worker_status}" >&2 || true
		fail "${mode} worker artifacts or health counters did not become complete"
	fi
	copy_case_artifacts "${case_dir}"

	kill -CONT "${target_pid}"
	set +e
	wait "${target_pid}"
	target_rc=$?
	target_pid=""
	set -e
	if [[ "${target_rc}" -ne 0 ]]; then
		cat "${target_log}" >&2
		fail "${mode} target exited with ${target_rc}"
	fi

	ready=0
	for ((attempt = 0; attempt < READY_TIMEOUT_SEC * 10; ++attempt)); do
		find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' \
			-newer "${current_marker}" -print | sort >"${buf_list}"
		find "${STORE_DIR}" -maxdepth 1 -type f -name '*.analysis.jsonl' \
			-newer "${current_marker}" -print | sort >"${analysis_list}"
		buf_count="$(wc -l <"${buf_list}")"
		analysis_count="$(wc -l <"${analysis_list}")"
		if [[ "${buf_count}" -eq $((expected_threads + 1)) ]] &&
		   [[ ( "${mode}" == "raw" && "${analysis_count}" -eq 0 ) ||
		      ( "${mode}" == "lua" &&
		        "${analysis_count}" -eq $((expected_threads + 1)) ) ]]; then
			ready=1
			break
		fi
		sleep 0.1
	done
	if [[ "${ready}" != "1" ]]; then
		fail "${mode} final main-thread artifacts did not become complete"
	fi
	copy_case_artifacts "${case_dir}"

	if ! wait_settled_status "${mode}" "${status_path}" "${case_dir}" \
		"${nodrop_pid}" "${nodrop_child_pid}" "${target_comm}"; then
		cat "${case_dir}/status.settle-candidate.json" >&2 || true
		fail "${mode} capture counters did not reach two identical settled snapshots"
	fi

	set +e
	kill -TERM "${nodrop_child_pid}" 2>/dev/null
	wait "${nodrop_pid}"
	nodrop_rc=$?
	nodrop_child_pid=""
	nodrop_pid=""
	set -e
	if [[ "${nodrop_rc}" -ne 0 ]]; then
		cat "${nodrop_log}" >&2
		fail "${mode} nodrop capture exited with ${nodrop_rc}"
	fi
	if grep -Eiq "${MONITOR_BAD_RE}" "${target_log}" "${nodrop_log}"; then
		grep -Ein "${MONITOR_BAD_RE}" "${target_log}" "${nodrop_log}" >&2
		fail "${mode} logs contain a monitor failure marker"
	fi

	checker_args=(
		--mode "${mode}"
		--rounds "${ROUNDS}"
		--writes "${WRITES}"
		--pkey-slots "${PKEY_SLOTS}"
		--status "${status_path}"
		--target-comm "${target_comm}"
		--target-log "${target_log}"
		--nodrop-log "${nodrop_log}"
		--buf-files-from "${buf_list}"
		--initial-maps "${case_dir}/initial.maps"
		--post-maps "${case_dir}/post-workers.maps"
		--post-fds "${case_dir}/post-workers.fds"
		--post-status "${case_dir}/post-workers.status"
		--monitor-path "${MONITOR_BIN}"
	)
	if [[ "${mode}" == "lua" ]]; then
		checker_args+=(--analysis-files-from "${analysis_list}")
	fi
	python3 "${CHECKER}" "${checker_args[@]}"
	rm -f "${current_marker}"
	current_marker=""
}

if [[ "$(id -u)" -ne 0 ]]; then
	fail "monitor multi-thread smoke requires root inside the disposable Guest"
fi
require_positive_integer MONITOR_MT_ROUNDS "${ROUNDS}"
require_positive_integer MONITOR_MT_WRITES "${WRITES}"
require_positive_integer MONITOR_MT_TIMEOUT_SEC "${TIMEOUT_SEC}"
require_positive_integer MONITOR_MT_READY_TIMEOUT_SEC "${READY_TIMEOUT_SEC}"
getent passwd "${TARGET_UID}" >/dev/null || fail "target uid ${TARGET_UID} does not exist"
[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf module: ${NODROP_BPF_KO}"
[[ -x "${TARGET_BIN}" ]] || fail "missing monitor multi-thread target: ${TARGET_BIN}"
[[ -x "${MONITOR_BIN}" ]] || fail "missing monitor runtime: ${MONITOR_BIN}"
[[ -r "${LUA_POLICY}" ]] || fail "missing Lua policy: ${LUA_POLICY}"

rm -rf "${EVIDENCE_DIR}"
mkdir -p "${EVIDENCE_DIR}" "${STORE_DIR}"
chmod 1777 "${STORE_DIR}"
if [[ -n "${initial_module}" ]]; then
	if [[ "${NODROP_BPF_ALLOW_MODULE_RELOAD}" != "1" ]]; then
		fail "nodrop_bpf is already loaded; set ALLOW_MODULE_RELOAD=1 for the Guest"
	fi
	rmmod nodrop_bpf
fi
insmod "${NODROP_BPF_KO}"
module_owned=1
[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing after module load"

run_case raw
run_case lua
