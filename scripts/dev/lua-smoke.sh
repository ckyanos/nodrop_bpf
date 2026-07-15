#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
FIFO="${LUA_FIFO:-/tmp/nodrop.fifo}"
RAW_JSONL="${LUA_JSONL:-/tmp/nodrop-lua-smoke.raw.jsonl}"
BAD_POLICY="/tmp/nodrop-lua-smoke-bad.lua"
CASE_DIR="/tmp/nodrop-lua-smoke-cases"
CHECKER="${ROOT_DIR}/scripts/tests/check_lua_analysis.py"
STRICT_SMOKE="${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh"
reader_pid=""

cleanup()
{
	if [[ -n "${reader_pid}" ]] && kill -0 "${reader_pid}" 2>/dev/null; then
		kill "${reader_pid}" 2>/dev/null || true
		wait "${reader_pid}" 2>/dev/null || true
	fi
	rm -f "${FIFO}" "${BAD_POLICY}"
}
trap cleanup EXIT

if [[ "$(id -u)" -ne 0 ]]; then
	echo "Lua smoke requires root because it loads and unloads nodrop_bpf.ko" >&2
	exit 1
fi

rm -rf "${CASE_DIR}"
mkdir -p "${CASE_DIR}"

run_case()
{
	local name="$1"
	local policy="$2"
	local require_analysis="$3"
	shift 3

	env "$@" \
		LUA_POLICY="${policy}" \
		LUA_REQUIRE_ANALYSIS="${require_analysis}" \
		LUA_STATUS_JSON="${CASE_DIR}/${name}.status.json" \
		LUA_ANALYSIS_LIST="${CASE_DIR}/${name}.analysis.list" \
		BUILD_DIR="${BUILD_DIR}" \
		TARGET_UID="${TARGET_UID:-1000}" \
		DURATION_SEC="${DURATION_SEC:-0}" \
		NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
		"${STRICT_SMOKE}"
}

check_case()
{
	local name="$1"
	shift
	python3 "${CHECKER}" \
		--files-from "${CASE_DIR}/${name}.analysis.list" \
		--status "${CASE_DIR}/${name}.status.json" \
		"$@"
}

rm -f "${FIFO}" "${RAW_JSONL}"
mkfifo -m 0600 "${FIFO}"
chown "${TARGET_UID:-1000}:${TARGET_UID:-1000}" "${FIFO}"
timeout 30 cat "${FIFO}" >"${RAW_JSONL}" &
reader_pid=$!
run_case smoke "${ROOT_DIR}/scripts/lua/smoke.lua" 1
wait "${reader_pid}" || true
reader_pid=""
[[ -s "${RAW_JSONL}" ]] || { echo "Lua Falco bridge did not emit raw JSONL" >&2; exit 1; }
grep -Eq '"type":"write".*"fd":"1".*"size":"11"' "${RAW_JSONL}"
check_case smoke \
	--state ready \
	--expect-type lifecycle \
	--expect-type write_event \
	--expect-stage init \
	--expect-stage capture_end \
	--min-counter lua_loads_ok=1 \
	--min-counter lua_events_seen=1 \
	--min-counter lua_events_processed=1 \
	--min-counter lua_results_emitted=2

printf '%s\n' 'function on_event(' >"${BAD_POLICY}"
run_case syntax_error "${BAD_POLICY}" 0
grep -Fq '[lua] load error:' /tmp/nodrop-lua-smoke.target.log
check_case syntax_error \
	--allow-empty \
	--state failed \
	--min-counter lua_load_errors=1 \
	--min-counter lua_events_seen=1

run_case unknown_field "${ROOT_DIR}/scripts/lua/tests/unknown_field.lua" 0
grep -Fq 'unknown field: evt.unknown' /tmp/nodrop-lua-smoke.target.log
check_case unknown_field \
	--allow-empty \
	--state failed \
	--min-counter lua_init_errors=1 \
	--min-counter lua_unknown_fields=1

run_case runtime_error "${ROOT_DIR}/scripts/lua/tests/runtime_error.lua" 0
grep -Fq 'intentional runtime error for Lua smoke' /tmp/nodrop-lua-smoke.target.log
check_case runtime_error \
	--allow-empty \
	--state degraded \
	--min-counter lua_loads_ok=1 \
	--min-counter lua_runtime_errors=1 \
	--min-counter lua_events_seen=1

run_case invalid_result "${ROOT_DIR}/scripts/lua/tests/invalid_result.lua" 0
check_case invalid_result \
	--allow-empty \
	--state degraded \
	--min-counter lua_loads_ok=1 \
	--min-counter lua_events_processed=1 \
	--min-counter lua_result_errors=1

run_case oversized_result "${ROOT_DIR}/scripts/lua/tests/oversized_result.lua" 0
check_case oversized_result \
	--allow-empty \
	--state degraded \
	--min-counter lua_loads_ok=1 \
	--min-counter lua_events_processed=1 \
	--min-counter lua_result_errors=1

run_case write_failure "${ROOT_DIR}/scripts/lua/tests/write_failure.lua" 0 \
	TARGET_APPARMOR_DENY_ANALYSIS=1
check_case write_failure \
	--allow-empty \
	--state degraded \
	--min-counter lua_loads_ok=1 \
	--min-counter lua_events_processed=1 \
	--min-counter lua_result_errors=1

run_case isolation "${ROOT_DIR}/scripts/lua/tests/isolation.lua" 1 \
	LUA_THREADS=1 LUA_ALLOW_NOISY=1 TIMEOUT_SEC=20
check_case isolation \
	--state ready \
	--expect-type thread_isolation \
	--min-tids 3 \
	--min-counter lua_loads_ok=3 \
	--min-counter lua_results_emitted=2

run_case syscall_count "${ROOT_DIR}/scripts/lua/syscall_count.lua" 1
check_case syscall_count \
	--state ready \
	--policy-check syscall_count \
	--expect-type syscall_summary \
	--expect-type syscall_count \
	--min-counter lua_loads_ok=1

run_case error_rate "${ROOT_DIR}/scripts/lua/error_rate.lua" 1 \
	LUA_ERROR_EVENT=1 LUA_ALLOW_NOISY=1
check_case error_rate \
	--state ready \
	--policy-check error_rate \
	--min-errors 1 \
	--expect-type error_rate_summary \
	--expect-type error_rate \
	--min-counter lua_loads_ok=1

run_case high_rate "${ROOT_DIR}/scripts/lua/high_rate_detector.lua" 1 \
	LUA_RATE_EVENTS=1100 LUA_ALLOW_NOISY=1 TIMEOUT_SEC=30
check_case high_rate \
	--state ready \
	--policy-check high_rate \
	--expect-type high_rate_alert \
	--min-counter lua_loads_ok=1

run_case showcase "${ROOT_DIR}/scripts/lua/showcase.lua" 1 \
	LUA_ERROR_EVENT=1 LUA_ALLOW_NOISY=1
check_case showcase \
	--state ready \
	--policy-check showcase \
	--min-errors 1 \
	--expect-type syscall_window \
	--min-counter lua_loads_ok=1 \
	--min-counter lua_results_emitted=1

echo "PASS: Lua sandbox, result API, health, policies, errors, and thread isolation verified"
echo "case_dir=${CASE_DIR}"
echo "falco_raw_jsonl=${RAW_JSONL}"
