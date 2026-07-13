#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
RESULT_FILE="${LUA_RESULT_FILE:-/tmp/nodrop-lua-smoke.result}"
POLICY="${LUA_POLICY:-${ROOT_DIR}/scripts/lua/smoke.lua}"
FIFO="${LUA_FIFO:-/tmp/nodrop-lua-smoke.fifo}"
JSONL="${LUA_JSONL:-/tmp/nodrop-lua-smoke.jsonl}"
BAD_POLICY="/tmp/nodrop-lua-smoke-bad.lua"
reader_pid=""

cleanup()
{
	if [[ -n "${reader_pid}" ]] && kill -0 "${reader_pid}" 2>/dev/null; then
		kill "${reader_pid}" 2>/dev/null || true
		wait "${reader_pid}" 2>/dev/null || true
	fi
	rm -f "${FIFO}"
	rm -f "${BAD_POLICY}"
}
trap cleanup EXIT

if [[ "$(id -u)" -ne 0 ]]; then
	echo "Lua smoke requires root because it loads and unloads nodrop_bpf.ko" >&2
	exit 1
fi

rm -f "${RESULT_FILE}" "${FIFO}" "${JSONL}"
mkfifo -m 0600 "${FIFO}"
timeout 20 cat "${FIFO}" >"${JSONL}" &
reader_pid=$!
LUA_POLICY="${POLICY}" \
BUILD_DIR="${BUILD_DIR}" \
TARGET_UID="${TARGET_UID:-1000}" \
DURATION_SEC="${DURATION_SEC:-0}" \
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh"

[[ -s "${RESULT_FILE}" ]] || { echo "Lua policy did not create ${RESULT_FILE}" >&2; exit 1; }
grep -qx 'init' "${RESULT_FILE}"
grep -qx 'write fd=1 size=11' "${RESULT_FILE}"
grep -qx 'capture_end' "${RESULT_FILE}"
wait "${reader_pid}" || true
reader_pid=""
[[ -s "${JSONL}" ]] || { echo "Lua Falco bridge did not emit JSONL" >&2; exit 1; }
grep -Eq '"type":"write".*"fd":"1".*"size":"11"' "${JSONL}"

# A policy compile error must be visible while the default capture and context
# restoration path continue to completion.
printf '%s\n' 'function on_event(' >"${BAD_POLICY}"
LUA_POLICY="${BAD_POLICY}" \
BUILD_DIR="${BUILD_DIR}" \
TARGET_UID="${TARGET_UID:-1000}" \
DURATION_SEC="${DURATION_SEC:-0}" \
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh"
grep -Fq '[lua] load error:' /tmp/nodrop-lua-smoke.target.log

echo "PASS: Lua policy, Falco JSONL, and malformed-policy isolation verified"
echo "lua_result=${RESULT_FILE}"
echo "falco_jsonl=${JSONL}"
