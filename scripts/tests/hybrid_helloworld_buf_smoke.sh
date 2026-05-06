#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-hybrid-helloworld-target}"
DURATION_SEC="${DURATION_SEC:-3}"
TIMEOUT_SEC="$((DURATION_SEC + 8))"
TARGET_UID="${TARGET_UID:-1000}"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"
BUF_BAD_RE='[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'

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

nodrop_pid=""
target_pid=""
marker_file=""
trigger_file=""
target_bin_built=0
cleanup()
{
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
	fi
	if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
		kill "${target_pid}" 2>/dev/null || true
		wait "${target_pid}" 2>/dev/null || true
	fi
	if [[ -n "${marker_file}" ]]; then
		rm -f "${marker_file}"
	fi
	if [[ -n "${trigger_file}" ]]; then
		rm -f "${trigger_file}"
	fi
	if [[ "${target_bin_built}" == "1" ]]; then
		rm -f "${TARGET_BIN}"
	fi
}
trap cleanup EXIT

cd "${ROOT_DIR}"

if ! getent passwd "${TARGET_UID}" >/dev/null; then
	fail "target uid ${TARGET_UID} does not exist"
fi
if [[ "$(id -u)" -ne 0 && "$(id -u)" -ne "${TARGET_UID}" ]]; then
	fail "run as root or as target uid ${TARGET_UID}"
fi

cmake --build "${BUILD_DIR}" --target monitor -j"$(nproc)" >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null
cc -O2 -Wall -Wextra -static \
	"${ROOT_DIR}/scripts/tests/hybrid_helloworld_target.c" \
	-o "${TARGET_BIN}" 2>/dev/null ||
	cc -O2 -Wall -Wextra \
		"${ROOT_DIR}/scripts/tests/hybrid_helloworld_target.c" \
		-o "${TARGET_BIN}"
target_bin_built=1

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	fail "nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${TARGET_BIN}" ]] || fail "missing target binary: ${TARGET_BIN}"
[[ -e /proc/nodrop_hybrid ]] || fail "/proc/nodrop_hybrid is missing"
mkdir -p "${STORE_DIR}"

marker_file="$(mktemp /tmp/nodrop-hybrid-helloworld.XXXXXX)"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"
nodrop_log="$(mktemp /tmp/nodrop-helloworld-smoke.XXXXXX.log)"
hello_out="$(mktemp /tmp/nodrop-helloworld-smoke.XXXXXX.out)"
trigger_file="$(mktemp /tmp/nodrop-helloworld-trigger.XXXXXX)"
rm -f "${trigger_file}"

if [[ "$(id -u)" -eq 0 ]]; then
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${TARGET_BIN}" "${trigger_file}" >"${hello_out}" 2>&1 &
else
	"${TARGET_BIN}" "${trigger_file}" >"${hello_out}" 2>&1 &
fi
target_pid=$!

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" \
	--live \
	--pid "${target_pid}" \
	--uid "${TARGET_UID}" \
	--duration-sec "${DURATION_SEC}" \
	--hybrid-threadlet-full-enable 1 \
	--stats-interval-sec 0 \
	>"${nodrop_log}" 2>&1 &
nodrop_pid=$!

for _ in $(seq 1 50); do
	if ! kill -0 "${nodrop_pid}" 2>/dev/null; then
		break
	fi

	status_json="$("${BUILD_DIR}/bpf_framework/nodrop_hybrid_ctl" status --json || true)"
	enabled="$(json_num enabled "${status_json}")"
	kfunc_ready="$(json_num kfunc_ready "${status_json}")"
	hybrid_full_gate="$(json_num hybrid_full_gate "${status_json}")"
	if [[ "${enabled:-0}" -eq 1 &&
	      "${kfunc_ready:-0}" -eq 1 &&
	      "${hybrid_full_gate:-0}" -eq 1 ]]; then
		break
	fi
	sleep 0.1
done

	touch "${trigger_file}"
	wait "${nodrop_pid}" || {
		rc=$?
		nodrop_pid=""
		cat "${nodrop_log}" >&2
		fail "nodrop helloworld smoke exited with ${rc}"
	}
	nodrop_pid=""

	wait "${target_pid}" || {
		rc=$?
		target_pid=""
		cat "${hello_out}" >&2
		fail "helloworld target exited with ${rc}"
	}
	target_pid=""
	grep -qx "helloworld" "${hello_out}" || fail "helloworld target did not produce expected stdout"

grep -q "nodrop-final stats seen=" "${nodrop_log}" ||
	fail "nodrop final stats missing from ${nodrop_log}"

mapfile -t event_logs < <(
	find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' -newer "${marker_file}" -printf '%T@ %p\n' |
		sort -n |
		awk '{print $2}'
)

if [[ "${#event_logs[@]}" -eq 0 ]]; then
	cat "${nodrop_log}" >&2
	fail "no new .buf file found under ${STORE_DIR}"
fi

for event_log in "${event_logs[@]}"; do
	if [[ ! -s "${event_log}" ]]; then
		fail "generated .buf is empty: ${event_log}"
	fi
	LC_ALL=C perl -ne "if(/${BUF_BAD_RE}/){print STDERR \"FAIL: nonprintable control byte in ${event_log} at line $.\\n\"; exit 1}" "${event_log}"
done

if ! rg -q "helloworld" "${event_logs[@]}"; then
	printf 'new .buf files:\n' >&2
	printf '  %s\n' "${event_logs[@]}" >&2
	cat "${nodrop_log}" >&2
	fail "helloworld payload not found in new .buf files"
fi

if ! rg -q "^[0-9]+ [0-9]+ \\([0-9]+\\): write\\(" "${event_logs[@]}"; then
	fail "write event not found in new .buf files"
fi

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid helloworld .buf smoke verified"
echo "event_logs=${event_logs[*]}"
echo "nodrop_log=${nodrop_log}"
echo "dmesg_since=${dmesg_since}"
