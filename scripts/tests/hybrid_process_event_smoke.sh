#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
WORKLOAD_BIN="${WORKLOAD_BIN:-/tmp/nodrop-hybrid-process-workload}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
DURATION_SEC="${DURATION_SEC:-5}"
TARGET_UID="${TARGET_UID:-1000}"
TIMEOUT_SEC="$((DURATION_SEC + 12))"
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

workload_pid=""
nodrop_pid=""
marker_file=""
trigger_file=""
cleanup()
{
	if [[ -n "${workload_pid}" ]] && kill -0 "${workload_pid}" 2>/dev/null; then
		kill "${workload_pid}" 2>/dev/null || true
		wait "${workload_pid}" 2>/dev/null || true
	fi
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
	fi
	if [[ -n "${marker_file}" ]]; then
		rm -f "${marker_file}"
	fi
	if [[ -n "${trigger_file}" ]]; then
		rm -f "${trigger_file}"
	fi
	rm -f "${WORKLOAD_BIN}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"

if ! getent passwd "${TARGET_UID}" >/dev/null; then
	fail "target uid ${TARGET_UID} does not exist"
fi
if [[ "$(id -u)" -ne 0 && "$(id -u)" -ne "${TARGET_UID}" ]]; then
	fail "run as root or as target uid ${TARGET_UID}"
fi

cc -O2 -Wall -Wextra "${ROOT_DIR}/scripts/tests/hybrid_process_workload.c" -o "${WORKLOAD_BIN}"
cmake --build "${BUILD_DIR}" --target monitor -j"$(nproc)" >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	fail "nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod"
[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -e /proc/nodrop_hybrid ]] || fail "/proc/nodrop_hybrid is missing"
mkdir -p "${STORE_DIR}"

marker_file="$(mktemp /tmp/nodrop-hybrid-process-smoke.XXXXXX)"
trigger_file="$(mktemp /tmp/nodrop-hybrid-process-trigger.XXXXXX)"
rm -f "${trigger_file}"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

if [[ "$(id -u)" -eq 0 ]]; then
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${WORKLOAD_BIN}" "${trigger_file}" &
else
	"${WORKLOAD_BIN}" "${trigger_file}" &
fi
workload_pid=$!

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" \
	--live \
	--pid "${workload_pid}" \
	--uid "${TARGET_UID}" \
	--duration-sec "${DURATION_SEC}" \
	--hybrid-threadlet-full-enable 1 \
	--stats-interval-sec 0 &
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
wait "${workload_pid}"
workload_pid=""
wait "${nodrop_pid}"
nodrop_pid=""
sleep 1

mapfile -t event_logs < <(
	find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' -newer "${marker_file}" -printf '%T@ %p\n' |
		sort -n |
		awk '{print $2}'
)
[[ "${#event_logs[@]}" -gt 0 ]] || fail "no new .buf files found under ${STORE_DIR}"

for log in "${event_logs[@]}"; do
	[[ -s "${log}" ]] || fail "generated .buf is empty: ${log}"
	LC_ALL=C perl -ne "if(/${BUF_BAD_RE}/){print STDERR \"FAIL: nonprintable control byte in ${log} at line $.\\n\"; exit 1}" "${log}"
done

required_events=(getuid geteuid getgid getegid kill tkill tgkill setpgid prlimit clone fork exit_group)
for evt in "${required_events[@]}"; do
	if ! rg -q "^[0-9]+ [0-9]+ \\([0-9]+\\): ${evt}\\(" "${event_logs[@]}"; then
		echo "FAIL: expected ${evt} event not found in generated .buf files" >&2
		printf 'checked_logs=%s\n' "${event_logs[@]}" >&2
		exit 1
	fi
done

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid process/cred/signal .buf event smoke verified"
printf 'event_log=%s\n' "${event_logs[@]}"
echo "dmesg_since=${dmesg_since}"
