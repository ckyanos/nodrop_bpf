#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
WORKLOAD_BIN="${WORKLOAD_BIN:-/tmp/nodrop-hybrid-fs-net-workload}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
DURATION_SEC="${DURATION_SEC:-5}"
WORKLOAD_LOOPS="${WORKLOAD_LOOPS:-3}"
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

cleanup()
{
	if [[ -n "${workload_pid:-}" ]]; then
		kill "${workload_pid}" 2>/dev/null || true
		wait "${workload_pid}" 2>/dev/null || true
	fi
	if [[ -n "${nodrop_pid:-}" ]]; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
	fi
	if [[ -n "${marker_file:-}" ]]; then
		rm -f "${marker_file}"
	fi
	if [[ -n "${trigger_file:-}" ]]; then
		rm -f "${trigger_file}"
	fi
}

trap cleanup EXIT

if ! getent passwd "${TARGET_UID}" >/dev/null; then
	echo "FAIL: target uid ${TARGET_UID} does not exist" >&2
	exit 1
fi
if [[ "$(id -u)" -ne 0 && "$(id -u)" -ne "${TARGET_UID}" ]]; then
	echo "FAIL: run as root or as target uid ${TARGET_UID}" >&2
	exit 1
fi

mkdir -p "${STORE_DIR}"
marker_file="$(mktemp /tmp/nodrop-hybrid-fs-net-smoke.XXXXXX)"
trigger_file="$(mktemp /tmp/nodrop-hybrid-fs-net-trigger.XXXXXX)"
rm -f "${trigger_file}"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

cc -O2 -Wall -Wextra -Wno-format-truncation \
	"${ROOT_DIR}/scripts/tests/hybrid_fs_net_workload.c" \
	-o "${WORKLOAD_BIN}"

cmake --build "${BUILD_DIR}" --target monitor -j"$(nproc)" >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	{
		echo "FAIL: nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod" >&2
		exit 1
	}

if [[ "$(id -u)" -eq 0 ]]; then
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${WORKLOAD_BIN}" "${WORKLOAD_LOOPS}" "${trigger_file}" &
else
	"${WORKLOAD_BIN}" "${WORKLOAD_LOOPS}" "${trigger_file}" &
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

wait "${workload_pid}" 2>/dev/null || true
unset workload_pid
wait "${nodrop_pid}"
unset nodrop_pid
sleep 1

mapfile -t event_logs < <(
	find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' -newer "${marker_file}" -printf '%T@ %p\n' |
		sort -n |
		awk '{print $2}'
)

if [[ "${#event_logs[@]}" -eq 0 ]]; then
	echo "FAIL: no new .buf files found under ${STORE_DIR}" >&2
	exit 1
fi

for log in "${event_logs[@]}"; do
	if [[ ! -s "${log}" ]]; then
		echo "FAIL: generated .buf is empty: ${log}" >&2
		exit 1
	fi
	LC_ALL=C perl -ne "if(/${BUF_BAD_RE}/){print STDERR \"FAIL: nonprintable control byte in ${log} at line $.\\n\"; exit 1}" "${log}"
done

required_events=(
	openat
	write
	read
	pwrite
	pread
	dup
	fcntl
	ioctl
	mkdir
	linkat
	unlinkat
	socket
	socketpair
	bind
	listen
	connect
	accept
	sendto
	recvfrom
	shutdown
	close
)

for evt in "${required_events[@]}"; do
	if ! rg -q "^[0-9]+ [0-9]+ \\([0-9]+\\): ${evt}\\(" "${event_logs[@]}"; then
		echo "FAIL: expected ${evt} event not found in generated .buf files" >&2
		printf 'checked_logs=%s\n' "${event_logs[@]}" >&2
		exit 1
	fi
done

if ! rg -q 'fs-smoke|client-ping|server-pong|/tmp/nodrop-fs-net-' "${event_logs[@]}"; then
	echo "FAIL: expected readable fs/net payload fields not found in generated .buf files" >&2
	printf 'checked_logs=%s\n' "${event_logs[@]}" >&2
	exit 1
fi

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid fs/net .buf event smoke verified"
printf 'event_log=%s\n' "${event_logs[@]}"
echo "dmesg_since=${dmesg_since}"
