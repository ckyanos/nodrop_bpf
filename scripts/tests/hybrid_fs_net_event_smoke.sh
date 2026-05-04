#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-/tmp/nodrop_bpf_hybrid_fs_net_build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
WORKLOAD_BIN="${WORKLOAD_BIN:-/tmp/nodrop-hybrid-fs-net-workload}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
HYBRID_KO="${HYBRID_KO:-${BUILD_DIR}/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko}"
DURATION_SEC="${DURATION_SEC:-15}"
WORKLOAD_LOOPS="${WORKLOAD_LOOPS:-80}"
SMOKE_BUFFER_SIZE="${SMOKE_BUFFER_SIZE:-64*Kib}"
TIMEOUT_SEC="$((DURATION_SEC + 12))"
NODROP_ALLOW_MODULE_RELOAD="${NODROP_ALLOW_MODULE_RELOAD:-0}"

DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"
BUF_BAD_RE='[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'

cleanup()
{
	if [[ -n "${workload_pid:-}" ]]; then
		kill "${workload_pid}" 2>/dev/null || true
		wait "${workload_pid}" 2>/dev/null || true
	fi
	if [[ "${inserted_module:-0}" == "1" ]]; then
		rmmod nodrop_hybrid 2>/dev/null || true
	fi
	if [[ -n "${marker_file:-}" ]]; then
		rm -f "${marker_file}"
	fi
}

trap cleanup EXIT

mkdir -p "${STORE_DIR}"
marker_file="$(mktemp /tmp/nodrop-hybrid-fs-net-smoke.XXXXXX)"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

cc -O2 -Wall -Wextra -Wno-format-truncation \
	"${ROOT_DIR}/scripts/tests/hybrid_fs_net_workload.c" \
	-o "${WORKLOAD_BIN}"

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release -DBUFFER_SIZE="${SMOKE_BUFFER_SIZE}" >/dev/null
cmake --build "${BUILD_DIR}" --target monitor -j"$(nproc)" >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null

inserted_module=0
if lsmod | awk '{print $1}' | grep -qx nodrop_hybrid; then
	if [[ "${NODROP_ALLOW_MODULE_RELOAD}" == "1" ]]; then
		rmmod nodrop_hybrid
		cmake --build "${BUILD_DIR}" --target nodrop_hybrid_kmodule -j"$(nproc)" >/dev/null
		insmod "${HYBRID_KO}"
		inserted_module=1
	fi
else
	cmake --build "${BUILD_DIR}" --target nodrop_hybrid_kmodule -j"$(nproc)" >/dev/null
	insmod "${HYBRID_KO}"
	inserted_module=1
fi

"${WORKLOAD_BIN}" "${WORKLOAD_LOOPS}" &
workload_pid=$!
sleep 0.2

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" \
	--live \
	--pid "${workload_pid}" \
	--duration-sec "${DURATION_SEC}" \
	--hybrid-threadlet-full-enable 1

wait "${workload_pid}" 2>/dev/null || true
unset workload_pid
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
