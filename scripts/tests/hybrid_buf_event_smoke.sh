#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/bpf_framework/lkm_kmodule/src/nodrop_bpf.ko}"
DURATION_SEC="${DURATION_SEC:-1}"
TIMEOUT_SEC="$((DURATION_SEC + 8))"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"

DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"
BUF_BAD_RE='[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]'

cleanup()
{
	if [[ "${inserted_module:-0}" == "1" ]]; then
		rmmod nodrop_bpf 2>/dev/null || true
	fi
	if [[ -n "${marker_file:-}" ]]; then
		rm -f "${marker_file}"
	fi
}

trap cleanup EXIT

mkdir -p "${STORE_DIR}"
marker_file="$(mktemp /tmp/nodrop-bpf-buf-smoke.XXXXXX)"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

cmake --build "${BUILD_DIR}" --target monitor -j"$(nproc)" >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null

inserted_module=0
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

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" \
	--live \
	--self \
	--duration-sec "${DURATION_SEC}" \
	--hybrid-threadlet-full-enable 1

sleep 1

event_log="$(
	find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' -newer "${marker_file}" -printf '%T@ %p\n' |
		sort -n |
		tail -n1 |
		awk '{print $2}'
)"

if [[ -z "${event_log}" ]]; then
	echo "FAIL: no new .buf file found under ${STORE_DIR}" >&2
	exit 1
fi
if [[ ! -s "${event_log}" ]]; then
	echo "FAIL: generated .buf is empty: ${event_log}" >&2
	exit 1
fi

LC_ALL=C perl -ne "if(/${BUF_BAD_RE}/){print STDERR \"FAIL: nonprintable control byte in ${event_log} at line $.\\n\"; exit 1}" "${event_log}"

for evt in write openat read close; do
	if ! rg -q "^[0-9]+ [0-9]+ \\([0-9]+\\): ${evt}\\(" "${event_log}"; then
		echo "FAIL: expected ${evt} event not found in ${event_log}" >&2
		exit 1
	fi
done

if ! rg -q 'data=.*\\n|name=/sys/devices/system/cpu/possible' "${event_log}"; then
	echo "FAIL: expected readable string/data fields not found in ${event_log}" >&2
	exit 1
fi

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid .buf event smoke verified"
echo "event_log=${event_log}"
echo "dmesg_since=${dmesg_since}"
