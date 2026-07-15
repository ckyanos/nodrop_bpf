#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
HYBRID_CTL="${HYBRID_CTL:-${BUILD_DIR}/nodrop_bpf_ctl}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
DURATION_SEC="${DURATION_SEC:-4}"
TIMEOUT_SEC="$((DURATION_SEC + 8))"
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

nodrop_pid=""
btf_dump=""
cleanup()
{
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
	fi
	[[ -z "${btf_dump}" ]] || rm -f "${btf_dump}"
}
trap cleanup EXIT

cd "${ROOT_DIR}"

[[ "$(id -u)" -eq 0 ]] ||
	fail "nodrop_bpf kfunc selfcheck requires root inside the disposable Guest"
mkdir -p "${STORE_DIR}"
chown 0:0 "${STORE_DIR}"
chmod 1777 "${STORE_DIR}"

cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)" >/dev/null

lsmod | awk '{print $1}' | grep -qx nodrop_bpf ||
	fail "nodrop_bpf module is not loaded; this selfcheck will not insmod/rmmod"

[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing"
[[ -s /sys/kernel/btf/nodrop_bpf ]] || fail "/sys/kernel/btf/nodrop_bpf is missing or empty"

if command -v bpftool >/dev/null 2>&1; then
	btf_dump="$(mktemp /tmp/nodrop-bpf-btf.XXXXXX)"
	bpftool -B /sys/kernel/btf/vmlinux \
		btf dump file /sys/kernel/btf/nodrop_bpf format raw >"${btf_dump}"
	for fn in nod_bpf_monitor_internal nod_bpf_event_begin nod_bpf_event_append_param nod_bpf_event_commit nod_bpf_event_abort; do
		grep -Fq "FUNC '${fn}'" "${btf_dump}" ||
			fail "module BTF does not expose ${fn}"
	done
fi

before_json="$("${HYBRID_CTL}" status --json)"
before_status="$(printf '%s\n' "${before_json}" | sed -n 's/.*"status":"\([^"]*\)".*/\1/p')"
[[ -n "${before_status}" ]] || fail "nodrop_bpf_ctl status --json did not return a status field"

dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"
nodrop_log="$(mktemp /tmp/nodrop-kfunc-selfcheck.XXXXXX.log)"

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" \
	--live \
	--self \
	--uid "$(id -u)" \
	--duration-sec "${DURATION_SEC}" \
	--stats-interval-sec 0 \
	>"${nodrop_log}" 2>&1 &
nodrop_pid=$!

during_json=""
for _ in $(seq 1 50); do
	if ! kill -0 "${nodrop_pid}" 2>/dev/null; then
		break
	fi

	sample_json="$("${HYBRID_CTL}" status --json || true)"
	enabled="$(json_num enabled "${sample_json}")"
	kfunc_ready="$(json_num kfunc_ready "${sample_json}")"
	threadlet_ready="$(json_num threadlet_ready "${sample_json}")"
	nodrop_bpf_gate="$(json_num nodrop_bpf_gate "${sample_json}")"
	threadlet_seen="$(json_num threadlet_seen "${sample_json}")"
	threadlet_emitted="$(json_num threadlet_emitted "${sample_json}")"
	if [[ "${enabled:-0}" -eq 1 &&
	      "${kfunc_ready:-0}" -eq 1 &&
	      "${threadlet_ready:-0}" -eq 1 &&
	      "${nodrop_bpf_gate:-0}" -eq 1 &&
	      "${threadlet_seen:-0}" -gt 0 &&
	      "${threadlet_emitted:-0}" -gt 0 ]]; then
		during_json="${sample_json}"
		break
	fi
	during_json="${sample_json}"
	sleep 0.1
done

wait "${nodrop_pid}" || {
	rc=$?
	nodrop_pid=""
	cat "${nodrop_log}" >&2
	fail "nodrop live selfcheck exited with ${rc}"
}
nodrop_pid=""

enabled="$(json_num enabled "${during_json}")"
kfunc_ready="$(json_num kfunc_ready "${during_json}")"
threadlet_ready="$(json_num threadlet_ready "${during_json}")"
nodrop_bpf_gate="$(json_num nodrop_bpf_gate "${during_json}")"
threadlet_seen="$(json_num threadlet_seen "${during_json}")"
threadlet_emitted="$(json_num threadlet_emitted "${during_json}")"

[[ "${enabled:-0}" -eq 1 ]] || fail "nodrop_bpf status was not enabled during nodrop run: ${during_json}"
[[ "${kfunc_ready:-0}" -eq 1 ]] || fail "kfunc_ready was not 1 during nodrop run: ${during_json}"
[[ "${threadlet_ready:-0}" -eq 1 ]] || fail "threadlet_ready was not 1 during nodrop run: ${during_json}"
[[ "${nodrop_bpf_gate:-0}" -eq 1 ]] || fail "nodrop_bpf_gate was not 1 during nodrop run: ${during_json}"
[[ "${threadlet_seen:-0}" -gt 0 ]] || fail "threadlet_seen did not grow during nodrop run: ${during_json}"
[[ "${threadlet_emitted:-0}" -gt 0 ]] || fail "threadlet_emitted did not grow during nodrop run: ${during_json}"

grep -q "nodrop-final stats seen=" "${nodrop_log}" ||
	fail "nodrop final stats missing from ${nodrop_log}"

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | grep -Eq "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: nodrop_bpf kfunc selfcheck verified"
echo "before_status=${before_status}"
echo "during_threadlet_seen=${threadlet_seen}"
echo "during_threadlet_emitted=${threadlet_emitted}"
echo "nodrop_log=${nodrop_log}"
echo "dmesg_since=${dmesg_since}"
