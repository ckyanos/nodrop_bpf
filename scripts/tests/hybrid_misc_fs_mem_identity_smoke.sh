#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/bpf_framework/nodrop_hybrid_ctl}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-hybrid-misc-fs-mem-identity-target}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"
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
captured_pid=""
marker_file=""
target_out=""
nodrop_log=""
base_dir=""
target_bin_built=0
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
	[[ -z "${marker_file}" ]] || rm -f "${marker_file}"
	[[ -z "${target_out}" ]] || rm -f "${target_out}"
	[[ -z "${base_dir}" ]] || rm -rf "${base_dir}"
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
	"${ROOT_DIR}/scripts/tests/hybrid_misc_fs_mem_identity_target.c" \
	-o "${TARGET_BIN}" 2>/dev/null ||
	cc -O2 -Wall -Wextra \
		"${ROOT_DIR}/scripts/tests/hybrid_misc_fs_mem_identity_target.c" \
		-o "${TARGET_BIN}"
target_bin_built=1

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	fail "nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_hybrid_ctl binary: ${CTL_BIN}"
[[ -x "${TARGET_BIN}" ]] || fail "missing target binary: ${TARGET_BIN}"
[[ -e /proc/nodrop_hybrid ]] || fail "/proc/nodrop_hybrid is missing"
mkdir -p "${STORE_DIR}"

marker_file="$(mktemp /tmp/nodrop-hybrid-misc-fs-mem-identity.XXXXXX)"
target_out="$(mktemp /tmp/nodrop-misc-fs-mem-identity.XXXXXX.out)"
nodrop_log="$(mktemp /tmp/nodrop-misc-fs-mem-identity.XXXXXX.log)"
base_dir="$(mktemp -d /tmp/nodrop-misc-fs-mem-identity.XXXXXX)"
chown "${TARGET_UID}:${TARGET_UID}" "${base_dir}" 2>/dev/null || true
chmod 0700 "${base_dir}"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

if [[ "$(id -u)" -eq 0 ]]; then
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${TARGET_BIN}" "${base_dir}" >"${target_out}" 2>&1 &
else
	"${TARGET_BIN}" "${base_dir}" >"${target_out}" 2>&1 &
fi
target_pid=$!
captured_pid="${target_pid}"

for _ in $(seq 1 50); do
	state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
	[[ "${state}" == "T" ]] && break
	sleep 0.02
done
state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
[[ "${state}" == "T" ]] || fail "misc fs/mem/identity target did not stop before capture"

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" \
	--live \
	--pid "${target_pid}" \
	--uid "${TARGET_UID}" \
	--duration-sec 0 \
	--hybrid-threadlet-full-enable 1 \
	--stats-interval-sec 0 \
	>"${nodrop_log}" 2>&1 &
nodrop_pid=$!

for _ in $(seq 1 50); do
	if ! kill -0 "${nodrop_pid}" 2>/dev/null; then
		break
	fi

	status_json="$("${CTL_BIN}" status --json || true)"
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

status_json="$("${CTL_BIN}" status --json || true)"
[[ "$(json_num enabled "${status_json}")" == "1" ]] ||
	fail "nodrop did not enable before misc fs/mem/identity target resume"
[[ "$(json_num kfunc_ready "${status_json}")" == "1" ]] ||
	fail "kfunc path is not ready before misc fs/mem/identity target resume"
[[ "$(json_num hybrid_full_gate "${status_json}")" == "1" ]] ||
	fail "hybrid full gate is not ready before misc fs/mem/identity target resume"

kill -CONT "${target_pid}"

wait "${target_pid}" || {
	rc=$?
	target_pid=""
	cat "${target_out}" >&2
	fail "misc fs/mem/identity target exited with ${rc}"
}
target_pid=""

grep -Eq '^getresuid=0 getresgid=0 brk=0 mmap=0 munmap=0 ptrace=-1 renameat=0 symlinkat=0 sendfile=4 quotactl=-1 uid=1000 gid=1000 off=4$' "${target_out}" || {
	cat "${target_out}" >&2
	fail "misc fs/mem/identity target did not report expected results"
}

wait "${nodrop_pid}" || {
	rc=$?
	nodrop_pid=""
	cat "${nodrop_log}" >&2
	fail "nodrop misc fs/mem/identity smoke exited with ${rc}"
}
nodrop_pid=""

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
	[[ -s "${event_log}" ]] || fail "generated .buf is empty: ${event_log}"
	LC_ALL=C perl -ne "if(/${BUF_BAD_RE}/){print STDERR \"FAIL: nonprintable control byte in ${event_log} at line $.\\n\"; exit 1}" "${event_log}"
done

required_events=(getresuid getresgid brk mmap munmap ptrace renameat symlinkat sendfile quotactl)
for evt in "${required_events[@]}"; do
	rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): ${evt}\\(" "${event_logs[@]}" ||
		fail "${evt} event not found for pid ${captured_pid}"
done

rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): getresuid\\(res=0, ruid=1000, euid=1000, suid=1000\\)" "${event_logs[@]}" ||
	fail "getresuid res/uid fields not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): getresgid\\(res=0, rgid=1000, egid=1000, sgid=1000\\)" "${event_logs[@]}" ||
	fail "getresgid res/gid fields not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): renameat\\(res=0, olddirfd=[0-9]+, oldpath=oldname, newdirfd=[0-9]+, newpath=newname\\)" "${event_logs[@]}" ||
	fail "renameat fields not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): symlinkat\\(res=0, target=target-value, linkdirfd=[0-9]+, linkpath=linkname\\)" "${event_logs[@]}" ||
	fail "symlinkat fields not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): sendfile\\(out_fd=[0-9]+, in_fd=[0-9]+, offset=4, size=4, res=4, offset=4\\)" "${event_logs[@]}" ||
	fail "sendfile fields not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): ptrace\\(request=[0-9]+, pid=-1, res=-[0-9]+, addr=<unknown>, data=<unknown>\\)" "${event_logs[@]}" ||
	fail "ptrace fields not found"
rg -q "nodrop-final stats seen=[0-9]+ emitted=[0-9]+ dropped=0 .*drop_build_fail=0" "${nodrop_log}" ||
	fail "nodrop final stats report drops/build failures"

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid misc fs/mem/identity .buf smoke verified"
echo "event_logs=${event_logs[*]}"
echo "nodrop_log=${nodrop_log}"
echo "dmesg_since=${dmesg_since}"
