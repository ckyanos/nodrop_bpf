#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/bpf_framework/nodrop_hybrid_ctl}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-hybrid-ipc-ppoll-mount-target}"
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
mount_dir=""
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
	[[ -z "${mount_dir}" ]] || rmdir "${mount_dir}" 2>/dev/null || true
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
	"${ROOT_DIR}/scripts/tests/hybrid_ipc_ppoll_mount_target.c" \
	-o "${TARGET_BIN}" 2>/dev/null ||
	cc -O2 -Wall -Wextra \
		"${ROOT_DIR}/scripts/tests/hybrid_ipc_ppoll_mount_target.c" \
		-o "${TARGET_BIN}"
target_bin_built=1

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	fail "nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_hybrid_ctl binary: ${CTL_BIN}"
[[ -x "${TARGET_BIN}" ]] || fail "missing target binary: ${TARGET_BIN}"
[[ -e /proc/nodrop_hybrid ]] || fail "/proc/nodrop_hybrid is missing"
mkdir -p "${STORE_DIR}"

marker_file="$(mktemp /tmp/nodrop-hybrid-ipc-ppoll-mount.XXXXXX)"
target_out="$(mktemp /tmp/nodrop-ipc-ppoll-mount.XXXXXX.out)"
nodrop_log="$(mktemp /tmp/nodrop-ipc-ppoll-mount.XXXXXX.log)"
mount_dir="$(mktemp -d /tmp/nodrop-mount-target.XXXXXX)"
chown "${TARGET_UID}:${TARGET_UID}" "${mount_dir}" 2>/dev/null || true
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

if [[ "$(id -u)" -eq 0 ]]; then
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${TARGET_BIN}" "${mount_dir}" >"${target_out}" 2>&1 &
else
	"${TARGET_BIN}" "${mount_dir}" >"${target_out}" 2>&1 &
fi
target_pid=$!
captured_pid="${target_pid}"

for _ in $(seq 1 50); do
	state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
	[[ "${state}" == "T" ]] && break
	sleep 0.02
done
state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
[[ "${state}" == "T" ]] || fail "ipc/ppoll/mount target did not stop before capture"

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
	fail "nodrop did not enable before ipc/ppoll/mount target resume"
[[ "$(json_num kfunc_ready "${status_json}")" == "1" ]] ||
	fail "kfunc path is not ready before ipc/ppoll/mount target resume"
[[ "$(json_num hybrid_full_gate "${status_json}")" == "1" ]] ||
	fail "hybrid full gate is not ready before ipc/ppoll/mount target resume"

kill -CONT "${target_pid}"

wait "${target_pid}" || {
	rc=$?
	target_pid=""
	cat "${target_out}" >&2
	fail "ipc/ppoll/mount target exited with ${rc}"
}
target_pid=""

grep -Eq '^semid=[0-9]+ semctl_set=0 semop=0 ppoll=1 mount=-1 semctl_rm=0$' "${target_out}" || {
	cat "${target_out}" >&2
	fail "ipc/ppoll/mount target did not report expected results"
}

semid="$(sed -n 's/^semid=\([0-9][0-9]*\) .*/\1/p' "${target_out}" | head -n1)"
[[ -n "${semid}" ]] || fail "failed to parse semid"

wait "${nodrop_pid}" || {
	rc=$?
	nodrop_pid=""
	cat "${nodrop_log}" >&2
	fail "nodrop ipc/ppoll/mount smoke exited with ${rc}"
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

rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): semget\\(key=0x0, nsems=1, semflg=0x6000, res=${semid}\\)" "${event_logs[@]}" ||
	fail "semget key/nsems/flags/res event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): semctl\\(semid=${semid}, semnum=0, cmd=0x1000, val=1, res=0\\)" "${event_logs[@]}" ||
	fail "semctl SETVAL event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): semop\\(semid=${semid}, res=0, nsops=2, sem_num_0=0, sem_op_0=-1, sem_flg_0=0x3, sem_num_1=0, sem_op_1=1, sem_flg_1=0x0\\)" "${event_logs[@]}" ||
	fail "semop two-op event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): ppoll\\(fds=<unknown>, timeout=[1-9][0-9]*, sigmask=0, res=1, fds=<unknown>\\)" "${event_logs[@]}" ||
	fail "ppoll timeout/sigmask/res event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): mount\\(flags=0x3, res=-[0-9]+, dev=none, dir=${mount_dir}, type=tmpfs\\)" "${event_logs[@]}" ||
	fail "mount flags/res/dev/dir/type event not found"
rg -q "nodrop-final stats seen=[0-9]+ emitted=[0-9]+ dropped=0 .*drop_build_fail=0" "${nodrop_log}" ||
	fail "nodrop final stats report drops/build failures"

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid ipc/ppoll/mount .buf smoke verified"
echo "semid=${semid}"
echo "event_logs=${event_logs[*]}"
echo "nodrop_log=${nodrop_log}"
echo "dmesg_since=${dmesg_since}"
