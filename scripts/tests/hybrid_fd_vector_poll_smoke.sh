#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/bpf_framework/nodrop_hybrid_ctl}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-hybrid-fd-vector-poll-target}"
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
	"${ROOT_DIR}/scripts/tests/hybrid_fd_vector_poll_target.c" \
	-o "${TARGET_BIN}" 2>/dev/null ||
	cc -O2 -Wall -Wextra \
		"${ROOT_DIR}/scripts/tests/hybrid_fd_vector_poll_target.c" \
		-o "${TARGET_BIN}"
target_bin_built=1

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	fail "nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_hybrid_ctl binary: ${CTL_BIN}"
[[ -x "${TARGET_BIN}" ]] || fail "missing target binary: ${TARGET_BIN}"
[[ -e /proc/nodrop_hybrid ]] || fail "/proc/nodrop_hybrid is missing"
mkdir -p "${STORE_DIR}"

marker_file="$(mktemp /tmp/nodrop-hybrid-fd-vector-poll.XXXXXX)"
target_out="$(mktemp /tmp/nodrop-fd-vector-poll.XXXXXX.out)"
nodrop_log="$(mktemp /tmp/nodrop-fd-vector-poll.XXXXXX.log)"
base_dir="$(mktemp -d /tmp/nodrop-fd-vector-poll.XXXXXX)"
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
[[ "${state}" == "T" ]] || fail "fd/vector/poll target did not stop before capture"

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
	fail "nodrop did not enable before fd/vector/poll target resume"
[[ "$(json_num kfunc_ready "${status_json}")" == "1" ]] ||
	fail "kfunc path is not ready before fd/vector/poll target resume"
[[ "$(json_num hybrid_full_gate "${status_json}")" == "1" ]] ||
	fail "hybrid full gate is not ready before fd/vector/poll target resume"

kill -CONT "${target_pid}"

wait "${target_pid}" || {
	rc=$?
	target_pid=""
	cat "${target_out}" >&2
	fail "fd/vector/poll target exited with ${rc}"
}
target_pid=""

grep -Eq '^creat=0 pipe=0 eventfd=0 futex=[0-9-]+ poll=1 lseek=0 pread=5 pwrite=2 readv=6 writev=4 preadv=4 pwritev=4 nanosleep=0 getrlimit=0 setrlimit=0 prlimit=0 fcntl=[0-9-]+$' "${target_out}" || {
	cat "${target_out}" >&2
	fail "fd/vector/poll target did not report expected results"
}

wait "${nodrop_pid}" || {
	rc=$?
	nodrop_pid=""
	cat "${nodrop_log}" >&2
	fail "nodrop fd/vector/poll smoke exited with ${rc}"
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

required_events=(creat pipe eventfd futex poll lseek pread pwrite readv writev preadv pwritev nanosleep getrlimit setrlimit prlimit fcntl)
for evt in "${required_events[@]}"; do
	rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): ${evt}\\(" "${event_logs[@]}" ||
		fail "${evt} event not found for pid ${captured_pid}"
done

rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): creat\\(fd=[0-9]+, name=${base_dir}/creat-file, mode=0600" "${event_logs[@]}" ||
	fail "creat fd/name/mode event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): pwrite\\(fd=[0-9]+, size=2, pos=6, res=2, data=PW\\)" "${event_logs[@]}" ||
	fail "pwrite fd/size/pos/res/data event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): readv\\(fd=[0-9]+, res=6, size=6, data=" "${event_logs[@]}" ||
	fail "readv fd/size/res/data event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): writev\\(fd=[0-9]+, size=4, res=4, data=WV\\)" "${event_logs[@]}" ||
	fail "writev fd/size/res/data event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): preadv\\(fd=[0-9]+, pos=0, res=4, size=4, data=" "${event_logs[@]}" ||
	fail "preadv fd/size/pos/res/data event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): pwritev\\(fd=[0-9]+, size=4, pos=8, res=4, data=PV\\)" "${event_logs[@]}" ||
	fail "pwritev fd/size/pos/res/data event not found"
rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): fcntl\\(fd=[0-9]+, cmd=[0-9]+, res=[0-9-]+\\)" "${event_logs[@]}" ||
	fail "fcntl fd/cmd/res event not found"
rg -q "nodrop-final stats seen=[0-9]+ emitted=[0-9]+ dropped=0 .*drop_build_fail=0" "${nodrop_log}" ||
	fail "nodrop final stats report drops/build failures"

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: hybrid fd/vector/poll .buf smoke verified"
echo "event_logs=${event_logs[*]}"
echo "nodrop_log=${nodrop_log}"
echo "dmesg_since=${dmesg_since}"
