#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-bpf-strict-helloworld-target}"
DURATION_SEC="${DURATION_SEC:-0}"
TIMEOUT_SEC="${TIMEOUT_SEC:-8}"
TARGET_UID="${TARGET_UID:-1000}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
LUA_POLICY="${LUA_POLICY:-}"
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
target_bin_built=0
hello_out=""
nodrop_log=""
inserted_module=0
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
	[[ -z "${hello_out}" ]] || rm -f "${hello_out}"
	if [[ "${target_bin_built}" == "1" ]]; then
		rm -f "${TARGET_BIN}"
	fi
	if [[ "${inserted_module}" == "1" ]]; then
		rmmod nodrop_bpf 2>/dev/null || true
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
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_target.c" \
	-o "${TARGET_BIN}" 2>/dev/null ||
	cc -O2 -Wall -Wextra \
		"${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_target.c" \
		-o "${TARGET_BIN}"
target_bin_built=1

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf kernel module: ${NODROP_BPF_KO}"
[[ -x "${TARGET_BIN}" ]] || fail "missing target binary: ${TARGET_BIN}"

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

[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing"
mkdir -p "${STORE_DIR}"

marker_file="$(mktemp /tmp/nodrop-bpf-strict-helloworld.XXXXXX)"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"
nodrop_log="$(mktemp /tmp/nodrop-strict-helloworld-smoke.XXXXXX.log)"
hello_out="$(mktemp /tmp/nodrop-strict-helloworld-smoke.XXXXXX.out)"

if [[ "$(id -u)" -eq 0 ]]; then
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${TARGET_BIN}" >"${hello_out}" 2>&1 &
else
	"${TARGET_BIN}" >"${hello_out}" 2>&1 &
fi
target_pid=$!
captured_pid="${target_pid}"

for _ in $(seq 1 50); do
	state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
	[[ "${state}" == "T" ]] && break
	sleep 0.02
done
state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
[[ "${state}" == "T" ]] || fail "strict helloworld target did not stop before capture"

nodrop_args=(
	--live
	--pid "${target_pid}"
	--uid "${TARGET_UID}"
	--duration-sec "${DURATION_SEC}"
	--stats-interval-sec 0
)
if [[ -n "${LUA_POLICY}" ]]; then
	[[ -r "${LUA_POLICY}" ]] || fail "Lua policy is not readable: ${LUA_POLICY}"
	nodrop_args+=(--lua "${LUA_POLICY}")
fi

timeout "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" "${nodrop_args[@]}" \
	>"${nodrop_log}" 2>&1 &
nodrop_pid=$!

for _ in $(seq 1 50); do
	if ! kill -0 "${nodrop_pid}" 2>/dev/null; then
		break
	fi

	status_json="$("${CTL_BIN}" status --json || true)"
	enabled="$(json_num enabled "${status_json}")"
	kfunc_ready="$(json_num kfunc_ready "${status_json}")"
	nodrop_bpf_gate="$(json_num nodrop_bpf_gate "${status_json}")"
	if [[ "${enabled:-0}" -eq 1 &&
	      "${kfunc_ready:-0}" -eq 1 &&
	      "${nodrop_bpf_gate:-0}" -eq 1 ]]; then
		break
	fi
	sleep 0.1
done

status_json="$("${CTL_BIN}" status --json || true)"
[[ "$(json_num enabled "${status_json}")" == "1" ]] ||
	fail "nodrop did not enable before strict target resume"
[[ "$(json_num kfunc_ready "${status_json}")" == "1" ]] ||
	fail "kfunc path is not ready before strict target resume"
[[ "$(json_num nodrop_bpf_gate "${status_json}")" == "1" ]] ||
	fail "nodrop_bpf gate is not ready before strict target resume"
if [[ -n "${LUA_POLICY}" ]]; then
	[[ "$(json_num lua_enabled "${status_json}")" == "1" ]] ||
		fail "Lua policy is not enabled before strict target resume"
	grep -Fq "\"lua_path\":\"${LUA_POLICY}\"" <<<"${status_json}" ||
		fail "Lua policy path is missing from runtime status"
fi

kill -CONT "${target_pid}"

wait "${nodrop_pid}" || {
	rc=$?
	nodrop_pid=""
	cat "${nodrop_log}" >&2
	fail "nodrop strict helloworld smoke exited with ${rc}"
}
nodrop_pid=""

wait "${target_pid}" || {
	rc=$?
	target_pid=""
	cat "${hello_out}" >&2
	fail "strict helloworld target exited with ${rc}"
}
target_pid=""
if [[ -n "${LUA_POLICY}" ]]; then
	cp -a "${hello_out}" /tmp/nodrop-lua-smoke.target.log
fi
grep -qx "helloworld" "${hello_out}" ||
	fail "strict helloworld target did not produce expected stdout"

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

grep -q "helloworld" "${event_logs[@]}" ||
	fail "helloworld payload not found in strict .buf files"
grep -Eq "^[0-9]+ ${captured_pid} \\([0-9]+\\): write\\(fd=1, size=11, res=11, data=helloworld\\\\n\\)" "${event_logs[@]}" ||
	fail "strict write event not found in new .buf files"

if grep -Eq "^[0-9]+ ${captured_pid} \\([0-9]+\\): (access|open|openat|read|getpid)\\(" "${event_logs[@]}"; then
	printf 'strict .buf contents:\n' >&2
	cat "${event_logs[@]}" >&2
	fail "strict helloworld captured unexpected noisy syscall"
fi

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | grep -Eq "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: strict nodrop_bpf helloworld .buf smoke verified"
echo "event_logs=${event_logs[*]}"
echo "nodrop_log=${nodrop_log}"
echo "dmesg_since=${dmesg_since}"
