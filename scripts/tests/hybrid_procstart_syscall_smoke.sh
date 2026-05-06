#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/bpf_framework/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/bpf_framework/nodrop_hybrid_ctl}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-hybrid-procstart-target}"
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
marker_file=""
target_out=""
nodrop_log=""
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
	if [[ "${target_bin_built}" == "1" ]]; then
		rm -f "${TARGET_BIN}"
	fi
}
trap cleanup EXIT

run_mode()
{
	local mode="$1"
	local event_name="$2"
	local target_rc
	local child_pid
	local captured_pid
	local event_logs
	local event_re
	local dmesg_since
	local dmesg_delta
	local status_json
	local enabled
	local kfunc_ready
	local hybrid_full_gate

	nodrop_pid=""
	target_pid=""
	marker_file="$(mktemp "/tmp/nodrop-hybrid-${mode}.XXXXXX")"
	target_out="$(mktemp "/tmp/nodrop-${mode}-smoke.XXXXXX.out")"
	nodrop_log="$(mktemp "/tmp/nodrop-${mode}-smoke.XXXXXX.log")"
	dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

	if [[ "$(id -u)" -eq 0 ]]; then
		setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
			"${TARGET_BIN}" "${mode}" >"${target_out}" 2>&1 &
	else
		"${TARGET_BIN}" "${mode}" >"${target_out}" 2>&1 &
	fi
	target_pid=$!
	captured_pid="${target_pid}"

	for _ in $(seq 1 50); do
		state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
		[[ "${state}" == "T" ]] && break
		sleep 0.02
	done
	state="$(awk '/^State:/ {print $2}' "/proc/${target_pid}/status" 2>/dev/null || true)"
	[[ "${state}" == "T" ]] || fail "${mode} target did not stop before capture"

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
		fail "nodrop did not enable before ${mode} target resume"
	[[ "$(json_num kfunc_ready "${status_json}")" == "1" ]] ||
		fail "kfunc path is not ready before ${mode} target resume"
	[[ "$(json_num hybrid_full_gate "${status_json}")" == "1" ]] ||
		fail "hybrid full gate is not ready before ${mode} target resume"

	kill -CONT "${target_pid}"

	set +e
	wait "${target_pid}"
	target_rc=$?
	set -e
	target_pid=""

	wait "${nodrop_pid}" || {
		rc=$?
		nodrop_pid=""
		cat "${nodrop_log}" >&2
		fail "nodrop ${mode} smoke exited with ${rc}"
	}
	nodrop_pid=""

	if [[ "${target_rc}" -eq 77 ]]; then
		printf 'SKIP: %s direct syscall unavailable: ' "${mode}"
		cat "${target_out}"
		return 0
	fi
	[[ "${target_rc}" -eq 0 ]] || {
		cat "${target_out}" >&2
		fail "${mode} target exited with ${target_rc}"
	}

	child_pid="$(sed -n "s/^${mode} child=\\([0-9][0-9]*\\) status=7$/\\1/p" "${target_out}" | head -n1)"
	[[ -n "${child_pid}" ]] || {
		cat "${target_out}" >&2
		fail "${mode} target did not report expected child/status"
	}

	grep -q "nodrop-final stats seen=" "${nodrop_log}" ||
		fail "nodrop final stats missing from ${nodrop_log}"

	mapfile -t event_logs < <(
		find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' -newer "${marker_file}" -printf '%T@ %p\n' |
			sort -n |
			awk '{print $2}'
	)
	if [[ "${#event_logs[@]}" -eq 0 ]]; then
		cat "${nodrop_log}" >&2
		fail "no new .buf file found under ${STORE_DIR} for ${mode}"
	fi

	for event_log in "${event_logs[@]}"; do
		[[ -s "${event_log}" ]] || fail "generated .buf is empty: ${event_log}"
		LC_ALL=C perl -ne "if(/${BUF_BAD_RE}/){print STDERR \"FAIL: nonprintable control byte in ${event_log} at line $.\\n\"; exit 1}" "${event_log}"
	done

	event_re="^[0-9]+ ${captured_pid} \\([0-9]+\\): ${event_name}\\(res=${child_pid}, exe=.*nodrop-hybrid-procstart-target, args=${mode}, tid=${captured_pid}, pid=${captured_pid}, ptid=[0-9]+, cwd=, fdlimit=[0-9]+, pgft_maj=[0-9]+, pgft_min=[0-9]+, vm_size=[0-9]+, vm_rss=[0-9]+, vm_swap=[0-9]+, comm=nodrop-hybrid-p, cgroups=.*flags=0x[0-9a-fA-F]+, uid=${TARGET_UID}, gid=${TARGET_UID}, vtid=${captured_pid}, vpid=${captured_pid}\\)"
	if ! rg -q "${event_re}" "${event_logs[@]}"; then
		printf 'new .buf files:\n' >&2
		printf '  %s\n' "${event_logs[@]}" >&2
		printf 'contents:\n' >&2
		cat "${event_logs[@]}" >&2
		cat "${nodrop_log}" >&2
		fail "${event_name} event with NoDrop 20-parameter semantics not found"
	fi
	rg -q "^[0-9]+ ${captured_pid} \\([0-9]+\\): exit_group\\(code=0\\)" "${event_logs[@]}" ||
		fail "${mode} parent exit_group(code=0) event not found"

	dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
	if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
		echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
		printf '%s\n' "${dmesg_delta}" >&2
		exit 1
	fi

	echo "PASS: ${mode} ${event_name} .buf smoke verified"
	echo "child_pid=${child_pid}"
	echo "event_logs=${event_logs[*]}"
	echo "nodrop_log=${nodrop_log}"
	echo "dmesg_since=${dmesg_since}"

	rm -f "${marker_file}" "${target_out}"
	marker_file=""
	target_out=""
}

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
	"${ROOT_DIR}/scripts/tests/hybrid_procstart_syscall_target.c" \
	-o "${TARGET_BIN}" 2>/dev/null ||
	cc -O2 -Wall -Wextra \
		"${ROOT_DIR}/scripts/tests/hybrid_procstart_syscall_target.c" \
		-o "${TARGET_BIN}"
target_bin_built=1

lsmod | awk '{print $1}' | grep -qx nodrop_hybrid ||
	fail "nodrop_hybrid module is not loaded; this smoke will not insmod/rmmod"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_hybrid_ctl binary: ${CTL_BIN}"
[[ -x "${TARGET_BIN}" ]] || fail "missing target binary: ${TARGET_BIN}"
[[ -e /proc/nodrop_hybrid ]] || fail "/proc/nodrop_hybrid is missing"
mkdir -p "${STORE_DIR}"

run_mode fork fork
run_mode vfork vfork
run_mode clone3 clone3
