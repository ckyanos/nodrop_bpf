#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
EVIDENCE_DIR="${WATERMARK_EVIDENCE_DIR:-/tmp/nodrop-watermark-smoke}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-${BUILD_DIR}/scripts/tests/nodrop_watermark_target}"
CHECKER="${ROOT_DIR}/scripts/tests/check_watermark_smoke.py"
TARGET_UID="${TARGET_UID:-1000}"
TIMEOUT_SEC="${WATERMARK_TIMEOUT_SEC:-90}"
READY_TIMEOUT_SEC="${WATERMARK_READY_TIMEOUT_SEC:-20}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
EXPECT_LUA="${WATERMARK_EXPECT_LUA:-0}"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG:|WARNING:|invalid opcode|segfault|Segmentation fault|RCU stall|verifier|invalid access|monitor output handoff was not acknowledged}"
MONITOR_BAD_RE="${MONITOR_BAD_RE:-Cannot open log file|Cannot create log stream|Cannot persist log file|invalid event length in monitor|segfault|Segmentation fault|core dumped}"

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

require_positive_integer()
{
	local name="$1"
	local value="$2"

	[[ "${value}" =~ ^[1-9][0-9]*$ ]] || fail "${name} must be a positive integer"
}

wait_stopped_with_marker()
{
	local pid="$1"
	local log="$2"
	local marker_re="$3"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		local state

		state="$(awk '/^State:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || true)"
		if [[ "${state}" == "T" ]] && grep -Eq "${marker_re}" "${log}"; then
			return 0
		fi
		if [[ -z "${state}" || "${state}" == "Z" ]]; then
			return 1
		fi
		sleep 0.02
	done
	return 1
}

wait_timeout_child()
{
	local parent_pid="$1"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		local child_pid=""

		if [[ -r "/proc/${parent_pid}/task/${parent_pid}/children" ]]; then
			read -r child_pid _ <"/proc/${parent_pid}/task/${parent_pid}/children" || true
		fi
		if [[ "${child_pid}" =~ ^[1-9][0-9]*$ ]] &&
		   kill -0 "${child_pid}" 2>/dev/null; then
			echo "${child_pid}"
			return 0
		fi
		if ! kill -0 "${parent_pid}" 2>/dev/null; then
			return 1
		fi
		sleep 0.02
	done
	return 1
}

status_is_valid()
{
	local path="$1"
	local target_comm="$2"
	local settled="$3"

	python3 - "${path}" "${target_comm}" "${settled}" <<'PY'
import json
import sys

path, target_comm, settled_text = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    status = json.load(stream)

def integer(key):
    value = status.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemExit(1)
    return value

if any(integer(key) != 1 for key in (
    "enabled", "kfunc_ready", "threadlet_ready", "nodrop_bpf_gate"
)):
    raise SystemExit(1)
if integer("mode") != 3 or integer("target_pid") != 0:
    raise SystemExit(1)
if status.get("target_comm") != target_comm:
    raise SystemExit(1)
for key in (
    "dropped", "ebpf_dropped", "threadlet_dropped", "dropped_ring_full",
    "dropped_not_ready", "skipped", "filtered", "attach_fail",
    "invariant_violation", "last_error_code",
):
    if integer(key) != 0:
        raise SystemExit(1)
if settled_text == "1" and integer("active_threads") != 0:
    raise SystemExit(1)
PY
}

wait_stable_status()
{
	local output="$1"
	local case_dir="$2"
	local target_comm="$3"
	local settled="$4"
	local candidate="${output%.json}.candidate.tmp.json"
	local first="${output%.json}.candidate-1.json"
	local second="${output%.json}.candidate-2.json"
	local attempts=$((READY_TIMEOUT_SEC * 10))

	rm -f "${candidate}" "${first}" "${second}" "${output}"
	for ((attempt = 0; attempt < attempts; ++attempt)); do
		"${CTL_BIN}" status --json >"${candidate}" 2>/dev/null || true
		if [[ -s "${candidate}" ]] &&
		   status_is_valid "${candidate}" "${target_comm}" "${settled}"; then
			if [[ -f "${first}" ]] && cmp -s "${first}" "${candidate}"; then
				cp -a "${candidate}" "${second}"
				cp -a "${candidate}" "${output}"
				rm -f "${candidate}"
				return 0
			fi
			cp -a "${candidate}" "${first}"
			rm -f "${second}"
		else
			rm -f "${first}" "${second}"
		fi
		sleep 0.1
	done
	rm -f "${candidate}"
	return 1
}

target_tids()
{
	local target_log="$1"
	local ready_line

	ready_line="$(grep -m1 '^ready ' "${target_log}")" || return 1
	ready_line="${ready_line##* tids=}"
	tr ',' '\n' <<<"${ready_line}"
}

snapshot_liveness()
{
	local phase="$1"
	local target_pid="$2"
	local target_log="$3"
	local output="$4"
	local snapshot_dir="${output%.tsv}.proc"
	local tid

	rm -rf "${snapshot_dir}"
	mkdir -p "${snapshot_dir}"
	printf 'phase\ttarget_pid\ttid\tproc_path\tstat_snapshot\tstatus_snapshot\tstat_sha256\tstatus_sha256\n' \
		>"${output}"
	while IFS= read -r tid; do
		local proc_path="/proc/${target_pid}/task/${tid}"
		local stat_snapshot="${snapshot_dir}/${tid}.stat"
		local status_snapshot="${snapshot_dir}/${tid}.status"
		local stat_sha256 status_sha256

		[[ "${tid}" =~ ^[1-9][0-9]*$ ]] || return 1
		[[ -d "${proc_path}" && -r "${proc_path}/stat" && -r "${proc_path}/status" ]] || return 1
		cp -- "${proc_path}/stat" "${stat_snapshot}" || return 1
		cp -- "${proc_path}/status" "${status_snapshot}" || return 1
		[[ -d "${proc_path}" ]] || return 1
		chmod 0600 "${stat_snapshot}" "${status_snapshot}"
		stat_sha256="$(sha256sum "${stat_snapshot}" | awk '{print $1}')"
		status_sha256="$(sha256sum "${status_snapshot}" | awk '{print $1}')"
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"${phase}" "${target_pid}" "${tid}" "${proc_path}" \
			"${stat_snapshot}" "${status_snapshot}" "${stat_sha256}" \
			"${status_sha256}" >>"${output}"
	done < <(target_tids "${target_log}")
}

snapshot_producers()
{
	local phase="$1"
	local target_pid="$2"
	local target_log="$3"
	local marker="$4"
	local output="$5"
	local tid
	local path
	local device inode bytes lines sha256
	local -a matches

	printf 'phase\ttid\tpath\tdevice\tinode\tbytes\tlines\tsha256\n' >"${output}"
	while IFS= read -r tid; do
		[[ "${tid}" =~ ^[1-9][0-9]*$ ]] || return 1
		[[ -d "/proc/${target_pid}/task/${tid}" ]] || return 1
		mapfile -t matches < <(
			find "${STORE_DIR}" -maxdepth 1 -type f -name "${tid}-*.buf" \
				-newer "${marker}" -print | sort
		)
		[[ "${#matches[@]}" -eq 1 ]] || return 1
		path="${matches[0]}"
		read -r device inode bytes < <(stat -c '%d %i %s' "${path}")
		lines="$(wc -l <"${path}")"
		sha256="$(sha256sum "${path}" | awk '{print $1}')"
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"${phase}" "${tid}" "${path}" "${device}" "${inode}" \
			"${bytes}" "${lines}" "${sha256}" >>"${output}"
	done < <(target_tids "${target_log}")
}

snapshot_final()
{
	local phase="$1"
	local marker="$2"
	local output="$3"
	local path

	printf 'phase\ttid\tpath\tdevice\tinode\tbytes\tlines\tsha256\n' >"${output}"
	while IFS= read -r path; do
		local name="${path##*/}"
		local tid="${name%%-*}"
		local device inode bytes lines sha256

		[[ "${tid}" =~ ^[1-9][0-9]*$ ]] || return 1
		read -r device inode bytes < <(stat -c '%d %i %s' "${path}")
		lines="$(wc -l <"${path}")"
		sha256="$(sha256sum "${path}" | awk '{print $1}')"
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"${phase}" "${tid}" "${path}" "${device}" "${inode}" \
			"${bytes}" "${lines}" "${sha256}" >>"${output}"
	done < <(find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' \
		-newer "${marker}" -print | sort)
	[[ "$(wc -l <"${output}")" -gt 1 ]]
}

target_pid=""
nodrop_pid=""
nodrop_child_pid=""
current_marker=""
module_owned=0
initial_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
initial_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
initial_taint="$(< /proc/sys/kernel/tainted)"

cleanup()
{
	local original_rc=$?
	local cleanup_rc=0
	local final_module
	local final_collectors
	local final_taint

	trap - EXIT
	set +e
	mkdir -p "${EVIDENCE_DIR}"
	if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
		kill -CONT "${target_pid}" 2>/dev/null
		kill -TERM "${target_pid}" 2>/dev/null
		wait "${target_pid}" 2>/dev/null
	fi
	target_pid=""
	if [[ -n "${nodrop_child_pid}" ]] && kill -0 "${nodrop_child_pid}" 2>/dev/null; then
		kill -TERM "${nodrop_child_pid}" 2>/dev/null
	elif [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill -TERM "${nodrop_pid}" 2>/dev/null
	fi
	if [[ -n "${nodrop_pid}" ]]; then
		wait "${nodrop_pid}" 2>/dev/null
	fi
	nodrop_child_pid=""
	nodrop_pid=""
	[[ -z "${current_marker}" ]] || rm -f "${current_marker}"
	current_marker=""
	if [[ "${module_owned}" == "1" ]]; then
		rmmod nodrop_bpf 2>"${EVIDENCE_DIR}/rmmod.stderr.log" || cleanup_rc=1
		module_owned=0
	fi
	if [[ -f "${EVIDENCE_DIR}/dmesg.before.log" ]]; then
		dmesg >"${EVIDENCE_DIR}/dmesg.after.log" 2>&1 || cleanup_rc=1
		python3 - "${EVIDENCE_DIR}/dmesg.before.log" \
			"${EVIDENCE_DIR}/dmesg.after.log" \
			"${EVIDENCE_DIR}/dmesg.delta.log" <<'PY' || cleanup_rc=1
import sys
from pathlib import Path

before_path, after_path, delta_path = map(Path, sys.argv[1:])
before = before_path.read_text(encoding="utf-8", errors="replace").splitlines()
after = after_path.read_text(encoding="utf-8", errors="replace").splitlines()
if after[: len(before)] == before:
    delta = after[len(before):]
else:
    overlap = 0
    for size in range(min(len(before), len(after)), -1, -1):
        if before[len(before) - size:] == after[:size]:
            overlap = size
            break
    delta = after[overlap:]
delta_path.write_text("\n".join(delta) + ("\n" if delta else ""), encoding="utf-8")
PY
	else
		: >"${EVIDENCE_DIR}/dmesg.delta.log"
	fi
	if grep -Eiq "${DMESG_BAD_RE}" "${EVIDENCE_DIR}/dmesg.delta.log"; then
		echo "FAIL: dmesg contains a watermark/kernel failure" >&2
		grep -Ein "${DMESG_BAD_RE}" "${EVIDENCE_DIR}/dmesg.delta.log" >&2
		cleanup_rc=1
	fi
	final_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
	final_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
	final_taint="$(< /proc/sys/kernel/tainted)"
	{
		echo "initial_module=${initial_module:-absent}"
		echo "final_module=${final_module:-absent}"
		echo "initial_collector_pids=${initial_collectors:-none}"
		echo "final_collector_pids=${final_collectors:-none}"
		echo "initial_taint=${initial_taint}"
		echo "final_taint=${final_taint}"
	} >"${EVIDENCE_DIR}/lifecycle.txt"
	if [[ -n "${final_module}" || -e /proc/nodrop_bpf ]]; then
		cleanup_rc=1
	fi
	if [[ "${final_collectors}" != "${initial_collectors}" ]]; then
		cleanup_rc=1
	fi
	python3 - "${initial_taint}" "${final_taint}" <<'PY' || cleanup_rc=1
import sys

initial, final = map(int, sys.argv[1:])
allowed_module_bits = 12288
if initial & ~final:
    raise SystemExit(1)
if (final & ~initial) & ~allowed_module_bits:
    raise SystemExit(1)
PY
	if [[ "${original_rc}" -eq 0 && "${cleanup_rc}" -ne 0 ]]; then
		original_rc="${cleanup_rc}"
	fi
	if [[ "${original_rc}" -eq 0 ]]; then
		echo "PASS: repeated watermark flush append/conservation regression verified"
		echo "evidence=${EVIDENCE_DIR}"
	fi
	exit "${original_rc}"
}
trap cleanup EXIT

run_case()
{
	local threads="$1"
	local case_dir="${EVIDENCE_DIR}/threads-${threads}"
	local target_log="${case_dir}/target.log"
	local nodrop_log="${case_dir}/nodrop.log"
	local target_comm
	local target_rc
	local nodrop_rc
	local status_ready="${case_dir}/status.ready.json"
	local status_phase1="${case_dir}/status.phase1.json"
	local status_phase2="${case_dir}/status.phase2.json"
	local status_settled="${case_dir}/status.settled.json"
	local artifacts_phase1="${case_dir}/artifacts.phase1.tsv"
	local artifacts_phase2="${case_dir}/artifacts.phase2.tsv"
	local artifacts_final="${case_dir}/artifacts.final.tsv"
	local liveness_phase1="${case_dir}/liveness.phase1.tsv"
	local liveness_phase2="${case_dir}/liveness.phase2.tsv"
	local verification_proof="${case_dir}/verification.json"
	local -a checker_args=()

	mkdir -p "${case_dir}"
	current_marker="$(mktemp "/tmp/nodrop-watermark-${threads}.XXXXXX")"
	setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
		"${TARGET_BIN}" --threads "${threads}" >"${target_log}" 2>&1 &
	target_pid=$!
	if ! wait_stopped_with_marker "${target_pid}" "${target_log}" '^ready '; then
		cat "${target_log}" >&2 || true
		fail "threads=${threads} target did not reach the initial stop"
	fi
	target_comm="$(tr -d '\n' <"/proc/${target_pid}/comm")"
	[[ -n "${target_comm}" ]] || fail "threads=${threads} target comm is empty"

	timeout --signal=TERM --kill-after=5 "${TIMEOUT_SEC}s" \
		"${NODROP_BIN}" --live --comm "${target_comm}" --uid "${TARGET_UID}" \
		--data-snaplen 80 --duration-sec 0 --stats-interval-sec 0 \
		>"${nodrop_log}" 2>&1 &
	nodrop_pid=$!
	if ! nodrop_child_pid="$(wait_timeout_child "${nodrop_pid}")"; then
		cat "${nodrop_log}" >&2 || true
		fail "threads=${threads} collector child did not start"
	fi
	if ! wait_stable_status "${status_ready}" "${case_dir}" "${target_comm}" 0; then
		cat "${nodrop_log}" >&2 || true
		fail "threads=${threads} capture did not reach the ready gate"
	fi

	for phase in 1 2; do
		kill -CONT "${target_pid}"
		if ! wait_stopped_with_marker "${target_pid}" "${target_log}" \
			"^checkpoint phase=${phase} "; then
			cat "${target_log}" >&2 || true
			fail "threads=${threads} phase=${phase} did not reach its checkpoint"
		fi
		status_path="${status_phase1}"
		artifacts_path="${artifacts_phase1}"
		if [[ "${phase}" == "2" ]]; then
			status_path="${status_phase2}"
			artifacts_path="${artifacts_phase2}"
		fi
		if ! wait_stable_status "${status_path}" "${case_dir}" "${target_comm}" 0; then
			fail "threads=${threads} phase=${phase} status did not settle"
		fi
		liveness_path="${liveness_phase1}"
		if [[ "${phase}" == "2" ]]; then
			liveness_path="${liveness_phase2}"
		fi
		if ! snapshot_liveness "phase${phase}" "${target_pid}" "${target_log}" \
			"${liveness_path}"; then
			fail "threads=${threads} phase=${phase} producer liveness evidence is incomplete"
		fi
		if ! snapshot_producers "phase${phase}" "${target_pid}" "${target_log}" \
			"${current_marker}" "${artifacts_path}"; then
			fail "threads=${threads} phase=${phase} producer artifacts are incomplete"
		fi
	done

	kill -CONT "${target_pid}"
	set +e
	wait "${target_pid}"
	target_rc=$?
	set -e
	target_pid=""
	if [[ "${target_rc}" -ne 0 ]] || ! grep -q '^complete ' "${target_log}"; then
		cat "${target_log}" >&2 || true
		fail "threads=${threads} target exit was not clean"
	fi
	if ! wait_stable_status "${status_settled}" "${case_dir}" "${target_comm}" 1; then
		fail "threads=${threads} final capture status did not settle"
	fi
	if ! snapshot_final final "${current_marker}" "${artifacts_final}"; then
		fail "threads=${threads} final raw artifacts are incomplete"
	fi

	set +e
	kill -TERM "${nodrop_child_pid}" 2>/dev/null
	wait "${nodrop_pid}"
	nodrop_rc=$?
	set -e
	nodrop_child_pid=""
	nodrop_pid=""
	if [[ "${nodrop_rc}" -ne 0 ]]; then
		cat "${nodrop_log}" >&2 || true
		fail "threads=${threads} capture exited with ${nodrop_rc}"
	fi
	if grep -Eiq "${MONITOR_BAD_RE}" "${target_log}" "${nodrop_log}"; then
		grep -Ein "${MONITOR_BAD_RE}" "${target_log}" "${nodrop_log}" >&2
		fail "threads=${threads} logs contain a monitor output failure"
	fi

	if [[ "${EXPECT_LUA}" == "1" ]]; then
		checker_args+=(--expect-lua)
	fi
	python3 "${CHECKER}" "${checker_args[@]}" \
		--target-log "${target_log}" \
		--status-ready "${status_ready}" \
		--status-phase1 "${status_phase1}" \
		--status-phase2 "${status_phase2}" \
		--status-settled "${status_settled}" \
		--liveness-phase1 "${liveness_phase1}" \
		--liveness-phase2 "${liveness_phase2}" \
		--artifacts-phase1 "${artifacts_phase1}" \
		--artifacts-phase2 "${artifacts_phase2}" \
		--artifacts-final "${artifacts_final}" \
		--nodrop-log "${nodrop_log}" \
		--proof-output "${verification_proof}"

	: >"${case_dir}/raw.samples.log"
	while IFS=$'\t' read -r phase tid path device inode bytes lines sha256; do
		[[ "${phase}" == "phase" ]] && continue
		{
			echo "== ${path} first =="
			head -n 2 "${path}"
			echo "== ${path} last =="
			tail -n 2 "${path}"
		} >>"${case_dir}/raw.samples.log"
		rm -f -- "${path}"
	done <"${artifacts_final}"
	rm -f "${current_marker}"
	current_marker=""
}

if [[ "$(id -u)" -ne 0 ]]; then
	fail "watermark smoke requires root inside the disposable Guest"
fi
require_positive_integer WATERMARK_TIMEOUT_SEC "${TIMEOUT_SEC}"
require_positive_integer WATERMARK_READY_TIMEOUT_SEC "${READY_TIMEOUT_SEC}"
[[ "${EXPECT_LUA}" == "0" || "${EXPECT_LUA}" == "1" ]] ||
	fail "WATERMARK_EXPECT_LUA must be 0 or 1"
getent passwd "${TARGET_UID}" >/dev/null || fail "target uid ${TARGET_UID} does not exist"
[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf module: ${NODROP_BPF_KO}"
[[ -x "${TARGET_BIN}" ]] || fail "missing watermark target: ${TARGET_BIN}"
[[ -x "${CHECKER}" || -r "${CHECKER}" ]] || fail "missing watermark checker: ${CHECKER}"

rm -rf "${EVIDENCE_DIR}"
mkdir -p "${EVIDENCE_DIR}" "${STORE_DIR}"
chown root:root "${STORE_DIR}"
chmod 1777 "${STORE_DIR}"
dmesg >"${EVIDENCE_DIR}/dmesg.before.log"
if [[ -n "${initial_module}" ]]; then
	if [[ "${NODROP_BPF_ALLOW_MODULE_RELOAD}" != "1" ]]; then
		fail "nodrop_bpf is already loaded; set ALLOW_MODULE_RELOAD=1 for the Guest"
	fi
	rmmod nodrop_bpf
fi
insmod "${NODROP_BPF_KO}"
module_owned=1
[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing after module load"

run_case 1
run_case 2
