#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
EVIDENCE_DIR="${RAW_OUTPUT_FAILURE_EVIDENCE_DIR:-/tmp/nodrop-raw-output-failure-smoke}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-${BUILD_DIR}/scripts/tests/nodrop_watermark_target}"
CHECKER="${ROOT_DIR}/scripts/tests/check_raw_output_failure_smoke.py"
TARGET_UID="${TARGET_UID:-1000}"
TIMEOUT_SEC="${RAW_OUTPUT_FAILURE_TIMEOUT_SEC:-90}"
READY_TIMEOUT_SEC="${RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC:-20}"

TARGET_LOG="${EVIDENCE_DIR}/target.log"
NODROP_LOG="${EVIDENCE_DIR}/nodrop.log"
STATUS_READY="${EVIDENCE_DIR}/status.ready.json"
STATUS_PHASE1="${EVIDENCE_DIR}/status.phase1.json"
STATUS_PHASE2="${EVIDENCE_DIR}/status.phase2.json"
STATUS_SETTLED="${EVIDENCE_DIR}/status.settled.json"
STATUS_DISABLED="${EVIDENCE_DIR}/status.disabled.json"
PROCESS_PHASE1="${EVIDENCE_DIR}/process.phase1.json"
PROCESS_RESTRICTED="${EVIDENCE_DIR}/process.restricted.json"
PROCESS_PHASE2="${EVIDENCE_DIR}/process.phase2.json"
PROCESS_RESTORED="${EVIDENCE_DIR}/process.restored.json"
ARTIFACT_PHASE1="${EVIDENCE_DIR}/artifact.phase1.tsv"
ARTIFACT_PHASE2="${EVIDENCE_DIR}/artifact.phase2.tsv"
ARTIFACT_FINAL="${EVIDENCE_DIR}/artifact.final.tsv"
DMESG_BEFORE="${EVIDENCE_DIR}/dmesg.before.log"
DMESG_AFTER="${EVIDENCE_DIR}/dmesg.after.log"
DMESG_DELTA="${EVIDENCE_DIR}/dmesg.delta.log"
LIFECYCLE="${EVIDENCE_DIR}/lifecycle.env"
PROOF_OUTPUT="${EVIDENCE_DIR}/verification.json"
RAW_SAMPLES="${EVIDENCE_DIR}/raw.samples.log"

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

require_positive_integer()
{
	local name="$1"
	local value="$2"

	[[ "${value}" =~ ^[1-9][0-9]*$ ]] ||
		fail "${name} must be a positive integer"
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
			read -r child_pid _ <"/proc/${parent_pid}/task/${parent_pid}/children" ||
				true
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

status_matches()
{
	local path="$1"
	local target_comm="$2"
	local expectation="$3"

	python3 - "${path}" "${target_comm}" "${expectation}" <<'PY'
import json
import sys

path, target_comm, expectation = sys.argv[1:]
with open(path, encoding="utf-8") as stream:
    status = json.load(stream)

def integer(key):
    value = status.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemExit(1)
    return value

if expectation == "disabled":
    for key in (
        "enabled", "runtime_state", "kfunc_ready", "threadlet_ready",
        "nodrop_bpf_gate", "active_threads", "threadlet_active_threads",
        "last_error_code", "invariant_violation",
    ):
        if integer(key) != 0:
            raise SystemExit(1)
    if "collector_alive" in status and integer("collector_alive") != 0:
        raise SystemExit(1)
    raise SystemExit(0)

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
):
    if integer(key) != 0:
        raise SystemExit(1)
failed = expectation in ("failed", "settled")
if integer("last_error_code") != (-5 if failed else 0):
    raise SystemExit(1)
if integer("invariant_violation") != (1 if failed else 0):
    raise SystemExit(1)
if expectation == "settled":
    if integer("active_threads") != 0 or integer("threadlet_active_threads") != 0:
        raise SystemExit(1)
PY
}

wait_stable_status()
{
	local output="$1"
	local target_comm="$2"
	local expectation="$3"
	local candidate="${output%.json}.candidate.tmp.json"
	local previous="${output%.json}.previous.tmp.json"
	local attempts=$((READY_TIMEOUT_SEC * 10))

	rm -f "${candidate}" "${previous}" "${output}"
	for ((attempt = 0; attempt < attempts; ++attempt)); do
		"${CTL_BIN}" status --json >"${candidate}" 2>/dev/null || true
		if [[ -s "${candidate}" ]] &&
		   status_matches "${candidate}" "${target_comm}" "${expectation}"; then
			if [[ -f "${previous}" ]] && cmp -s "${previous}" "${candidate}"; then
				mv "${candidate}" "${output}"
				rm -f "${previous}"
				return 0
			fi
			cp -a "${candidate}" "${previous}"
		else
			rm -f "${previous}"
		fi
		sleep 0.1
	done
	rm -f "${candidate}" "${previous}"
	return 1
}

producer_tid_from_log()
{
	local ready_line

	ready_line="$(grep -m1 '^ready ' "${TARGET_LOG}")" || return 1
	ready_line="${ready_line##* tids=}"
	[[ "${ready_line}" =~ ^[1-9][0-9]*$ ]] || return 1
	echo "${ready_line}"
}

discover_producer_path()
{
	local tid="$1"
	local marker="$2"
	local -a matches

	mapfile -t matches < <(
		find "${STORE_DIR}" -maxdepth 1 -type f -name "${tid}-*.buf" \
			-newer "${marker}" -print | sort
	)
	[[ "${#matches[@]}" -eq 1 ]] || return 1
	echo "${matches[0]}"
}

snapshot_artifact()
{
	local phase="$1"
	local tid="$2"
	local path="$3"
	local output="$4"
	local device inode uid mode bytes lines digest

	[[ -f "${path}" ]] || return 1
	read -r device inode uid mode bytes < <(stat -c '%d %i %u 0%a %s' "${path}")
	lines="$(wc -l <"${path}")"
	digest="$(sha256sum "${path}" | awk '{print $1}')"
	[[ "${bytes}" -gt 0 && "${lines}" -gt 0 ]] || return 1
	{
		printf 'phase\ttid\tpath\tdevice\tinode\tuid\tmode\tbytes\tlines\tsha256\n'
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
			"${phase}" "${tid}" "${path}" "${device}" "${inode}" "${uid}" \
			"${mode}" "${bytes}" "${lines}" "${digest}"
	} >"${output}"
}

snapshot_process()
{
	local phase="$1"
	local target_pid="$2"
	local tid="$3"
	local raw_path="$4"
	local output="$5"

	python3 - "${phase}" "${target_pid}" "${tid}" "${raw_path}" "${output}" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

phase, target_pid_text, tid_text, raw_path_text, output_text = sys.argv[1:]
target_pid = int(target_pid_text)
tid = int(tid_text)
raw_path = Path(raw_path_text)
output = Path(output_text)
proc_path = Path(f"/proc/{target_pid}/task/{tid}")
stat_text = (proc_path / "stat").read_text(encoding="utf-8", errors="strict").strip()
status_text = (proc_path / "status").read_text(encoding="utf-8", errors="strict")
closing = stat_text.rfind(")")
if closing < 0:
    raise SystemExit("malformed /proc stat")
fields = stat_text[closing + 2 :].split()
if len(fields) < 20:
    raise SystemExit("short /proc stat")
state = fields[0]
start_ticks = fields[19]

uids = None
cap_eff = None
for line in status_text.splitlines():
    if line.startswith("Uid:"):
        values = line.split()[1:]
        if len(values) != 4:
            raise SystemExit("malformed Uid line")
        uids = {
            "real": int(values[0]),
            "effective": int(values[1]),
            "saved": int(values[2]),
            "fs": int(values[3]),
        }
    elif line.startswith("CapEff:"):
        cap_eff = line.split()[1]
if uids is None or cap_eff is None:
    raise SystemExit("missing process credentials")

matching = []
for fd_path in sorted(Path(f"/proc/{target_pid}/fd").iterdir(), key=lambda p: int(p.name)):
    try:
        target = os.readlink(fd_path)
    except OSError:
        continue
    if target == str(raw_path) or target == f"{raw_path} (deleted)":
        matching.append({"fd": int(fd_path.name), "target": target})

status_value = raw_path.stat()
digest = hashlib.sha256()
lines = 0
with raw_path.open("rb") as stream:
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        digest.update(chunk)
        lines += chunk.count(b"\n")

payload = {
    "schema": "nodrop.raw-output-failure.process/v1",
    "phase": phase,
    "target_pid": target_pid,
    "tid": tid,
    "proc_path": str(proc_path),
    "state": state,
    "start_ticks": start_ticks,
    "uids": uids,
    "cap_eff": cap_eff,
    "matching_output_fds": matching,
    "file": {
        "path": str(raw_path),
        "device": status_value.st_dev,
        "inode": status_value.st_ino,
        "uid": status_value.st_uid,
        "mode": f"0{stat.S_IMODE(status_value.st_mode):03o}",
        "bytes": status_value.st_size,
        "lines": lines,
        "sha256": digest.hexdigest(),
    },
}
temporary = output.with_name(f".{output.name}.tmp")
temporary.write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
os.replace(temporary, output)
PY
}

make_dmesg_delta()
{
	python3 - "${DMESG_BEFORE}" "${DMESG_AFTER}" "${DMESG_DELTA}" <<'PY'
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
}

target_pid=""
nodrop_pid=""
nodrop_child_pid=""
producer_path=""
current_marker=""
module_owned=0
completed=0
initial_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
initial_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
initial_taint="$(< /proc/sys/kernel/tainted)"

cleanup()
{
	local original_rc=$?

	trap - EXIT
	set +e
	if [[ -n "${producer_path}" && -e "${producer_path}" ]]; then
		chmod 0600 "${producer_path}" 2>/dev/null || true
	fi
	if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
		kill -CONT "${target_pid}" 2>/dev/null
		kill -TERM "${target_pid}" 2>/dev/null
		wait "${target_pid}" 2>/dev/null
	fi
	if [[ -n "${nodrop_child_pid}" ]] &&
	   kill -0 "${nodrop_child_pid}" 2>/dev/null; then
		kill -TERM "${nodrop_child_pid}" 2>/dev/null
	fi
	if [[ -n "${nodrop_pid}" ]]; then
		wait "${nodrop_pid}" 2>/dev/null
	fi
	if [[ "${module_owned}" == "1" ]]; then
		rmmod nodrop_bpf >/dev/null 2>&1 || true
	fi
	[[ -z "${current_marker}" ]] || rm -f "${current_marker}"
	if [[ "${completed}" != "1" ]]; then
		echo "FAIL: raw-output failure smoke did not complete; partial evidence=${EVIDENCE_DIR}" >&2
	fi
	exit "${original_rc}"
}
trap cleanup EXIT

if [[ "$(id -u)" -ne 0 ]]; then
	fail "raw-output failure smoke requires root inside the disposable Guest"
fi
require_positive_integer RAW_OUTPUT_FAILURE_TIMEOUT_SEC "${TIMEOUT_SEC}"
require_positive_integer RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC "${READY_TIMEOUT_SEC}"
getent passwd "${TARGET_UID}" >/dev/null ||
	fail "target uid ${TARGET_UID} does not exist"
[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf module: ${NODROP_BPF_KO}"
[[ -x "${TARGET_BIN}" ]] || fail "missing watermark target: ${TARGET_BIN}"
[[ -r "${CHECKER}" ]] || fail "missing raw-output failure checker: ${CHECKER}"
[[ -z "${initial_module}" ]] ||
	fail "clean Guest required, but nodrop_bpf is already loaded"
[[ -z "${initial_collectors}" ]] ||
	fail "clean Guest required, but collector is already active: ${initial_collectors}"

rm -rf "${EVIDENCE_DIR}"
mkdir -p "${EVIDENCE_DIR}" "${STORE_DIR}"
chown root:root "${STORE_DIR}"
chmod 1777 "${STORE_DIR}"
dmesg >"${DMESG_BEFORE}"

insmod "${NODROP_BPF_KO}"
module_owned=1
[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing after module load"

current_marker="$(mktemp "/tmp/nodrop-raw-output-failure.XXXXXX")"
setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
	"${TARGET_BIN}" --threads 1 >"${TARGET_LOG}" 2>&1 &
target_pid=$!
if ! wait_stopped_with_marker "${target_pid}" "${TARGET_LOG}" '^ready '; then
	cat "${TARGET_LOG}" >&2 || true
	fail "target did not reach the initial stop"
fi
target_comm="$(tr -d '\n' <"/proc/${target_pid}/comm")"
[[ -n "${target_comm}" ]] || fail "target comm is empty"
producer_tid="$(producer_tid_from_log)" ||
	fail "cannot identify the producer TID"

timeout --signal=TERM --kill-after=5 "${TIMEOUT_SEC}s" \
	"${NODROP_BIN}" --live --comm "${target_comm}" --uid "${TARGET_UID}" \
	--data-snaplen 80 --duration-sec 0 --stats-interval-sec 0 \
	>"${NODROP_LOG}" 2>&1 &
nodrop_pid=$!
nodrop_child_pid="$(wait_timeout_child "${nodrop_pid}")" || {
	cat "${NODROP_LOG}" >&2 || true
	fail "collector child did not start"
}
wait_stable_status "${STATUS_READY}" "${target_comm}" healthy ||
	fail "capture did not reach the healthy ready gate"

kill -CONT "${target_pid}"
wait_stopped_with_marker "${target_pid}" "${TARGET_LOG}" '^checkpoint phase=1 ' ||
	fail "target did not reach phase 1 checkpoint"
wait_stable_status "${STATUS_PHASE1}" "${target_comm}" healthy ||
	fail "phase 1 status did not settle healthy"
producer_path="$(discover_producer_path "${producer_tid}" "${current_marker}")" ||
	fail "cannot identify the bound producer raw file"
snapshot_artifact phase1 "${producer_tid}" "${producer_path}" "${ARTIFACT_PHASE1}" ||
	fail "phase 1 artifact snapshot failed"
snapshot_process phase1 "${target_pid}" "${producer_tid}" "${producer_path}" \
	"${PROCESS_PHASE1}" ||
	fail "phase 1 process snapshot failed"

chmod 0400 "${producer_path}"
snapshot_process restricted "${target_pid}" "${producer_tid}" "${producer_path}" \
	"${PROCESS_RESTRICTED}" ||
	fail "restricted process snapshot failed"

kill -CONT "${target_pid}"
wait_stopped_with_marker "${target_pid}" "${TARGET_LOG}" '^checkpoint phase=2 ' ||
	fail "target did not restore context and reach phase 2 checkpoint"
wait_stable_status "${STATUS_PHASE2}" "${target_comm}" failed ||
	fail "phase 2 did not expose -EIO and invariant evidence"
snapshot_artifact phase2 "${producer_tid}" "${producer_path}" "${ARTIFACT_PHASE2}" ||
	fail "phase 2 artifact snapshot failed"
snapshot_process phase2 "${target_pid}" "${producer_tid}" "${producer_path}" \
	"${PROCESS_PHASE2}" ||
	fail "phase 2 process snapshot failed"

chmod 0600 "${producer_path}"
file_mode_restored=1
snapshot_process restored "${target_pid}" "${producer_tid}" "${producer_path}" \
	"${PROCESS_RESTORED}" ||
	fail "restored process snapshot failed"

kill -CONT "${target_pid}"
set +e
wait "${target_pid}"
target_rc=$?
set -e
target_pid=""
if [[ "${target_rc}" -ne 0 ]] || ! grep -q '^complete ' "${TARGET_LOG}"; then
	cat "${TARGET_LOG}" >&2 || true
	fail "target did not exit cleanly after file mode restoration"
fi
wait_stable_status "${STATUS_SETTLED}" "${target_comm}" settled ||
	fail "settled failure status did not preserve -EIO/invariant evidence"
snapshot_artifact final "${producer_tid}" "${producer_path}" "${ARTIFACT_FINAL}" ||
	fail "final artifact snapshot failed"

collector_stop_requested=1
kill -TERM "${nodrop_child_pid}" 2>/dev/null ||
	fail "collector child was not alive for explicit stop"
set +e
wait "${nodrop_pid}"
collector_rc=$?
set -e
nodrop_child_pid=""
nodrop_pid=""

status_disabled_captured=0
if wait_stable_status "${STATUS_DISABLED}" "${target_comm}" disabled; then
	status_disabled_captured=1
fi

set +e
rmmod nodrop_bpf >"${EVIDENCE_DIR}/rmmod.stdout.log" \
	2>"${EVIDENCE_DIR}/rmmod.stderr.log"
rmmod_rc=$?
set -e
if [[ "${rmmod_rc}" -eq 0 ]]; then
	module_owned=0
fi

dmesg >"${DMESG_AFTER}"
make_dmesg_delta
final_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
final_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
final_taint="$(< /proc/sys/kernel/tainted)"
control_present_final=0
[[ ! -e /proc/nodrop_bpf ]] || control_present_final=1
cat >"${LIFECYCLE}" <<EOF
initial_module=${initial_module:-absent}
initial_collector_pids=${initial_collectors:-none}
initial_taint=${initial_taint}
target_rc=${target_rc}
collector_stop_requested=${collector_stop_requested}
collector_rc=${collector_rc}
status_disabled_captured=${status_disabled_captured}
file_mode_restored=${file_mode_restored}
rmmod_rc=${rmmod_rc}
final_module=${final_module:-absent}
final_collector_pids=${final_collectors:-none}
final_taint=${final_taint}
control_present_final=${control_present_final}
EOF

python3 "${CHECKER}" \
	--target-log "${TARGET_LOG}" \
	--target-comm "${target_comm}" \
	--target-uid "${TARGET_UID}" \
	--status-ready "${STATUS_READY}" \
	--status-phase1 "${STATUS_PHASE1}" \
	--status-phase2 "${STATUS_PHASE2}" \
	--status-settled "${STATUS_SETTLED}" \
	--status-disabled "${STATUS_DISABLED}" \
	--process-phase1 "${PROCESS_PHASE1}" \
	--process-restricted "${PROCESS_RESTRICTED}" \
	--process-phase2 "${PROCESS_PHASE2}" \
	--process-restored "${PROCESS_RESTORED}" \
	--artifact-phase1 "${ARTIFACT_PHASE1}" \
	--artifact-phase2 "${ARTIFACT_PHASE2}" \
	--artifact-final "${ARTIFACT_FINAL}" \
	--nodrop-log "${NODROP_LOG}" \
	--dmesg-delta "${DMESG_DELTA}" \
	--lifecycle "${LIFECYCLE}" \
	--proof-output "${PROOF_OUTPUT}"

{
	echo "== ${producer_path} first =="
	head -n 2 "${producer_path}"
	echo "== ${producer_path} last =="
	tail -n 2 "${producer_path}"
} >"${RAW_SAMPLES}"
rm -f -- "${producer_path}" "${current_marker}"
current_marker=""
producer_path=""
completed=1
trap - EXIT
echo "PASS: raw-output EACCES failure preserves context and teardown safety"
echo "evidence=${EVIDENCE_DIR}"
