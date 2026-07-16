#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
STORE_DIR="${STORE_DIR:-/tmp/nodrop}"
EVIDENCE_DIR="${ARMED_STOP_EVIDENCE_DIR:-/tmp/nodrop-armed-stop-smoke}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
CTL_BIN="${CTL_BIN:-${BUILD_DIR}/nodrop_bpf_ctl}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-${BUILD_DIR}/scripts/tests/nodrop_armed_stop_target}"
CHECKER="${ROOT_DIR}/scripts/tests/check_armed_stop_smoke.py"
TARGET_UID="${TARGET_UID:-1000}"
PROBE_CALLS="${ARMED_STOP_PROBE_CALLS:-256}"
READY_TIMEOUT_SEC="${ARMED_STOP_READY_TIMEOUT_SEC:-15}"
STOP_TIMEOUT_SEC="${ARMED_STOP_TIMEOUT_SEC:-12}"
EXPECT_LUA="${ARMED_STOP_EXPECT_LUA:-0}"

STATE_FILE="${EVIDENCE_DIR}/ctl.state"
STATS_FILE="${EVIDENCE_DIR}/collector.stats.env"
COLLECTOR_LOG="${EVIDENCE_DIR}/collector.log"
TARGET_LOG="${EVIDENCE_DIR}/target.log"
START_STDOUT="${EVIDENCE_DIR}/start.stdout.log"
START_STDERR="${EVIDENCE_DIR}/start.stderr.log"
STOP_STDOUT="${EVIDENCE_DIR}/stop.stdout.log"
STOP_STDERR="${EVIDENCE_DIR}/stop.stderr.log"
FIRST_STOP_STDOUT="${EVIDENCE_DIR}/stop-first.stdout.log"
FIRST_STOP_STDERR="${EVIDENCE_DIR}/stop-first.stderr.log"
LIFECYCLE_FILE="${EVIDENCE_DIR}/lifecycle.env"
DMESG_BEFORE="${EVIDENCE_DIR}/dmesg.before.log"
DMESG_AFTER="${EVIDENCE_DIR}/dmesg.after.log"
DMESG_DELTA="${EVIDENCE_DIR}/dmesg.delta.log"
BUF_LIST="${EVIDENCE_DIR}/buf.list"
MARKER_FILE="${EVIDENCE_DIR}/output.marker"
STATE_ACTIVE_COPY="${EVIDENCE_DIR}/state.active.env"
RECEIPT_COPY="${EVIDENCE_DIR}/collector.completion.env"
STATUS_POST_MONITOR="${EVIDENCE_DIR}/status.post-monitor.json"
ARMED_POST_MONITOR="${EVIDENCE_DIR}/armed.post-monitor.json"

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

wait_log_pattern()
{
	local path="$1"
	local pattern="$2"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		if [[ -f "${path}" ]] && grep -Eq -- "${pattern}" "${path}"; then
			return 0
		fi
		sleep 0.02
	done
	return 1
}

wait_pid_exit()
{
	local pid="$1"
	local timeout_sec="$2"
	local attempts=$((timeout_sec * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		local state=""

		state="$(awk '{print $3}' "/proc/${pid}/stat" 2>/dev/null || true)"
		if ! kill -0 "${pid}" 2>/dev/null || [[ "${state}" == "Z" ]]; then
			return 0
		fi
		sleep 0.02
	done
	return 1
}

pid_running()
{
	local pid="$1"
	local state=""

	kill -0 "${pid}" 2>/dev/null || return 1
	state="$(awk '{print $3}' "/proc/${pid}/stat" 2>/dev/null || true)"
	[[ "${state}" != "Z" ]]
}

wait_tid_read()
{
	local pid="$1"
	local tid="$2"
	local syscall_nr="$3"
	local fd="$4"
	local output="$5"
	local attempts=$((READY_TIMEOUT_SEC * 50))

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		if [[ ! -r "/proc/${pid}/task/${tid}/syscall" ]]; then
			return 1
		fi
		cat "/proc/${pid}/task/${tid}/syscall" >"${output}.candidate" 2>/dev/null || true
		if python3 - "${output}.candidate" "${syscall_nr}" "${fd}" <<'PY'
import sys
from pathlib import Path

path, wanted_nr, wanted_fd = sys.argv[1:]
fields = Path(path).read_text(encoding="utf-8", errors="replace").split()
if len(fields) < 2 or fields[0] == "running":
    raise SystemExit(1)
try:
    nr = int(fields[0], 0)
    fd = int(fields[1], 0)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if (nr, fd) == (int(wanted_nr), int(wanted_fd)) else 1)
PY
		then
			mv "${output}.candidate" "${output}"
			return 0
		fi
		sleep 0.02
	done
	rm -f "${output}.candidate"
	return 1
}

capture_status()
{
	local output="$1"

	"${CTL_BIN}" status --state-file "${STATE_FILE}" --json >"${output}"
	python3 "${CHECKER}" --status-only --status-file "${output}" \
		--expected-comm "${target_comm}" >/dev/null
}

find_owned_armed_map()
{
	local collector="$1"
	local maps_json="$2"

	bpftool -j map show >"${maps_json}"
	python3 - "${collector}" "${maps_json}" <<'PY'
import json
import re
import sys
from pathlib import Path

pid = int(sys.argv[1])
maps = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
owned = set()
for path in Path(f"/proc/{pid}/fdinfo").glob("*"):
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        continue
    match = re.search(r"^map_id:\s*(\d+)\s*$", text, re.MULTILINE)
    if match:
        owned.add(int(match.group(1)))
structural = [
    row for row in maps
    if isinstance(row, dict)
    and str(row.get("name", "")).startswith("nodrop_bpf_arme")
    and row.get("type") == "hash"
    and int(row.get("bytes_key", row.get("key", -1))) == 4
    and int(row.get("bytes_value", row.get("value", -1))) == 1
    and int(row.get("max_entries", -1)) == 16384
]
candidates = [row for row in structural if int(row.get("id", -1)) in owned]
if not candidates and not owned:
    candidates = structural
if len(candidates) != 1:
    raise SystemExit(f"expected one collector-owned armed map, saw {candidates}")
print(candidates[0]["id"])
PY
}

dump_armed_exact()
{
	local output="$1"
	shift
	local tids=("$@")
	local attempts=$((READY_TIMEOUT_SEC * 50))
	local checker_args=()
	local tid

	((${#tids[@]} > 0)) || return 1
	for tid in "${tids[@]}"; do
		checker_args+=(--expect-tid "${tid}")
	done

	for ((attempt = 0; attempt < attempts; ++attempt)); do
		if bpftool -j map dump id "${armed_map_id}" >"${output}.candidate" 2>/dev/null; then
			if python3 "${CHECKER}" --map-only --map-file "${output}.candidate" \
				"${checker_args[@]}" >"${output}.check.candidate.log" 2>&1; then
				mv "${output}.candidate" "${output}"
				rm -f "${output}.last" "${output}.check.log" \
					"${output}.check.candidate.log"
				return 0
			fi
			mv "${output}.candidate" "${output}.last"
			mv "${output}.check.candidate.log" "${output}.check.log"
		fi
		sleep 0.02
	done
	rm -f "${output}.candidate" "${output}.check.candidate.log"
	return 1
}

capture_lua_post_monitor_status()
{
	local output="$1"

	"${CTL_BIN}" status --state-file "${STATE_FILE}" --json >"${output}"
	python3 "${CHECKER}" --lua-post-status-only --status-file "${output}" \
		--expected-comm "${target_comm}" >/dev/null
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
    max_overlap = min(len(before), len(after))
    for size in range(max_overlap, 0, -1):
        if before[-size:] == after[:size]:
            overlap = size
            break
    delta = after[overlap:]
delta_path.write_text("\n".join(delta) + ("\n" if delta else ""), encoding="utf-8")
PY
}

target_pid=""
collector_pid=""
stop_pid=""
module_owned=0
completed=0
stop_rc=1
first_stop_rc=1
target_rc=1
rmmod_rc=1
stop_alive_pending=0
stop_alive_pending_stable=0
collector_alive_pending=0
collector_alive_after_probe=0
collector_alive_after_first_stop=0
state_present_after_first_stop=0
completion_receipt_present=0
initial_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
initial_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
initial_taint="$(< /proc/sys/kernel/tainted)"

cleanup()
{
	local original_rc=$?

	trap - EXIT
	set +e
	if [[ "${completed}" != "1" ]]; then
		if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
			kill -USR1 "${target_pid}" 2>/dev/null
			kill -USR2 "${target_pid}" 2>/dev/null
			kill -HUP "${target_pid}" 2>/dev/null
			kill -WINCH "${target_pid}" 2>/dev/null
			sleep 0.1
			kill -TERM "${target_pid}" 2>/dev/null
		fi
		if [[ -n "${stop_pid}" ]]; then
			wait_pid_exit "${stop_pid}" 6 || true
			wait "${stop_pid}" 2>/dev/null || true
		fi
		if [[ -n "${collector_pid}" ]] && kill -0 "${collector_pid}" 2>/dev/null; then
			kill -TERM "${collector_pid}" 2>/dev/null
			for _ in $(seq 1 100); do
				kill -0 "${collector_pid}" 2>/dev/null || break
				sleep 0.02
			done
		fi
		if [[ -n "${target_pid}" ]]; then
			wait "${target_pid}" 2>/dev/null || true
		fi
	fi
	if [[ "${module_owned}" == "1" ]] &&
	   ! pgrep -f '[n]odrop(_bpf_collector)? .*--live' >/dev/null 2>&1; then
		rmmod nodrop_bpf >/dev/null 2>&1 || true
	fi
	exit "${original_rc}"
}
trap cleanup EXIT

if [[ "$(id -u)" -ne 0 ]]; then
	fail "armed-stop smoke requires root inside the disposable Guest"
fi
require_positive_integer ARMED_STOP_PROBE_CALLS "${PROBE_CALLS}"
require_positive_integer ARMED_STOP_READY_TIMEOUT_SEC "${READY_TIMEOUT_SEC}"
require_positive_integer ARMED_STOP_TIMEOUT_SEC "${STOP_TIMEOUT_SEC}"
[[ "${EXPECT_LUA}" == "0" || "${EXPECT_LUA}" == "1" ]] ||
	fail "ARMED_STOP_EXPECT_LUA must be 0 or 1"
getent passwd "${TARGET_UID}" >/dev/null || fail "target uid ${TARGET_UID} does not exist"
[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -x "${CTL_BIN}" ]] || fail "missing nodrop_bpf_ctl binary: ${CTL_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf module: ${NODROP_BPF_KO}"
[[ -x "${TARGET_BIN}" ]] || fail "missing armed-stop target: ${TARGET_BIN}"
[[ -x "${CHECKER}" ]] || fail "missing armed-stop checker: ${CHECKER}"
command -v bpftool >/dev/null || fail "bpftool is required inside the Guest"
command -v setpriv >/dev/null || fail "setpriv is required inside the Guest"
[[ -z "${initial_collectors}" ]] || fail "collector already active: ${initial_collectors}"
[[ -z "${initial_module}" ]] || fail "nodrop_bpf is already loaded; use a clean Guest snapshot"

rm -rf "${EVIDENCE_DIR}"
mkdir -p "${EVIDENCE_DIR}/buf" "${EVIDENCE_DIR}/user" "${STORE_DIR}"
chmod 1777 "${STORE_DIR}"
dmesg >"${DMESG_BEFORE}"
touch "${MARKER_FILE}"

insmod "${NODROP_BPF_KO}"
module_owned=1
[[ -e /proc/nodrop_bpf ]] || fail "/proc/nodrop_bpf is missing after module load"

target_args=(--probe-calls "${PROBE_CALLS}")
if [[ "${EXPECT_LUA}" == "1" ]]; then
	target_args+=(--post-monitor-guard)
fi
setpriv --reuid "${TARGET_UID}" --regid "${TARGET_UID}" --init-groups \
	"${TARGET_BIN}" "${target_args[@]}" >"${TARGET_LOG}" 2>&1 &
target_pid=$!
wait_log_pattern "${TARGET_LOG}" '^ready pid=' || {
	cat "${TARGET_LOG}" >&2 || true
	fail "target did not publish readiness"
}

read -r reported_pid blocker_tid probe_tid blocker_gate_fd blocker_release_fd \
	probe_gate_fd read_syscall target_probe_calls target_comm < <(
	python3 - "${TARGET_LOG}" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
match = re.search(
    r"^ready pid=(\d+) blocker_tid=(\d+) probe_tid=(\d+) "
    r"blocker_gate_fd=(\d+) blocker_release_fd=(\d+) probe_gate_fd=(\d+) "
    r"read_syscall=(\d+) probe_calls=(\d+) comm=(\S+)$",
    text,
    re.MULTILINE,
)
if match is None:
    raise SystemExit(1)
print(*match.groups())
PY
)
[[ "${reported_pid}" == "${target_pid}" ]] || fail "target PID marker mismatch"
[[ "${target_probe_calls}" == "${PROBE_CALLS}" ]] || fail "target probe count mismatch"
guard_tid=""
guard_gate_fd=""
guard_release_fd=""
if [[ "${EXPECT_LUA}" == "1" ]]; then
	read -r guard_tid guard_gate_fd guard_release_fd < <(
		python3 - "${TARGET_LOG}" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(encoding="utf-8", errors="replace")
match = re.search(
    r"^lua-guard-ready tid=(\d+) gate_fd=(\d+) release_fd=(\d+)$",
    text,
    re.MULTILINE,
)
if match is None:
    raise SystemExit(1)
print(*match.groups())
PY
	)
	[[ -n "${guard_tid}" && "${guard_tid}" != "${blocker_tid}" &&
	   "${guard_tid}" != "${probe_tid}" ]] || fail "invalid Lua guard identity"
fi
wait_tid_read "${target_pid}" "${blocker_tid}" "${read_syscall}" \
	"${blocker_gate_fd}" "${EVIDENCE_DIR}/blocker.preattach.syscall" ||
	fail "blocker gate read was not entered before capture"
wait_tid_read "${target_pid}" "${probe_tid}" "${read_syscall}" \
	"${probe_gate_fd}" "${EVIDENCE_DIR}/probe.preattach.syscall" ||
	fail "probe gate read was not entered before capture"
if [[ "${EXPECT_LUA}" == "1" ]]; then
	wait_tid_read "${target_pid}" "${guard_tid}" "${read_syscall}" \
		"${guard_gate_fd}" "${EVIDENCE_DIR}/guard.preattach.syscall" ||
		fail "Lua guard gate read was not entered before capture"
fi

"${CTL_BIN}" start --name "${target_comm}" --state-file "${STATE_FILE}" \
	--stats-file "${STATS_FILE}" --log-file "${COLLECTOR_LOG}" \
	--output-dir "${EVIDENCE_DIR}/user" --nodrop-bin "${NODROP_BIN}" \
	>"${START_STDOUT}" 2>"${START_STDERR}"

ready=0
for ((attempt = 0; attempt < READY_TIMEOUT_SEC * 10; ++attempt)); do
	if capture_status "${EVIDENCE_DIR}/status.ready.candidate.json" 2>/dev/null; then
		mv "${EVIDENCE_DIR}/status.ready.candidate.json" \
			"${EVIDENCE_DIR}/status.ready.json"
		ready=1
		break
	fi
	sleep 0.1
done
[[ "${ready}" == "1" ]] || fail "collector did not reach the open core gate"
collector_pid="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["collector_pid"])' \
	"${EVIDENCE_DIR}/status.ready.json")"
kill -0 "${collector_pid}" 2>/dev/null || fail "collector PID ${collector_pid} is not alive"
cp -a "${STATE_FILE}" "${STATE_ACTIVE_COPY}"
completion_receipt="$(awk -F= '$1 == "completion_receipt" {print substr($0, index($0, "=") + 1)}' \
	"${STATE_FILE}")"
[[ "${completion_receipt}" == /* ]] || fail "state file does not contain an absolute completion receipt"
armed_map_id="$(find_owned_armed_map "${collector_pid}" "${EVIDENCE_DIR}/maps.attached.json")" ||
	fail "cannot identify collector-owned armed map"
printf '%s\n' "${armed_map_id}" >"${EVIDENCE_DIR}/armed-map-id.txt"

kill -USR1 "${target_pid}"
wait_log_pattern "${TARGET_LOG}" "^blocker-started tid=${blocker_tid}$" ||
	fail "blocker did not enter the captured phase"
if [[ "${EXPECT_LUA}" == "1" ]]; then
	wait_log_pattern "${TARGET_LOG}" "^lua-guard-started tid=${guard_tid}$" ||
		fail "Lua guard did not enter the captured phase"
fi
wait_tid_read "${target_pid}" "${blocker_tid}" "${read_syscall}" \
	"${blocker_release_fd}" "${EVIDENCE_DIR}/blocker.armed.syscall" ||
	fail "blocker did not enter the release read"
armed_tids=("${blocker_tid}")
if [[ "${EXPECT_LUA}" == "1" ]]; then
	wait_tid_read "${target_pid}" "${guard_tid}" "${read_syscall}" \
		"${guard_release_fd}" "${EVIDENCE_DIR}/guard.armed.syscall" ||
		fail "Lua guard did not enter the release read"
	armed_tids+=("${guard_tid}")
fi
dump_armed_exact "${EVIDENCE_DIR}/armed.before-stop.json" "${armed_tids[@]}" ||
	fail "captured blocker set did not match the armed entries"
capture_status "${EVIDENCE_DIR}/status.armed.json" ||
	fail "core gate was not healthy with the blocker armed"

"${CTL_BIN}" stop --state-file "${STATE_FILE}" \
	>"${FIRST_STOP_STDOUT}" 2>"${FIRST_STOP_STDERR}" &
stop_pid=$!
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-bpf-drain=admission-closed$' ||
	fail "collector did not close admission"
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-bpf-drain=enter-critical-zero$' ||
	fail "collector did not drain sys_enter critical sections"
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-bpf-drain=sys-enter-detached$' ||
	fail "collector did not detach sys_enter"
if [[ "${EXPECT_LUA}" == "1" ]]; then
	wait_log_pattern "${COLLECTOR_LOG}" \
		"^nodrop-bpf-drain=armed-wait tid=(${blocker_tid}|${guard_tid})$" ||
		fail "collector did not wait for the armed Lua blocker set"
else
	wait_log_pattern "${COLLECTOR_LOG}" \
		"^nodrop-bpf-drain=armed-wait tid=${blocker_tid}$" ||
		fail "collector did not wait for the armed blocker"
fi
pid_running "${stop_pid}" || fail "control stop completed while blocker was armed"
stop_alive_pending=1
pid_running "${collector_pid}" || fail "collector exited while blocker was armed"
collector_alive_pending=1
dump_armed_exact "${EVIDENCE_DIR}/armed.pending.json" "${armed_tids[@]}" ||
	fail "armed blocker set changed before release"
capture_status "${EVIDENCE_DIR}/status.pending.json" ||
	fail "kernel core gate closed before the armed exit drained"

sleep 0.25
pid_running "${stop_pid}" || fail "control stop did not remain pending"
stop_alive_pending_stable=1
pid_running "${collector_pid}" || fail "collector did not remain alive while draining"
capture_status "${EVIDENCE_DIR}/status.pending-stable.json" ||
	fail "core gate changed while blocker remained armed"

kill -USR2 "${target_pid}"
wait_log_pattern "${TARGET_LOG}" "^probe-complete tid=${probe_tid} calls=${PROBE_CALLS} failures=0$" ||
	fail "post-detach probe did not complete"
sleep 0.1
pid_running "${collector_pid}" || fail "collector exited before blocker release"
collector_alive_after_probe=1
dump_armed_exact "${EVIDENCE_DIR}/armed.after-probe.json" "${armed_tids[@]}" ||
	fail "post-detach probe changed the armed set"
capture_status "${EVIDENCE_DIR}/status.after-probe.json" ||
	fail "post-detach probe changed core capture health or counters"

wait_pid_exit "${stop_pid}" "${STOP_TIMEOUT_SEC}" ||
	fail "first control stop did not return pending while read remained blocked"
set +e
wait "${stop_pid}"
first_stop_rc=$?
set -e
stop_pid=""
[[ "${first_stop_rc}" -eq 75 ]] || {
	cat "${FIRST_STOP_STDERR}" >&2 || true
	fail "first control stop exited with ${first_stop_rc}, expected 75"
}
[[ -f "${STATE_FILE}" ]] || fail "pending stop removed the active state file"
state_present_after_first_stop=1
pid_running "${collector_pid}" || fail "collector exited after pending stop before release"
collector_alive_after_first_stop=1

kill -HUP "${target_pid}"
if [[ "${EXPECT_LUA}" == "1" ]]; then
	wait_log_pattern "${TARGET_LOG}" \
		"^blocker-complete tid=${blocker_tid} read_rc=1 byte=R$" ||
		fail "XSTATE blocker did not complete before the Lua status snapshot"
	wait_tid_read "${target_pid}" "${guard_tid}" "${read_syscall}" \
		"${guard_release_fd}" "${EVIDENCE_DIR}/guard.post-monitor.syscall" ||
		fail "Lua guard did not remain blocked after the XSTATE monitor"
	dump_armed_exact "${ARMED_POST_MONITOR}" "${guard_tid}" ||
		fail "Lua guard was not the sole armed entry after blocker handoff"
	post_monitor_ready=0
	for ((attempt = 0; attempt < READY_TIMEOUT_SEC * 10; ++attempt)); do
		if capture_lua_post_monitor_status \
			"${STATUS_POST_MONITOR}.candidate" 2>/dev/null; then
			mv "${STATUS_POST_MONITOR}.candidate" "${STATUS_POST_MONITOR}"
			post_monitor_ready=1
			break
		fi
		sleep 0.1
	done
	rm -f "${STATUS_POST_MONITOR}.candidate"
	[[ "${post_monitor_ready}" == "1" ]] ||
		fail "Lua did not reach a healthy post-monitor state while the guard was armed"
	kill -WINCH "${target_pid}"
fi
wait_pid_exit "${target_pid}" "${STOP_TIMEOUT_SEC}" || fail "target did not exit after read release"
set +e
wait "${target_pid}"
target_rc=$?
set -e
target_pid=""
[[ "${target_rc}" -eq 0 ]] || fail "target exited with ${target_rc}"

wait_pid_exit "${collector_pid}" "${STOP_TIMEOUT_SEC}" ||
	fail "collector did not finish after armed read release"
[[ -f "${completion_receipt}" ]] || fail "collector completion receipt is missing"
cp -a "${completion_receipt}" "${RECEIPT_COPY}"
completion_receipt_present=1
"${CTL_BIN}" status --state-file "${STATE_FILE}" --json \
	>"${EVIDENCE_DIR}/status.disabled.json"
set +e
"${CTL_BIN}" stop --state-file "${STATE_FILE}" \
	>"${STOP_STDOUT}" 2>"${STOP_STDERR}"
stop_rc=$?
set -e
[[ "${stop_rc}" -eq 0 ]] || {
	cat "${STOP_STDERR}" >&2 || true
	fail "second control stop exited with ${stop_rc}"
}
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-bpf-drain=sys-exit-detached$' ||
	fail "collector did not detach sys_exit"
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-bpf-drain=kernel-stop-complete$' ||
	fail "kernel STOP did not complete"
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-final threadlet seen=' ||
	fail "final threadlet evidence is missing"
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-final stats seen=' ||
	fail "final eBPF evidence is missing"
wait_log_pattern "${COLLECTOR_LOG}" '^nodrop-bpf-drain=runtime-disabled$' ||
	fail "runtime disable marker is missing"
kill -0 "${collector_pid}" 2>/dev/null && fail "collector remained alive after successful stop"

: >"${BUF_LIST}"
while IFS= read -r path; do
	[[ -f "${path}" ]] || continue
	copy="${EVIDENCE_DIR}/buf/${path##*/}"
	cp -a "${path}" "${copy}"
	printf '%s\n' "${copy}" >>"${BUF_LIST}"
done < <(
	find "${STORE_DIR}" -maxdepth 1 -type f -name '*.buf' -newer "${MARKER_FILE}" -print | sort
)

set +e
rmmod nodrop_bpf >"${EVIDENCE_DIR}/rmmod.stdout.log" \
	2>"${EVIDENCE_DIR}/rmmod.stderr.log"
rmmod_rc=$?
set -e
if [[ "${rmmod_rc}" -eq 0 ]]; then
	module_owned=0
fi

final_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
final_collectors="$(pgrep -f '[n]odrop(_bpf_collector)? .*--live' || true)"
final_taint="$(< /proc/sys/kernel/tainted)"
control_present_final=0
[[ ! -e /proc/nodrop_bpf ]] || control_present_final=1
state_file_present_final=0
[[ ! -e "${STATE_FILE}" ]] || state_file_present_final=1
dmesg >"${DMESG_AFTER}"
make_dmesg_delta

cat >"${LIFECYCLE_FILE}" <<EOF
stop_alive_pending=${stop_alive_pending}
stop_alive_pending_stable=${stop_alive_pending_stable}
collector_alive_pending=${collector_alive_pending}
collector_alive_after_probe=${collector_alive_after_probe}
collector_alive_after_first_stop=${collector_alive_after_first_stop}
state_present_after_first_stop=${state_present_after_first_stop}
completion_receipt_present=${completion_receipt_present}
first_stop_rc=${first_stop_rc}
stop_rc=${stop_rc}
target_rc=${target_rc}
initial_module=${initial_module:-absent}
final_module=${final_module:-absent}
initial_collectors=${initial_collectors:-none}
final_collectors=${final_collectors:-none}
initial_taint=${initial_taint}
final_taint=${final_taint}
control_present_final=${control_present_final}
state_file_present_final=${state_file_present_final}
rmmod_rc=${rmmod_rc}
EOF

checker_args=(
	--target-log "${TARGET_LOG}" \
	--collector-log "${COLLECTOR_LOG}" \
	--first-stop-stdout "${FIRST_STOP_STDOUT}" \
	--first-stop-stderr "${FIRST_STOP_STDERR}" \
	--stop-stdout "${STOP_STDOUT}" \
	--stop-stderr "${STOP_STDERR}" \
	--status-ready "${EVIDENCE_DIR}/status.ready.json" \
	--status-armed "${EVIDENCE_DIR}/status.armed.json" \
	--status-pending "${EVIDENCE_DIR}/status.pending.json" \
	--status-pending-stable "${EVIDENCE_DIR}/status.pending-stable.json" \
	--status-after-probe "${EVIDENCE_DIR}/status.after-probe.json" \
	--status-disabled "${EVIDENCE_DIR}/status.disabled.json" \
	--completion-receipt "${RECEIPT_COPY}" \
	--armed-before-stop "${EVIDENCE_DIR}/armed.before-stop.json" \
	--armed-pending "${EVIDENCE_DIR}/armed.pending.json" \
	--armed-after-probe "${EVIDENCE_DIR}/armed.after-probe.json" \
	--buf-files-from "${BUF_LIST}" \
	--lifecycle "${LIFECYCLE_FILE}" \
	--dmesg-delta "${DMESG_DELTA}"
)
if [[ "${EXPECT_LUA}" == "1" ]]; then
	checker_args+=(
		--expect-lua
		--status-post-monitor "${STATUS_POST_MONITOR}"
		--armed-post-monitor "${ARMED_POST_MONITOR}"
	)
fi
python3 "${CHECKER}" "${checker_args[@]}"

completed=1
echo "PASS: armed syscall stop/drain VM regression verified"
echo "evidence=${EVIDENCE_DIR}"
