#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
DEMO_HOLD_SEC="${DEMO_HOLD_SEC:-300}"
NODROP_BPF_MAINTENANCE_WINDOW="${NODROP_BPF_MAINTENANCE_WINDOW:-0}"
PREREQ_STATE_FILE="${PREREQ_STATE_FILE:-/run/nodrop-bpf-observability-prereqs.state}"
SHOWCASE_PROCESSES="${SHOWCASE_PROCESSES:-2}"
SHOWCASE_WARMUP_SEC="${SHOWCASE_WARMUP_SEC:-6}"
SHOWCASE_ERROR_EVERY="${SHOWCASE_ERROR_EVERY:-1000}"
SHOWCASE_LATENCY_INTERVAL_US="${SHOWCASE_LATENCY_INTERVAL_US:-2000}"
SHOWCASE_PRODUCER_INTERVAL_US="${SHOWCASE_PRODUCER_INTERVAL_US:-1667}"
SHOWCASE_ROUND_SEC="${SHOWCASE_ROUND_SEC:-4}"
SHOWCASE_WRITE_SIZE="${SHOWCASE_WRITE_SIZE:-1}"
SHOWCASE_READY_TIMEOUT_SEC="${SHOWCASE_READY_TIMEOUT_SEC:-90}"
SHOWCASE_SELFCHECK_DURATION_SEC="${SHOWCASE_SELFCHECK_DURATION_SEC:-4}"
ANALYSIS_RETENTION_WINDOWS=300
ANALYSIS_MAX_THREADS=1024
SHOWCASE_MAX_SOURCE_THREADS=2048
EVIDENCE_DIR="/tmp/nodrop-showcase-evidence"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"

COMPOSE_FILE="${ROOT_DIR}/observability/docker-compose.yml"
POLICY_PATH="/usr/lib/nodrop_bpf/lua/showcase.lua"
WORKLOAD_BIN="${BUILD_DIR}/scripts/tests/latency_isolation"
ANALYSIS_URL="${ANALYSIS_URL:-http://127.0.0.1:9109}"
EXPORTER_URL="${EXPORTER_URL:-http://127.0.0.1:9108}"
PROMETHEUS_URL="${PROMETHEUS_URL:-http://127.0.0.1:9090}"
GRAFANA_URL="${GRAFANA_URL:-http://127.0.0.1:3000}"

module_loaded_before=0
stack_started=0
capture_started=0
docker_active_before=1
containerd_active_before=1
tmpdir=""
dmesg_since=""
workload_pids=()

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

is_uint()
{
	[[ "${1:-}" =~ ^[0-9]+$ ]]
}

module_is_loaded()
{
	lsmod | awk '{print $1}' | grep -qx nodrop_bpf
}

collector_is_running()
{
	pgrep -af '[n]odrop_bpf_collector .*--live' >/dev/null 2>&1
}

stop_workloads()
{
	local pid process_stat process_state
	local deadline=$((SECONDS + SHOWCASE_ROUND_SEC + 5))
	local rc=0

	for pid in "${workload_pids[@]}"; do
		if kill -0 "${pid}" >/dev/null 2>&1; then
			kill -TERM "${pid}" >/dev/null 2>&1 || true
	fi
	done
	for pid in "${workload_pids[@]}"; do
		while kill -0 "${pid}" >/dev/null 2>&1; do
			if IFS= read -r process_stat <"/proc/${pid}/stat" 2>/dev/null; then
				process_state="${process_stat##*) }"
				process_state="${process_state%% *}"
				[[ "${process_state}" != "Z" && "${process_state}" != "X" ]] || break
			fi
			if ((SECONDS >= deadline)); then
				echo "FAIL: workload pid ${pid} did not stop gracefully before the showcase timeout" >&2
				kill -KILL "${pid}" >/dev/null 2>&1 || true
				rc=1
				break
			fi
			sleep 0.1
		done
		wait "${pid}" >/dev/null 2>&1 || rc=1
	done
	workload_pids=()
	return "${rc}"
}

workloads_are_running()
{
	local pid process_stat process_state

	((${#workload_pids[@]} > 0)) || return 1
	for pid in "${workload_pids[@]}"; do
		kill -0 "${pid}" >/dev/null 2>&1 || return 1
		IFS= read -r process_stat <"/proc/${pid}/stat" || return 1
		process_state="${process_stat##*) }"
		process_state="${process_state%% *}"
		[[ "${process_state}" != "Z" && "${process_state}" != "X" ]] || return 1
	done
}

cleanup()
{
	local original_rc=$?
	local cleanup_rc=0

	trap - EXIT HUP INT TERM
	set +e
	stop_workloads || cleanup_rc=1
	if [[ -n "${tmpdir}" && -d "${tmpdir}" && -d "${EVIDENCE_DIR}" ]]; then
		persist_evidence exit || cleanup_rc=1
	fi
	if [[ "${capture_started}" == "1" ]]; then
		nodrop_bpf stop >/dev/null 2>&1 || cleanup_rc=1
		capture_started=0
	fi
	if [[ "${stack_started}" == "1" ]]; then
		docker compose -f "${COMPOSE_FILE}" down --remove-orphans >/dev/null 2>&1 || cleanup_rc=1
		if [[ -n "$(docker compose -f "${COMPOSE_FILE}" ps -aq 2>/dev/null)" ]]; then
			cleanup_rc=1
		fi
		stack_started=0
	fi
	if [[ "${module_loaded_before}" == "0" ]] && module_is_loaded; then
		rmmod nodrop_bpf >/dev/null 2>&1 || cleanup_rc=1
	fi
	if [[ "${module_loaded_before}" == "0" ]] &&
	   { module_is_loaded || [[ -e /proc/nodrop_bpf ]]; }; then
		cleanup_rc=1
	fi
	if collector_is_running; then
		cleanup_rc=1
	fi
	if [[ "${docker_active_before}" == "0" ]]; then
		systemctl stop docker.service docker.socket >/dev/null 2>&1 || cleanup_rc=1
	fi
	if [[ "${containerd_active_before}" == "0" ]]; then
		systemctl stop containerd.service >/dev/null 2>&1 || cleanup_rc=1
	fi
	if [[ -d "${EVIDENCE_DIR}" ]]; then
		scan_dmesg cleanup || cleanup_rc=1
		{
			printf 'original_rc=%s\ncleanup_rc=%s\n' "${original_rc}" "${cleanup_rc}"
			printf 'module_loaded=%s\n' "$(module_is_loaded && echo 1 || echo 0)"
			printf 'collector_running=%s\n' "$(collector_is_running && echo 1 || echo 0)"
			printf 'docker_active=%s\n' "$(systemctl is-active --quiet docker.service && echo 1 || echo 0)"
			printf 'containerd_active=%s\n' "$(systemctl is-active --quiet containerd.service && echo 1 || echo 0)"
		} >"${EVIDENCE_DIR}/cleanup-status.env"
	fi
	[[ -z "${tmpdir}" ]] || rm -rf "${tmpdir}"

	if [[ "${cleanup_rc}" != "0" ]]; then
		if [[ "${original_rc}" == "0" ]]; then
			echo "FAIL: showcase cleanup did not restore the declared Guest state" >&2
			exit 1
		fi
		echo "FAIL: showcase cleanup encountered an error after rc=${original_rc}" >&2
	fi
	exit "${original_rc}"
}

signal_exit()
{
	case "$1" in
	HUP) exit 129 ;;
	INT) exit 130 ;;
	TERM) exit 143 ;;
	esac
}

trap cleanup EXIT
trap 'signal_exit HUP' HUP
trap 'signal_exit INT' INT
trap 'signal_exit TERM' TERM

read_prerequisite_state()
{
	local key value

	[[ -r "${PREREQ_STATE_FILE}" ]] || return 0
	while IFS='=' read -r key value; do
		case "${key}" in
		docker_active_before)
			[[ "${value}" == "0" || "${value}" == "1" ]] ||
				fail "invalid docker state in ${PREREQ_STATE_FILE}"
			docker_active_before="${value}"
			;;
		containerd_active_before)
			[[ "${value}" == "0" || "${value}" == "1" ]] ||
				fail "invalid containerd state in ${PREREQ_STATE_FILE}"
			containerd_active_before="${value}"
			;;
		esac
	done <"${PREREQ_STATE_FILE}"
}

ensure_module()
{
	local installed_srcversion loaded_srcversion reload_required=0

	installed_srcversion="$(modinfo -F srcversion /usr/lib/nodrop_bpf/nodrop_bpf.ko 2>/dev/null || true)"
	if module_is_loaded; then
		loaded_srcversion="$(cat /sys/module/nodrop_bpf/srcversion 2>/dev/null || true)"
		if [[ -n "${installed_srcversion}" && -n "${loaded_srcversion}" &&
		      "${installed_srcversion}" != "${loaded_srcversion}" ]]; then
			reload_required=1
		fi
		[[ -s /sys/kernel/btf/nodrop_bpf ]] || reload_required=1
		if [[ "${reload_required}" == "1" ]]; then
			[[ "${NODROP_BPF_MAINTENANCE_WINDOW}" == "1" ]] ||
				fail "loaded nodrop_bpf differs from the installed build or lacks BTF; use ALLOW_MODULE_RELOAD=1"
			collector_is_running && fail "refusing to reload nodrop_bpf while a collector is active"
			rmmod nodrop_bpf
		fi
	fi

	nodrop_bpf load
	module_is_loaded || fail "nodrop_bpf did not load"
	[[ -s /sys/kernel/btf/nodrop_bpf ]] || fail "/sys/kernel/btf/nodrop_bpf is missing or empty"
	loaded_srcversion="$(cat /sys/module/nodrop_bpf/srcversion 2>/dev/null || true)"
	if [[ -n "${installed_srcversion}" && -n "${loaded_srcversion}" &&
	      "${installed_srcversion}" != "${loaded_srcversion}" ]]; then
		fail "loaded and installed nodrop_bpf srcversion values differ"
	fi
	DURATION_SEC="${SHOWCASE_SELFCHECK_DURATION_SEC}" \
		"${ROOT_DIR}/scripts/tests/nodrop_bpf_kfunc_selfcheck.sh"
	echo "OK: module srcversion=${loaded_srcversion:-unavailable} BTF and kfunc self-check passed"
}

allowed_cpus()
{
	python3 - <<'PY'
from pathlib import Path

line = next(
    row.split(":", 1)[1].strip()
    for row in Path("/proc/self/status").read_text().splitlines()
    if row.startswith("Cpus_allowed_list:")
)
cpus = []
for part in line.split(","):
    if "-" in part:
        first, last = (int(value) for value in part.split("-", 1))
        cpus.extend(range(first, last + 1))
    else:
        cpus.append(int(part))
for cpu in cpus:
    print(cpu)
PY
}

launch_workloads()
{
	local phase="$1"
	local duration_sec="$2"
	local error_every="$3"
	local samples=$((SHOWCASE_ROUND_SEC * 1000000 / SHOWCASE_LATENCY_INTERVAL_US))
	local rounds=$(((duration_sec + SHOWCASE_ROUND_SEC - 1) / SHOWCASE_ROUND_SEC))
	local cpu_count="${#cpu_ids[@]}"
	local index producer_cpu latency_cpu log_path pid actual_comm

	workload_pids=()
	for ((index = 0; index < SHOWCASE_PROCESSES; ++index)); do
		producer_cpu="${cpu_ids[$(((index * 2) % cpu_count))]}"
		latency_cpu="${cpu_ids[$(((index * 2 + 1) % cpu_count))]}"
		log_path="/tmp/nodrop_bpf/showcase-${phase}-${index}.log"
		"${WORKLOAD_BIN}" \
			--samples "${samples}" \
			--rounds "${rounds}" \
			--interval-us "${SHOWCASE_LATENCY_INTERVAL_US}" \
			--latency-cpu "${latency_cpu}" \
			--producer-cpu "${producer_cpu}" \
			--producer on \
			--producer-interval-us "${SHOWCASE_PRODUCER_INTERVAL_US}" \
			--latency-write on \
			--write-size "${SHOWCASE_WRITE_SIZE}" \
			--error-every "${error_every}" \
			>"${log_path}" 2>&1 &
		pid=$!
		workload_pids+=("${pid}")
	done

	sleep 0.2
	for pid in "${workload_pids[@]}"; do
		kill -0 "${pid}" >/dev/null 2>&1 || fail "${phase} workload pid ${pid} exited during startup"
		actual_comm="$(cat "/proc/${pid}/comm" 2>/dev/null || true)"
		[[ "${actual_comm}" == "${SHOWCASE_COMM}" ]] ||
			fail "workload comm mismatch: expected ${SHOWCASE_COMM}, got ${actual_comm:-missing}"
	done
	echo "OK: started ${SHOWCASE_PROCESSES} ${phase} processes; each cycles producer and latency threads every ${SHOWCASE_ROUND_SEC}s"
}

wait_workloads()
{
	local phase="$1"
	local pid log_path rc=0

	for pid in "${workload_pids[@]}"; do
		wait "${pid}" || rc=1
	done
	workload_pids=()
	if [[ "${rc}" != "0" ]]; then
		for log_path in /tmp/nodrop_bpf/showcase-"${phase}"-*.log; do
			[[ -f "${log_path}" ]] || continue
			tail -n 40 "${log_path}" >&2
		done
		fail "one or more ${phase} workloads failed"
	fi
	for log_path in /tmp/nodrop_bpf/showcase-"${phase}"-*.log; do
		[[ -f "${log_path}" ]] || continue
		grep -E '^(latency_samples|latency_rounds|latency_p99_ns|producer_syscalls|producer_error_syscalls|producer_syscalls_per_sec|producer_interval_ns|write_size)=' \
			"${log_path}" || true
	done
}

persist_evidence()
{
	local phase="$1"
	local source name log_path

	mkdir -p "${EVIDENCE_DIR}"
	for name in status.json health.json snapshot.json analysis.metrics capture.metrics \
		verify.log verify.err settle-state.json raw-buf-manifest.tsv \
		analysis-jsonl-manifest.tsv live-check.log live-check.err; do
		source="${tmpdir}/${name}"
		[[ -f "${source}" ]] || continue
		cp -a "${source}" "${EVIDENCE_DIR}/${phase}-${name}"
	done
	for log_path in /tmp/nodrop_bpf/showcase-*.log; do
		[[ -f "${log_path}" ]] || continue
		cp -a "${log_path}" "${EVIDENCE_DIR}/"
	done
}

scan_dmesg()
{
	local phase="$1"
	local output="${EVIDENCE_DIR}/dmesg-${phase}.log"

	[[ -n "${dmesg_since}" ]] || return 0
	dmesg --since "${dmesg_since}" >"${output}" 2>&1 || return 1
	if grep -Eq "${DMESG_BAD_RE}" "${output}"; then
		echo "FAIL: dmesg contains a kernel or verifier failure since ${dmesg_since}" >&2
		cat "${output}" >&2
		return 1
	fi
}

fetch_showcase_state()
{
	rm -f "${tmpdir}/status.json" "${tmpdir}/status.err" \
		"${tmpdir}/health.json" "${tmpdir}/snapshot.json" \
		"${tmpdir}/analysis.metrics" "${tmpdir}/capture.metrics"
	nodrop_bpf status --json >"${tmpdir}/status.json" 2>"${tmpdir}/status.err" || return 1
	curl --noproxy '*' -fsS "${ANALYSIS_URL}/healthz" >"${tmpdir}/health.json" || return 1
	curl --noproxy '*' -fsS "${ANALYSIS_URL}/api/v1/snapshot" >"${tmpdir}/snapshot.json" || return 1
	curl --noproxy '*' -fsS "${ANALYSIS_URL}/metrics" >"${tmpdir}/analysis.metrics" || return 1
	curl --noproxy '*' -fsS "${EXPORTER_URL}/metrics" >"${tmpdir}/capture.metrics" || return 1
}

verify_showcase_state()
{
	local phase="${1:-live}"

	python3 - "${tmpdir}" "${SHOWCASE_PROCESSES}" "${SHOWCASE_ERROR_EVERY}" "${SHOWCASE_COMM}" "${phase}" <<'PY'
import json
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
required_processes = int(sys.argv[2])
error_every = int(sys.argv[3])
expected_comm = sys.argv[4]
phase = sys.argv[5]
status = json.loads((root / "status.json").read_text())
health = json.loads((root / "health.json").read_text())
snapshot = json.loads((root / "snapshot.json").read_text())
analysis_metrics = (root / "analysis.metrics").read_text()
capture_metrics = (root / "capture.metrics").read_text()
capture_files = [path for path in Path("/tmp/nodrop").glob("*.buf") if path.stat().st_size > 0]
analysis_files = [path for path in Path("/tmp/nodrop").glob("*.analysis.jsonl") if path.stat().st_size > 0]

if not capture_files:
    raise AssertionError("the finite workload produced no non-empty .buf output")
if len(analysis_files) < required_processes * 2:
    raise AssertionError(
        f"expected at least {required_processes * 2} non-empty analysis files, got {len(analysis_files)}"
    )

zero_status = (
    "dropped", "ebpf_dropped", "threadlet_dropped",
    "dropped_ring_full", "dropped_not_ready", "invariant_violation",
    "skipped", "filtered", "attach_fail",
    "lua_load_errors", "lua_init_errors", "lua_runtime_errors",
    "lua_unknown_fields", "lua_result_errors",
)
for key in zero_status:
    if int(status.get(key, -1)) != 0:
        raise AssertionError(f"status {key} is not zero: {status.get(key)}")
for key in ("enabled", "collector_alive", "nodrop_bpf_gate", "lua_status_available", "lua_ready"):
    if int(status.get(key, 0)) != 1:
        raise AssertionError(f"status {key} is not ready: {status.get(key)}")
if int(status.get("mode", 0)) != 3 or status.get("target_comm") != expected_comm:
    raise AssertionError(
        f"capture is not in comm mode for {expected_comm}: "
        f"mode={status.get('mode')} target_comm={status.get('target_comm')}"
    )
if int(status.get("seen", 0)) <= 0 or int(status.get("emitted", 0)) <= 0:
    raise AssertionError("capture counters did not advance")
for seen_key, emitted_key in (
    ("seen", "emitted"),
    ("ebpf_seen", "ebpf_emitted"),
    ("threadlet_seen", "threadlet_emitted"),
):
    if int(status.get(seen_key, -1)) != int(status.get(emitted_key, -2)):
        raise AssertionError(
            f"live capture layer is not lossless: {seen_key}={status.get(seen_key)} "
            f"{emitted_key}={status.get(emitted_key)}"
        )
if int(status.get("flush_event_exit", 0)) < required_processes * 2:
    raise AssertionError("periodic worker exit flushes did not occur")
if int(status.get("lua_events_seen", 0)) <= 0:
    raise AssertionError("Lua did not observe events")
if int(status.get("lua_events_seen", 0)) != int(status.get("lua_events_processed", -1)):
    raise AssertionError("Lua seen/processed counters are not conserved after the finite workload")
if int(status.get("lua_results_emitted", 0)) <= 0:
    raise AssertionError("Lua did not emit analysis results")

if health.get("status") != "healthy" or snapshot.get("status") != "healthy":
    raise AssertionError(f"analysis is not healthy: health={health} reasons={snapshot.get('reasons')}")
if snapshot.get("schema") != "nodrop.analysis.snapshot/v1":
    raise AssertionError("unexpected analysis snapshot schema")
config = snapshot.get("config", {})
if (
    int(config.get("retention_windows", 0)) != 300
    or int(config.get("max_threads", 0)) != 1024
):
    raise AssertionError(f"unexpected analysis churn limits: {config}")
if not snapshot.get("generation_available") or not snapshot.get("process_aggregation_available"):
    raise AssertionError("generation/process aggregation metadata is unavailable")
source = snapshot.get("source", {})
for key in (
    "invalid_records", "duplicate_records", "thread_limit_records",
    "process_limit_records", "syscall_limit_records", "fact_limit_records",
):
    if int(source.get(key, -1)) != 0:
        raise AssertionError(f"analysis source {key} is not zero: {source.get(key)}")

processes = snapshot.get("processes", [])
threads = snapshot.get("threads", [])
global_view = snapshot.get("global", {})
if len(processes) < required_processes:
    raise AssertionError(f"expected at least {required_processes} process views, got {len(processes)}")
if len(threads) < required_processes * 2:
    raise AssertionError(f"expected at least {required_processes * 2} thread views, got {len(threads)}")
threads_by_process = {}
for row in threads:
    process = row.get("identity", {}).get("process")
    threads_by_process[process] = threads_by_process.get(process, 0) + 1
multi_thread_processes = sum(count >= 2 for count in threads_by_process.values())
if multi_thread_processes < required_processes:
    raise AssertionError("not every showcased process produced at least two thread views")
if sum(bool(row.get("high_rate")) for row in processes) < required_processes:
    raise AssertionError("process-level high-rate detection did not trigger for every showcased process")
if any(bool(row.get("high_rate")) for row in threads):
    raise AssertionError("a thread crossed the high-rate threshold; the showcase workload is not isolated")

global_events = int(global_view.get("events", 0))
global_results = int(global_view.get("result_events", 0))
global_errors = int(global_view.get("errors", 0))
if global_events <= 0 or global_results <= 0 or not global_view.get("top_syscalls"):
    raise AssertionError("global analysis view is empty")
if not global_view.get("high_rate"):
    raise AssertionError("global high-rate detection did not trigger")
if error_every and global_errors <= 0:
    raise AssertionError("intentional error workload did not produce an error-rate signal")
if sum(int(row.get("events", 0)) for row in processes) != global_events:
    raise AssertionError("process -> global event conservation failed")
if sum(int(row.get("events", 0)) for row in threads) != global_events:
    raise AssertionError("thread -> global event conservation failed")
if sum(int(row.get("result_events", 0)) for row in processes) != global_results:
    raise AssertionError("process -> global result conservation failed")
if sum(int(row.get("result_events", 0)) for row in threads) != global_results:
    raise AssertionError("thread -> global result conservation failed")
if sum(int(row.get("errors", 0)) for row in processes) != global_errors:
    raise AssertionError("process -> global error conservation failed")
if sum(int(row.get("errors", 0)) for row in threads) != global_errors:
    raise AssertionError("thread -> global error conservation failed")

required_analysis = {
    "nodrop_analysis_up": 1.0,
    "nodrop_analysis_degraded": 0.0,
    "nodrop_analysis_generation_available": 1.0,
    "nodrop_analysis_process_aggregation_available": 1.0,
}
if phase == "live":
    required_analysis["nodrop_analysis_latest_window_fresh"] = 1.0
required_capture = {
    "nodrop_bpf_up": 1.0,
    "nodrop_bpf_dropped_total": 0.0,
    "nodrop_bpf_invariant_violation": 0.0,
    "nodrop_bpf_lua_ready": 1.0,
}
for text, required in ((analysis_metrics, required_analysis), (capture_metrics, required_capture)):
    for name, expected in required.items():
        match = re.search(rf"^{re.escape(name)}(?:\{{[^\n]*\}})? ([^\s]+)$", text, re.MULTILINE)
        if not match or float(match.group(1)) != expected:
            raise AssertionError(f"metric {name} did not equal {expected}")
if phase == "live" and 'nodrop_analysis_scope_recent_high_rate{scope="global"} 1' not in analysis_metrics:
    raise AssertionError("global scope recent high-rate Prometheus series is missing or inactive")
if 'scope="thread"' in analysis_metrics:
    raise AssertionError("thread identity leaked into Prometheus metrics")

print(
    "OK: showcase accepted "
    f"generation={snapshot['capture_generation']} processes={len(processes)} "
    f"threads={len(threads)} events={global_events} errors={global_errors}"
)
PY
}

verify_settled_capture()
{
	python3 "${ROOT_DIR}/scripts/tests/check_showcase_settled.py" \
		--state-dir "${tmpdir}" \
		--input-dir /tmp/nodrop \
		--min-exit-flush "$((SHOWCASE_PROCESSES * 2))" \
		--fingerprint "${tmpdir}/settle-state.json" \
		--raw-manifest "${tmpdir}/raw-buf-manifest.tsv" \
		--analysis-manifest "${tmpdir}/analysis-jsonl-manifest.tsv"
}

settle_showcase_state()
{
	local phase="$1"
	local attempt
	local previous_state="${tmpdir}/settle-state.previous.json"

	rm -f "${previous_state}"

	for ((attempt = 1; attempt <= 15; ++attempt)); do
		rm -f "${tmpdir}/settle-state.json" "${tmpdir}/raw-buf-manifest.tsv" \
			"${tmpdir}/analysis-jsonl-manifest.tsv"
		: >"${tmpdir}/verify.log"
		: >"${tmpdir}/verify.err"
		if fetch_showcase_state &&
		   verify_showcase_state settled >"${tmpdir}/verify.log" 2>"${tmpdir}/verify.err" &&
		   verify_settled_capture >>"${tmpdir}/verify.log" 2>>"${tmpdir}/verify.err"; then
			if [[ -f "${previous_state}" ]] &&
			   cmp -s "${previous_state}" "${tmpdir}/settle-state.json"; then
				persist_evidence "${phase}"
				cat "${tmpdir}/verify.log"
				echo "OK: two consecutive settled showcase snapshots are identical"
				return 0
			fi
			if [[ -f "${previous_state}" ]]; then
				echo "settled showcase state changed between attempts $((attempt - 1)) and ${attempt}" \
					>>"${tmpdir}/verify.err"
				persist_evidence "${phase}-attempt-${attempt}-unstable"
			else
				persist_evidence "${phase}-attempt-${attempt}-candidate"
			fi
			cp -a "${tmpdir}/settle-state.json" "${previous_state}"
		else
			persist_evidence "${phase}-attempt-${attempt}-failed"
			rm -f "${previous_state}"
		fi
		sleep 1
	done
	[[ ! -s "${tmpdir}/verify.err" ]] || cat "${tmpdir}/verify.err" >&2
	[[ ! -s "${tmpdir}/status.err" ]] || cat "${tmpdir}/status.err" >&2
	persist_evidence "${phase}-failed"
	return 1
}

verify_live_safety()
{
	local min_exit_flush="$1"
	local min_results_emitted="$2"
	local min_valid_records="$3"
	local min_window_start_ns="$4"
	local pid attempt max_attempts=3
	local check_log="${tmpdir}/live-check.log"
	local check_err="${tmpdir}/live-check.err"

	for ((attempt = 1; attempt <= max_attempts; ++attempt)); do
		for pid in "${workload_pids[@]}"; do
			kill -0 "${pid}" >/dev/null 2>&1 || return 1
		done

		fetch_showcase_state || return 1
		: >"${check_log}"
		: >"${check_err}"
		if python3 "${ROOT_DIR}/scripts/tests/check_showcase_live.py" \
			--state-dir "${tmpdir}" \
			--min-exit-flush "${min_exit_flush}" \
			--min-results-emitted "${min_results_emitted}" \
			--min-valid-records "${min_valid_records}" \
			--min-window-start-ns "${min_window_start_ns}" \
			>"${check_log}" 2>"${check_err}"; then
			if ((attempt > 1)); then
				echo "OK: live showcase reconciled an in-flight layer counter after $((attempt - 1)) retry(s)"
			fi
			cat "${check_log}"
			return 0
		fi

		# `seen` is incremented before `emitted` while an event is built and
		# submitted. The control status reads a one-second stats-file projection,
		# so retries cross that refresh boundary. Retry only this exact transient
		# diagnostic; every drop, invariant, health, freshness, or progress failure
		# remains immediate.
		if ! grep -Fq 'FAIL: live layer conservation failed: ' "${check_err}"; then
			cat "${check_err}" >&2
			return 1
		fi
		if ((attempt == 1)); then
			persist_evidence live-transient-inflight
		fi
		if ((attempt < max_attempts)); then
			sleep 1.1
		fi
	done

	cat "${check_err}" >&2
	persist_evidence live-inflight-timeout
	return 1
}

capture_display_baseline()
{
	python3 - "${tmpdir}" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
status = json.loads((root / "status.json").read_text())
snapshot = json.loads((root / "snapshot.json").read_text())

values = (
    status.get("flush_event_exit"),
    status.get("lua_results_emitted"),
    snapshot.get("source", {}).get("valid_records"),
    snapshot.get("summary", {}).get("window_start_ns"),
)
parsed = []
for value in values:
    if isinstance(value, bool):
        raise SystemExit(f"invalid display baseline value: {value!r}")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise SystemExit(f"invalid display baseline value: {value!r}") from exc
    if number < 0:
        raise SystemExit(f"negative display baseline value: {number}")
    parsed.append(number)
print(*parsed)
PY
}

wait_for_display_readiness()
{
	local min_exit_flush="$1"
	local min_results_emitted="$2"
	local min_valid_records="$3"
	local min_window_start_ns="$4"
	local attempt

	for ((attempt = 1; attempt <= showcase_display_ready_timeout_sec; ++attempt)); do
		: >"${tmpdir}/verify.log"
		: >"${tmpdir}/verify.err"
		if verify_live_safety \
			"${min_exit_flush}" "${min_results_emitted}" \
			"${min_valid_records}" "${min_window_start_ns}" \
			>"${tmpdir}/verify.log" 2>"${tmpdir}/verify.err"; then
			cat "${tmpdir}/verify.log"
			persist_evidence display-ready
			return 0
		fi
		persist_evidence "display-ready-attempt-${attempt}-failed"
		sleep 1
	done
	[[ ! -s "${tmpdir}/verify.err" ]] || cat "${tmpdir}/verify.err" >&2
	return 1
}

cd "${ROOT_DIR}"

[[ "$(id -u)" -eq 0 ]] || fail "run as root inside the disposable Guest"
if module_is_loaded; then
	module_loaded_before=1
fi
read_prerequisite_state
for value in "${DEMO_HOLD_SEC}" "${SHOWCASE_PROCESSES}" "${SHOWCASE_WARMUP_SEC}" \
	"${SHOWCASE_ERROR_EVERY}" "${SHOWCASE_LATENCY_INTERVAL_US}" \
	"${SHOWCASE_PRODUCER_INTERVAL_US}" "${SHOWCASE_ROUND_SEC}" \
	"${SHOWCASE_WRITE_SIZE}" \
	"${SHOWCASE_READY_TIMEOUT_SEC}" \
	"${SHOWCASE_SELFCHECK_DURATION_SEC}"; do
	is_uint "${value}" || fail "showcase numeric settings must be unsigned integers"
done
((SHOWCASE_PROCESSES >= 2 && SHOWCASE_PROCESSES <= 6)) || fail "SHOWCASE_PROCESSES must be between 2 and 6"
((SHOWCASE_WARMUP_SEC >= 3)) || fail "SHOWCASE_WARMUP_SEC must be at least 3"
[[ "${SHOWCASE_LATENCY_INTERVAL_US}" == "2000" ]] || fail "SHOWCASE_LATENCY_INTERVAL_US must remain 2000 for deterministic samples"
[[ "${SHOWCASE_PRODUCER_INTERVAL_US}" == "1667" ]] || fail "SHOWCASE_PRODUCER_INTERVAL_US must remain 1667 for deterministic rate isolation"
[[ "${SHOWCASE_ROUND_SEC}" == "4" ]] || fail "SHOWCASE_ROUND_SEC must remain 4 for fresh exit-flush analysis"
[[ "${SHOWCASE_WRITE_SIZE}" == "1" ]] || fail "SHOWCASE_WRITE_SIZE must remain 1 for bounded showcase artifacts"
((SHOWCASE_ROUND_SEC * 1000000 % SHOWCASE_LATENCY_INTERVAL_US == 0)) || fail "SHOWCASE_ROUND_SEC must contain an exact number of latency intervals"
showcase_thread_budget=$(((((ANALYSIS_RETENTION_WINDOWS + SHOWCASE_ROUND_SEC - 1) / SHOWCASE_ROUND_SEC) + 2) * 2 * SHOWCASE_PROCESSES))
((showcase_thread_budget < ANALYSIS_MAX_THREADS)) || fail "showcase thread churn exceeds the analysis sidecar limit"
showcase_validation_sec=$((SHOWCASE_WARMUP_SEC + SHOWCASE_READY_TIMEOUT_SEC + 5))
showcase_display_sec=$((DEMO_HOLD_SEC + 15))
showcase_display_ready_timeout_sec=$((SHOWCASE_ROUND_SEC + 5))
showcase_source_thread_budget=$((((showcase_validation_sec + SHOWCASE_ROUND_SEC - 1) / SHOWCASE_ROUND_SEC + (showcase_display_sec + SHOWCASE_ROUND_SEC - 1) / SHOWCASE_ROUND_SEC) * 2 * SHOWCASE_PROCESSES))
((showcase_source_thread_budget <= SHOWCASE_MAX_SOURCE_THREADS)) || fail "showcase hold/process settings create too many source thread files"
((DEMO_HOLD_SEC <= 3600)) || fail "DEMO_HOLD_SEC must not exceed 3600"
((SHOWCASE_READY_TIMEOUT_SEC >= 10)) || fail "SHOWCASE_READY_TIMEOUT_SEC must be at least 10"
((SHOWCASE_SELFCHECK_DURATION_SEC > 0)) || fail "SHOWCASE_SELFCHECK_DURATION_SEC must be positive"

command -v cmake >/dev/null 2>&1 || fail "cmake is required"
command -v curl >/dev/null 2>&1 || fail "curl is required"
command -v docker >/dev/null 2>&1 || fail "docker is required"
docker compose version >/dev/null 2>&1 || fail "docker compose v2 is required"

collector_is_running && fail "an existing NoDrop BPF collector is active"
if [[ -n "$(docker compose -f "${COMPOSE_FILE}" ps -aq 2>/dev/null)" ]]; then
	fail "the NoDrop BPF compose stack already has containers; refusing to take ownership"
fi

rm -rf "${EVIDENCE_DIR}"
mkdir -p "${EVIDENCE_DIR}"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"
{
	printf 'dmesg_since=%s\n' "${dmesg_since}"
	printf 'hold_sec=%s\nprocesses=%s\nwarmup_sec=%s\nround_sec=%s\n' \
		"${DEMO_HOLD_SEC}" "${SHOWCASE_PROCESSES}" "${SHOWCASE_WARMUP_SEC}" \
		"${SHOWCASE_ROUND_SEC}"
	printf 'latency_interval_us=%s\nproducer_interval_us=%s\nwrite_size=%s\ndata_snaplen=%s\nerror_every=%s\n' \
		"${SHOWCASE_LATENCY_INTERVAL_US}" "${SHOWCASE_PRODUCER_INTERVAL_US}" \
		"${SHOWCASE_WRITE_SIZE}" "${SHOWCASE_WRITE_SIZE}" \
		"${SHOWCASE_ERROR_EVERY}"
	printf 'analysis_retention_windows=%s\nanalysis_max_threads=%s\nthread_budget=%s\nsource_thread_budget=%s\n' \
		"${ANALYSIS_RETENTION_WINDOWS}" "${ANALYSIS_MAX_THREADS}" \
		"${showcase_thread_budget}" "${showcase_source_thread_budget}"
	printf 'module_loaded_before=%s\ndocker_active_before=%s\ncontainerd_active_before=%s\n' \
		"${module_loaded_before}" "${docker_active_before}" "${containerd_active_before}"
} >"${EVIDENCE_DIR}/showcase-config.env"

cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)"
cmake --build "${BUILD_DIR}" --target latency_isolation -j"$(nproc)"
cmake --build "${BUILD_DIR}" --target install_nodrop_bpf -j"$(nproc)"
[[ -x "${WORKLOAD_BIN}" ]] || fail "missing latency workload: ${WORKLOAD_BIN}"
[[ -r "${POLICY_PATH}" ]] || fail "missing installed showcase policy: ${POLICY_PATH}"

mapfile -t cpu_ids < <(allowed_cpus)
((${#cpu_ids[@]} >= 2)) || fail "showcase requires at least two allowed CPUs"
SHOWCASE_COMM="$(basename "${WORKLOAD_BIN}")"
SHOWCASE_COMM="${SHOWCASE_COMM:0:15}"

ensure_module
mkdir -p /tmp/nodrop /tmp/nodrop_bpf
chmod 1777 /tmp/nodrop
rm -f /tmp/nodrop/*.buf /tmp/nodrop/*.analysis.jsonl /tmp/nodrop_bpf/analysis.snapshot.json
tmpdir="$(mktemp -d /tmp/nodrop-showcase-state.XXXXXX)"

stack_started=1
docker compose -f "${COMPOSE_FILE}" up -d
"${ROOT_DIR}/observability/check_observability_demo.sh"

capture_started=1
NODROP_DATA_SNAPLEN="${SHOWCASE_WRITE_SIZE}" \
	nodrop_bpf start --mode targeted --name "${SHOWCASE_COMM}" --script "${POLICY_PATH}"
validation_duration_sec="${showcase_validation_sec}"
launch_workloads validation "${validation_duration_sec}" "${SHOWCASE_ERROR_EVERY}"
sleep "${SHOWCASE_WARMUP_SEC}"

accepted=0
for ((attempt = 1; attempt <= SHOWCASE_READY_TIMEOUT_SEC; ++attempt)); do
	: >"${tmpdir}/verify.log"
	: >"${tmpdir}/verify.err"
	if ! workloads_are_running; then
		echo "validation workloads exited before live acceptance" >"${tmpdir}/verify.err"
		break
	fi
	if fetch_showcase_state &&
	   verify_showcase_state live >"${tmpdir}/verify.log" 2>"${tmpdir}/verify.err" &&
	   workloads_are_running; then
		cat "${tmpdir}/verify.log"
		accepted=1
		break
	fi
	persist_evidence "live-attempt-${attempt}-failed"
	sleep 1
done
if [[ "${accepted}" != "1" ]]; then
	[[ ! -s "${tmpdir}/verify.err" ]] || cat "${tmpdir}/verify.err" >&2
	[[ ! -s "${tmpdir}/status.err" ]] || cat "${tmpdir}/status.err" >&2
	persist_evidence failed
	scan_dmesg failed || true
	fail "showcase state did not satisfy acceptance within ${SHOWCASE_READY_TIMEOUT_SEC}s"
fi
persist_evidence live
stop_workloads || fail "validation workloads did not stop gracefully"
"${ROOT_DIR}/observability/check_observability_demo.sh"
settle_showcase_state accepted || fail "showcase capture did not settle losslessly after validation"
scan_dmesg accepted || fail "dmesg acceptance scan failed"

fetch_showcase_state || fail "cannot read the pre-display showcase baseline"
if ! display_baseline="$(capture_display_baseline)"; then
	fail "cannot parse the pre-display showcase baseline"
fi
read -r display_flush_baseline display_results_baseline \
	display_valid_records_baseline display_window_start_baseline <<<"${display_baseline}"
display_min_exit_flush=$((display_flush_baseline + SHOWCASE_PROCESSES * 2))
display_min_results_emitted=$((display_results_baseline + 1))
display_min_valid_records=$((display_valid_records_baseline + 1))
display_min_window_start_ns=$((display_window_start_baseline + 1))

display_sec="${showcase_display_sec}"
((display_sec >= 15)) || display_sec=15
launch_workloads display "${display_sec}" "${SHOWCASE_ERROR_EVERY}"
wait_for_display_readiness \
	"${display_min_exit_flush}" "${display_min_results_emitted}" \
	"${display_min_valid_records}" "${display_min_window_start_ns}" ||
	fail "display workloads did not produce a fresh zero-loss analysis window"

guest_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
guest_ip="${guest_ip:-127.0.0.1}"
echo "SHOWCASE READY"
echo "Grafana Analysis: http://${guest_ip}:3000/d/nodrop-bpf-analysis"
echo "Grafana Analysis (中文): http://${guest_ip}:3000/d/nodrop-bpf-analysis-zh"
echo "Grafana credentials: admin / admin"
echo "Analysis snapshot: http://${guest_ip}:9109/api/v1/snapshot"
echo "Analysis metrics: http://${guest_ip}:9109/metrics"
echo "Prometheus: http://${guest_ip}:9090"
echo "Local Guest URLs: ${GRAFANA_URL} ${ANALYSIS_URL}/api/v1/snapshot ${PROMETHEUS_URL}"
echo "Holding the interactive showcase for ${DEMO_HOLD_SEC}s; Ctrl-C uses the same cleanup path."

remaining="${DEMO_HOLD_SEC}"
while ((remaining > 0)); do
	step=5
	((remaining < step)) && step="${remaining}"
	sleep "${step}"
	remaining=$((remaining - step))
	verify_live_safety \
		"${display_min_exit_flush}" "${display_min_results_emitted}" \
		"${display_min_valid_records}" "${display_min_window_start_ns}" ||
		fail "live zero-loss or analysis-health check failed during showcase hold"
done

verify_live_safety \
	"${display_min_exit_flush}" "${display_min_results_emitted}" \
	"${display_min_valid_records}" "${display_min_window_start_ns}" ||
	fail "final zero-loss or analysis-health check failed"
stop_workloads || fail "display workloads did not stop gracefully"
"${ROOT_DIR}/observability/check_observability_demo.sh"
settle_showcase_state final || fail "showcase capture did not settle losslessly after display"
scan_dmesg final-live || fail "final dmesg scan failed"
echo "PASS: NoDrop BPF interactive analysis showcase completed; cleanup will now restore Guest state"
