#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "${ROOT_DIR}/scripts/lab/benchmark-host-governor.sh"
source "${ROOT_DIR}/scripts/lab/benchmark-host-cpu-shield.sh"
ACTION="${1:?usage: run-vm.sh build|smoke|lua-smoke|falco-smoke|demo-runtime|demo-showcase|monitor-mt-smoke|watermark-smoke|raw-output-failure-smoke|armed-stop-smoke|xstate-smoke|sysdig-bench-provision|sysdig-bench-smoke|sysdig-bench-formal|lua-bench-smoke|lua-bench|lua-bench-noise-smoke}"
VM="${VM:-kmod-noble-68}"
VM_SNAPSHOT="${VM_SNAPSHOT:-clean}"
GUEST_USER="${GUEST_USER:-kmoddebug}"
LAB_ROOT="${LAB_ROOT:-/srv/kernel-module-lab}"
SSH_KEY="${SSH_KEY:-/root/.ssh/kernel_module_lab}"
KNOWN_HOSTS="${KNOWN_HOSTS:-/root/.ssh/kernel_module_lab_known_hosts}"
VM_TIMEOUT="${VM_TIMEOUT:-900}"
KEEP_VM_ON_FAILURE="${KEEP_VM_ON_FAILURE:-0}"
VIRSH_TIMEOUT_SEC="${VIRSH_TIMEOUT_SEC:-10}"
VIRSH_TIMEOUT_MAX_SEC=60
VIRSH_CONSOLE_TIMEOUT_MAX_SEC=86400
BUILD_TYPE="${BUILD_TYPE:-Release}"
TARGET_UID="${TARGET_UID:-1000}"
DURATION_SEC="${DURATION_SEC:-0}"
MONITOR_MT_ROUNDS="${MONITOR_MT_ROUNDS:-8}"
MONITOR_MT_WRITES="${MONITOR_MT_WRITES:-128}"
MONITOR_MT_TIMEOUT_SEC="${MONITOR_MT_TIMEOUT_SEC:-45}"
MONITOR_MT_READY_TIMEOUT_SEC="${MONITOR_MT_READY_TIMEOUT_SEC:-15}"
WATERMARK_TIMEOUT_SEC="${WATERMARK_TIMEOUT_SEC:-90}"
WATERMARK_READY_TIMEOUT_SEC="${WATERMARK_READY_TIMEOUT_SEC:-20}"
RAW_OUTPUT_FAILURE_TIMEOUT_SEC="${RAW_OUTPUT_FAILURE_TIMEOUT_SEC:-90}"
RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC="${RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC:-20}"
ARMED_STOP_PROBE_CALLS="${ARMED_STOP_PROBE_CALLS:-256}"
ARMED_STOP_TIMEOUT_SEC="${ARMED_STOP_TIMEOUT_SEC:-12}"
ARMED_STOP_READY_TIMEOUT_SEC="${ARMED_STOP_READY_TIMEOUT_SEC:-15}"
DEMO_DURATION_SEC="${DEMO_DURATION_SEC:-12}"
DEMO_HOLD_SEC="${DEMO_HOLD_SEC:-300}"
ALLOW_MODULE_RELOAD="${ALLOW_MODULE_RELOAD:-0}"
FALCO_VERSION="${FALCO_VERSION:-0.44.1}"
BENCH_REPEATS="${BENCH_REPEATS:-10}"
BENCH_SEED="${BENCH_SEED:-20260713}"
BENCH_VM_TIMEOUT="${BENCH_VM_TIMEOUT:-7200}"
BENCH_ACCEPTED_BASELINE="${BENCH_ACCEPTED_BASELINE:-}"
BENCH_WRITE_ACCEPTED_BASELINE="${BENCH_WRITE_ACCEPTED_BASELINE:-}"
BENCH_GOVERNOR="${BENCH_GOVERNOR:-performance}"
SYSDIG_VERSION="${SYSDIG_VERSION:-0.41.4}"
SYSDIG_COMMIT="${SYSDIG_COMMIT:-7f09646f010f257f3854bc7a6cfbf432c85897d3}"
SYSDIG_BENCH_ARTIFACT_DIR="${SYSDIG_BENCH_ARTIFACT_DIR:-${LAB_ROOT}/artifacts/nodrop_bpf/sysdig/${SYSDIG_VERSION}-${SYSDIG_COMMIT}/provision-v2/${VM}}"
SYSDIG_BENCH_MIN_FREE_GB="${SYSDIG_BENCH_MIN_FREE_GB:-14}"
SYSDIG_BENCH_SMOKE_MODES="${SYSDIG_BENCH_SMOKE_MODES:-}"
SYSDIG_BENCH_SMOKE_WORKLOADS="${SYSDIG_BENCH_SMOKE_WORKLOADS:-}"
CONTROLLED_TARGETED="${CONTROLLED_TARGETED:-0}"
CONTROLLED_TARGETED_SMOKE="${CONTROLLED_TARGETED_SMOKE:-0}"
CONTROLLED_TARGETED_PROFILE="${CONTROLLED_TARGETED_PROFILE:-burst}"
CONTROLLED_TARGETED_MODES="${CONTROLLED_TARGETED_MODES:-baseline,nodrop-targeted,sysdig-kmod-filtered,sysdig-modern-bpf-filtered}"
CONTROLLED_TARGETED_WORKLOADS="${CONTROLLED_TARGETED_WORKLOADS:-common_event_oracle}"
SYSDIG_BENCH_RESULT_BUDGET_BYTES="${SYSDIG_BENCH_RESULT_BUDGET_BYTES:-9663676416}"
SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES="${SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES:-15032385536}"
SYSDIG_BENCH_RESERVE_BYTES="${SYSDIG_BENCH_RESERVE_BYTES:-5368709120}"
SYSDIG_BENCH_SERIES_BUDGET_BYTES="${SYSDIG_BENCH_SERIES_BUDGET_BYTES:-1073741824}"
BENCH_GUEST_REQUIRED_FREE_BYTES="${BENCH_GUEST_REQUIRED_FREE_BYTES:-}"
BENCH_HOST_RESULT_BUDGET_BYTES="${BENCH_HOST_RESULT_BUDGET_BYTES:-}"
BENCH_HOST_VM_GROWTH_BUDGET_BYTES="${BENCH_HOST_VM_GROWTH_BUDGET_BYTES:-}"
BENCH_HOST_RESERVE_BYTES="${BENCH_HOST_RESERVE_BYTES:-}"
BENCH_HOST_BASELINE_BUDGET_BYTES="${BENCH_HOST_BASELINE_BUDGET_BYTES:-67108864}"
REMOTE_SHORT_TIMEOUT_SEC="${REMOTE_SHORT_TIMEOUT_SEC:-60}"
REMOTE_LONG_TIMEOUT_SEC="${REMOTE_LONG_TIMEOUT_SEC:-1800}"
REMOTE_TRANSFER_TIMEOUT_SEC="${REMOTE_TRANSFER_TIMEOUT_SEC:-7200}"
RSYNC_IO_TIMEOUT_SEC="${RSYNC_IO_TIMEOUT_SEC:-120}"
RAW_HOUSEKEEPING_TIMEOUT_SEC="${RAW_HOUSEKEEPING_TIMEOUT_SEC:-3600}"
REMOTE_TIMEOUT_MAX_SEC=86400
VM_PROXY_URL="${VM_PROXY_URL:-${HTTPS_PROXY:-${https_proxy:-}}}"
REMOTE_DIR="${REMOTE_DIR:-/home/${GUEST_USER}/nodrop_bpf}"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(git -C "${ROOT_DIR}" rev-parse --short HEAD)"
SOURCE_COMMIT="$(git -C "${ROOT_DIR}" rev-parse HEAD)"
SOURCE_DIRTY=0
[[ -z "$(git -C "${ROOT_DIR}" status --porcelain --untracked-files=normal)" ]] || SOURCE_DIRTY=1
LOG_DIR="${LAB_ROOT}/logs/nodrop_bpf/${VM}/${RUN_ID}"
LOCK_DIR="${LAB_ROOT}/.locks"
LOCK_FILE="${LOCK_DIR}/vm-runtime.lock"
MARKER="/run/nodrop-bpf-lab-guest"
HOST_ENVIRONMENT_JSON="${LOG_DIR}/benchmark-host-environment.json"
HOST_GOVERNORS_BEFORE="${LOG_DIR}/host-governors.before.tsv"
HOST_GOVERNORS_ACTIVE="${LOG_DIR}/host-governors.active.tsv"
HOST_GOVERNORS_PRE_RESTORE="${LOG_DIR}/host-governors.pre-restore.tsv"
HOST_GOVERNORS_AFTER="${LOG_DIR}/host-governors.after.tsv"
HOST_CPU_SHIELD_PLAN="${LOG_DIR}/host-cpu-shield.plan.json"
HOST_CPU_SHIELD_BEFORE="${LOG_DIR}/host-cpu-shield.before.json"
HOST_CPU_SHIELD_ACTIVE="${LOG_DIR}/host-cpu-shield.active.json"
HOST_CPU_SHIELD_PRE_RESTORE="${LOG_DIR}/host-cpu-shield.pre-restore.json"
HOST_CPU_SHIELD_RESTORE_READY="${LOG_DIR}/host-cpu-shield.restore-ready.json"
HOST_CPU_SHIELD_AFTER="${LOG_DIR}/host-cpu-shield.after.json"
HOST_CPU_SHIELD_BACKUP_DIR="${LOG_DIR}/host-cpu-shield.runtime-control-backup"
SOURCE_SNAPSHOT_ARCHIVE="${LOG_DIR}/source-snapshot.tar"
SOURCE_SNAPSHOT_EVIDENCE="${LOG_DIR}/source-snapshot.json"
SOURCE_PROVENANCE_BEFORE="${LOG_DIR}/source-provenance.before.json"
SOURCE_PROVENANCE_AFTER="${LOG_DIR}/source-provenance.after.json"
SOURCE_PROVENANCE_TRANSPORT="${LOG_DIR}/source-provenance.transport.json"
SOURCE_PROVENANCE_PROMOTION="${LOG_DIR}/source-provenance.promotion.json"
SOURCE_FILE_LIST="${LOG_DIR}/source-files.nul"
RUNNER_ATTESTATION_JSON="${LOG_DIR}/runner-attestation.json"
SYSDIG_PROVISION_VALIDATION_JSON="${LOG_DIR}/sysdig-provision-validation.json"
GUEST_EGRESS_POST_INSTALL="${LOG_DIR}/guest-egress-isolation.post-install.json"
GUEST_EGRESS_PRE_HANDOFF="${LOG_DIR}/guest-egress-isolation.pre-handoff.json"
HOST_DISK_EVIDENCE="${LOG_DIR}/host-disk-budget.json"
HOST_GUEST_DISK_PLAN="${LOG_DIR}/guest-disk-plan.json"
FORMAL_DOMAIN_PREFLIGHT_XML="${LOG_DIR}/vm-domain.preflight.xml"
ACTIVE_VMS_PREFLIGHT="${LOG_DIR}/active-vms.preflight.txt"
ACTIVE_VMS_BEFORE_WORKLOAD="${LOG_DIR}/active-vms.before-workload.txt"
ACTIVE_VMS_AFTER_WORKLOAD="${LOG_DIR}/active-vms.after-workload.txt"
ACTIVE_VMS_BEFORE_SHIELD_RESTORE="${LOG_DIR}/active-vms.before-shield-restore.txt"
BASELINE_PROMOTION_OUTPUT="${LOG_DIR}/baseline-promotion.fingerprint"
CURRENT_ATTESTATION_BUNDLE="${LOG_DIR}/current-attestation-bundle"
GUEST_HANDOFF_PRE_REVERT="${LOG_DIR}/guest-handoff.pre-revert.json"
GUEST_RESTORATION_JSON="${LOG_DIR}/guest-restoration.json"
NOISE_SMOKE_ATTESTATION_JSON="${LOG_DIR}/noise-control-smoke-attestation.json"
HOST_RAW_CLEANUP_JSON="${LOG_DIR}/host-raw-capture-cleanup.json"
HOST_ARTIFACT_VALIDATION_JSON="${LOG_DIR}/host-artifact-validation.json"
DEFERRED_SNAPSHOT_BEFORE_XML="${LOG_DIR}/vm-snapshot.before.xml"
DEFERRED_SNAPSHOT_AFTER_XML="${LOG_DIR}/vm-snapshot.after.xml"
host_governor_changed=0
host_cpu_shield_changed=0
formal_benchmark=0
formal_benchmark_suite=""
benchmark_action=0
benchmark_suite=""
controlled_targeted_measurement=0
performance_control=0
deferred_noise_restore=0
source_snapshot_sha256=""
guest_source_snapshot_sha256=""
source_provenance_sha256=""
baseline_input_host=""
baseline_input_is_catalog=0
baseline_output_host=""
baseline_catalog_host=""
lua_accepted_run_catalog_host=""
guest_baseline_input=""
guest_baseline_output=""
baseline_stage_host=""
baseline_promote_target=""
baseline_existing_target=""
baseline_promotion_attempted=0
baseline_promoted_by_run=0
baseline_stage_owned_by_run=0
accepted_run_stage_host=""
accepted_run_promote_target=""
accepted_run_promotion_attempted=0
accepted_run_promoted_by_run=0
accepted_run_stage_owned_by_run=0
formal_acceptance_committed=0
post_accept_housekeeping_in_progress=0
post_accept_housekeeping_interrupted=0
attestation_bundle=""
attestation_bundle_ephemeral=0
cleanup_done=0
cleanup_result=1
cleanup_in_progress=0
exit_in_progress=0
signal_rc=0
signal_name=""
signal_handling=0
managed_pid=""
managed_label=""
managed_launching=0
serial_launching=0
serial_virsh_phase=""
serial_virsh_timeout=""
guest_results_collected=0
guest_bpf_restored=0
guest_runtime_restored=0
host_governor_restored=0
host_cpu_shield_restored=0
host_governor_pre_restore_verified=0
host_cpu_shield_pre_restore_verified=0
vm_reverted=0
vm_start_attempted=0
guest_handoff_verified=0
guest_commands_sealed=0
guest_noise_control_sha256=""
guest_noise_remote_path=""
deferred_vm_uuid_before=""
deferred_vm_uuid_after=""
deferred_snapshot_before_sha256=""
deferred_snapshot_after_sha256=""
deferred_destroy_attempted=0
deferred_destroy_rc=""
deferred_state_before_rc=""
deferred_revert_rc=""
deferred_final_state_rc=""
deferred_final_snapshot_rc=""
deferred_snapshot_after_rc=""
deferred_uuid_after_rc=""
host_safety_restored=0
formal_disk_initial_recorded=0
formal_disk_completion_recorded=0
artifact_validation_ok=0
artifact_validation_sha256=""
sysdig_artifact_bundle_host=""
sysdig_artifact_bundle_guest=""
sysdig_artifact_manifest_host=""
sysdig_artifacts_validated=0
sysdig_publish_stage=""
guest_egress_remote_path=""
guest_egress_installed=0
guest_egress_handoff_verified=0
formal_result_budget_bytes=0
formal_vm_growth_budget_bytes=0
formal_reserve_bytes=0
formal_baseline_budget_bytes=0
baseline_disk_path=""
declare -a formal_vm_disk_roles=()
declare -a formal_vm_disk_paths=()
VIRSH_BASE=(virsh -c qemu:///system)

validate_virsh_timeout()
{
	local value="$1"
	local label="$2"
	local maximum="$3"
	if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]] || ((value > maximum)); then
		printf '%s must be an integer from 1 through %s seconds, saw %q\n' \
			"${label}" "${maximum}" "${value}" >&2
		return 2
	fi
}

log_virsh_result()
{
	local phase="$1"
	local timeout_sec="$2"
	local result="$3"
	shift 3
	{
		printf 'virsh_phase=%q timeout_sec=%q result=%q command=' \
			"${phase}" "${timeout_sec}" "${result}"
		printf '%q ' "${VIRSH_BASE[@]}" "$@"
		printf '\n'
	} >>"${LOG_DIR}/runner.log"
}

run_virsh_with_timeout()
{
	local phase="$1"
	local timeout_sec="$2"
	local maximum="$3"
	local virsh_rc=0
	shift 3
	validate_virsh_timeout "${timeout_sec}" "virsh timeout for ${phase}" \
		"${maximum}" || return
	if timeout --foreground --signal=TERM --kill-after=2s \
		"${timeout_sec}s" "${VIRSH_BASE[@]}" "$@"; then
		virsh_rc=0
	else
		virsh_rc=$?
	fi
	log_virsh_result "${phase}" "${timeout_sec}" "${virsh_rc}" "$@"
	return "${virsh_rc}"
}

run_virsh()
{
	local phase="$1"
	shift
	run_virsh_with_timeout "${phase}" "${VIRSH_TIMEOUT_SEC}" \
		"${VIRSH_TIMEOUT_MAX_SEC}" "$@"
}

run_managed_command()
{
	local label="$1"
	local command_rc=0
	shift

	[[ -z "${managed_pid}" ]] || {
		printf 'managed command %s is still active while starting %s\n' \
			"${managed_label}" "${label}" >&2
		return 70
	}
	managed_label="${label}"
	managed_launching=1
	setsid -- "$@" &
	managed_pid=$!
	managed_launching=0
	if wait "${managed_pid}"; then
		command_rc=0
	else
		command_rc=$?
	fi
	managed_pid=""
	managed_label=""
	if [[ "${signal_rc}" -ne 0 ]]; then
		return "${signal_rc}"
	fi
	return "${command_rc}"
}

validate_bounded_timeout()
{
	local label="$1"
	local value="$2"
	local maximum="$3"

	if [[ ! "${value}" =~ ^[1-9][0-9]*$ ]] || ((value > maximum)); then
		printf '%s must be an integer from 1 through %s seconds, saw %q\n' \
			"${label}" "${maximum}" "${value}" >&2
		return 2
	fi
}

log_bounded_command_result()
{
	local label="$1"
	local transport="$2"
	local timeout_sec="$3"
	local result="$4"

	printf 'bounded_command=%q transport=%q timeout_sec=%q result=%q\n' \
		"${label}" "${transport}" "${timeout_sec}" "${result}" \
		>>"${LOG_DIR}/runner.log"
}

run_bounded_command()
{
	local label="$1"
	local transport="$2"
	local timeout_sec="$3"
	local command_rc=0
	shift 3

	validate_bounded_timeout "timeout for ${label}" "${timeout_sec}" \
		"${REMOTE_TIMEOUT_MAX_SEC}" || return
	if run_managed_command "${label}" \
		timeout --foreground --signal=TERM --kill-after=5s \
		"${timeout_sec}s" "$@"; then
		command_rc=0
	else
		command_rc=$?
	fi
	log_bounded_command_result "${label}" "${transport}" \
		"${timeout_sec}" "${command_rc}"
	return "${command_rc}"
}

run_bounded_ssh_base()
{
	local label="$1"
	local timeout_sec="$2"
	shift 2
	run_bounded_command "ssh-${label}" ssh "${timeout_sec}" \
		"${SSH_BASE[@]}" "${GUEST_USER}@${VM_IP}" "$@"
}

run_bounded_ssh()
{
	local label="$1"
	local timeout_sec="$2"
	shift 2
	run_bounded_command "ssh-${label}" ssh "${timeout_sec}" \
		"${SSH[@]}" "$@"
}

run_bounded_ssh_run()
{
	local label="$1"
	local timeout_sec="$2"
	shift 2
	run_bounded_command "ssh-${label}" ssh "${timeout_sec}" \
		"${SSH_RUN[@]}" "$@"
}

run_bounded_rsync()
{
	local label="$1"
	local timeout_sec="$2"
	shift 2
	run_bounded_command "rsync-${label}" rsync "${timeout_sec}" \
		rsync --timeout="${RSYNC_IO_TIMEOUT_SEC}" "$@"
}

run_managed_virsh()
{
	local phase="$1"
	local virsh_rc=0
	shift
	validate_virsh_timeout "${VIRSH_TIMEOUT_SEC}" \
		"virsh timeout for ${phase}" "${VIRSH_TIMEOUT_MAX_SEC}" || return
	if run_managed_command "virsh-${phase}" \
		timeout --foreground --signal=TERM --kill-after=2s \
		"${VIRSH_TIMEOUT_SEC}s" "${VIRSH_BASE[@]}" "$@"; then
		virsh_rc=0
	else
		virsh_rc=$?
	fi
	log_virsh_result "${phase}" "${VIRSH_TIMEOUT_SEC}" "${virsh_rc}" "$@"
	return "${virsh_rc}"
}

start_virsh_console()
{
	local console_timeout="$((VM_TIMEOUT + 120))"
	local console_command=""
	validate_virsh_timeout "${console_timeout}" "virsh console timeout" \
		"${VIRSH_CONSOLE_TIMEOUT_MAX_SEC}" || return
	printf -v console_command '%q ' \
		"${VIRSH_BASE[@]}" console "${VM}" --force
	console_command="${console_command% }"
	serial_virsh_phase="console"
	serial_virsh_timeout="${console_timeout}"
	log_virsh_result "${serial_virsh_phase}" "${serial_virsh_timeout}" \
		started console "${VM}" --force
	setsid -- timeout --foreground --signal=TERM --kill-after=2s \
		"${console_timeout}s" env SHELL="${BASH}" \
		"${VIRSH_CONSOLE_PTY_BIN}" --quiet --return --flush \
		--command "exec ${console_command}" /dev/null \
		2>>"${LOG_DIR}/serial-console-wrapper.log" &
	serial_pid=$!
}

stop_managed_command()
{
	local pid="${managed_pid}"
	local label="${managed_label}"
	local attempt

	if [[ -z "${pid}" && "${managed_launching}" == "1" ]]; then
		pid="$!"
	fi
	[[ -n "${pid}" ]] || return 0
	printf 'terminating managed command after %s: label=%s pid=%s\n' \
		"${signal_name:-signal}" "${label:-unknown}" "${pid}" \
		>>"${LOG_DIR}/runner.log"
	kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "${pid}" 2>/dev/null || true
	for attempt in {1..20}; do
		if ! kill -0 -- "-${pid}" 2>/dev/null && \
		   ! kill -0 "${pid}" 2>/dev/null; then
			break
		fi
		sleep 0.1
	done
	if kill -0 -- "-${pid}" 2>/dev/null || kill -0 "${pid}" 2>/dev/null; then
		kill -KILL -- "-${pid}" 2>/dev/null || kill -KILL "${pid}" 2>/dev/null || true
	fi
	wait "${pid}" 2>/dev/null || true
	managed_pid=""
	managed_label=""
	managed_launching=0
}

stop_serial_console()
{
	local pid="${serial_pid}"
	local attempt
	local console_rc=0

	if [[ -z "${pid}" && "${serial_launching}" == "1" ]]; then
		pid="$!"
	fi
	[[ -n "${pid}" ]] || return 0
	kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "${pid}" 2>/dev/null || true
	for attempt in {1..20}; do
		if ! kill -0 -- "-${pid}" 2>/dev/null && \
		   ! kill -0 "${pid}" 2>/dev/null; then
			break
		fi
		sleep 0.1
	done
	if kill -0 -- "-${pid}" 2>/dev/null || kill -0 "${pid}" 2>/dev/null; then
		kill -KILL -- "-${pid}" 2>/dev/null || kill -KILL "${pid}" 2>/dev/null || true
	fi
	if wait "${pid}" 2>/dev/null; then
		console_rc=0
	else
		console_rc=$?
	fi
	if [[ -n "${serial_virsh_phase}" ]]; then
		log_virsh_result "${serial_virsh_phase}" \
			"${serial_virsh_timeout:-unknown}" "${console_rc}" \
			console "${VM}" --force
	fi
	serial_pid=""
	serial_launching=0
	serial_virsh_phase=""
	serial_virsh_timeout=""
}

on_signal()
{
	local rc="$1"
	local name="$2"

	if [[ "${signal_handling}" == "1" ]]; then
		return 0
	fi
	signal_handling=1
	trap '' HUP INT TERM
	if [[ "${formal_acceptance_committed}" == "1" ]]; then
		post_accept_housekeeping_interrupted=1
		printf 'received %s during post-accept housekeeping; preserving accepted result and durable cleanup warning\n' \
			"${name}" >>"${LOG_DIR}/runner.log"
		stop_managed_command
		signal_handling=0
		arm_signal_traps
		return 0
	fi
	if [[ "${signal_rc}" -eq 0 ]]; then
		signal_rc="${rc}"
		signal_name="${name}"
	fi
	run_rc="${signal_rc}"
	printf 'received %s; scheduling safe cleanup\n' "${name}" \
		>>"${LOG_DIR}/runner.log"
	if [[ "${cleanup_in_progress}" == "1" || "${exit_in_progress}" == "1" ]]; then
		signal_handling=0
		return 0
	fi
	stop_managed_command
	exit "${signal_rc}"
}

arm_signal_traps()
{
	trap 'on_signal 129 HUP' HUP
	trap 'on_signal 130 INT' INT
	trap 'on_signal 143 TERM' TERM
}

block_cleanup_signals()
{
	trap '' HUP INT TERM
}

capture_other_active_vms()
{
	local output="$1"

	run_virsh active-vms-list list --name | \
		awk -v target="${VM}" 'NF && $0 != target { print }' | \
		LC_ALL=C sort >"${output}"
}

require_no_other_active_vms()
{
	local phase="$1"
	local output="$2"
	local -a active_vms=()

	if ! capture_other_active_vms "${output}"; then
		printf 'failed to query active VMs during %s\n' "${phase}" >&2
		return 1
	fi
	mapfile -t active_vms <"${output}"
	if ((${#active_vms[@]} != 0)); then
		printf 'formal lua benchmark found other active VMs during %s: %s\n' \
			"${phase}" "${active_vms[*]}" >&2
		return 1
	fi
}

require_nonnegative_integer()
{
	local name="$1"
	local value="$2"
	[[ "${value}" =~ ^[0-9]+$ ]] || {
		printf '%s must be a non-negative integer, saw %q\n' "${name}" "${value}" >&2
		return 2
	}
}

record_host_disk_phase()
{
	local phase="$1"
	local vm_budget="$2"
	local result_budget="$3"
	local baseline_budget="$4"
	local reserve_budget="$5"
	local enforce="$6"
	local index
	shift 6
	local -a command=(
		python3 "${ROOT_DIR}/scripts/lab/benchmark-host-disk.py" record
		--evidence "${HOST_DISK_EVIDENCE}"
		--phase "${phase}"
		--reserve-bytes "${reserve_budget}"
	)
	if [[ "${enforce}" == "1" ]]; then
		command+=(--enforce)
	fi
	for index in "${!formal_vm_disk_paths[@]}"; do
		command+=(
			--allocation "${formal_vm_disk_roles[index]}"
			"${vm_budget}" "${formal_vm_disk_paths[index]}"
		)
	done
	command+=(--allocation host-result-copy "${result_budget}" "${LOG_DIR}/guest-results")
	if [[ -n "${baseline_disk_path}" ]]; then
		command+=(--allocation baseline-pending "${baseline_budget}" "${baseline_disk_path}")
	fi
	while (($# >= 2)); do
		command+=(--fact "$1" "$2")
		shift 2
	done
	"${command[@]}" >"${LOG_DIR}/host-disk-${phase}.log"
}

record_host_disk_completion()
{
	if [[ "${formal_benchmark}" != "1" ||
	      "${formal_disk_initial_recorded}" != "1" ||
	      "${formal_disk_completion_recorded}" == "1" ]]; then
		return 0
	fi
	if record_host_disk_phase completion 0 0 0 0 0; then
		formal_disk_completion_recorded=1
		return 0
	fi
	return 1
}

claim_log_directory()
{
	if ! mkdir -- "${LOG_DIR}"; then
		printf 'refusing to reuse existing VM evidence directory: %s\n' \
			"${LOG_DIR}" >&2
		return 75
	fi
}

validate_sysdig_smoke_selection()
{
	local action="${1}"
	local modes="${2}"
	local workloads="${3}"
	local kind=""
	local value=""
	local token=""
	local -a tokens=()
	local -A seen=()

	if [[ "${action}" != "sysdig-bench-smoke" ]]; then
		if [[ -n "${modes}" || -n "${workloads}" ]]; then
			echo "Sysdig smoke mode/workload overrides are valid only for sysdig-bench-smoke" >&2
			return 2
		fi
		return 0
	fi

	for kind in modes workloads; do
		if [[ "${kind}" == "modes" ]]; then
			value="${modes}"
		else
			value="${workloads}"
		fi
		[[ -n "${value}" ]] || continue
		if [[ "${value}" == ,* || "${value}" == *, || "${value}" == *,,* ]]; then
			echo "invalid Sysdig smoke ${kind} selection: empty CSV entry" >&2
			return 2
		fi
		IFS=',' read -r -a tokens <<<"${value}"
		seen=()
		for token in "${tokens[@]}"; do
			case "${kind}:${token}" in
				modes:baseline|modes:nodrop-global|modes:sysdig-kmod|modes:sysdig-modern-bpf|\
				workloads:io_pwrite_6s|workloads:nginx_wrk_6s|workloads:redis_get_300k|\
				workloads:redis_set_300k|workloads:common_event_oracle)
					;;
				*)
					echo "invalid Sysdig smoke ${kind} selection: ${token}" >&2
					return 2
					;;
			esac
			if [[ -n "${seen[${token}]+present}" ]]; then
				echo "duplicate Sysdig smoke ${kind} selection: ${token}" >&2
				return 2
			fi
			seen["${token}"]=1
		done
	done
}

validate_controlled_targeted_selection()
{
	local action="${1}"
	local enabled="${2}"
	local smoke="${3}"
	local modes="${4}"
	local workloads="${5}"
	local repeats="${6}"
	local seed="${7}"
	local expected_modes="baseline,nodrop-targeted,sysdig-kmod-filtered,sysdig-modern-bpf-filtered"
	local expected_workloads="common_event_oracle"
	local profile="${CONTROLLED_TARGETED_PROFILE:-burst}"

	case "${enabled}" in
		0)
			[[ "${smoke}" == "0" ]] || {
				echo "CONTROLLED_TARGETED_SMOKE requires CONTROLLED_TARGETED=1" >&2
				return 2
			}
			[[ "${profile}" == "burst" ]] || {
				echo "CONTROLLED_TARGETED_PROFILE requires CONTROLLED_TARGETED=1" >&2
				return 2
			}
			return 0
			;;
		1)
			[[ "${action}" == "sysdig-bench-smoke" ]] || {
				echo "controlled targeted benchmark requires the sysdig-bench-smoke VM action" >&2
				return 2
			}
			[[ "${smoke}" == "0" || "${smoke}" == "1" ]] || {
				echo "CONTROLLED_TARGETED_SMOKE must be 0 or 1" >&2
				return 2
			}
			[[ "${modes}" == "${expected_modes}" ]] || {
				echo "controlled targeted benchmark modes are fixed: ${expected_modes}" >&2
				return 2
			}
			[[ "${workloads}" == "${expected_workloads}" ]] || {
				echo "controlled targeted benchmark workload is fixed: ${expected_workloads}" >&2
				return 2
			}
			[[ "${profile}" == "burst" || "${profile}" == "normal-1k" || \
			   "${profile}" == "normal-5k" ]] || {
				echo "controlled targeted profile must be burst, normal-1k, or normal-5k" >&2
				return 2
			}
			[[ -z "${SYSDIG_BENCH_SMOKE_MODES}" && -z "${SYSDIG_BENCH_SMOKE_WORKLOADS}" ]] || {
				echo "controlled targeted benchmark cannot use global Sysdig smoke selections" >&2
				return 2
			}
			[[ "${repeats}" =~ ^[0-9]+$ ]] || {
				echo "controlled targeted BENCH_REPEATS must be a non-negative integer" >&2
				return 2
			}
			[[ "${seed}" =~ ^[0-9]+$ ]] || {
				echo "controlled targeted BENCH_SEED must be a non-negative integer" >&2
				return 2
			}
			if [[ "${smoke}" == "1" ]]; then
				[[ "${repeats}" == "1" ]] || {
					echo "controlled targeted smoke requires BENCH_REPEATS=1" >&2
					return 2
				}
			else
				if [[ "${profile}" == "normal-1k" || "${profile}" == "normal-5k" ]]; then
					[[ "${repeats}" == "10" ]] || {
						echo "normal-load controlled targeted benchmark requires BENCH_REPEATS=10" >&2
						return 2
					}
				else
					((repeats >= 10)) || {
						echo "controlled targeted benchmark requires BENCH_REPEATS>=10" >&2
						return 2
					}
				fi
			fi
			return 0
			;;
		*)
			echo "CONTROLLED_TARGETED must be 0 or 1" >&2
			return 2
			;;
	esac
}

case "${ACTION}" in
	build|smoke|lua-smoke|falco-smoke|demo-runtime|demo-showcase|monitor-mt-smoke|watermark-smoke|raw-output-failure-smoke|armed-stop-smoke|xstate-smoke|sysdig-bench-provision|sysdig-bench-smoke|sysdig-bench-formal|lua-bench-smoke|lua-bench|lua-bench-noise-smoke)
		;;
	*)
		echo "unsupported VM action: ${ACTION}" >&2
		exit 2
		;;
esac

validate_sysdig_smoke_selection "${ACTION}" \
	"${SYSDIG_BENCH_SMOKE_MODES}" "${SYSDIG_BENCH_SMOKE_WORKLOADS}" || exit $?
validate_controlled_targeted_selection "${ACTION}" \
	"${CONTROLLED_TARGETED}" "${CONTROLLED_TARGETED_SMOKE}" \
	"${CONTROLLED_TARGETED_MODES}" "${CONTROLLED_TARGETED_WORKLOADS}" \
	"${BENCH_REPEATS}" "${BENCH_SEED}" || exit $?

if [[ "${ACTION}" == "lua-bench" ]]; then
	formal_benchmark=1
	performance_control=1
	formal_benchmark_suite="lua-overhead"
	benchmark_action=1
	benchmark_suite="lua-overhead"
	deferred_noise_restore=1
	[[ "${VM}" == "nodrop-perf-68" ]] || {
		echo "formal lua benchmark requires VM=nodrop-perf-68" >&2
		exit 2
	}
	[[ "${VM_SNAPSHOT}" == "clean" ]] || {
		echo "formal lua benchmark requires VM_SNAPSHOT=clean" >&2
		exit 2
	}
	[[ "${BENCH_GOVERNOR}" == "performance" ]] || {
		echo "formal lua benchmark requires BENCH_GOVERNOR=performance" >&2
		exit 2
	}
	[[ "${KEEP_VM_ON_FAILURE}" == "0" ]] || {
		echo "formal lua benchmark cannot leave a failed VM running" >&2
		exit 2
	}
	[[ "${SOURCE_DIRTY}" == "0" ]] || {
		echo "formal lua benchmark requires a clean source worktree" >&2
		exit 2
	}
fi

if [[ "${ACTION}" == "sysdig-bench-formal" ]]; then
	formal_benchmark=1
	performance_control=1
	formal_benchmark_suite="sysdig-comparison"
	benchmark_action=1
	benchmark_suite="sysdig-comparison"
	deferred_noise_restore=1
	[[ "${VM}" == "nodrop-compare-68" ]] || {
		echo "formal Sysdig benchmark requires VM=nodrop-compare-68" >&2
		exit 2
	}
	[[ "${VM_SNAPSHOT}" == "clean" ]] || {
		echo "formal Sysdig benchmark requires VM_SNAPSHOT=clean" >&2
		exit 2
	}
	[[ "${BENCH_GOVERNOR}" == "performance" ]] || {
		echo "formal Sysdig benchmark requires BENCH_GOVERNOR=performance" >&2
		exit 2
	}
	[[ "${KEEP_VM_ON_FAILURE}" == "0" ]] || {
		echo "formal Sysdig benchmark cannot leave a failed VM running" >&2
		exit 2
	}
	[[ "${SOURCE_DIRTY}" == "0" ]] || {
		echo "formal Sysdig benchmark requires a clean source worktree" >&2
		exit 2
	}
	[[ "${BENCH_REPEATS}" == "10" ]] || {
		echo "formal Sysdig benchmark requires BENCH_REPEATS=10" >&2
		exit 2
	}
	[[ "${BENCH_SEED}" == "20260713" ]] || {
		echo "formal Sysdig benchmark requires BENCH_SEED=20260713" >&2
		exit 2
	}
fi

if [[ "${ACTION}" == "sysdig-bench-provision" || \
      "${ACTION}" == "sysdig-bench-smoke" ]]; then
	[[ "${VM}" == "nodrop-compare-68" ]] || {
		echo "Sysdig benchmark actions require VM=nodrop-compare-68" >&2
		exit 2
	}
	[[ "${VM_SNAPSHOT}" == "clean" ]] || {
		echo "Sysdig benchmark actions require VM_SNAPSHOT=clean" >&2
		exit 2
	}
fi

if [[ "${ACTION}" == "sysdig-bench-smoke" ]]; then
	benchmark_action=1
	benchmark_suite="sysdig-comparison"
	if [[ "${CONTROLLED_TARGETED}" == "1" ]]; then
		benchmark_suite="controlled-targeted"
		if [[ "${CONTROLLED_TARGETED_SMOKE}" == "0" ]]; then
			controlled_targeted_measurement=1
			performance_control=1
			[[ "${VM}" == "nodrop-compare-68" ]] || {
				echo "controlled targeted measurement requires VM=nodrop-compare-68" >&2
				exit 2
			}
			[[ "${VM_SNAPSHOT}" == "clean" ]] || {
				echo "controlled targeted measurement requires VM_SNAPSHOT=clean" >&2
				exit 2
			}
			[[ "${BENCH_GOVERNOR}" == "performance" ]] || {
				echo "controlled targeted measurement requires BENCH_GOVERNOR=performance" >&2
				exit 2
			}
			[[ "${KEEP_VM_ON_FAILURE}" == "0" ]] || {
				echo "controlled targeted measurement cannot leave a failed VM running" >&2
				exit 2
			}
			[[ "${SOURCE_DIRTY}" == "0" ]] || {
				echo "controlled targeted measurement requires a clean source worktree" >&2
				exit 2
			}
		fi
	fi
fi

if [[ "${ACTION}" == "lua-bench-smoke" || \
      "${ACTION}" == "lua-bench-noise-smoke" ]]; then
	benchmark_action=1
	benchmark_suite="lua-overhead"
fi

if [[ "${ACTION}" == "lua-bench-noise-smoke" ]]; then
	deferred_noise_restore=1
	[[ "${VM}" == "nodrop-perf-68" ]] || {
		echo "Guest noise-control smoke requires VM=nodrop-perf-68" >&2
		exit 2
	}
	[[ "${VM_SNAPSHOT}" == "clean" ]] || {
		echo "Guest noise-control smoke requires VM_SNAPSHOT=clean" >&2
		exit 2
	}
	[[ "${KEEP_VM_ON_FAILURE}" == "0" ]] || {
		echo "Guest noise-control smoke cannot leave a failed VM running" >&2
		exit 2
	}
fi

if [[ ( "${ACTION}" == "lua-bench" || \
        "${ACTION}" == "sysdig-bench-formal" || \
        "${ACTION}" == "sysdig-bench-provision" || \
        "${controlled_targeted_measurement}" == "1" ) && \
      "${VM_TIMEOUT}" -lt "${BENCH_VM_TIMEOUT}" ]]; then
	VM_TIMEOUT="${BENCH_VM_TIMEOUT}"
fi

mkdir -p "${LOCK_DIR}" "$(dirname "${LOG_DIR}")"
exec 9>"${LOCK_FILE}"
flock -n 9 || {
	echo "another kernel-module VM job owns ${LOCK_FILE}" >&2
	exit 75
}
claim_log_directory || exit $?
command -v timeout >/dev/null || {
	echo "missing required Host command: timeout" >&2
	exit 1
}
command -v virsh >/dev/null || {
	echo "missing required Host command: virsh" >&2
	exit 1
}
validate_virsh_timeout "${VIRSH_TIMEOUT_SEC}" VIRSH_TIMEOUT_SEC \
	"${VIRSH_TIMEOUT_MAX_SEC}"
validate_bounded_timeout REMOTE_SHORT_TIMEOUT_SEC \
	"${REMOTE_SHORT_TIMEOUT_SEC}" "${REMOTE_TIMEOUT_MAX_SEC}"
validate_bounded_timeout REMOTE_LONG_TIMEOUT_SEC \
	"${REMOTE_LONG_TIMEOUT_SEC}" "${REMOTE_TIMEOUT_MAX_SEC}"
validate_bounded_timeout REMOTE_TRANSFER_TIMEOUT_SEC \
	"${REMOTE_TRANSFER_TIMEOUT_SEC}" "${REMOTE_TIMEOUT_MAX_SEC}"
validate_bounded_timeout RSYNC_IO_TIMEOUT_SEC \
	"${RSYNC_IO_TIMEOUT_SEC}" "${REMOTE_TIMEOUT_MAX_SEC}"
validate_bounded_timeout RAW_HOUSEKEEPING_TIMEOUT_SEC \
	"${RAW_HOUSEKEEPING_TIMEOUT_SEC}" "${REMOTE_TIMEOUT_MAX_SEC}"

"${ROOT_DIR}/scripts/lab/host-safety-check.sh" | tee "${LOG_DIR}/host-safety.log"

[[ -r "${SSH_KEY}" ]] || { echo "missing SSH key: ${SSH_KEY}" >&2; exit 1; }
[[ -r "${KNOWN_HOSTS}" ]] || { echo "missing known_hosts: ${KNOWN_HOSTS}" >&2; exit 1; }
run_virsh domain-info dominfo "${VM}" >/dev/null
run_virsh snapshot-info snapshot-info "${VM}" "${VM_SNAPSHOT}" >/dev/null

if [[ "${ACTION}" == "sysdig-bench-provision" ]]; then
	if [[ -e "${SYSDIG_BENCH_ARTIFACT_DIR}" || -L "${SYSDIG_BENCH_ARTIFACT_DIR}" ]]; then
		echo "refusing to overwrite existing Sysdig benchmark artifacts: ${SYSDIG_BENCH_ARTIFACT_DIR}" >&2
		exit 1
	fi
elif [[ "${ACTION}" == "sysdig-bench-smoke" || \
        "${ACTION}" == "sysdig-bench-formal" ]]; then
	sysdig_artifact_bundle_host="$(realpath -e "${SYSDIG_BENCH_ARTIFACT_DIR}")"
	[[ -d "${sysdig_artifact_bundle_host}" && \
	   ! -L "${SYSDIG_BENCH_ARTIFACT_DIR}" ]] || {
		echo "invalid Sysdig benchmark artifact directory: ${SYSDIG_BENCH_ARTIFACT_DIR}" >&2
		exit 1
	}
	sysdig_artifact_manifest_host="${sysdig_artifact_bundle_host}/manifest.json"
	python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
		--sysdig-provision "${sysdig_artifact_manifest_host}" \
		>"${LOG_DIR}/sysdig-provision-host-validation.log"
	python3 - "${sysdig_artifact_manifest_host}" \
		"${SYSDIG_PROVISION_VALIDATION_JSON}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

manifest_path, output_path = sys.argv[1:]
manifest_file = Path(manifest_path)
manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
payload = {
    "schema": "nodrop.benchmark.sysdig-provision-validation/v1",
    "status": "validated",
    "manifest_sha256": hashlib.sha256(manifest_file.read_bytes()).hexdigest(),
    "version": manifest["version"],
    "source_commit": manifest["source_commit"],
    "kernel_release": manifest["kernel_release"],
    "modern_bpf_enabled": manifest["modern_bpf_enabled"],
    "binary_sha256": manifest["binary"]["sha256"],
    "kmod_sha256": manifest["kmod"]["sha256"],
    "kmod_vermagic": manifest["kmod"]["vermagic"],
    "workload_sha256": {
        name: value["sha256"]
        for name, value in sorted(manifest["workloads"].items())
    },
    "input_archive_sha256": {
        name: value["sha256"]
        for name, value in sorted(manifest["inputs"].items())
    },
    "nodrop_build_input_sha256": {
        name: value["sha256"]
        for name, value in sorted(
            manifest["nodrop_build_inputs"]["archives"].items()
        )
    },
    "nodrop_build_recipe_sha256": {
        name: value["sha256"]
        for name, value in sorted(
            manifest["nodrop_build_inputs"]["recipes"].items()
        )
    },
}
Path(output_path).write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
PY
	sysdig_artifacts_validated=1
fi

if [[ "${deferred_noise_restore}" == "1" ||
      "${controlled_targeted_measurement}" == "1" ]]; then
	deferred_vm_uuid_before="$(
		run_virsh deferred-domain-uuid-before domuuid "${VM}" | tr -d '\r\n'
	)"
	run_virsh deferred-snapshot-dumpxml-before snapshot-dumpxml \
		"${VM}" "${VM_SNAPSHOT}" >"${DEFERRED_SNAPSHOT_BEFORE_XML}"
	python3 - "${DEFERRED_SNAPSHOT_BEFORE_XML}" "${VM}" \
		"${VM_SNAPSHOT}" "${deferred_vm_uuid_before}" <<'PY'
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

path, expected_vm, expected_snapshot, expected_uuid = sys.argv[1:]
root = ET.fromstring(Path(path).read_bytes())
snapshot = (root.findtext("name") or "").strip()
vm = (root.findtext("./domain/name") or "").strip()
uuid = (root.findtext("./domain/uuid") or "").strip()
if (snapshot, vm, uuid) != (expected_snapshot, expected_vm, expected_uuid):
    raise SystemExit(
        "clean snapshot identity mismatch: "
        f"snapshot={snapshot!r} vm={vm!r} uuid={uuid!r}"
    )
PY
	deferred_snapshot_before_sha256="$(
		sha256sum "${DEFERRED_SNAPSHOT_BEFORE_XML}" | awk '{print $1}'
	)"
fi

if [[ "${controlled_targeted_measurement}" == "1" ]]; then
	if ! require_no_other_active_vms preflight "${ACTIVE_VMS_PREFLIGHT}"; then
		echo "controlled targeted measurement requires all other VMs stopped; evidence=${ACTIVE_VMS_PREFLIGHT}" >&2
		exit 1
	fi
fi

if [[ "${formal_benchmark}" == "1" ]]; then
	if ! require_no_other_active_vms preflight "${ACTIVE_VMS_PREFLIGHT}"; then
		printf 'formal %s benchmark requires all other VMs stopped; evidence=%s\n' \
			"${formal_benchmark_suite}" "${ACTIVE_VMS_PREFLIGHT}" >&2
		exit 1
	fi
	if [[ "${ACTION}" == "lua-bench" ]]; then
		default_baseline="${LAB_ROOT}/baselines/nodrop_bpf/${VM}/lua-overhead"
		lua_accepted_run_catalog_host="${default_baseline}/accepted-runs"
		if [[ -n "${BENCH_ACCEPTED_BASELINE}" ]]; then
			baseline_input_host="$(realpath -m "${BENCH_ACCEPTED_BASELINE}")"
		fi
		if [[ -n "${BENCH_WRITE_ACCEPTED_BASELINE}" ]]; then
			baseline_output_host="$(realpath -m "${BENCH_WRITE_ACCEPTED_BASELINE}")"
		elif [[ -z "${BENCH_ACCEPTED_BASELINE}" ]]; then
			baseline_catalog_host="${default_baseline}"
			if [[ -d "${baseline_catalog_host}/series" || \
			      ( -f "${baseline_catalog_host}/manifest.json" && \
			        -f "${baseline_catalog_host}/summary.tsv" ) ]]; then
				baseline_input_host="${baseline_catalog_host}"
			fi
		fi
		if [[ -n "${baseline_input_host}" ]]; then
			[[ -d "${baseline_input_host}/series" ||
			   ( -f "${baseline_input_host}/manifest.json" &&
			     -f "${baseline_input_host}/summary.tsv" ) ]] || {
				echo "incomplete accepted baseline: ${baseline_input_host}" >&2
				exit 1
			}
			if [[ -d "${baseline_input_host}/series" ]]; then
				baseline_input_is_catalog=1
				baseline_count=0
				while IFS= read -r manifest; do
					python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
						"${manifest}" >/dev/null
					baseline_count=$((baseline_count + 1))
				done < <(find "${baseline_input_host}/series" -mindepth 2 \
					-maxdepth 2 -type f -name manifest.json | LC_ALL=C sort)
				((baseline_count > 0)) || {
					echo "accepted baseline catalog has no validated series: ${baseline_input_host}" >&2
					exit 1
				}
			else
				python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
					"${baseline_input_host}/manifest.json" >/dev/null
			fi
		fi
		if [[ -n "${baseline_output_host}" && -e "${baseline_output_host}" ]]; then
			echo "accepted baseline path already exists and will not be overwritten: ${baseline_output_host}" >&2
			exit 1
		fi
		baseline_disk_path="${default_baseline}"
	else
		baseline_catalog_host="$(realpath -m \
			"${LAB_ROOT}/baselines/nodrop_bpf/${VM}/sysdig-comparison")"
		baseline_disk_path="${baseline_catalog_host}/series"
	fi
	require_nonnegative_integer BENCH_REPEATS "${BENCH_REPEATS}"
	if [[ "${formal_benchmark_suite}" == "lua-overhead" ]]; then
		require_nonnegative_integer BENCH_HOST_BASELINE_BUDGET_BYTES \
			"${BENCH_HOST_BASELINE_BUDGET_BYTES}"
		python3 "${ROOT_DIR}/scripts/lab/benchmark-host-disk.py" guest-plan \
			--suite-source "${ROOT_DIR}/scripts/tests/lua_overhead_suite.py" \
			--repeats "${BENCH_REPEATS}" >"${HOST_GUEST_DISK_PLAN}"
		IFS=$'\t' read -r guest_plan_required_bytes guest_plan_payload_bytes \
			guest_plan_reserve_bytes < <(python3 - "${HOST_GUEST_DISK_PLAN}" <<'PY'
import json
import sys

value = json.load(open(sys.argv[1], encoding="utf-8"))
print(
    value["required_bytes"],
    value["payload_budget_bytes"],
    value["reserve_bytes"],
    sep="\t",
)
PY
		)
		if [[ -n "${BENCH_GUEST_REQUIRED_FREE_BYTES}" ]]; then
			require_nonnegative_integer BENCH_GUEST_REQUIRED_FREE_BYTES \
				"${BENCH_GUEST_REQUIRED_FREE_BYTES}"
			if ((BENCH_GUEST_REQUIRED_FREE_BYTES > guest_plan_required_bytes)); then
				guest_plan_payload_bytes=$((
					BENCH_GUEST_REQUIRED_FREE_BYTES - guest_plan_reserve_bytes
				))
				guest_plan_required_bytes="${BENCH_GUEST_REQUIRED_FREE_BYTES}"
			fi
		fi
		if [[ -n "${BENCH_HOST_RESULT_BUDGET_BYTES}" ]]; then
			require_nonnegative_integer BENCH_HOST_RESULT_BUDGET_BYTES \
				"${BENCH_HOST_RESULT_BUDGET_BYTES}"
			formal_result_budget_bytes="${BENCH_HOST_RESULT_BUDGET_BYTES}"
			result_budget_source="guest-contract-with-operator-floor"
		else
			formal_result_budget_bytes="${guest_plan_payload_bytes}"
			result_budget_source="guest-suite-contract"
		fi
		if ((formal_result_budget_bytes < guest_plan_payload_bytes)); then
			formal_result_budget_bytes="${guest_plan_payload_bytes}"
		fi
		if [[ -n "${BENCH_HOST_VM_GROWTH_BUDGET_BYTES}" ]]; then
			require_nonnegative_integer BENCH_HOST_VM_GROWTH_BUDGET_BYTES \
				"${BENCH_HOST_VM_GROWTH_BUDGET_BYTES}"
			formal_vm_growth_budget_bytes="${BENCH_HOST_VM_GROWTH_BUDGET_BYTES}"
		else
			formal_vm_growth_budget_bytes="${formal_result_budget_bytes}"
		fi
		if ((formal_vm_growth_budget_bytes < guest_plan_payload_bytes)); then
			formal_vm_growth_budget_bytes="${guest_plan_payload_bytes}"
		fi
		if [[ -n "${BENCH_HOST_RESERVE_BYTES}" ]]; then
			require_nonnegative_integer BENCH_HOST_RESERVE_BYTES \
				"${BENCH_HOST_RESERVE_BYTES}"
			formal_reserve_bytes="${BENCH_HOST_RESERVE_BYTES}"
		else
			formal_reserve_bytes="${guest_plan_reserve_bytes}"
		fi
		if ((formal_reserve_bytes < guest_plan_reserve_bytes)); then
			formal_reserve_bytes="${guest_plan_reserve_bytes}"
		fi
		formal_baseline_budget_bytes="${BENCH_HOST_BASELINE_BUDGET_BYTES}"
	else
		require_nonnegative_integer SYSDIG_BENCH_RESULT_BUDGET_BYTES \
			"${SYSDIG_BENCH_RESULT_BUDGET_BYTES}"
		require_nonnegative_integer SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES \
			"${SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES}"
		require_nonnegative_integer SYSDIG_BENCH_RESERVE_BYTES \
			"${SYSDIG_BENCH_RESERVE_BYTES}"
		formal_result_budget_bytes="${SYSDIG_BENCH_RESULT_BUDGET_BYTES}"
		formal_vm_growth_budget_bytes="${SYSDIG_BENCH_VM_GROWTH_BUDGET_BYTES}"
		formal_reserve_bytes="${SYSDIG_BENCH_RESERVE_BYTES}"
		require_nonnegative_integer SYSDIG_BENCH_SERIES_BUDGET_BYTES \
			"${SYSDIG_BENCH_SERIES_BUDGET_BYTES}"
		formal_baseline_budget_bytes="${SYSDIG_BENCH_SERIES_BUDGET_BYTES}"
		guest_plan_payload_bytes="${formal_result_budget_bytes}"
		guest_plan_reserve_bytes="${formal_reserve_bytes}"
		guest_plan_required_bytes=$((
			guest_plan_payload_bytes + guest_plan_reserve_bytes
		))
		result_budget_source="sysdig-fixed-contract"
		python3 - "${HOST_GUEST_DISK_PLAN}" \
			"${guest_plan_required_bytes}" "${guest_plan_payload_bytes}" \
			"${guest_plan_reserve_bytes}" "${BENCH_REPEATS}" <<'PY'
import json
import sys
from pathlib import Path

output, required, payload, reserve, repeats = sys.argv[1:]
Path(output).write_text(
    json.dumps(
        {
            "schema": "nodrop.benchmark.sysdig-guest-disk-plan/v1",
            "suite": "sysdig-comparison",
            "required_bytes": int(required),
            "payload_budget_bytes": int(payload),
            "reserve_bytes": int(reserve),
            "repeats": int(repeats),
        },
        indent=2,
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
PY
	fi
	run_virsh formal-domain-preflight dumpxml "${VM}" \
		>"${FORMAL_DOMAIN_PREFLIGHT_XML}"
	while IFS= read -r -d '' disk_role && IFS= read -r -d '' disk_path; do
		formal_vm_disk_roles+=("${disk_role}")
		formal_vm_disk_paths+=("${disk_path}")
	done < <(python3 - "${FORMAL_DOMAIN_PREFLIGHT_XML}" <<'PY'
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

domain = ET.fromstring(Path(sys.argv[1]).read_bytes())
for index, disk in enumerate(domain.findall("./devices/disk"), start=1):
    driver = disk.find("driver")
    source = disk.find("source")
    target = disk.find("target")
    if (
        disk.get("device") != "disk"
        or disk.get("type") != "file"
        or disk.find("readonly") is not None
        or driver is None
        or driver.get("type") != "qcow2"
        or source is None
        or not source.get("file")
    ):
        continue
    target_name = target.get("dev") if target is not None else f"disk{index}"
    sys.stdout.buffer.write(f"vm-qcow2-{target_name}".encode() + b"\0")
    sys.stdout.buffer.write(source.get("file").encode() + b"\0")
PY
	)
	((${#formal_vm_disk_paths[@]} > 0)) || {
		echo "formal ${formal_benchmark_suite} benchmark could not identify a writable qcow2 VM disk" >&2
		exit 1
	}
	initial_same_filesystem_required_bytes=$((
		formal_vm_growth_budget_bytes * ${#formal_vm_disk_paths[@]} +
		formal_result_budget_bytes + formal_reserve_bytes
	))
	if [[ -n "${baseline_disk_path}" ]]; then
		initial_same_filesystem_required_bytes=$((
			initial_same_filesystem_required_bytes + formal_baseline_budget_bytes
		))
	fi
	if ! record_host_disk_phase initial \
		"${formal_vm_growth_budget_bytes}" \
		"${formal_result_budget_bytes}" \
		"${formal_baseline_budget_bytes}" \
		"${formal_reserve_bytes}" 1 \
		suite "${formal_benchmark_suite}" \
		budget_source "${result_budget_source}" \
		bench_repeats "${BENCH_REPEATS}" \
		guest_required_free_bytes "${guest_plan_required_bytes}" \
		guest_payload_budget_bytes "${guest_plan_payload_bytes}" \
		same_filesystem_required_bytes "${initial_same_filesystem_required_bytes}"; then
		echo "formal ${formal_benchmark_suite} benchmark Host disk budget is insufficient; inspect ${HOST_DISK_EVIDENCE}" >&2
		exit 1
	fi
	formal_disk_initial_recorded=1
	printf 'host_disk_evidence=%s host_disk_initial_same_filesystem_required_bytes=%s\n' \
		"${HOST_DISK_EVIDENCE}" "${initial_same_filesystem_required_bytes}" \
		>>"${LOG_DIR}/runner.log"
	python3 "${ROOT_DIR}/scripts/lab/benchmark-source-provenance.py" \
		capture "${ROOT_DIR}" "${SOURCE_PROVENANCE_BEFORE}" "${SOURCE_FILE_LIST}"
	SOURCE_COMMIT="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["main_commit"])' "${SOURCE_PROVENANCE_BEFORE}")"
	SOURCE_DIRTY="$(python3 -c 'import json,sys; print(int(json.load(open(sys.argv[1]))["dirty"]))' "${SOURCE_PROVENANCE_BEFORE}")"
	if [[ "${formal_benchmark_suite}" == "sysdig-comparison" && \
	      "${SOURCE_DIRTY}" != "0" ]]; then
		echo "formal Sysdig benchmark source became dirty before snapshot creation" >&2
		exit 1
	fi
	if [[ "${formal_benchmark_suite}" == "lua-overhead" && \
	      "${SOURCE_DIRTY}" != "0" ]]; then
		echo "formal Lua benchmark source became dirty before snapshot creation" >&2
		exit 1
	fi
	source_provenance_sha256="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["state_sha256"])' "${SOURCE_PROVENANCE_BEFORE}")"
	tar --sort=name --format=posix --no-recursion \
		--pax-option=delete=atime,delete=ctime \
		-C "${ROOT_DIR}" --null -T "${SOURCE_FILE_LIST}" \
		-cf "${SOURCE_SNAPSHOT_ARCHIVE}"
	python3 "${ROOT_DIR}/scripts/lab/benchmark-source-provenance.py" \
		verify "${ROOT_DIR}" "${SOURCE_PROVENANCE_BEFORE}" \
		"${SOURCE_PROVENANCE_TRANSPORT}"
	source_snapshot_sha256="$(sha256sum "${SOURCE_SNAPSHOT_ARCHIVE}" | awk '{print $1}')"
	printf '%s  %s\n' "${source_snapshot_sha256}" "$(basename "${SOURCE_SNAPSHOT_ARCHIVE}")" \
		>"${LOG_DIR}/source-snapshot.sha256"
fi

initial_state="$(run_virsh initial-domain-state domstate "${VM}" | tr -d '\r')"
if [[ "${initial_state}" != "shut off" ]]; then
	echo "refusing to reuse ${VM}; expected shut off ${VM_SNAPSHOT} baseline, found: ${initial_state}" >&2
	exit 1
fi

host_taint_before="$(< /proc/sys/kernel/tainted)"
host_modules_before="$(awk '$1 ~ /^(nodrop_bpf|nodrop_hybrid|notamper)$/ {print}' /proc/modules)"
run_rc=1
vm_started=0
serial_pid=""
command -v setsid >/dev/null || {
	echo "missing required Host command: setsid" >&2
	exit 1
}
VIRSH_CONSOLE_PTY_BIN="$(command -v script)" || {
	echo "missing required Host command: util-linux script" >&2
	exit 1
}

check_host_safety_after()
{
	local check_rc=0
	local host_taint_after host_modules_after

	host_taint_after="$(< /proc/sys/kernel/tainted)"
	host_modules_after="$(awk '$1 ~ /^(nodrop_bpf|nodrop_hybrid|notamper)$/ {print}' /proc/modules)"
	printf 'host_taint_before=%s host_taint_after=%s\n' \
		"${host_taint_before}" "${host_taint_after}" | tee -a "${LOG_DIR}/runner.log"
	if [[ "${host_taint_before}" != "${host_taint_after}" ||
	      "${host_modules_before}" != "${host_modules_after}" ]]; then
		echo "physical host kernel state changed during VM job" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		check_rc=1
	fi
	if "${ROOT_DIR}/scripts/lab/host-safety-check.sh" \
		>"${LOG_DIR}/host-safety-after.log" 2>&1; then
		host_safety_restored=1
		echo "host_safety_restored=1" >>"${LOG_DIR}/runner.log"
	else
		echo "physical host safety check failed after VM job" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		check_rc=1
	fi
	return "${check_rc}"
}

verify_sysdig_guest_egress_pre_handoff()
{
	local verifier_tmp="${GUEST_EGRESS_PRE_HANDOFF}.tmp"
	local remote_command=""
	local verifier_rc=0
	local evidence_host="${LOG_DIR}/guest-results/bench/guest-egress-isolation.json"

	[[ "${formal_benchmark_suite}" == "sysdig-comparison" ]] || return 0
	if [[ "${guest_egress_installed}" != "1" ||
	      -z "${guest_egress_remote_path}" ||
	      ! -f "${evidence_host}" ]]; then
		echo "formal Sysdig egress-isolation evidence is unavailable before handoff" >&2
		return 1
	fi
	remote_command="set -eu; ssh_connection=\${SSH_CONNECTION:?}; cd '${REMOTE_DIR}'; sudo env NODROP_BPF_SSH_CONNECTION=\"\${ssh_connection}\" python3 scripts/tests/sysdig_comparison_suite.py guest-egress-verify --evidence '${guest_egress_remote_path}' --run-id '${RUN_ID}' --vm '${VM}' --snapshot '${VM_SNAPSHOT}'"
	rm -f -- "${verifier_tmp}"
	if run_bounded_ssh sysdig-egress-pre-handoff 45 \
		"${remote_command}" >"${verifier_tmp}" \
		2>"${LOG_DIR}/guest-egress-isolation.pre-handoff.stderr"; then
		verifier_rc=0
	else
		verifier_rc=$?
	fi
	if [[ "${verifier_rc}" -ne 0 ]]; then
		[[ -s "${verifier_tmp}" ]] && mv -f -- "${verifier_tmp}" \
			"${GUEST_EGRESS_PRE_HANDOFF}.failed"
		return "${verifier_rc}"
	fi
	mv -f -- "${verifier_tmp}" "${GUEST_EGRESS_PRE_HANDOFF}"
	if ! python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
		--sysdig-egress-pre-handoff "${GUEST_EGRESS_PRE_HANDOFF}" \
		"${evidence_host}" "${RUN_ID}" \
		>"${LOG_DIR}/guest-egress-isolation.pre-handoff-validation.log"; then
		return 1
	fi
	guest_egress_handoff_verified=1
	echo "guest_egress_handoff_verified=1" >>"${LOG_DIR}/runner.log"
}

verify_deferred_guest_handoff()
{
	local evidence_host="${LOG_DIR}/guest-results/bench/guest-noise-control.json"
	local remote_command=""
	local verifier_rc=0
	local verifier_tmp="${GUEST_HANDOFF_PRE_REVERT}.tmp"
	local egress_precheck_rc=0
	local noise_command=""

	[[ "${deferred_noise_restore}" == "1" ]] || return 0
	if [[ "${guest_commands_sealed}" == "1" ]]; then
		echo "Guest command boundary was already sealed before handoff verification" >&2
		return 1
	fi
	if [[ ! -f "${evidence_host}" || -L "${evidence_host}" ]]; then
		echo "deferred Guest noise-control evidence is unavailable for handoff verification" >&2
		guest_commands_sealed=1
		return 1
	fi
	if [[ -z "${guest_noise_remote_path}" ]] || ! declare -p SSH >/dev/null 2>&1; then
		echo "deferred Guest handoff verifier has no live SSH/evidence binding" >&2
		guest_commands_sealed=1
		return 1
	fi
	guest_noise_control_sha256="$(sha256sum "${evidence_host}" | awk '{print $1}')"
	if [[ "${formal_benchmark_suite}" == "sysdig-comparison" ]]; then
		if ! verify_sysdig_guest_egress_pre_handoff; then
			egress_precheck_rc=1
		fi
	fi
	printf -v noise_command '%q ' \
		sudo python3 "${REMOTE_DIR}/scripts/lab/guest-noise-control-smoke.py" \
		verify-deferred --evidence "${guest_noise_remote_path}" \
		--expected-sha256 "${guest_noise_control_sha256}" \
		--vm "${VM}" --snapshot "${VM_SNAPSHOT}" --run-id "${RUN_ID}" \
		--owner "${RUN_ID}" --guest-marker "${MARKER}"
	noise_command="${noise_command% }"
	remote_command="${noise_command}"
	if [[ "${formal_benchmark_suite}" == "sysdig-comparison" ]]; then
		remote_command="set -eu; ssh_connection=\${SSH_CONNECTION:?}; cd '${REMOTE_DIR}'; sudo env NODROP_BPF_SSH_CONNECTION=\"\${ssh_connection}\" python3 scripts/tests/sysdig_comparison_suite.py guest-egress-verify --evidence '${guest_egress_remote_path}' --run-id '${RUN_ID}' --vm '${VM}' --snapshot '${VM_SNAPSHOT}' --quiet; exec ${noise_command}"
	fi
	rm -f -- "${verifier_tmp}"
	# This launch seals the Guest command boundary even when the verifier is
	# interrupted. Cleanup must never issue a second remote command afterward.
	guest_commands_sealed=1
	if run_bounded_ssh deferred-handoff-verifier 45 \
		"${remote_command}" >"${verifier_tmp}" \
		2>"${LOG_DIR}/guest-handoff-verifier.stderr"; then
		verifier_rc=0
	else
		verifier_rc=$?
	fi
	# This is the final permitted Guest command. VM teardown and all remaining
	# evidence work are Host-owned from this point onward.
	printf 'guest_handoff_verifier_rc=%s timeout_sec=45 guest_commands_sealed=1\n' \
		"${verifier_rc}" >>"${LOG_DIR}/runner.log"
	if [[ "${verifier_rc}" -ne 0 ]]; then
		[[ -s "${verifier_tmp}" ]] && mv -f -- "${verifier_tmp}" \
			"${GUEST_HANDOFF_PRE_REVERT}.failed"
		return "${verifier_rc}"
	fi
	if [[ "${egress_precheck_rc}" -ne 0 ]]; then
		mv -f -- "${verifier_tmp}" "${GUEST_HANDOFF_PRE_REVERT}.egress-unverified"
		return 1
	fi
	mv -f -- "${verifier_tmp}" "${GUEST_HANDOFF_PRE_REVERT}"
	if ! python3 "${ROOT_DIR}/scripts/lab/guest-noise-control-smoke.py" \
		validate-verification --verification "${GUEST_HANDOFF_PRE_REVERT}" \
		--expected-sha256 "${guest_noise_control_sha256}" \
		--vm "${VM}" --snapshot "${VM_SNAPSHOT}" --run-id "${RUN_ID}" \
		--owner "${RUN_ID}" --guest-marker "${MARKER}"; then
		return 1
	fi
	guest_handoff_verified=1
	echo "guest_handoff_verified=1" >>"${LOG_DIR}/runner.log"
}

write_guest_restoration_evidence()
{
	python3 - "${GUEST_RESTORATION_JSON}" "${GUEST_HANDOFF_PRE_REVERT}" \
		"${DEFERRED_SNAPSHOT_BEFORE_XML}" "${DEFERRED_SNAPSHOT_AFTER_XML}" \
		"${RUN_ID}" "${VM}" "${VM_SNAPSHOT}" \
		"${guest_noise_control_sha256}" "${guest_handoff_verified}" \
		"${deferred_vm_uuid_before}" "${deferred_vm_uuid_after}" \
		"${deferred_snapshot_before_sha256}" \
		"${deferred_snapshot_after_sha256}" \
		"${deferred_destroy_attempted}" "${deferred_destroy_rc}" \
		"${deferred_state_before_rc}" "${vm_state_before_cleanup}" \
		"${deferred_revert_rc}" "${deferred_final_state_rc}" \
		"${deferred_final_snapshot_rc}" "${deferred_snapshot_after_rc}" \
		"${deferred_uuid_after_rc}" "${final_state}" "${final_snapshot}" \
		"${VIRSH_TIMEOUT_SEC}" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

(
    output_path,
    handoff_path,
    snapshot_before_path,
    snapshot_after_path,
    run_id,
    vm_name,
    snapshot_name,
    guest_noise_sha256,
    handoff_verified_raw,
    vm_uuid_before,
    vm_uuid_after,
    snapshot_before_sha256,
    snapshot_after_sha256,
    destroy_attempted_raw,
    destroy_rc_raw,
    state_before_rc_raw,
    state_before,
    revert_rc_raw,
    final_state_rc_raw,
    final_snapshot_rc_raw,
    snapshot_after_rc_raw,
    uuid_after_rc_raw,
    final_state,
    final_snapshot,
    virsh_timeout_raw,
) = sys.argv[1:]


def integer(value, label, *, optional=False):
    if optional and value == "":
        return None
    try:
        return int(value)
    except ValueError as exc:
        raise SystemExit(f"invalid {label}: {value!r}") from exc


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


errors = []
handoff_verified = handoff_verified_raw == "1"
handoff = None
if handoff_verified and Path(handoff_path).is_file():
    try:
        handoff = json.loads(Path(handoff_path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"cannot read verified Guest handoff: {exc}")
else:
    errors.append("live Guest handoff was not verified")

if not guest_noise_sha256 or len(guest_noise_sha256) != 64:
    errors.append("Guest noise-control digest is unavailable")
if not vm_uuid_before:
    errors.append("VM UUID before execution is unavailable")
if vm_uuid_after != vm_uuid_before:
    errors.append("VM UUID changed across clean-snapshot restoration")
if not snapshot_before_sha256 or len(snapshot_before_sha256) != 64:
    errors.append("clean snapshot before identity is unavailable")
if snapshot_after_sha256 != snapshot_before_sha256:
    errors.append("clean snapshot dumpxml identity changed across restoration")

if Path(snapshot_before_path).is_file():
    if file_sha256(snapshot_before_path) != snapshot_before_sha256:
        errors.append("clean snapshot before dumpxml digest is stale")
else:
    errors.append("clean snapshot before dumpxml is missing")
if Path(snapshot_after_path).is_file():
    if file_sha256(snapshot_after_path) != snapshot_after_sha256:
        errors.append("clean snapshot after dumpxml digest is stale")
else:
    errors.append("clean snapshot after dumpxml is missing")

destroy_attempted = destroy_attempted_raw == "1"
destroy_rc = integer(destroy_rc_raw, "destroy rc", optional=True)
state_before_rc = integer(
    state_before_rc_raw, "pre-destroy state query rc", optional=True
)
revert_rc = integer(revert_rc_raw, "snapshot revert rc", optional=True)
final_state_rc = integer(final_state_rc_raw, "final state rc", optional=True)
final_snapshot_rc = integer(
    final_snapshot_rc_raw, "final snapshot rc", optional=True
)
snapshot_after_rc = integer(
    snapshot_after_rc_raw, "snapshot dumpxml after rc", optional=True
)
uuid_after_rc = integer(uuid_after_rc_raw, "VM UUID after rc", optional=True)
timeout_sec = integer(virsh_timeout_raw, "virsh timeout")
if state_before_rc != 0:
    errors.append(f"bounded pre-destroy state query failed rc={state_before_rc}")
if destroy_attempted and state_before == "shut off":
    errors.append("VM destroy was attempted although the VM was already shut off")
if not destroy_attempted and state_before != "shut off":
    errors.append("VM destroy was not attempted for a non-shutoff VM")
if destroy_attempted and destroy_rc != 0:
    errors.append(f"bounded VM destroy failed rc={destroy_rc}")
if not destroy_attempted and destroy_rc is not None:
    errors.append("VM destroy rc exists although destroy was not attempted")
if revert_rc != 0:
    errors.append(f"bounded clean snapshot revert failed rc={revert_rc}")
if final_state_rc != 0 or final_state != "shut off":
    errors.append(
        f"final VM state is not shut off: rc={final_state_rc} state={final_state!r}"
    )
if final_snapshot_rc != 0 or final_snapshot != snapshot_name:
    errors.append(
        "final current snapshot is not the requested clean snapshot: "
        f"rc={final_snapshot_rc} snapshot={final_snapshot!r}"
    )
if snapshot_after_rc != 0:
    errors.append(f"clean snapshot dumpxml after query failed rc={snapshot_after_rc}")
if uuid_after_rc != 0:
    errors.append(f"VM UUID after query failed rc={uuid_after_rc}")

payload = {
    "schema": "nodrop.benchmark.guest-restoration/v1",
    "status": "restored-by-clean-snapshot" if not errors else "failed",
    "run_id": run_id,
    "vm": {
        "name": vm_name,
        "uuid_before": vm_uuid_before,
        "uuid_after": vm_uuid_after,
        "exact": bool(vm_uuid_before) and vm_uuid_before == vm_uuid_after,
    },
    "snapshot": {
        "name": snapshot_name,
        "dumpxml_before_sha256": snapshot_before_sha256,
        "dumpxml_after_sha256": snapshot_after_sha256,
        "exact": (
            bool(snapshot_before_sha256)
            and snapshot_before_sha256 == snapshot_after_sha256
        ),
    },
    "guest_noise_control_sha256": guest_noise_sha256,
    "handoff": {
        "verified": handoff_verified and handoff is not None,
        "pre_revert_state": handoff,
    },
    "destroy": {
        "state_query_rc": state_before_rc,
        "state_before": state_before,
        "attempted": destroy_attempted,
        "rc": destroy_rc,
        "timeout_sec": timeout_sec,
        "timed_out": destroy_rc == 124,
    },
    "snapshot_revert": {
        "attempted": True,
        "rc": revert_rc,
        "timeout_sec": timeout_sec,
        "timed_out": revert_rc == 124,
    },
    "final": {
        "domain_state_query_rc": final_state_rc,
        "domain_state": final_state,
        "current_snapshot_query_rc": final_snapshot_rc,
        "current_snapshot": final_snapshot,
        "snapshot_dumpxml_query_rc": snapshot_after_rc,
        "domain_uuid_query_rc": uuid_after_rc,
    },
    "errors": errors,
}
temporary = Path(output_path).with_name(f".{Path(output_path).name}.tmp-{os.getpid()}")
temporary.write_text(
    json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
os.replace(temporary, output_path)
raise SystemExit(0 if not errors else 1)
PY
}

cleanup()
{
	local cleanup_rc=0
	local final_state="unknown"
	local final_snapshot=""
	local vm_state_before_cleanup="unknown"

	if [[ "${cleanup_done}" == "1" ]]; then
		return "${cleanup_result}"
	fi
	cleanup_in_progress=1
	block_cleanup_signals
	stop_serial_console
	if [[ "${performance_control:-${formal_benchmark:-0}}" == "1" && -f "${HOST_CPU_SHIELD_BEFORE}" ]]; then
		if capture_host_cpu_shield "${HOST_CPU_SHIELD_PRE_RESTORE}" && \
		   verify_host_cpu_shield_pre_restore "${HOST_CPU_SHIELD_PRE_RESTORE}" \
			"${HOST_CPU_SHIELD_PLAN}" "${HOST_CPU_SHIELD_BEFORE}" \
			"${HOST_CPU_SHIELD_ACTIVE}" \
			>"${LOG_DIR}/host-cpu-shield-pre-restore-validation.log"; then
			host_cpu_shield_pre_restore_verified=1
			echo "host_cpu_shield_pre_restore_verified=1" >>"${LOG_DIR}/runner.log"
		else
			echo "Host CPU shield drifted before restoration" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			cleanup_rc=1
		fi
	fi
	if [[ "${performance_control:-${formal_benchmark:-0}}" == "1" && -f "${HOST_GOVERNORS_BEFORE}" ]]; then
		if capture_host_governors "${HOST_GOVERNORS_PRE_RESTORE}" && \
		   verify_host_governors "${HOST_GOVERNORS_PRE_RESTORE}" "${BENCH_GOVERNOR}" && \
		   cmp -s "${HOST_GOVERNORS_ACTIVE}" "${HOST_GOVERNORS_PRE_RESTORE}"; then
			host_governor_pre_restore_verified=1
			echo "host_governor_pre_restore_verified=1" >>"${LOG_DIR}/runner.log"
		else
			echo "Host CPU governors drifted before restoration" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			cleanup_rc=1
		fi
	fi
	if [[ "${deferred_noise_restore:-0}" == "1" ]]; then
		if ! verify_deferred_guest_handoff; then
			echo "live Guest deferred-restoration handoff verification failed" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			cleanup_rc=1
		fi
	fi
	if [[ "${run_rc}" -ne 0 && "${KEEP_VM_ON_FAILURE}" == "1" ]]; then
		if ! restore_host_governors; then
			echo "Host CPU governor restoration failed" | tee -a "${LOG_DIR}/runner.log" >&2
			cleanup_rc=1
		else
			host_governor_restored=1
		fi
		check_host_safety_after || cleanup_rc=1
		echo "KEEP_VM_ON_FAILURE=1: ${VM} left running for inspection" | tee -a "${LOG_DIR}/runner.log"
		cleanup_result="${cleanup_rc}"
		cleanup_done=1
		cleanup_in_progress=0
		if [[ "${exit_in_progress}" != "1" ]]; then
			arm_signal_traps
		fi
		return "${cleanup_result}"
	fi
	if [[ "${vm_start_attempted}" == "1" || "${vm_started}" == "1" ]]; then
		if vm_state_before_cleanup="$(
			run_virsh cleanup-domain-state domstate "${VM}" 2>&1 | tr -d '\r'
		)"; then
			deferred_state_before_rc=0
		else
			deferred_state_before_rc=$?
			cleanup_rc=1
		fi
		printf 'vm_state_before_cleanup=%s\n' "${vm_state_before_cleanup:-unknown}" \
			>>"${LOG_DIR}/runner.log"
		if [[ "${vm_state_before_cleanup}" != "shut off" ]]; then
			deferred_destroy_attempted=1
			if run_virsh cleanup-destroy destroy "${VM}" >/dev/null 2>&1; then
				deferred_destroy_rc=0
			else
				deferred_destroy_rc=$?
				cleanup_rc=1
			fi
		fi
	fi
	vm_started=0
	if run_virsh cleanup-snapshot-revert snapshot-revert "${VM}" \
		"${VM_SNAPSHOT}" >/dev/null 2>&1; then
		deferred_revert_rc=0
	else
		deferred_revert_rc=$?
		cleanup_rc=1
	fi
	if final_state="$(
		run_virsh cleanup-final-domain-state domstate "${VM}" 2>&1 | tr -d '\r'
	)"; then
		deferred_final_state_rc=0
	else
		deferred_final_state_rc=$?
		cleanup_rc=1
	fi
	printf 'final_vm_state=%s\n' "${final_state}" | tee -a "${LOG_DIR}/runner.log"
	[[ "${final_state}" == "shut off" ]] || cleanup_rc=1
	if final_snapshot="$(
		run_virsh cleanup-final-snapshot snapshot-current "${VM}" --name 2>/dev/null
	)"; then
		deferred_final_snapshot_rc=0
	else
		deferred_final_snapshot_rc=$?
		cleanup_rc=1
	fi
	printf 'final_vm_snapshot=%s\n' "${final_snapshot:-unknown}" | tee -a "${LOG_DIR}/runner.log"
	[[ "${final_snapshot}" == "${VM_SNAPSHOT}" ]] || cleanup_rc=1
	if [[ "${deferred_noise_restore:-0}" == "1" ]]; then
		if run_virsh deferred-domain-uuid-after domuuid "${VM}" \
			>"${LOG_DIR}/vm-uuid.after"; then
			deferred_uuid_after_rc=0
			deferred_vm_uuid_after="$(tr -d '\r\n' <"${LOG_DIR}/vm-uuid.after")"
		else
			deferred_uuid_after_rc=$?
			cleanup_rc=1
		fi
		if run_virsh deferred-snapshot-dumpxml-after snapshot-dumpxml \
			"${VM}" "${VM_SNAPSHOT}" >"${DEFERRED_SNAPSHOT_AFTER_XML}"; then
			deferred_snapshot_after_rc=0
			deferred_snapshot_after_sha256="$(
				sha256sum "${DEFERRED_SNAPSHOT_AFTER_XML}" | awk '{print $1}'
			)"
		else
			deferred_snapshot_after_rc=$?
			cleanup_rc=1
		fi
		if write_guest_restoration_evidence; then
			vm_reverted=1
			echo "vm_reverted=1 restoration=deferred-clean-snapshot" \
				>>"${LOG_DIR}/runner.log"
		else
			echo "deferred clean-snapshot restoration evidence is incomplete" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			cleanup_rc=1
		fi
	elif [[ "${final_state}" == "shut off" && \
	        "${final_snapshot}" == "${VM_SNAPSHOT}" ]]; then
		vm_reverted=1
	fi
	if [[ "${performance_control:-${formal_benchmark:-0}}" == "1" ]]; then
		if ! require_no_other_active_vms before-shield-restore \
			"${ACTIVE_VMS_BEFORE_SHIELD_RESTORE}"; then
			cleanup_rc=1
		fi
	fi
	if [[ "${performance_control:-${formal_benchmark:-0}}" == "1" &&
	      ( "${host_cpu_shield_changed}" == "1" || -f "${HOST_CPU_SHIELD_BEFORE}" ) ]]; then
		if ! restore_host_cpu_shield; then
			echo "Host CPU shield restoration failed" | tee -a "${LOG_DIR}/runner.log" >&2
			cleanup_rc=1
		else
			printf 'host_cpu_shield_after=%s\n' "${HOST_CPU_SHIELD_AFTER}" >>"${LOG_DIR}/runner.log"
			echo "host_cpu_shield_restored=1" >>"${LOG_DIR}/runner.log"
			host_cpu_shield_restored=1
		fi
	fi
	if ! restore_host_governors; then
		echo "Host CPU governor restoration failed" | tee -a "${LOG_DIR}/runner.log" >&2
		cleanup_rc=1
	else
		if [[ "${benchmark_action:-0}" == "1" ]]; then
			printf 'host_governor_after=%s\n' "${HOST_GOVERNORS_AFTER}" >>"${LOG_DIR}/runner.log"
		fi
		echo "host_governor_restored=1" >>"${LOG_DIR}/runner.log"
		host_governor_restored=1
	fi
	check_host_safety_after || cleanup_rc=1
	if [[ "${cleanup_rc}" -ne 0 && "${run_rc}" -eq 0 ]]; then
		run_rc=70
	fi
	cleanup_result="${cleanup_rc}"
	cleanup_done=1
	cleanup_in_progress=0
	if [[ "${exit_in_progress}" != "1" ]]; then
		arm_signal_traps
	fi
	return "${cleanup_result}"
}

discard_pending_baseline()
{
	if [[ "${baseline_stage_owned_by_run}" == "1" &&
	      -n "${baseline_stage_host}" && -d "${baseline_stage_host}" ]]; then
		rm -rf -- "${baseline_stage_host}"
	fi
	baseline_stage_host=""
	baseline_stage_owned_by_run=0
	if [[ "${accepted_run_stage_owned_by_run:-0}" == "1" &&
	      -n "${accepted_run_stage_host:-}" &&
	      -d "${accepted_run_stage_host}" ]]; then
		rm -rf -- "${accepted_run_stage_host}"
	fi
	accepted_run_stage_host=""
	accepted_run_stage_owned_by_run=0
}

stage_baseline_runner_evidence()
{
	local target="$1"
	local index
	local -a sources=(
		"${HOST_DISK_EVIDENCE}"
		"${SOURCE_SNAPSHOT_EVIDENCE}"
		"${SOURCE_PROVENANCE_BEFORE}"
		"${SOURCE_PROVENANCE_AFTER}"
		"${HOST_GOVERNORS_BEFORE}"
		"${HOST_GOVERNORS_ACTIVE}"
		"${HOST_GOVERNORS_PRE_RESTORE}"
		"${HOST_GOVERNORS_AFTER}"
		"${HOST_CPU_SHIELD_PRE_RESTORE}"
		"${HOST_CPU_SHIELD_AFTER}"
		"${GUEST_RESTORATION_JSON}"
	)
	local -a names=(
		"host-disk-budget.json"
		"source-snapshot.json"
		"source-provenance.before.json"
		"source-provenance.after.json"
		"host-governors.before.tsv"
		"host-governors.active.tsv"
		"host-governors.pre-restore.tsv"
		"host-governors.after.tsv"
		"host-cpu-shield.pre-restore.json"
		"host-cpu-shield.after.json"
		"guest-restoration.json"
	)

	[[ -n "${target}" && -d "${target}" ]] || return 1
	for index in "${!sources[@]}"; do
		[[ -f "${sources[index]}" ]] || {
			printf 'missing runner evidence for baseline stage: %s\n' \
				"${sources[index]}" >&2
			return 1
		}
		cp -f -- "${sources[index]}" "${target}/${names[index]}"
		cmp -s "${sources[index]}" "${target}/${names[index]}" || return 1
	done
}

prepare_current_attestation_bundle()
{
	local name
	local source_root="${LOG_DIR}/guest-results/bench"
	local -a guest_names=(
		"manifest.json"
		"summary.tsv"
		"guest-noise-control.json"
		"suite-filesystem-settle.json"
	)

	rm -rf -- "${CURRENT_ATTESTATION_BUNDLE}"
	mkdir -p "${CURRENT_ATTESTATION_BUNDLE}"
	for name in "${guest_names[@]}"; do
		[[ -f "${source_root}/${name}" ]] || return 1
		cp -f -- "${source_root}/${name}" "${CURRENT_ATTESTATION_BUNDLE}/${name}"
		cmp -s "${source_root}/${name}" \
			"${CURRENT_ATTESTATION_BUNDLE}/${name}" || return 1
	done
	stage_baseline_runner_evidence "${CURRENT_ATTESTATION_BUNDLE}"
}

discard_ephemeral_attestation_bundle()
{
	if [[ "${attestation_bundle_ephemeral}" == "1" &&
	      -n "${attestation_bundle}" && -d "${attestation_bundle}" ]]; then
		rm -rf -- "${attestation_bundle}"
	fi
	attestation_bundle=""
	attestation_bundle_ephemeral=0
}

rollback_promoted_baseline()
{
	local owned=0

	[[ "${formal_acceptance_committed}" != "1" ]] || return 0
	if [[ -n "${baseline_promote_target}" ]]; then
		if [[ "${baseline_promoted_by_run}" == "1" ]]; then
			owned=1
		elif [[ "${baseline_promotion_attempted}" == "1" &&
		        -n "${baseline_stage_host}" && ! -e "${baseline_stage_host}" &&
		        -f "${baseline_promote_target}/runner-attestation.json" &&
		        -f "${RUNNER_ATTESTATION_JSON}" ]] && \
		     cmp -s "${baseline_promote_target}/runner-attestation.json" \
			"${RUNNER_ATTESTATION_JSON}"; then
			owned=1
		fi
	fi
	if [[ "${owned}" == "1" ]]; then
		printf 'rolling back baseline promoted by failed run: %s\n' \
			"${baseline_promote_target}" >>"${LOG_DIR}/runner.log"
		rm -rf -- "${baseline_promote_target}"
		baseline_promoted_by_run=0
	fi

	owned=0
	if [[ "${formal_acceptance_committed}" != "1" &&
	      -n "${accepted_run_promote_target:-}" ]]; then
		if [[ "${accepted_run_promoted_by_run:-0}" == "1" ]]; then
			owned=1
		elif [[ "${accepted_run_promotion_attempted:-0}" == "1" &&
		        -n "${accepted_run_stage_host:-}" &&
		        ! -e "${accepted_run_stage_host}" &&
		        -f "${accepted_run_promote_target}/runner-attestation.json" &&
		        -f "${RUNNER_ATTESTATION_JSON}" ]] && \
		     cmp -s "${accepted_run_promote_target}/runner-attestation.json" \
			"${RUNNER_ATTESTATION_JSON}"; then
			owned=1
		fi
	fi
	if [[ "${owned}" == "1" ]]; then
		printf 'rolling back accepted Lua run promoted by failed run: %s\n' \
			"${accepted_run_promote_target}" >>"${LOG_DIR}/runner.log"
		rm -rf -- "${accepted_run_promote_target}"
		accepted_run_promoted_by_run=0
	fi
}

on_exit()
{
	local original_rc=$?
	exit_in_progress=1
	trap - EXIT
	if [[ "${run_rc}" -eq 0 && "${original_rc}" -ne 0 ]]; then
		run_rc="${original_rc}"
	fi
	if [[ "${signal_rc}" -ne 0 ]]; then
		run_rc="${signal_rc}"
	fi
	stop_managed_command
	cleanup || true
	if [[ "${run_rc}" -ne 0 ]]; then
		rollback_promoted_baseline
	fi
	discard_pending_baseline
	discard_ephemeral_attestation_bundle
	if ! record_host_disk_completion; then
		echo "failed to record final Host disk availability" >&2
		[[ "${run_rc}" -ne 0 ]] || run_rc=78
	fi
	if [[ "${run_rc}" -ne 0 ]]; then
		rollback_promoted_baseline
	fi
	discard_pending_baseline
	discard_ephemeral_attestation_bundle
	if [[ -n "${sysdig_publish_stage}" && -d "${sysdig_publish_stage}" ]]; then
		rm -rf -- "${sysdig_publish_stage}"
		sysdig_publish_stage=""
	fi
	exit "${run_rc}"
}
trap on_exit EXIT
arm_signal_traps

if [[ "${performance_control}" == "1" ]]; then
	set_host_governor "${BENCH_GOVERNOR}"
elif [[ "${benchmark_action}" == "1" ]]; then
	capture_host_governors "${HOST_GOVERNORS_BEFORE}"
	cp -f "${HOST_GOVERNORS_BEFORE}" "${HOST_GOVERNORS_ACTIVE}"
fi

if [[ "${benchmark_action}" == "1" ]]; then
	run_virsh config-vcpupin vcpupin "${VM}" --config \
		>"${LOG_DIR}/vm-vcpupin.txt"
	run_virsh config-emulatorpin emulatorpin "${VM}" --config \
		>"${LOG_DIR}/vm-emulatorpin.txt"
	run_virsh config-domain-xml dumpxml "${VM}" \
		>"${LOG_DIR}/vm-domain.xml"
	if [[ "${performance_control}" == "1" ]]; then
		plan_host_cpu_shield "${LOG_DIR}/vm-domain.xml" "${HOST_CPU_SHIELD_PLAN}"
		# Claim restoration ownership before the separately managed apply process
		# can make its first systemd mutation.
		host_cpu_shield_changed=1
		run_managed_command host-cpu-shield-apply \
			env NODROP_BPF_MANAGED_SHIELD_APPLY=1 \
			"${ROOT_DIR}/scripts/lab/benchmark-host-cpu-shield.sh" apply \
			"${HOST_CPU_SHIELD_PLAN}" "${HOST_CPU_SHIELD_BEFORE}" \
			"${HOST_CPU_SHIELD_ACTIVE}" "${HOST_CPU_SHIELD_BACKUP_DIR}"
	fi
	python3 - "${HOST_ENVIRONMENT_JSON}" "${HOST_GOVERNORS_BEFORE}" \
		"${HOST_GOVERNORS_ACTIVE}" "${LOG_DIR}/vm-vcpupin.txt" \
		"${LOG_DIR}/vm-emulatorpin.txt" "${LOG_DIR}/vm-domain.xml" \
		"${VM}" "${VM_SNAPSHOT}" "${BENCH_GOVERNOR}" "${LAB_ROOT}" \
		"${ROOT_DIR}" \
		"${performance_control}" "${HOST_CPU_SHIELD_PLAN}" \
		"${HOST_CPU_SHIELD_BEFORE}" "${HOST_CPU_SHIELD_ACTIVE}" \
		"${ACTIVE_VMS_PREFLIGHT}" "${deferred_vm_uuid_before}" \
		"${deferred_snapshot_before_sha256}" "${benchmark_suite}" <<'PY'
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

(out, before_path, active_path, vcpupin_path, emulatorpin_path,
 domain_xml_path, vm, snapshot, requested_governor, lab_root,
 root_dir, formal_benchmark, shield_plan_path, shield_before_path,
 shield_active_path, active_vms_preflight_path, vm_uuid,
 clean_snapshot_dumpxml_sha256, benchmark_suite) = sys.argv[1:]

def governors(path):
    values = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        name, separator, value = line.partition("\t")
        if separator:
            values[name] = value
    return values

def cpuset(value):
    cpus = set()
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            first, last = (int(item) for item in part.split("-", 1))
            cpus.update(range(first, last + 1))
        else:
            cpus.add(int(part))
    return sorted(cpus)

def memory_kib(element):
    value = int((element.text or "0").strip())
    unit = element.get("unit", "KiB").lower()
    factors = {"b": 1 / 1024, "kib": 1, "mib": 1024, "gib": 1024 * 1024}
    if unit not in factors:
        raise SystemExit(f"unsupported libvirt memory unit: {unit}")
    return int(value * factors[unit])

cpu_model = ""
for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
    if line.startswith("model name") and ":" in line:
        cpu_model = line.split(":", 1)[1].strip()
        break
domain_xml = Path(domain_xml_path).read_bytes()
domain = ET.fromstring(domain_xml)
runner_contract = hashlib.sha256()
for relative in (
    "scripts/lab/run-vm.sh",
    "scripts/lab/benchmark-host-governor.sh",
    "scripts/lab/benchmark-host-cpu-shield.py",
    "scripts/lab/benchmark-host-cpu-shield.sh",
    "scripts/lab/benchmark-host-disk.py",
    "scripts/lab/benchmark-source-provenance.py",
    "scripts/lab/guest-noise-control-smoke.py",
    "scripts/lab/validate-benchmark-baseline.py",
):
    path = Path(root_dir) / relative
    runner_contract.update(relative.encode("utf-8"))
    runner_contract.update(path.read_bytes())
if benchmark_suite in ("sysdig-comparison", "controlled-targeted"):
    relative = "scripts/lab/provision-sysdig-bench.sh"
    path = Path(root_dir) / relative
    runner_contract.update(relative.encode("utf-8"))
    runner_contract.update(path.read_bytes())
vcpu_element = domain.find("vcpu")
memory_element = domain.find("memory")
current_memory_element = domain.find("currentMemory")
cpu_element = domain.find("cpu")
if (vcpu_element is None or memory_element is None or
        current_memory_element is None or cpu_element is None):
    raise SystemExit("incomplete formal VM domain XML")
vm_vcpu_pins = {
    str(pin.get("vcpu")): cpuset(pin.get("cpuset"))
    for pin in domain.findall("./cputune/vcpupin")
}
emulator_element = domain.find("./cputune/emulatorpin")
storage = subprocess.run(
    ["findmnt", "-J", "-T", lab_root, "-o", "SOURCE,FSTYPE,OPTIONS"],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=False,
)
try:
    storage_value = json.loads(storage.stdout).get("filesystems", [None])[0]
except (json.JSONDecodeError, IndexError):
    storage_value = None
payload = {
    "schema": "nodrop.benchmark.host-environment/v1",
    "host_kernel": platform.release(),
    "host_machine": platform.machine(),
    "host_cpu_model": cpu_model,
    "host_online_cpus": os.cpu_count(),
    "governors_before": governors(before_path),
    "governors_active": governors(active_path),
    "governor_requested": requested_governor,
    "vm": vm,
    "snapshot": snapshot,
    "vcpupin": Path(vcpupin_path).read_text(encoding="utf-8"),
    "emulatorpin": Path(emulatorpin_path).read_text(encoding="utf-8"),
    "domain_xml_sha256": hashlib.sha256(domain_xml).hexdigest(),
    "benchmark_runner_contract_sha256": runner_contract.hexdigest(),
    "vm_vcpus": int((vcpu_element.text or "0").strip()),
    "vm_vcpu_placement": vcpu_element.get("placement", ""),
    "vm_memory_kib": memory_kib(memory_element),
    "vm_current_memory_kib": memory_kib(current_memory_element),
    "vm_cpu_mode": cpu_element.get("mode", ""),
    "vm_vcpu_pins": vm_vcpu_pins,
    "vm_emulator_cpus": cpuset(
        emulator_element.get("cpuset") if emulator_element is not None else ""
    ),
    "lab_storage": storage_value,
    "other_active_vms": [
        line
        for line in Path(active_vms_preflight_path).read_text(
            encoding="utf-8"
        ).splitlines()
        if line
    ] if formal_benchmark == "1" else [],
}
if formal_benchmark == "1":
    payload["vm_uuid"] = vm_uuid
    payload["clean_snapshot_dumpxml_sha256"] = clean_snapshot_dumpxml_sha256
    payload["host_cpu_shield"] = {
        "required": True,
        "plan": json.loads(Path(shield_plan_path).read_text(encoding="utf-8")),
        "before": json.loads(Path(shield_before_path).read_text(encoding="utf-8")),
        "active": json.loads(Path(shield_active_path).read_text(encoding="utf-8")),
    }
else:
    payload["host_cpu_shield"] = {
        "required": False,
        "status": "skipped-smoke",
    }
Path(out).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
	if [[ "${performance_control}" == "1" ]]; then
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--environment "${HOST_ENVIRONMENT_JSON}" --expected-vm "${VM}" \
			>"${LOG_DIR}/benchmark-host-validation.log"
	fi
fi

git -C "${ROOT_DIR}" status --short --branch >"${LOG_DIR}/git-status.txt"
git -C "${ROOT_DIR}" diff --binary >"${LOG_DIR}/worktree.patch"
git -C "${ROOT_DIR}" ls-files --others --exclude-standard >"${LOG_DIR}/untracked-files.txt"
if [[ -s "${LOG_DIR}/untracked-files.txt" ]]; then
	git -C "${ROOT_DIR}" ls-files --others --exclude-standard -z |
		tar -C "${ROOT_DIR}" --null -T - -czf "${LOG_DIR}/untracked-files.tar.gz"
fi

python3 - "${LOG_DIR}/metadata.json" "${RUN_ID}" "${VM}" "${VM_SNAPSHOT}" \
	"${ACTION}" "${ROOT_DIR}" "${source_snapshot_sha256}" <<'PY'
import json, platform, subprocess, sys
from pathlib import Path

out, run_id, vm, snapshot, action, repo, source_snapshot_sha256 = sys.argv[1:]
def cmd(*args):
    return subprocess.check_output(args, cwd=repo, text=True).strip()
Path(out).write_text(json.dumps({
    "run_id": run_id,
    "vm": vm,
    "snapshot": snapshot,
    "action": action,
    "commit": cmd("git", "rev-parse", "HEAD"),
    "dirty": bool(cmd("git", "status", "--porcelain")),
    "host_kernel": platform.release(),
    "source_snapshot_sha256": source_snapshot_sha256 or None,
}, indent=2) + "\n")
PY

vm_start_attempted=1
run_managed_virsh snapshot-start snapshot-revert "${VM}" "${VM_SNAPSHOT}" --running \
	>"${LOG_DIR}/snapshot-start.log" 2>&1
vm_started=1
serial_launching=1
start_virsh_console </dev/null >"${LOG_DIR}/serial.log" 2>&1 || {
	serial_launching=0
	echo "failed to start bounded virsh console" >&2
	exit 1
}
serial_launching=0

SSH_BASE=(
	ssh -n -i "${SSH_KEY}"
	-o "UserKnownHostsFile=${KNOWN_HOSTS}"
	-o StrictHostKeyChecking=yes
	-o ConnectTimeout=5
	-o ServerAliveInterval=15
	-o ServerAliveCountMax=4
)
RSYNC_SSH="ssh -i ${SSH_KEY} -o UserKnownHostsFile=${KNOWN_HOSTS} -o StrictHostKeyChecking=yes -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
VM_IP=""
for _ in $(seq 1 90); do
	VM_IP="$(
		run_virsh dhcp-address domifaddr "${VM}" --source lease 2>/dev/null | \
			awk '/ipv4/ {sub(/\/.*/, "", $4); print $4; exit}' || true
	)"
	if [[ -n "${VM_IP}" ]] && run_bounded_ssh_base ready \
		"${REMOTE_SHORT_TIMEOUT_SEC}" true 2>/dev/null; then
		break
	fi
	sleep 2
done
[[ -n "${VM_IP}" ]] || { echo "failed to obtain ${VM} DHCP address" >&2; exit 1; }
SSH=("${SSH_BASE[@]}" "${GUEST_USER}@${VM_IP}")
SSH_RUN=("${SSH[@]}")
guest_proxy_url=""
if [[ "${ACTION}" != "sysdig-bench-formal" && \
      "${VM_PROXY_URL}" =~ ^https?://(127\.0\.0\.1|localhost):([0-9]+)/*$ ]]; then
	proxy_port="${BASH_REMATCH[2]}"
	if ! ss -ltnH "sport = :${proxy_port}" | grep -q .; then
		echo "Configured host loopback proxy ${proxy_port} is unavailable; Guest will use direct network access" >>"${LOG_DIR}/runner.log"
	else
		SSH_RUN=(
			"${SSH_BASE[@]}"
			-o ExitOnForwardFailure=yes
			-R "127.0.0.1:${proxy_port}:127.0.0.1:${proxy_port}"
			"${GUEST_USER}@${VM_IP}"
		)
		guest_proxy_url="http://127.0.0.1:${proxy_port}"
	fi
fi
run_bounded_ssh ready-confirm "${REMOTE_SHORT_TIMEOUT_SEC}" true || {
	echo "SSH did not become ready for ${VM_IP}" >&2
	exit 1
}

run_bounded_ssh marker-create "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"printf '%s\n' 'nodrop-bpf-lab:${RUN_ID}' | sudo tee '${MARKER}' >/dev/null && sudo chmod 0644 '${MARKER}'"
run_bounded_ssh guest-preflight "${REMOTE_LONG_TIMEOUT_SEC}" \
	"systemd-detect-virt --vm; cloud-init status --wait 2>/dev/null || true; test -f /lib/modules/\$(uname -r)/build/Makefile; test -r /sys/kernel/btf/vmlinux; command -v clang bpftool cargo cmake make python3" \
	>"${LOG_DIR}/guest-preflight.log" 2>&1

if [[ "${formal_benchmark}" == "1" ]]; then
	run_virsh live-vcpupin vcpupin "${VM}" --live \
		>"${LOG_DIR}/vm-vcpupin.live.txt"
	run_virsh live-emulatorpin emulatorpin "${VM}" --live \
		>"${LOG_DIR}/vm-emulatorpin.live.txt"
	run_virsh live-domain-xml dumpxml "${VM}" \
		>"${LOG_DIR}/vm-domain.live.xml"
	python3 - "${HOST_ENVIRONMENT_JSON}" \
		"${LOG_DIR}/vm-domain.live.xml" \
		"${LOG_DIR}/vm-vcpupin.live.txt" \
		"${LOG_DIR}/vm-emulatorpin.live.txt" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path
import xml.etree.ElementTree as ET

host_path, domain_path, vcpupin_path, emulatorpin_path = sys.argv[1:]
host = json.loads(Path(host_path).read_text(encoding="utf-8"))
domain = ET.fromstring(Path(domain_path).read_bytes())

def cpuset(value):
    cpus = set()
    for part in (value or "").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            first, last = (int(item) for item in part.split("-", 1))
            cpus.update(range(first, last + 1))
        else:
            cpus.add(int(part))
    return sorted(cpus)

def memory_kib(element):
    value = int((element.text or "0").strip())
    unit = element.get("unit", "KiB").lower()
    factors = {"b": 1 / 1024, "kib": 1, "mib": 1024, "gib": 1024 * 1024}
    if unit not in factors:
        raise SystemExit(f"unsupported live libvirt memory unit: {unit}")
    return int(value * factors[unit])

vcpu_element = domain.find("vcpu")
memory_element = domain.find("memory")
current_memory_element = domain.find("currentMemory")
cpu_element = domain.find("cpu")
if (vcpu_element is None or memory_element is None or
        current_memory_element is None or cpu_element is None):
    raise SystemExit("incomplete live formal VM domain XML")
emulator_element = domain.find("./cputune/emulatorpin")
live = {
    "vm_vcpus": int((vcpu_element.text or "0").strip()),
    "vm_vcpu_placement": vcpu_element.get("placement", ""),
    "vm_memory_kib": memory_kib(memory_element),
    "vm_current_memory_kib": memory_kib(current_memory_element),
    "vm_cpu_mode": cpu_element.get("mode", ""),
    "vm_vcpu_pins": {
        str(pin.get("vcpu")): cpuset(pin.get("cpuset"))
        for pin in domain.findall("./cputune/vcpupin")
    },
    "vm_emulator_cpus": cpuset(
        emulator_element.get("cpuset") if emulator_element is not None else ""
    ),
}
configured = {key: host.get(key) for key in live}
if live != configured:
    raise SystemExit(
        "snapshot-restored live VM topology differs from persistent config: "
        + json.dumps({"configured": configured, "live": live}, sort_keys=True)
    )
payload = json.dumps(
    live, sort_keys=True, separators=(",", ":"), ensure_ascii=True
).encode("utf-8")
host.update(live)
host["live_topology_validated"] = True
host["live_topology_sha256"] = hashlib.sha256(payload).hexdigest()
host["live_vcpupin"] = Path(vcpupin_path).read_text(encoding="utf-8")
host["live_emulatorpin"] = Path(emulatorpin_path).read_text(encoding="utf-8")
host["formal_validation"] = "live-passed"
temporary = Path(host_path).with_name(f".{Path(host_path).name}.tmp-{os.getpid()}")
temporary.write_text(
    json.dumps(host, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
os.replace(temporary, host_path)
PY

	guest_kernel_release="$(run_bounded_ssh guest-kernel \
		"${REMOTE_SHORT_TIMEOUT_SEC}" "uname -r" | tr -d '\r')"
	guest_logical_cpus="$(run_bounded_ssh guest-cpus \
		"${REMOTE_SHORT_TIMEOUT_SEC}" "getconf _NPROCESSORS_ONLN" | tr -d '\r')"
	guest_mem_total_kib="$(run_bounded_ssh guest-memory \
		"${REMOTE_SHORT_TIMEOUT_SEC}" \
		"awk '/^MemTotal:/ {print \$2}' /proc/meminfo" | tr -d '\r')"
	python3 - "${HOST_ENVIRONMENT_JSON}" \
		"${LOG_DIR}/benchmark-guest-environment.json" \
		"${guest_kernel_release}" "${guest_logical_cpus}" \
		"${guest_mem_total_kib}" <<'PY'
import json
import os
import sys
from pathlib import Path

host_path, guest_path, kernel_release, logical_cpus, mem_total_kib = sys.argv[1:]
guest = {
    "kernel_release": kernel_release,
    "logical_cpus": int(logical_cpus),
    "mem_total_kib": int(mem_total_kib),
}
Path(guest_path).write_text(
    json.dumps(guest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
host = json.loads(Path(host_path).read_text(encoding="utf-8"))
host["guest"] = guest
host["formal_validation"] = "pending-guest-validation"
temporary = Path(host_path).with_name(f".{Path(host_path).name}.tmp-{os.getpid()}")
temporary.write_text(
    json.dumps(host, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
os.replace(temporary, host_path)
PY
	python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--environment "${HOST_ENVIRONMENT_JSON}" --require-guest \
			--expected-vm "${VM}" \
			>"${LOG_DIR}/benchmark-environment-validation.log"
fi

run_bounded_ssh remote-parent-create "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"mkdir -p '$(dirname "${REMOTE_DIR}")'"
if [[ "${formal_benchmark}" == "1" ]]; then
	guest_source_archive="/tmp/nodrop-bpf-source-${RUN_ID}.tar"
	host_source_sha_before="$(sha256sum "${SOURCE_SNAPSHOT_ARCHIVE}" | awk '{print $1}')"
	run_bounded_rsync source-snapshot "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
		-a -e "${RSYNC_SSH}" "${SOURCE_SNAPSHOT_ARCHIVE}" \
		"${GUEST_USER}@${VM_IP}:${guest_source_archive}" \
		>"${LOG_DIR}/rsync.log" 2>&1
	guest_source_snapshot_sha256="$(run_bounded_ssh source-snapshot-digest \
		"${REMOTE_SHORT_TIMEOUT_SEC}" \
		"sha256sum '${guest_source_archive}' | awk '{print \$1}'" | tr -d '\r')"
	host_source_sha_after="$(sha256sum "${SOURCE_SNAPSHOT_ARCHIVE}" | awk '{print $1}')"
	if [[ "${host_source_sha_before}" != "${source_snapshot_sha256}" ||
	      "${host_source_sha_after}" != "${source_snapshot_sha256}" ||
	      "${guest_source_snapshot_sha256}" != "${source_snapshot_sha256}" ]]; then
		echo "formal source snapshot changed before, during, or after Guest transport" >&2
		exit 1
	fi
	python3 - "${SOURCE_SNAPSHOT_EVIDENCE}" "${source_snapshot_sha256}" \
		"${guest_source_snapshot_sha256}" "${SOURCE_COMMIT}" \
		"${SOURCE_DIRTY}" "${source_provenance_sha256}" <<'PY'
import json
import sys
from pathlib import Path

out, host_sha, guest_sha, commit, dirty, provenance_sha = sys.argv[1:]
Path(out).write_text(json.dumps({
    "schema": "nodrop.benchmark.source-snapshot/v1",
    "source_commit": commit,
    "source_dirty": bool(int(dirty)),
    "source_provenance_sha256": provenance_sha,
    "source_snapshot_sha256": host_sha,
    "guest_source_snapshot_sha256": guest_sha,
    "transport_verified": host_sha == guest_sha,
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
	guest_source_incoming="${REMOTE_DIR}.incoming-${RUN_ID}"
	run_bounded_ssh source-snapshot-install "${REMOTE_LONG_TIMEOUT_SEC}" \
		"rm -rf '${guest_source_incoming}'; mkdir -p '${guest_source_incoming}'; tar -xf '${guest_source_archive}' -C '${guest_source_incoming}'; rm -rf '${REMOTE_DIR}'; mv '${guest_source_incoming}' '${REMOTE_DIR}'; rm -f '${guest_source_archive}'; printf '%s\n' '${source_snapshot_sha256}' > '${REMOTE_DIR}/.source-snapshot.sha256'"
else
	run_bounded_ssh remote-source-create "${REMOTE_SHORT_TIMEOUT_SEC}" \
		"mkdir -p '${REMOTE_DIR}'"
	run_bounded_rsync source-tree "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
		-a --delete -e "${RSYNC_SSH}" \
		--exclude .git --exclude '/build*/' --exclude '/musl/' \
		--exclude '/lua/' --exclude '/monitor/musl.specs' --exclude '/bench/' --exclude '__pycache__/' \
		"${ROOT_DIR}/" "${GUEST_USER}@${VM_IP}:${REMOTE_DIR}/" \
		>"${LOG_DIR}/rsync.log" 2>&1
fi
run_bounded_ssh remote-result-create "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"mkdir -p '${REMOTE_DIR}/lab-results/${RUN_ID}'"
if [[ "${ACTION}" != "sysdig-bench-smoke" && \
      "${ACTION}" != "sysdig-bench-formal" ]]; then
	run_bounded_ssh bootstrap-musl "${REMOTE_LONG_TIMEOUT_SEC}" \
		"cd '${REMOTE_DIR}' && if test ! -f monitor/musl.specs || test ! -f musl/lib/libc.a; then bash scripts/getmusl.sh '${REMOTE_DIR}'; fi" \
		>"${LOG_DIR}/guest-bootstrap.log" 2>&1
	run_bounded_ssh bootstrap-lua "${REMOTE_LONG_TIMEOUT_SEC}" \
		"cd '${REMOTE_DIR}' && if test ! -f lua/lua.h || test ! -f lua/lapi.c; then bash scripts/getlua.sh '${REMOTE_DIR}'; fi" \
		>>"${LOG_DIR}/guest-bootstrap.log" 2>&1
fi

guest_target="guest-${ACTION}"
remote_result="${REMOTE_DIR}/lab-results/${RUN_ID}"
if [[ "${ACTION}" == "sysdig-bench-smoke" || \
      "${ACTION}" == "sysdig-bench-formal" ]]; then
	sysdig_artifact_bundle_guest="${remote_result}/sysdig-artifacts"
	run_bounded_ssh sysdig-artifact-dir "${REMOTE_SHORT_TIMEOUT_SEC}" \
		"mkdir -p '${sysdig_artifact_bundle_guest}'"
	run_bounded_rsync sysdig-artifacts "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
		-a -e "${RSYNC_SSH}" "${sysdig_artifact_bundle_host}/" \
		"${GUEST_USER}@${VM_IP}:${sysdig_artifact_bundle_guest}/" \
		>>"${LOG_DIR}/rsync.log" 2>&1
	run_bounded_ssh sysdig-artifact-verify "${REMOTE_LONG_TIMEOUT_SEC}" \
		"cd '${REMOTE_DIR}' && ./scripts/lab/provision-sysdig-bench.sh verify --bundle '${sysdig_artifact_bundle_guest}'" \
		>"${LOG_DIR}/sysdig-provision-guest-validation.log" 2>&1
	host_sysdig_manifest_sha="$(sha256sum "${sysdig_artifact_manifest_host}" | awk '{print $1}')"
	guest_sysdig_manifest_sha="$(run_bounded_ssh sysdig-artifact-manifest-digest \
		"${REMOTE_SHORT_TIMEOUT_SEC}" \
		"sha256sum '${sysdig_artifact_bundle_guest}/manifest.json' | awk '{print \$1}'" | tr -d '\r')"
	[[ "${host_sysdig_manifest_sha}" == "${guest_sysdig_manifest_sha}" ]] || {
		echo "Sysdig provision manifest changed during Guest transport" >&2
		exit 1
	}
fi
guest_host_environment=""
if [[ -f "${HOST_ENVIRONMENT_JSON}" ]]; then
	guest_host_environment="${remote_result}/host-environment.json"
	run_bounded_rsync host-environment "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
		-a -e "${RSYNC_SSH}" "${HOST_ENVIRONMENT_JSON}" \
		"${GUEST_USER}@${VM_IP}:${guest_host_environment}" \
		>>"${LOG_DIR}/rsync.log" 2>&1
fi
if [[ "${ACTION}" == "sysdig-bench-formal" ]]; then
	guest_egress_remote_path="${remote_result}/guest-egress-isolation.install.json"
	run_bounded_ssh formal-egress-install "${REMOTE_SHORT_TIMEOUT_SEC}" \
		"set -eu; ssh_connection=\${SSH_CONNECTION:?}; cd '${REMOTE_DIR}'; sudo env NODROP_BPF_SSH_CONNECTION=\"\${ssh_connection}\" python3 scripts/tests/sysdig_comparison_suite.py guest-egress-install --evidence '${guest_egress_remote_path}' --run-id '${RUN_ID}' --vm '${VM}' --snapshot '${VM_SNAPSHOT}' --guest-marker '${MARKER}'" \
		>"${LOG_DIR}/guest-egress-isolation.install.log" \
		2>"${LOG_DIR}/guest-egress-isolation.install.stderr"
	run_bounded_ssh formal-egress-post-install "${REMOTE_SHORT_TIMEOUT_SEC}" \
		"set -eu; ssh_connection=\${SSH_CONNECTION:?}; cd '${REMOTE_DIR}'; sudo env NODROP_BPF_SSH_CONNECTION=\"\${ssh_connection}\" python3 scripts/tests/sysdig_comparison_suite.py guest-egress-verify --evidence '${guest_egress_remote_path}' --run-id '${RUN_ID}' --vm '${VM}' --snapshot '${VM_SNAPSHOT}'" \
		>"${GUEST_EGRESS_POST_INSTALL}" \
		2>"${LOG_DIR}/guest-egress-isolation.post-install.stderr"
	python3 - "${GUEST_EGRESS_POST_INSTALL}" "${RUN_ID}" <<'PY'
import json
import sys
from pathlib import Path

path, run_id = sys.argv[1:]
value = json.loads(Path(path).read_text(encoding="utf-8"))
if (
    value.get("schema")
    != "nodrop.benchmark.guest-egress-isolation-verification/v1"
    or value.get("status") != "active"
    or value.get("owner_run_id") != run_id
):
    raise SystemExit("Guest egress-isolation post-install verification is invalid")
PY
	guest_egress_installed=1
	echo "guest_egress_isolation=active" >>"${LOG_DIR}/runner.log"
fi
guest_build_dependency_evidence=""
if [[ "${ACTION}" == "sysdig-bench-smoke" || \
      "${ACTION}" == "sysdig-bench-formal" ]]; then
	build_dependency_evidence_class="smoke"
	build_dependency_source_sha256="$(printf '0%.0s' {1..64})"
	if [[ "${ACTION}" == "sysdig-bench-formal" ]]; then
		build_dependency_evidence_class="formal"
		build_dependency_source_sha256="${source_snapshot_sha256}"
	fi
	guest_build_dependency_evidence="${remote_result}/build-dependency-materialization.json"
	run_bounded_ssh build-dependency-target-reset "${REMOTE_SHORT_TIMEOUT_SEC}" \
		"set -eu; cd '${REMOTE_DIR}'; test -d monitor && test ! -L monitor; for path in musl lua; do test ! -L \"\${path}\"; test ! -e \"\${path}\" || test -d \"\${path}\"; done; test ! -L monitor/musl.specs; test ! -e monitor/musl.specs || test -f monitor/musl.specs; rm -rf -- musl lua; rm -f -- monitor/musl.specs"
	run_bounded_ssh build-dependency-install "${REMOTE_LONG_TIMEOUT_SEC}" \
		"set -eu; cd '${REMOTE_DIR}'; python3 scripts/lab/install-nodrop-build-deps.py install --bundle '${sysdig_artifact_bundle_guest}' --manifest '${sysdig_artifact_bundle_guest}/manifest.json' --root '${REMOTE_DIR}' --evidence '${guest_build_dependency_evidence}' --run-id '${RUN_ID}' --source-snapshot-sha256 '${build_dependency_source_sha256}' --provision-manifest-sha256 '${host_sysdig_manifest_sha}' --evidence-class '${build_dependency_evidence_class}' --jobs \"\$(nproc)\"" \
		>"${LOG_DIR}/guest-build-dependency-install.log" 2>&1
	run_bounded_ssh build-dependency-verify "${REMOTE_LONG_TIMEOUT_SEC}" \
		"set -eu; cd '${REMOTE_DIR}'; python3 scripts/lab/install-nodrop-build-deps.py verify-install --bundle '${sysdig_artifact_bundle_guest}' --manifest '${sysdig_artifact_bundle_guest}/manifest.json' --root '${REMOTE_DIR}' --evidence '${guest_build_dependency_evidence}' --run-id '${RUN_ID}' --source-snapshot-sha256 '${build_dependency_source_sha256}' --provision-manifest-sha256 '${host_sysdig_manifest_sha}' --evidence-class '${build_dependency_evidence_class}'" \
		>"${LOG_DIR}/guest-build-dependency-verify.log" 2>&1
fi
if [[ -n "${baseline_input_host}" ]]; then
	guest_baseline_input="${remote_result}/accepted-baseline-input"
	if [[ "${baseline_input_is_catalog}" == "1" ]]; then
		run_bounded_ssh baseline-input-create "${REMOTE_SHORT_TIMEOUT_SEC}" \
			"mkdir -p '${guest_baseline_input}/series'"
		run_bounded_rsync baseline-input "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
			-a -e "${RSYNC_SSH}" "${baseline_input_host}/series/" \
			"${GUEST_USER}@${VM_IP}:${guest_baseline_input}/series/" \
			>>"${LOG_DIR}/rsync.log" 2>&1
	else
		run_bounded_ssh baseline-input-create "${REMOTE_SHORT_TIMEOUT_SEC}" \
			"mkdir -p '${guest_baseline_input}'"
		run_bounded_rsync baseline-input "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
			-a -e "${RSYNC_SSH}" "${baseline_input_host}/" \
			"${GUEST_USER}@${VM_IP}:${guest_baseline_input}/" \
			>>"${LOG_DIR}/rsync.log" 2>&1
	fi
fi
if [[ -n "${baseline_output_host}" || -n "${baseline_catalog_host}" || \
      "${formal_benchmark_suite}" == "lua-overhead" ]]; then
	guest_baseline_output="${remote_result}/accepted-baseline-output"
fi
runtime_duration="${DURATION_SEC}"
if [[ "${ACTION}" == "demo-runtime" ]]; then
	runtime_duration="${DEMO_DURATION_SEC}"
fi
noise_restore_env=""
egress_isolation_env=""
build_dependency_env=""
if [[ "${deferred_noise_restore}" == "1" ]]; then
	noise_restore_env="NODROP_BPF_NOISE_RESTORE_MODE='host-clean-snapshot' NODROP_BPF_NOISE_RESTORE_OWNER='${RUN_ID}' NODROP_BPF_VM_SNAPSHOT='${VM_SNAPSHOT}' "
	guest_noise_remote_path="${remote_result}/bench/guest-noise-control.json"
fi
if [[ "${ACTION}" == "sysdig-bench-formal" ]]; then
	egress_isolation_env="NODROP_BPF_EGRESS_ISOLATION_EVIDENCE='${guest_egress_remote_path}' "
fi
if [[ -n "${guest_build_dependency_evidence}" ]]; then
	build_dependency_env="NODROP_BPF_BUILD_DEPENDENCY_EVIDENCE='${guest_build_dependency_evidence}' "
fi
remote_command="cd '${REMOTE_DIR}' && sudo -E env PATH=\"\$PATH\" NODROP_BPF_GUEST_MARKER='${MARKER}' NODROP_BPF_RUN_ID='${RUN_ID}' NODROP_BPF_SOURCE_COMMIT='${SOURCE_COMMIT}' NODROP_BPF_SOURCE_DIRTY='${SOURCE_DIRTY}' NODROP_BPF_SOURCE_SNAPSHOT_SHA256='${source_snapshot_sha256}' NODROP_BPF_VM_NAME='${VM}' ${noise_restore_env}${egress_isolation_env}${build_dependency_env}BUILD_DIR=build-vm BUILD_TYPE='${BUILD_TYPE}' TARGET_UID='${TARGET_UID}' DURATION_SEC='${runtime_duration}' MONITOR_MT_ROUNDS='${MONITOR_MT_ROUNDS}' MONITOR_MT_WRITES='${MONITOR_MT_WRITES}' MONITOR_MT_TIMEOUT_SEC='${MONITOR_MT_TIMEOUT_SEC}' MONITOR_MT_READY_TIMEOUT_SEC='${MONITOR_MT_READY_TIMEOUT_SEC}' WATERMARK_TIMEOUT_SEC='${WATERMARK_TIMEOUT_SEC}' WATERMARK_READY_TIMEOUT_SEC='${WATERMARK_READY_TIMEOUT_SEC}' RAW_OUTPUT_FAILURE_TIMEOUT_SEC='${RAW_OUTPUT_FAILURE_TIMEOUT_SEC}' RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC='${RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC}' ARMED_STOP_PROBE_CALLS='${ARMED_STOP_PROBE_CALLS}' ARMED_STOP_TIMEOUT_SEC='${ARMED_STOP_TIMEOUT_SEC}' ARMED_STOP_READY_TIMEOUT_SEC='${ARMED_STOP_READY_TIMEOUT_SEC}' DEMO_HOLD_SEC='${DEMO_HOLD_SEC}' ALLOW_MODULE_RELOAD='${ALLOW_MODULE_RELOAD}' FALCO_VERSION='${FALCO_VERSION}' SYSDIG_VERSION='${SYSDIG_VERSION}' SYSDIG_COMMIT='${SYSDIG_COMMIT}' SYSDIG_BENCH_SMOKE_MODES='${SYSDIG_BENCH_SMOKE_MODES}' SYSDIG_BENCH_SMOKE_WORKLOADS='${SYSDIG_BENCH_SMOKE_WORKLOADS}' CONTROLLED_TARGETED='${CONTROLLED_TARGETED}' CONTROLLED_TARGETED_SMOKE='${CONTROLLED_TARGETED_SMOKE}' CONTROLLED_TARGETED_PROFILE='${CONTROLLED_TARGETED_PROFILE}' CONTROLLED_TARGETED_MODES='${CONTROLLED_TARGETED_MODES}' CONTROLLED_TARGETED_WORKLOADS='${CONTROLLED_TARGETED_WORKLOADS}' SYSDIG_BENCH_ARTIFACT_DIR='${sysdig_artifact_bundle_guest}' BENCH_REPEATS='${BENCH_REPEATS}' BENCH_SEED='${BENCH_SEED}' BENCH_OUT='${remote_result}/bench' BENCH_SMOKE_OUT='${remote_result}/bench-smoke' BENCH_HOST_ENVIRONMENT='${guest_host_environment}' BENCH_ACCEPTED_BASELINE='${guest_baseline_input}' BENCH_WRITE_ACCEPTED_BASELINE='${guest_baseline_output}' make '${guest_target}'"
if [[ -n "${guest_proxy_url}" ]]; then
		remote_command="cd '${REMOTE_DIR}' && sudo -E env PATH=\"\$PATH\" HTTP_PROXY='${guest_proxy_url}' HTTPS_PROXY='${guest_proxy_url}' http_proxy='${guest_proxy_url}' https_proxy='${guest_proxy_url}' NO_PROXY='127.0.0.1,localhost' no_proxy='127.0.0.1,localhost' NODROP_BPF_GUEST_MARKER='${MARKER}' NODROP_BPF_RUN_ID='${RUN_ID}' NODROP_BPF_SOURCE_COMMIT='${SOURCE_COMMIT}' NODROP_BPF_SOURCE_DIRTY='${SOURCE_DIRTY}' NODROP_BPF_SOURCE_SNAPSHOT_SHA256='${source_snapshot_sha256}' NODROP_BPF_VM_NAME='${VM}' ${noise_restore_env}${egress_isolation_env}${build_dependency_env}BUILD_DIR=build-vm BUILD_TYPE='${BUILD_TYPE}' TARGET_UID='${TARGET_UID}' DURATION_SEC='${runtime_duration}' MONITOR_MT_ROUNDS='${MONITOR_MT_ROUNDS}' MONITOR_MT_WRITES='${MONITOR_MT_WRITES}' MONITOR_MT_TIMEOUT_SEC='${MONITOR_MT_TIMEOUT_SEC}' MONITOR_MT_READY_TIMEOUT_SEC='${MONITOR_MT_READY_TIMEOUT_SEC}' WATERMARK_TIMEOUT_SEC='${WATERMARK_TIMEOUT_SEC}' WATERMARK_READY_TIMEOUT_SEC='${WATERMARK_READY_TIMEOUT_SEC}' RAW_OUTPUT_FAILURE_TIMEOUT_SEC='${RAW_OUTPUT_FAILURE_TIMEOUT_SEC}' RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC='${RAW_OUTPUT_FAILURE_READY_TIMEOUT_SEC}' ARMED_STOP_PROBE_CALLS='${ARMED_STOP_PROBE_CALLS}' ARMED_STOP_TIMEOUT_SEC='${ARMED_STOP_TIMEOUT_SEC}' ARMED_STOP_READY_TIMEOUT_SEC='${ARMED_STOP_READY_TIMEOUT_SEC}' DEMO_HOLD_SEC='${DEMO_HOLD_SEC}' ALLOW_MODULE_RELOAD='${ALLOW_MODULE_RELOAD}' FALCO_VERSION='${FALCO_VERSION}' SYSDIG_VERSION='${SYSDIG_VERSION}' SYSDIG_COMMIT='${SYSDIG_COMMIT}' SYSDIG_BENCH_SMOKE_MODES='${SYSDIG_BENCH_SMOKE_MODES}' SYSDIG_BENCH_SMOKE_WORKLOADS='${SYSDIG_BENCH_SMOKE_WORKLOADS}' CONTROLLED_TARGETED='${CONTROLLED_TARGETED}' CONTROLLED_TARGETED_SMOKE='${CONTROLLED_TARGETED_SMOKE}' CONTROLLED_TARGETED_PROFILE='${CONTROLLED_TARGETED_PROFILE}' CONTROLLED_TARGETED_MODES='${CONTROLLED_TARGETED_MODES}' CONTROLLED_TARGETED_WORKLOADS='${CONTROLLED_TARGETED_WORKLOADS}' SYSDIG_BENCH_ARTIFACT_DIR='${sysdig_artifact_bundle_guest}' BENCH_REPEATS='${BENCH_REPEATS}' BENCH_SEED='${BENCH_SEED}' BENCH_OUT='${remote_result}/bench' BENCH_SMOKE_OUT='${remote_result}/bench-smoke' BENCH_HOST_ENVIRONMENT='${guest_host_environment}' BENCH_ACCEPTED_BASELINE='${guest_baseline_input}' BENCH_WRITE_ACCEPTED_BASELINE='${guest_baseline_output}' make '${guest_target}'"
fi

if [[ "${ACTION}" == "demo-showcase" ]]; then
	echo "Grafana showcase: http://${VM_IP}:3000" | tee -a "${LOG_DIR}/runner.log"
	echo "Analysis API: http://${VM_IP}:9109/api/v1/snapshot" | tee -a "${LOG_DIR}/runner.log"
	echo "If direct Guest access is unavailable: ssh -L 3000:127.0.0.1:3000 -L 9109:127.0.0.1:9109 ${GUEST_USER}@${VM_IP}" | tee -a "${LOG_DIR}/runner.log"
fi

run_bounded_ssh guest-environment "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"uname -a; cat /etc/os-release; clang --version | head -n1; bpftool version; cmake --version | head -n1; git --version; sudo cat /proc/sys/kernel/tainted" \
	>"${LOG_DIR}/guest-environment.log" 2>&1
run_bounded_ssh dmesg-before "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"sudo dmesg -T" >"${LOG_DIR}/dmesg-before.log" 2>&1 || true
run_bounded_ssh guest-safety-before "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"lsmod | grep -E '^(nodrop_bpf|nodrop_hybrid|notamper|scap)\\b' || true; test ! -e /proc/nodrop_bpf; ! pgrep -af '[n]odrop(_bpf_collector)? .*--live|[s]ysdig'" \
	>"${LOG_DIR}/guest-safety-before.log" 2>&1 || {
	echo "Guest clean baseline contains an active project runtime" >&2
	exit 1
}
guest_bpf_restored=1
for kind in prog map link; do
	run_bounded_ssh "bpf-${kind}-before" "${REMOTE_SHORT_TIMEOUT_SEC}" \
		"sudo bpftool -j ${kind} show" \
		>"${LOG_DIR}/bpf-${kind}-before.json" 2>"${LOG_DIR}/bpf-${kind}-before.stderr"
	jq -e 'type == "array"' "${LOG_DIR}/bpf-${kind}-before.json" >/dev/null
done

if [[ "${performance_control}" == "1" ]]; then
	require_no_other_active_vms before-workload "${ACTIVE_VMS_BEFORE_WORKLOAD}"
fi
set +e
run_bounded_ssh_run guest-action "${VM_TIMEOUT}" "${remote_command}" \
	>"${LOG_DIR}/test.log" 2>&1
run_rc=$?
set -e
if [[ "${performance_control}" == "1" ]] && \
   ! require_no_other_active_vms after-workload "${ACTIVE_VMS_AFTER_WORKLOAD}"; then
	[[ "${run_rc}" -ne 0 ]] || run_rc=79
fi

run_bounded_ssh dmesg-after "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"sudo dmesg -T" >"${LOG_DIR}/dmesg-after.log" 2>&1 || true
run_bounded_ssh runtime-state "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"test ! -f '${REMOTE_DIR}/build-vm/nodrop_bpf.ko' || modinfo '${REMOTE_DIR}/build-vm/nodrop_bpf.ko'; sudo sh -c 'cat /proc/nodrop_bpf 2>/dev/null || true'; sudo bpftool -j link show 2>/dev/null || true" \
	>"${LOG_DIR}/runtime-state.txt" 2>&1 || true
for kind in prog map link; do
	state_matches=0
	if ! run_bounded_ssh "bpf-${kind}-after" \
		"${REMOTE_SHORT_TIMEOUT_SEC}" "sudo bpftool -j ${kind} show" \
		>"${LOG_DIR}/bpf-${kind}-after.json" 2>"${LOG_DIR}/bpf-${kind}-after.stderr"; then
		echo "Guest BPF ${kind} state query failed after action" | \
			tee -a "${LOG_DIR}/runner.log" >&2
	elif ! jq -e 'type == "array"' "${LOG_DIR}/bpf-${kind}-after.json" >/dev/null; then
		echo "Guest BPF ${kind} state is not valid JSON after action" | \
			tee -a "${LOG_DIR}/runner.log" >&2
	elif cmp -s "${LOG_DIR}/bpf-${kind}-before.json" "${LOG_DIR}/bpf-${kind}-after.json"; then
		state_matches=1
	elif [[ "${kind}" == "prog" ]]; then
		jq -r '.[] | [.type, .name, .tag] | @tsv' "${LOG_DIR}/bpf-prog-before.json" | sort >"${LOG_DIR}/bpf-prog-before.signatures"
		jq -r '.[] | [.type, .name, .tag] | @tsv' "${LOG_DIR}/bpf-prog-after.json" | sort >"${LOG_DIR}/bpf-prog-after.signatures"
		comm -13 \
			"${LOG_DIR}/bpf-prog-before.signatures" \
			"${LOG_DIR}/bpf-prog-after.signatures" \
			>"${LOG_DIR}/bpf-prog-added.signatures"
		awk '$1 != "cgroup_device" && $2 !~ /^sd_(devices|fw_egress|fw_ingress)$/ { print }' \
			"${LOG_DIR}/bpf-prog-added.signatures" \
			>"${LOG_DIR}/bpf-prog-added-project-sensitive.signatures"
		if [[ ! -s "${LOG_DIR}/bpf-prog-added-project-sensitive.signatures" ]]; then
			state_matches=1
			echo "Guest BPF program changes were limited to ID/lifetime churn and known system/container-runtime signatures" >>"${LOG_DIR}/runner.log"
		fi
	fi
	if [[ "${state_matches}" != "1" ]]; then
		guest_bpf_restored=0
		echo "Guest BPF ${kind} state was not restored" | tee -a "${LOG_DIR}/runner.log" >&2
		[[ "${run_rc}" -ne 0 ]] || run_rc=71
	fi
done
set +e
run_bounded_ssh guest-runtime-clean "${REMOTE_SHORT_TIMEOUT_SEC}" \
	"if lsmod | grep -Eq '^(nodrop_bpf|nodrop_hybrid|notamper|scap)\\b' || test -e /proc/nodrop_bpf || pgrep -af '[n]odrop(_bpf_collector)? .*--live|[n]odrop_bpf (load|start)|[s]ysdig' >/dev/null; then exit 10; fi"
guest_runtime_query_rc=$?
set -e
if [[ "${guest_runtime_query_rc}" -eq 10 ]]; then
	echo "Guest project module/control state was not restored" | tee -a "${LOG_DIR}/runner.log" >&2
	[[ "${run_rc}" -ne 0 ]] || run_rc=72
elif [[ "${guest_runtime_query_rc}" -ne 0 ]]; then
	echo "Guest project runtime cleanup query failed rc=${guest_runtime_query_rc}" | \
		tee -a "${LOG_DIR}/runner.log" >&2
	[[ "${run_rc}" -ne 0 ]] || run_rc=72
else
	guest_runtime_restored=1
fi
	copy_convenience_buf=1
	if [[ "${ACTION}" == "lua-bench" || \
	      "${ACTION}" == "sysdig-bench-formal" || \
	      "${ACTION}" == "lua-bench-noise-smoke" ]]; then
		copy_convenience_buf=0
	fi
	run_bounded_ssh result-prepare "${REMOTE_LONG_TIMEOUT_SEC}" \
		"sudo sh -c 'mkdir -p \"${remote_result}/buf\" \"${remote_result}/analysis\"; cp -a /tmp/nodrop-strict-helloworld-smoke.*.log /tmp/nodrop-lua-smoke.* /tmp/nodrop-lua-smoke-cases /tmp/nodrop-falco-smoke.* /tmp/nodrop_bpf/analysis.snapshot.json /tmp/nodrop-showcase-evidence /tmp/nodrop-monitor-mt-smoke /tmp/nodrop-watermark-smoke /tmp/nodrop-raw-output-failure-smoke /tmp/nodrop-armed-stop-smoke /tmp/nodrop-xstate-smoke \"${remote_result}/\" 2>/dev/null || true; if test ${copy_convenience_buf} -eq 1; then find /tmp/nodrop -maxdepth 1 -type f -name \"*.buf\" -printf \"%T@ %p\\n\" 2>/dev/null | sort -nr | head -n5 | cut -d\" \" -f2- | xargs -r -I{} cp -a \"{}\" \"${remote_result}/buf/\"; fi; find /tmp/nodrop -maxdepth 1 -type f -name \"*.analysis.jsonl\" -exec cp -a {} \"${remote_result}/analysis/\" \\; 2>/dev/null || true; lsmod | grep -E \"^(nodrop_bpf|nodrop_hybrid|notamper|scap)\\b\" > \"${remote_result}/final-modules.txt\" || true; cat /proc/sys/kernel/tainted > \"${remote_result}/kernel-tainted.txt\"'; sudo chown -R '${GUEST_USER}:${GUEST_USER}' '${remote_result}'" \
	>/dev/null 2>&1 || true
result_copy_allowed=1
guest_disk_size_query_failed=0
if [[ "${formal_benchmark}" == "1" ]]; then
	guest_disk_values=""
	set +e
	guest_disk_values="$(run_bounded_ssh guest-result-size \
		"${REMOTE_LONG_TIMEOUT_SEC}" \
		"set -eu; result_bytes=\$(du -sb -- '${remote_result}' | cut -f1); baseline_bytes=0; if test -n '${guest_baseline_output}' && test -d '${guest_baseline_output}'; then baseline_bytes=\$(du -sb -- '${guest_baseline_output}' | cut -f1); fi; required_free_bytes=; reserve_bytes=; if test -f '${remote_result}/bench/manifest.json'; then required_free_bytes=\$(python3 -c \"import json; value=json.load(open('${remote_result}/bench/manifest.json', encoding='utf-8')); print(value.get('required_free_bytes', ''))\"); reserve_bytes=\$(python3 -c \"import json; value=json.load(open('${remote_result}/bench/manifest.json', encoding='utf-8')); print(value.get('guest_disk_budget', {}).get('inputs', {}).get('reserve_bytes', ''))\"); fi; printf '%s\\t%s\\t%s\\t%s\\n' \"\$result_bytes\" \"\$baseline_bytes\" \"\$required_free_bytes\" \"\$reserve_bytes\"" \
		2>"${LOG_DIR}/guest-result-size.stderr")"
	guest_disk_query_rc=$?
	set -e
	guest_disk_values="${guest_disk_values//$'\r'/}"
	IFS=$'\t' read -r guest_result_actual_bytes guest_baseline_actual_bytes \
		guest_required_free_reported_bytes guest_reserve_reported_bytes \
		<<<"${guest_disk_values}"
	if [[ "${guest_disk_query_rc}" -ne 0 ||
	      ! "${guest_result_actual_bytes:-}" =~ ^[0-9]+$ ||
	      ! "${guest_baseline_actual_bytes:-}" =~ ^[0-9]+$ ]]; then
		guest_disk_size_query_failed=1
		guest_result_actual_bytes="${formal_result_budget_bytes}"
		guest_baseline_actual_bytes="${formal_baseline_budget_bytes}"
		guest_size_source="conservative-fallback"
		echo "formal Guest result size query failed; using conservative Host copy budget" | \
			tee -a "${LOG_DIR}/runner.log" >&2
	else
		guest_size_source="guest-du"
	fi
	guest_required_free_actual_bytes="${guest_plan_required_bytes}"
	guest_reserve_actual_bytes="${guest_plan_reserve_bytes}"
	guest_budget_source="conservative-default"
	if [[ "${guest_required_free_reported_bytes:-}" =~ ^[0-9]+$ &&
	      "${guest_reserve_reported_bytes:-}" =~ ^[0-9]+$ ]]; then
		guest_required_free_actual_bytes="${guest_required_free_reported_bytes}"
		guest_reserve_actual_bytes="${guest_reserve_reported_bytes}"
		guest_budget_source="guest-manifest"
	fi
	pre_rsync_reserve_bytes="${formal_reserve_bytes}"
	if ((guest_reserve_actual_bytes > pre_rsync_reserve_bytes)); then
		pre_rsync_reserve_bytes="${guest_reserve_actual_bytes}"
	fi
	if ! record_host_disk_phase pre-rsync 0 \
		"${guest_result_actual_bytes}" "${guest_baseline_actual_bytes}" \
		"${pre_rsync_reserve_bytes}" 1 \
		guest_result_bytes "${guest_result_actual_bytes}" \
		guest_baseline_bytes "${guest_baseline_actual_bytes}" \
		guest_required_free_bytes "${guest_required_free_actual_bytes}" \
		guest_reserve_bytes "${guest_reserve_actual_bytes}" \
		guest_size_source "${guest_size_source}" \
		guest_budget_source "${guest_budget_source}"; then
		result_copy_allowed=0
		echo "formal Guest results exceed available Host disk budget; rsync was not started" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		[[ "${run_rc}" -ne 0 ]] || run_rc=73
	fi
fi
if [[ "${result_copy_allowed}" == "1" ]]; then
	set +e
	run_bounded_rsync guest-result "${REMOTE_TRANSFER_TIMEOUT_SEC}" \
		-a -e "${RSYNC_SSH}" \
		"${GUEST_USER}@${VM_IP}:${remote_result}/" \
		"${LOG_DIR}/guest-results/" >"${LOG_DIR}/result-rsync.log" 2>&1
	result_copy_rc=$?
	set -e
	if [[ "${result_copy_rc}" -eq 0 ]]; then
		echo "guest_result_rsync=ok" >>"${LOG_DIR}/runner.log"
	else
		printf 'guest_result_rsync=failed rc=%s\n' "${result_copy_rc}" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		if [[ ( "${formal_benchmark}" == "1" ||
		        "${controlled_targeted_measurement}" == "1" ) &&
		      "${run_rc}" -eq 0 ]]; then
			run_rc=74
		fi
	fi
else
	echo "guest_result_rsync=skipped-host-disk-budget" >>"${LOG_DIR}/runner.log"
	printf 'rsync skipped: Host disk budget was insufficient for Guest result bytes\n' \
		>"${LOG_DIR}/result-rsync.log"
fi
if [[ "${guest_disk_size_query_failed}" == "1" && "${run_rc}" -eq 0 ]]; then
	run_rc=73
fi

if [[ "${run_rc}" -eq 0 && "${CONTROLLED_TARGETED}" == "1" ]]; then
	controlled_validation_args=(
		validate-result
		--out-dir "${LOG_DIR}/guest-results/bench"
		--repeats "${BENCH_REPEATS}"
		--oracle-profile "${CONTROLLED_TARGETED_PROFILE}"
	)
	if [[ "${CONTROLLED_TARGETED_SMOKE}" == "1" ]]; then
		controlled_validation_args+=(--smoke)
	fi
	if python3 "${ROOT_DIR}/scripts/tests/controlled_targeted_comparison.py" \
		"${controlled_validation_args[@]}" \
		>"${LOG_DIR}/controlled-targeted-result-validation.log" 2>&1; then
		guest_results_collected=1
		echo "controlled_targeted_result_validation=ok" >>"${LOG_DIR}/runner.log"
	else
		echo "controlled targeted result validation failed" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=75
	fi
fi

if [[ "${run_rc}" -eq 0 && "${ACTION}" == "sysdig-bench-provision" ]]; then
	provision_source="${LOG_DIR}/guest-results/bench"
	if ! python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
		--sysdig-provision "${provision_source}/manifest.json" \
		>"${LOG_DIR}/sysdig-provision-collected-validation.log"; then
		echo "collected Sysdig provision bundle is invalid" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=75
	else
		artifact_parent="$(dirname "${SYSDIG_BENCH_ARTIFACT_DIR}")"
		artifact_name="$(basename "${SYSDIG_BENCH_ARTIFACT_DIR}")"
		mkdir -p -- "${artifact_parent}"
		sysdig_publish_stage="${artifact_parent}/.${artifact_name}.pending-${RUN_ID}"
		if [[ -e "${sysdig_publish_stage}" || -L "${sysdig_publish_stage}" ]]; then
			echo "Sysdig provision pending path already exists: ${sysdig_publish_stage}" >&2
			run_rc=75
		else
			cp -a -- "${provision_source}" "${sysdig_publish_stage}"
			python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
				--sysdig-provision "${sysdig_publish_stage}/manifest.json" >/dev/null
			if ! python3 - "${sysdig_publish_stage}" \
				"${SYSDIG_BENCH_ARTIFACT_DIR}" <<'PY'
import ctypes
import errno
import os
import sys

source, target = (os.fsencode(value) for value in sys.argv[1:])
libc = ctypes.CDLL(None, use_errno=True)
renameat2 = getattr(libc, "renameat2", None)
if renameat2 is None:
    raise SystemExit("renameat2(RENAME_NOREPLACE) is unavailable")
renameat2.argtypes = (
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_uint,
)
renameat2.restype = ctypes.c_int
if renameat2(-100, source, -100, target, 1) != 0:
    error = ctypes.get_errno()
    if error == errno.EEXIST:
        raise SystemExit("Sysdig artifact target appeared during publish")
    raise SystemExit(os.strerror(error))
PY
			then
				run_rc=75
			else
				sysdig_publish_stage=""
				sysdig_artifacts_validated=1
				printf 'sysdig_artifacts=%s\n' "${SYSDIG_BENCH_ARTIFACT_DIR}" | \
					tee -a "${LOG_DIR}/runner.log"
			fi
		fi
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" ]]; then
	formal_result_source="${LOG_DIR}/guest-results/bench"
	if [[ "${formal_benchmark_suite}" == "sysdig-comparison" ]]; then
		if ! baseline_fingerprint="$(
			python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--sysdig-completed "${formal_result_source}" \
			"${SOURCE_COMMIT}" "${SOURCE_DIRTY}" \
			2>"${LOG_DIR}/sysdig-completed-validation.log"
		)"; then
			echo "formal Sysdig result collection is incomplete" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=75
		else
			guest_results_collected=1
			printf 'sysdig_environment_fingerprint=%s\n' \
				"${baseline_fingerprint}" | tee -a "${LOG_DIR}/runner.log"
			baseline_promote_target="${baseline_catalog_host}/series/${baseline_fingerprint}"
			if [[ -e "${baseline_promote_target}" || -L "${baseline_promote_target}" ]]; then
				if ! existing_fingerprint="$(
					python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
						--sysdig-accepted "${baseline_promote_target}"
				)" || [[ "${existing_fingerprint}" != "${baseline_fingerprint}" ]]; then
					echo "existing Sysdig series is invalid or has a different fingerprint" | \
						tee -a "${LOG_DIR}/runner.log" >&2
					run_rc=75
				else
					baseline_existing_target="${baseline_promote_target}"
				fi
			fi
		fi
	else
	collected_args=(
		--collected-run "${formal_result_source}"
		"${SOURCE_COMMIT}" "${SOURCE_DIRTY}"
	)
	baseline_source="${LOG_DIR}/guest-results/accepted-baseline-output"
	collected_args+=("${baseline_source}")
	if ! baseline_fingerprint="$(
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			"${collected_args[@]}"
	)"; then
		echo "formal run result collection or staged baseline is incomplete" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=75
		else
			guest_results_collected=1
			accepted_run_promote_target="${lua_accepted_run_catalog_host}/${SOURCE_COMMIT}/${RUN_ID}"
			if [[ -e "${accepted_run_promote_target}" ||
			      -L "${accepted_run_promote_target}" ]]; then
				echo "accepted Lua run path already exists and will not be overwritten: ${accepted_run_promote_target}" | \
					tee -a "${LOG_DIR}/runner.log" >&2
				run_rc=75
			fi
			if run_bounded_command host-artifact-validation local \
			"${RAW_HOUSEKEEPING_TIMEOUT_SEC}" \
			python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--validate-artifacts "${formal_result_source}" \
			"${HOST_ARTIFACT_VALIDATION_JSON}" "${HOST_RAW_CLEANUP_JSON}" \
			"${RUN_ID}" >"${LOG_DIR}/host-artifact-validation.log"; then
			artifact_validation_ok=1
			artifact_validation_sha256="$(
				sha256sum "${HOST_ARTIFACT_VALIDATION_JSON}" | awk '{print $1}'
			)"
			printf 'host_artifact_validation=%s sha256=%s\n' \
				"${HOST_ARTIFACT_VALIDATION_JSON}" \
				"${artifact_validation_sha256}" >>"${LOG_DIR}/runner.log"
		else
			echo "formal Host artifact validation failed" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=75
		fi
		if [[ "${run_rc}" -eq 0 &&
		      ( -n "${baseline_output_host}" || -n "${baseline_catalog_host}" ) ]]; then
			if [[ -n "${baseline_catalog_host}" ]]; then
				baseline_promote_target="${baseline_catalog_host}/series/${baseline_fingerprint}"
			else
				baseline_promote_target="${baseline_output_host}"
			fi
			if [[ -e "${baseline_promote_target}" ]]; then
				existing_fingerprint="$(
					python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
						"${baseline_promote_target}/manifest.json"
				)" || run_rc=75
				if [[ "${run_rc}" -eq 0 &&
				      "${existing_fingerprint}" != "${baseline_fingerprint}" ]]; then
					echo "existing baseline target has a different fingerprint" | \
						tee -a "${LOG_DIR}/runner.log" >&2
					run_rc=75
				fi
				baseline_existing_target="${baseline_promote_target}"
			fi
		fi
	fi
	fi
fi

# Cleanup is deliberately completed before an accepted baseline is promoted.
# on_exit invokes the same idempotent function for interruption/error paths.
if ! cleanup; then
	[[ "${run_rc}" -ne 0 ]] || run_rc=70
fi

if [[ "${run_rc}" -eq 0 && "${controlled_targeted_measurement}" == "1" ]]; then
	if [[ "$(git -C "${ROOT_DIR}" rev-parse HEAD)" != "${SOURCE_COMMIT}" ||
	      -n "$(git -C "${ROOT_DIR}" status --porcelain --untracked-files=normal)" ]]; then
		echo "controlled targeted source tree changed during the measurement" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=82
	else
		echo "controlled_targeted_source_final=verified" >>"${LOG_DIR}/runner.log"
	fi
fi

if [[ "${ACTION}" == "lua-bench-noise-smoke" && "${run_rc}" -eq 0 ]]; then
	if ! python3 "${ROOT_DIR}/scripts/lab/guest-noise-control-smoke.py" \
		write-smoke-attestation \
		--noise "${LOG_DIR}/guest-results/bench/guest-noise-control.json" \
		--restoration "${GUEST_RESTORATION_JSON}" \
		--output "${NOISE_SMOKE_ATTESTATION_JSON}" \
		--vm "${VM}" --snapshot "${VM_SNAPSHOT}" --run-id "${RUN_ID}" \
		--owner "${RUN_ID}" --guest-marker "${MARKER}" \
		--guest-bpf "${guest_bpf_restored}" \
		--guest-module "${guest_runtime_restored}" \
		--handoff-verified "${guest_handoff_verified}" \
		--vm-reverted "${vm_reverted}" --host-safety "${host_safety_restored}"; then
		echo "Guest noise-control smoke attestation is incomplete" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=80
	else
		printf 'noise_control_smoke_attestation=%s\n' \
			"${NOISE_SMOKE_ATTESTATION_JSON}" >>"${LOG_DIR}/runner.log"
	fi
fi

if [[ "${formal_benchmark}" == "1" ]]; then
	if ! record_host_disk_completion; then
		echo "failed to record final Host disk availability" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		[[ "${run_rc}" -ne 0 ]] || run_rc=78
	fi
	if [[ "${run_rc}" -eq 0 ]] && ! python3 \
		"${ROOT_DIR}/scripts/lab/benchmark-host-disk.py" validate \
		--evidence "${HOST_DISK_EVIDENCE}" \
		--require-phase initial --require-passed initial \
		--require-phase pre-rsync --require-passed pre-rsync \
		--require-phase completion \
		>"${LOG_DIR}/host-disk-validation.log"; then
		echo "formal Host disk evidence is incomplete" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=78
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" ]]; then
	if ! python3 "${ROOT_DIR}/scripts/lab/benchmark-source-provenance.py" \
		verify "${ROOT_DIR}" "${SOURCE_PROVENANCE_BEFORE}" \
		"${SOURCE_PROVENANCE_AFTER}"; then
		echo "formal source tree changed during the benchmark run" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=82
	else
		echo "source_provenance_final=verified" >>"${LOG_DIR}/runner.log"
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" ]]; then
	missing_attestation=()
	[[ "${guest_results_collected}" == "1" ]] || missing_attestation+=(guest_results)
	if [[ "${formal_benchmark_suite}" == "lua-overhead" ]]; then
		[[ "${artifact_validation_ok}" == "1" ]] || missing_attestation+=(artifact_validation)
		[[ -f "${HOST_ARTIFACT_VALIDATION_JSON}" ]] || missing_attestation+=(artifact_validation_evidence)
		[[ -f "${HOST_RAW_CLEANUP_JSON}" ]] || missing_attestation+=(raw_cleanup_placeholder)
	else
		[[ "${sysdig_artifacts_validated}" == "1" ]] || missing_attestation+=(sysdig_artifacts)
		[[ -f "${sysdig_artifact_manifest_host}" ]] || missing_attestation+=(sysdig_provision_manifest)
		[[ -f "${SYSDIG_PROVISION_VALIDATION_JSON}" ]] || missing_attestation+=(sysdig_provision_validation)
		[[ "${guest_egress_installed}" == "1" ]] || missing_attestation+=(guest_egress_isolation)
		[[ "${guest_egress_handoff_verified}" == "1" ]] || missing_attestation+=(guest_egress_handoff)
		[[ -f "${GUEST_EGRESS_PRE_HANDOFF}" ]] || missing_attestation+=(guest_egress_handoff_evidence)
	fi
	[[ -f "${SOURCE_PROVENANCE_AFTER}" ]] || missing_attestation+=(source_provenance_final)
	[[ "${guest_bpf_restored}" == "1" ]] || missing_attestation+=(guest_bpf)
	[[ "${guest_runtime_restored}" == "1" ]] || missing_attestation+=(guest_module)
	[[ "${guest_handoff_verified}" == "1" ]] || missing_attestation+=(guest_handoff)
	[[ -f "${GUEST_RESTORATION_JSON}" ]] || missing_attestation+=(guest_restoration)
	[[ "${host_governor_pre_restore_verified}" == "1" ]] || missing_attestation+=(host_governor_active)
	[[ "${host_governor_restored}" == "1" ]] || missing_attestation+=(host_governor)
	[[ "${host_cpu_shield_pre_restore_verified}" == "1" ]] || missing_attestation+=(host_cpu_shield_active)
	[[ "${host_cpu_shield_restored}" == "1" ]] || missing_attestation+=(host_cpu_shield)
	[[ "${formal_disk_completion_recorded}" == "1" ]] || missing_attestation+=(host_disk)
	[[ "${vm_reverted}" == "1" ]] || missing_attestation+=(vm_reverted)
	[[ "${host_safety_restored}" == "1" ]] || missing_attestation+=(host_safety)
	if ((${#missing_attestation[@]} != 0)); then
		printf 'formal runner attestation is incomplete: %s\n' \
			"${missing_attestation[*]}" | tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=77
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" && \
      "${formal_benchmark_suite}" == "lua-overhead" ]]; then
	accepted_run_stage_candidate="$(dirname "${accepted_run_promote_target}")/.${accepted_run_promote_target##*/}.pending-${RUN_ID}"
	if run_managed_command accepted-run-stage \
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--stage "${baseline_source}" "${accepted_run_promote_target}" \
			"${accepted_run_stage_candidate}" >/dev/null && \
	   [[ -d "${accepted_run_stage_candidate}" && \
	      ! -L "${accepted_run_stage_candidate}" ]]; then
		accepted_run_stage_host="${accepted_run_stage_candidate}"
		accepted_run_stage_owned_by_run=1
	else
		echo "failed to create runner-owned pending accepted Lua run" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=75
	fi

	if [[ -n "${baseline_promote_target}" &&
	      -z "${baseline_existing_target}" && "${run_rc}" -eq 0 ]]; then
		baseline_stage_candidate="$(dirname "${baseline_promote_target}")/.${baseline_promote_target##*/}.pending-${RUN_ID}"
		if run_managed_command baseline-stage \
			python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--stage "${baseline_source}" "${baseline_promote_target}" \
			"${baseline_stage_candidate}" >/dev/null && \
		   [[ -d "${baseline_stage_candidate}" && ! -L "${baseline_stage_candidate}" ]]; then
			baseline_stage_host="${baseline_stage_candidate}"
			baseline_stage_owned_by_run=1
		else
			echo "failed to create runner-owned pending baseline" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=75
		fi
	fi

	if [[ "${run_rc}" -eq 0 ]]; then
		attestation_bundle="${accepted_run_stage_host}"
		attestation_bundle_ephemeral=0
		if ! stage_baseline_runner_evidence "${attestation_bundle}"; then
			echo "failed to copy runner evidence into pending accepted Lua run" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=75
		elif [[ -n "${baseline_stage_host}" ]] && \
		     ! stage_baseline_runner_evidence "${baseline_stage_host}"; then
			echo "failed to copy runner evidence into pending regression baseline" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=75
		fi
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" && \
      "${formal_benchmark_suite}" == "lua-overhead" ]]; then
	python3 - "${RUNNER_ATTESTATION_JSON}" "${HOST_ENVIRONMENT_JSON}" \
		"${attestation_bundle}/source-snapshot.json" "${baseline_fingerprint}" \
		"${HOST_CPU_SHIELD_BEFORE}" "${HOST_CPU_SHIELD_ACTIVE}" \
		"${attestation_bundle}/host-cpu-shield.pre-restore.json" \
		"${attestation_bundle}/host-cpu-shield.after.json" \
		"${attestation_bundle}/manifest.json" \
		"${attestation_bundle}/summary.tsv" \
		"${attestation_bundle}/guest-restoration.json" \
		"${attestation_bundle}/host-disk-budget.json" \
		"${attestation_bundle}/source-provenance.before.json" \
		"${attestation_bundle}/source-provenance.after.json" \
		"${attestation_bundle}/host-governors.before.tsv" \
		"${attestation_bundle}/host-governors.active.tsv" \
		"${attestation_bundle}/host-governors.pre-restore.tsv" \
		"${attestation_bundle}/host-governors.after.tsv" \
		"${HOST_ARTIFACT_VALIDATION_JSON}" "${RUN_ID}" <<'PY'
import hashlib
import json
import sys
from pathlib import Path

(
    out,
    environment_path,
    source_path,
    fingerprint,
    shield_before_path,
    shield_active_path,
    shield_pre_restore_path,
    shield_after_path,
    manifest_path,
    summary_path,
    guest_restoration_path,
    host_disk_path,
    source_provenance_before_path,
    source_provenance_after_path,
    governors_before_path,
    governors_active_path,
    governors_pre_restore_path,
    governors_after_path,
    artifact_validation_path,
    run_id,
) = sys.argv[1:]
environment = json.loads(Path(environment_path).read_text(encoding="utf-8"))
source = json.loads(Path(source_path).read_text(encoding="utf-8"))
manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
artifact_validation = json.loads(
    Path(artifact_validation_path).read_text(encoding="utf-8")
)
if (
    artifact_validation.get("schema")
    != "nodrop.benchmark.host-artifact-validation/v1"
    or artifact_validation.get("status") != "validated"
    or artifact_validation.get("run_id") != run_id
):
    raise SystemExit("Host artifact validation is not accepted")
environment_digest = hashlib.sha256(json.dumps(
    environment, sort_keys=True, separators=(",", ":"), ensure_ascii=True
).encode("utf-8")).hexdigest()
def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

shield_before_sha256 = file_sha256(shield_before_path)
shield_active_sha256 = file_sha256(shield_active_path)
shield_pre_restore_sha256 = file_sha256(shield_pre_restore_path)
shield_after_sha256 = file_sha256(shield_after_path)
governors_before_sha256 = file_sha256(governors_before_path)
governors_active_sha256 = file_sha256(governors_active_path)
governors_pre_restore_sha256 = file_sha256(governors_pre_restore_path)
governors_after_sha256 = file_sha256(governors_after_path)
Path(out).write_text(json.dumps({
    "schema": "nodrop.benchmark.runner-attestation/v2",
    "status": "accepted",
    "run_id": run_id,
    "environment_fingerprint": fingerprint,
    "manifest_sha256": file_sha256(manifest_path),
    "summary_sha256": file_sha256(summary_path),
    "host_disk_budget_sha256": file_sha256(host_disk_path),
    "source_snapshot_evidence_sha256": file_sha256(source_path),
    "source_provenance_before_sha256": file_sha256(
        source_provenance_before_path
    ),
    "source_provenance_after_sha256": file_sha256(
        source_provenance_after_path
    ),
    "source_snapshot_sha256": source["source_snapshot_sha256"],
    "guest_source_snapshot_sha256": source["guest_source_snapshot_sha256"],
    "source_provenance_sha256": source["source_provenance_sha256"],
    "host_environment_sha256": environment_digest,
    "artifact_validation": {
        "status": "validated",
        "run_id": run_id,
        "sha256": file_sha256(artifact_validation_path),
    },
    "guest_noise_control_sha256": manifest["guest_noise_control"]["sha256"],
    "guest_restoration_sha256": file_sha256(guest_restoration_path),
    "suite_filesystem_settle_sha256": manifest["suite_filesystem_settle"]["sha256"],
    "host_governors": {
        "before_sha256": governors_before_sha256,
        "active_sha256": governors_active_sha256,
        "pre_restore_sha256": governors_pre_restore_sha256,
        "after_sha256": governors_after_sha256,
        "exact_restore": governors_before_sha256 == governors_after_sha256,
        "active_unchanged": (
            governors_active_sha256 == governors_pre_restore_sha256
        ),
    },
    "host_cpu_shield": {
        "before_sha256": shield_before_sha256,
        "active_sha256": shield_active_sha256,
        "pre_restore_sha256": shield_pre_restore_sha256,
        "after_sha256": shield_after_sha256,
        # The validator independently proves semantic restoration. Default
        # transient cgroups may legitimately change the captured node-set
        # count/digest while every safety-relevant CPU-control field returns
        # to the saved state, so raw JSON digest equality is not the contract.
        "exact_restore": True,
        "active_unchanged": True,
    },
    "cleanup": {
        "guest_results": True,
        "guest_bpf": True,
        "guest_module": True,
        "guest_noise_control": "deferred-clean-snapshot",
        "handoff_verified": True,
        "host_governor": True,
        "host_cpu_shield": True,
        "host_disk": True,
        "vm_reverted": True,
        "host_safety": True,
    },
}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
	python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
		--runner-attestation "${RUNNER_ATTESTATION_JSON}" \
		"${attestation_bundle}/manifest.json" >/dev/null || run_rc=77
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" ]]; then
	if ! python3 "${ROOT_DIR}/scripts/lab/benchmark-source-provenance.py" \
		verify "${ROOT_DIR}" "${SOURCE_PROVENANCE_BEFORE}" \
		"${SOURCE_PROVENANCE_PROMOTION}" || \
	   ! cmp -s "${SOURCE_PROVENANCE_AFTER}" \
		"${SOURCE_PROVENANCE_PROMOTION}"; then
		echo "formal source tree changed before baseline promotion" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=82
	fi
fi

if [[ "${attestation_bundle_ephemeral}" == "1" ]]; then
	discard_ephemeral_attestation_bundle
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark_suite}" == "lua-overhead" && \
      -n "${baseline_stage_host}" ]]; then
	baseline_promotion_attempted=1
	: >"${BASELINE_PROMOTION_OUTPUT}"
	if run_managed_command baseline-promote \
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--promote "${baseline_stage_host}" "${baseline_promote_target}" \
			"${RUNNER_ATTESTATION_JSON}" >"${BASELINE_PROMOTION_OUTPUT}"; then
		promote_rc=0
		baseline_promoted_by_run=1
		baseline_stage_owned_by_run=0
		baseline_stage_host=""
	else
		promote_rc=$?
	fi
	if [[ "${promote_rc}" -ne 0 ]]; then
		run_rc=76
	else
		promoted_fingerprint=""
		IFS= read -r promoted_fingerprint <"${BASELINE_PROMOTION_OUTPUT}" || run_rc=76
		if [[ "${promoted_fingerprint}" != "${baseline_fingerprint}" ]]; then
			run_rc=76
		else
			printf 'accepted_baseline=%s\n' "${baseline_promote_target}" | \
				tee -a "${LOG_DIR}/runner.log"
		fi
	fi
elif [[ "${run_rc}" -eq 0 && "${formal_benchmark_suite}" == "lua-overhead" && \
        -n "${baseline_existing_target}" ]]; then
	printf 'accepted_baseline_matched=%s\n' "${baseline_existing_target}" | \
		tee -a "${LOG_DIR}/runner.log"
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark_suite}" == "lua-overhead" && \
      -n "${accepted_run_stage_host}" ]]; then
	accepted_run_promotion_attempted=1
	: >"${BASELINE_PROMOTION_OUTPUT}"
	if run_managed_command accepted-run-promote \
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--accepted-run-promote "${accepted_run_stage_host}" \
			"${accepted_run_promote_target}" "${RUNNER_ATTESTATION_JSON}" \
			>"${BASELINE_PROMOTION_OUTPUT}"; then
		promote_rc=0
		accepted_run_promoted_by_run=1
		accepted_run_stage_owned_by_run=0
	else
		promote_rc=$?
	fi
	if [[ "${promote_rc}" -ne 0 ]]; then
		run_rc=76
	else
		promoted_fingerprint=""
		IFS= read -r promoted_fingerprint <"${BASELINE_PROMOTION_OUTPUT}" || run_rc=76
		if [[ "${promoted_fingerprint}" != "${baseline_fingerprint}" ]]; then
			run_rc=76
		else
			printf 'accepted_lua_run=%s\n' "${accepted_run_promote_target}" | \
				tee -a "${LOG_DIR}/runner.log"
		fi
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" ]]; then
	if [[ "${formal_benchmark_suite}" == "lua-overhead" ]]; then
	formal_acceptance_committed=1
	echo "formal_acceptance_committed=1" >>"${LOG_DIR}/runner.log"
	post_accept_housekeeping_in_progress=1
	if run_bounded_command host-raw-housekeeping local \
		"${RAW_HOUSEKEEPING_TIMEOUT_SEC}" \
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
		--housekeep-raw "${LOG_DIR}/guest-results/bench" \
		"${HOST_ARTIFACT_VALIDATION_JSON}" "${HOST_RAW_CLEANUP_JSON}" \
		"${RUN_ID}" >"${LOG_DIR}/host-raw-housekeeping.log" 2>&1; then
		printf 'host_raw_capture_cleanup=%s\n' "${HOST_RAW_CLEANUP_JSON}" \
			>>"${LOG_DIR}/runner.log"
	else
		echo "warning: post-accept raw housekeeping did not complete; accepted result is preserved and cleanup evidence remains durable" | \
			tee -a "${LOG_DIR}/runner.log" >&2
	fi
	post_accept_housekeeping_in_progress=0
	if [[ "${post_accept_housekeeping_interrupted}" == "1" ]]; then
		echo "warning: post-accept raw housekeeping was interrupted; accepted result is preserved" | \
			tee -a "${LOG_DIR}/runner.log" >&2
	fi
	fi
fi

if [[ "${run_rc}" -eq 0 && "${formal_benchmark}" == "1" && \
      "${formal_benchmark_suite}" == "sysdig-comparison" ]]; then
	if ! accepted_fingerprint="$(
		python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--write-sysdig-attestation "${RUNNER_ATTESTATION_JSON}" \
			"${formal_result_source}" "${sysdig_artifact_manifest_host}" \
			"${LOG_DIR}" "${RUN_ID}" accepted \
			2>"${LOG_DIR}/sysdig-runner-attestation.stderr"
	)" || [[ "${accepted_fingerprint}" != "${baseline_fingerprint}" ]]; then
		echo "final Sysdig runner attestation failed" | \
			tee -a "${LOG_DIR}/runner.log" >&2
		run_rc=77
	else
		echo "sysdig_runner_attestation=accepted" >>"${LOG_DIR}/runner.log"
	fi

	if [[ "${run_rc}" -eq 0 ]]; then
		sysdig_series_bytes="$(du -sb -- "${formal_result_source}" | cut -f1)"
		if [[ ! "${sysdig_series_bytes}" =~ ^[0-9]+$ ]] || \
		   ((sysdig_series_bytes > formal_baseline_budget_bytes)); then
			printf 'final Sysdig series exceeds reserved Host budget: bytes=%s budget=%s\n' \
				"${sysdig_series_bytes}" "${formal_baseline_budget_bytes}" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=78
		else
			printf 'sysdig_series_bytes=%s reserved_bytes=%s\n' \
				"${sysdig_series_bytes}" "${formal_baseline_budget_bytes}" \
				>>"${LOG_DIR}/runner.log"
		fi
	fi

	if [[ "${run_rc}" -eq 0 && -z "${baseline_existing_target}" ]]; then
		baseline_stage_candidate="$(dirname "${baseline_promote_target}")/.${baseline_promote_target##*/}.pending-${RUN_ID}"
		if run_managed_command sysdig-series-stage \
			python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--sysdig-series-stage "${formal_result_source}" \
			"${baseline_promote_target}" "${LOG_DIR}" \
			"${baseline_stage_candidate}" \
			>"${LOG_DIR}/sysdig-series-stage.log" && \
		   [[ -d "${baseline_stage_candidate}" && ! -L "${baseline_stage_candidate}" ]]; then
			baseline_stage_host="${baseline_stage_candidate}"
			baseline_stage_owned_by_run=1
		else
			echo "failed to create runner-owned pending Sysdig series" | \
				tee -a "${LOG_DIR}/runner.log" >&2
			run_rc=75
		fi
	fi

	if [[ "${run_rc}" -eq 0 && -n "${baseline_stage_host}" ]]; then
		baseline_promotion_attempted=1
		: >"${BASELINE_PROMOTION_OUTPUT}"
		if run_managed_command sysdig-series-publish \
			python3 "${ROOT_DIR}/scripts/lab/validate-benchmark-baseline.py" \
			--sysdig-series-publish "${baseline_stage_host}" \
			"${baseline_promote_target}" "${RUNNER_ATTESTATION_JSON}" \
			>"${BASELINE_PROMOTION_OUTPUT}"; then
			baseline_promoted_by_run=1
			baseline_stage_owned_by_run=0
			baseline_stage_host=""
			IFS= read -r promoted_fingerprint <"${BASELINE_PROMOTION_OUTPUT}" || run_rc=76
			if [[ "${promoted_fingerprint}" != "${baseline_fingerprint}" ]]; then
				run_rc=76
			fi
		else
			run_rc=76
		fi
	fi

	if [[ "${run_rc}" -eq 0 ]]; then
		if [[ -n "${baseline_existing_target}" ]]; then
			printf 'accepted_sysdig_series_matched=%s\n' \
				"${baseline_existing_target}" | tee -a "${LOG_DIR}/runner.log"
		else
			printf 'accepted_sysdig_series=%s\n' \
				"${baseline_promote_target}" | tee -a "${LOG_DIR}/runner.log"
		fi
		formal_acceptance_committed=1
		echo "formal_acceptance_committed=1 suite=sysdig-comparison" \
			>>"${LOG_DIR}/runner.log"
	fi
fi

if [[ "${run_rc}" -ne 0 ]]; then
	rollback_promoted_baseline
	discard_pending_baseline
fi
if [[ "${run_rc}" -eq 124 ]]; then
	echo "VM action timed out after ${VM_TIMEOUT}s" | tee -a "${LOG_DIR}/runner.log" >&2
elif [[ "${run_rc}" -ne 0 ]]; then
	echo "VM action failed with rc=${run_rc}" | tee -a "${LOG_DIR}/runner.log" >&2
fi
echo "artifacts=${LOG_DIR}" | tee -a "${LOG_DIR}/runner.log"
if [[ "${run_rc}" -eq 0 ]]; then
	echo "PASS: ${ACTION} completed in ${VM} (${RUN_ID})" | tee -a "${LOG_DIR}/runner.log"
fi
exit "${run_rc}"
