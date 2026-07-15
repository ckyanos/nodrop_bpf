#!/usr/bin/env bash

# Formal Host logical-vCPU shielding helpers.  The benchmark runner sources
# this file so its EXIT cleanup can restore both the live systemd property and
# the exact runtime-control drop-in state after any partial application.

_benchmark_host_cpu_shield_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_benchmark_host_cpu_shield_py="${_benchmark_host_cpu_shield_dir}/benchmark-host-cpu-shield.py"

benchmark_host_cpu_shield_python()
{
	python3 "${_benchmark_host_cpu_shield_py}" "$@"
}

benchmark_host_cpu_shield_require_path()
{
	local name="$1"
	local value="${!name:-}"
	if [[ -z "${value}" ]]; then
		printf '%s is required for Host CPU shielding\n' "${name}" >&2
		return 2
	fi
}

plan_host_cpu_shield()
{
	local domain_xml="$1"
	local output="$2"
	local expected="${NODROP_BPF_HOST_HOUSEKEEPING_CPUS:-0-3,5,7,9,11}"
	local -a command=(
		plan
		--domain-xml "${domain_xml}"
		--cpu-sysfs-root "${NODROP_BPF_CPU_SYSFS_ROOT:-/sys/devices/system/cpu}"
		--output "${output}"
	)
	if [[ -n "${expected}" ]]; then
		command+=(--expected-housekeeping "${expected}")
	fi
	benchmark_host_cpu_shield_python "${command[@]}"
}

capture_host_cpu_shield()
{
	local output="$1"
	local backup_dir="${2:-}"
	local -a command=(
		capture
		--systemctl "${NODROP_BPF_SYSTEMCTL:-systemctl}"
		--systemctl-timeout-sec "${NODROP_BPF_SYSTEMCTL_TIMEOUT_SEC:-5}"
		--cgroup-root "${NODROP_BPF_CGROUP_ROOT:-/sys/fs/cgroup}"
		--runtime-control-root "${NODROP_BPF_SYSTEMD_RUNTIME_CONTROL_ROOT:-/run/systemd/system.control}"
		--cpu-sysfs-root "${NODROP_BPF_CPU_SYSFS_ROOT:-/sys/devices/system/cpu}"
		--output "${output}"
	)
	if [[ -n "${backup_dir}" ]]; then
		command+=(--backup-dir "${backup_dir}")
	fi
	benchmark_host_cpu_shield_python "${command[@]}"
}

verify_host_cpu_shield()
{
	local phase="$1"
	local evidence="$2"
	local plan="$3"
	local before="${4:-}"
	local -a command=(
		verify
		--phase "${phase}"
		--evidence "${evidence}"
		--plan "${plan}"
	)
	if [[ -n "${before}" ]]; then
		command+=(--before "${before}")
	fi
	benchmark_host_cpu_shield_python "${command[@]}"
}

verify_host_cpu_shield_capability()
{
	local before="$1"
	local plan="$2"
	benchmark_host_cpu_shield_python verify-capability \
		--before "${before}" \
		--plan "${plan}" \
		--require-no-machine-population
}

verify_host_cpu_shield_pre_restore()
{
	local evidence="$1"
	local plan="$2"
	local before="$3"
	local active="$4"
	benchmark_host_cpu_shield_python verify-pre-restore \
		--evidence "${evidence}" \
		--plan "${plan}" \
		--before "${before}" \
		--active "${active}"
}

settle_host_cpu_shield_restore_ready()
{
	local output="$1"
	local plan="$2"
	local before="$3"
	local active="$4"
	local mode="${5:-restore-ready}"
	benchmark_host_cpu_shield_python settle-restore-ready \
		--output "${output}" \
		--plan "${plan}" \
		--before "${before}" \
		--active "${active}" \
		--systemctl "${NODROP_BPF_SYSTEMCTL:-systemctl}" \
		--systemctl-timeout-sec "${NODROP_BPF_SYSTEMCTL_TIMEOUT_SEC:-5}" \
		--cgroup-root "${NODROP_BPF_CGROUP_ROOT:-/sys/fs/cgroup}" \
		--runtime-control-root \
			"${NODROP_BPF_SYSTEMD_RUNTIME_CONTROL_ROOT:-/run/systemd/system.control}" \
		--cpu-sysfs-root "${NODROP_BPF_CPU_SYSFS_ROOT:-/sys/devices/system/cpu}" \
		--timeout-sec "${NODROP_BPF_SHIELD_SETTLE_TIMEOUT_SEC:-10}" \
		--interval-ms "${NODROP_BPF_SHIELD_SETTLE_INTERVAL_MS:-100}" \
		--mode "${mode}"
}

host_cpu_shield_pre_restore_path()
{
	local after="$1"
	if [[ "${after}" == *.after.json ]]; then
		printf '%s.pre-restore.json\n' "${after%.after.json}"
	else
		printf '%s.pre-restore.json\n' "${after}"
	fi
}

host_cpu_shield_restore_ready_path()
{
	local after="$1"
	if [[ "${after}" == *.after.json ]]; then
		printf '%s.restore-ready.json\n' "${after%.after.json}"
	else
		printf '%s.restore-ready.json\n' "${after}"
	fi
}

host_cpu_shield_recovery_ready_path()
{
	local after="$1"
	if [[ "${after}" == *.after.json ]]; then
		printf '%s.recovery-ready.json\n' "${after%.after.json}"
	else
		printf '%s.recovery-ready.json\n' "${after}"
	fi
}

restore_host_cpu_shield_properties()
{
	local before="$1"
	local backup_dir="$2"
	local runtime_control_root="$3"
	local cgroup_root="$4"
	local rc=0
	benchmark_host_cpu_shield_python restore-live \
		--before "${before}" \
		--cgroup-root "${cgroup_root}" \
		--systemctl-timeout-sec "${NODROP_BPF_SYSTEMCTL_TIMEOUT_SEC:-5}" \
		--systemctl "${NODROP_BPF_SYSTEMCTL:-systemctl}" || rc=1
	benchmark_host_cpu_shield_python restore-runtime-control \
		--before "${before}" \
		--backup-dir "${backup_dir}" \
		--runtime-control-root "${runtime_control_root}" || rc=1
	benchmark_host_cpu_shield_python daemon-reload \
		--systemctl-timeout-sec "${NODROP_BPF_SYSTEMCTL_TIMEOUT_SEC:-5}" \
		--systemctl "${NODROP_BPF_SYSTEMCTL:-systemctl}" || rc=1
	return "${rc}"
}

set_host_cpu_shield()
{
	local plan="${1:-${HOST_CPU_SHIELD_PLAN:-}}"
	benchmark_host_cpu_shield_require_path HOST_CPU_SHIELD_BEFORE || return
	benchmark_host_cpu_shield_require_path HOST_CPU_SHIELD_ACTIVE || return
	benchmark_host_cpu_shield_require_path HOST_CPU_SHIELD_BACKUP_DIR || return
	if [[ -z "${plan}" ]]; then
		echo "HOST_CPU_SHIELD_PLAN is required for Host CPU shielding" >&2
		return 2
	fi
	if [[ -z "$(trap -p EXIT)" &&
	      "${NODROP_BPF_MANAGED_SHIELD_APPLY:-0}" != "1" ]]; then
		echo "Host CPU shielding requires a caller-owned EXIT restoration trap" >&2
		return 2
	fi

	if [[ "${host_cpu_shield_changed:-0}" == "1" ]]; then
		echo "Host CPU shielding is already active" >&2
		return 2
	fi

	capture_host_cpu_shield "${HOST_CPU_SHIELD_BEFORE}" \
		"${HOST_CPU_SHIELD_BACKUP_DIR}" || return
	verify_host_cpu_shield before "${HOST_CPU_SHIELD_BEFORE}" \
		"${plan}" >/dev/null || return
	verify_host_cpu_shield_capability "${HOST_CPU_SHIELD_BEFORE}" \
		"${plan}" >/dev/null || return
	# Mark ownership before the first mutation so EXIT cleanup covers a partial
	# systemctl sequence.
	host_cpu_shield_changed=1
	benchmark_host_cpu_shield_python apply-live \
		--plan "${plan}" \
		--before "${HOST_CPU_SHIELD_BEFORE}" \
		--require-no-machine-population \
		--cgroup-root "${NODROP_BPF_CGROUP_ROOT:-/sys/fs/cgroup}" \
		--systemctl-timeout-sec "${NODROP_BPF_SYSTEMCTL_TIMEOUT_SEC:-5}" \
		--systemctl "${NODROP_BPF_SYSTEMCTL:-systemctl}" || return
	capture_host_cpu_shield "${HOST_CPU_SHIELD_ACTIVE}" || return
	verify_host_cpu_shield active "${HOST_CPU_SHIELD_ACTIVE}" \
		"${plan}" "${HOST_CPU_SHIELD_BEFORE}" >/dev/null
}

apply_host_cpu_shield()
{
	set_host_cpu_shield "$@"
}

restore_host_cpu_shield()
{
	local plan="${1:-${HOST_CPU_SHIELD_PLAN:-}}"
	local evidence_rc=0
	local recovery_needed=0
	local needs_restore=1
	local restore_rc=0
	local pre_restore="${HOST_CPU_SHIELD_PRE_RESTORE:-}"
	local restore_ready="${HOST_CPU_SHIELD_RESTORE_READY:-}"
	local recovery_ready="${HOST_CPU_SHIELD_RECOVERY_READY:-}"
	local runtime_control_root="${NODROP_BPF_SYSTEMD_RUNTIME_CONTROL_ROOT:-}"
	local cgroup_root="${NODROP_BPF_CGROUP_ROOT:-/sys/fs/cgroup}"
	if [[ -z "${runtime_control_root}" ]]; then
		runtime_control_root=/run/systemd/system.control
	fi
	benchmark_host_cpu_shield_require_path HOST_CPU_SHIELD_BEFORE || return
	benchmark_host_cpu_shield_require_path HOST_CPU_SHIELD_AFTER || return
	benchmark_host_cpu_shield_require_path HOST_CPU_SHIELD_BACKUP_DIR || return
	if [[ -z "${plan}" ]]; then
		echo "HOST_CPU_SHIELD_PLAN is required for Host CPU shielding" >&2
		return 2
	fi
	if [[ -z "${pre_restore}" ]]; then
		pre_restore="$(host_cpu_shield_pre_restore_path "${HOST_CPU_SHIELD_AFTER}")"
		HOST_CPU_SHIELD_PRE_RESTORE="${pre_restore}"
	fi
	if [[ -z "${restore_ready}" ]]; then
		restore_ready="$(host_cpu_shield_restore_ready_path "${HOST_CPU_SHIELD_AFTER}")"
		HOST_CPU_SHIELD_RESTORE_READY="${restore_ready}"
	fi
	if [[ -z "${recovery_ready}" ]]; then
		recovery_ready="$(host_cpu_shield_recovery_ready_path "${HOST_CPU_SHIELD_AFTER}")"
		HOST_CPU_SHIELD_RECOVERY_READY="${recovery_ready}"
	fi

	if [[ "${host_cpu_shield_changed:-0}" == "1" ]]; then
		if [[ ! -f "${pre_restore}" ]]; then
			capture_host_cpu_shield "${pre_restore}" || evidence_rc=1
		fi
		if [[ -f "${pre_restore}" && -f "${HOST_CPU_SHIELD_ACTIVE:-}" ]]; then
			verify_host_cpu_shield_pre_restore "${pre_restore}" \
				"${plan}" "${HOST_CPU_SHIELD_BEFORE}" \
				"${HOST_CPU_SHIELD_ACTIVE}" >/dev/null || evidence_rc=1
		else
			echo "Host CPU shield active or pre-restore evidence is missing" >&2
			evidence_rc=1
		fi

		# The restore-ready validator accepts both the original active state and
		# the owned sticky-cpuset intermediate left by an interrupted restore, so
		# repeating cleanup converges without weakening the safety gates.
		if settle_host_cpu_shield_restore_ready "${restore_ready}" \
			"${plan}" "${HOST_CPU_SHIELD_BEFORE}" \
			"${HOST_CPU_SHIELD_ACTIVE}" >/dev/null; then
			if verify_host_cpu_shield after "${restore_ready}" \
				"${plan}" "${HOST_CPU_SHIELD_BEFORE}" >/dev/null 2>&1; then
				needs_restore=0
			elif ! benchmark_host_cpu_shield_python restore-controller-topology \
				--before "${HOST_CPU_SHIELD_BEFORE}" \
				--current "${restore_ready}" \
				--cgroup-root "${cgroup_root}" \
				--require-no-machine-population; then
				evidence_rc=1
				recovery_needed=1
			fi
		else
			echo "Host CPU shield restore-ready state did not settle" >&2
			evidence_rc=1
			recovery_needed=1
		fi
		if [[ "${needs_restore}" == "1" ]]; then
			restore_host_cpu_shield_properties \
				"${HOST_CPU_SHIELD_BEFORE}" \
				"${HOST_CPU_SHIELD_BACKUP_DIR}" \
				"${runtime_control_root}" "${cgroup_root}" || evidence_rc=1
			if [[ "${recovery_needed}" == "1" ]]; then
				if settle_host_cpu_shield_restore_ready "${recovery_ready}" \
					"${plan}" "${HOST_CPU_SHIELD_BEFORE}" \
					"${HOST_CPU_SHIELD_ACTIVE}" reset-ready >/dev/null; then
					if verify_host_cpu_shield after "${recovery_ready}" \
						"${plan}" "${HOST_CPU_SHIELD_BEFORE}" \
						>/dev/null 2>&1; then
						needs_restore=0
					elif benchmark_host_cpu_shield_python \
						restore-controller-topology \
						--before "${HOST_CPU_SHIELD_BEFORE}" \
						--current "${recovery_ready}" \
						--cgroup-root "${cgroup_root}" \
						--require-no-machine-population; then
						restore_host_cpu_shield_properties \
							"${HOST_CPU_SHIELD_BEFORE}" \
							"${HOST_CPU_SHIELD_BACKUP_DIR}" \
							"${runtime_control_root}" "${cgroup_root}" || \
							evidence_rc=1
					else
						restore_rc=1
					fi
				else
					echo "Host CPU shield recovery-ready state did not settle" >&2
					restore_rc=1
				fi
			fi
		fi
	fi

	if [[ -f "${HOST_CPU_SHIELD_BEFORE}" ]]; then
		capture_host_cpu_shield "${HOST_CPU_SHIELD_AFTER}" || restore_rc=1
		verify_host_cpu_shield after "${HOST_CPU_SHIELD_AFTER}" \
			"${plan}" "${HOST_CPU_SHIELD_BEFORE}" >/dev/null || restore_rc=1
	elif [[ "${host_cpu_shield_changed:-0}" == "1" ]]; then
		echo "Host CPU shield restoration evidence is missing" >&2
		restore_rc=1
	fi

	if [[ "${restore_rc}" -eq 0 ]]; then
		host_cpu_shield_changed=0
	fi
	if [[ "${restore_rc}" -ne 0 || "${evidence_rc}" -ne 0 ]]; then
		return 1
	fi
	return 0
}

benchmark_host_cpu_shield_usage()
{
	cat >&2 <<'EOF'
usage:
  benchmark-host-cpu-shield.sh plan DOMAIN_XML PLAN_JSON
  benchmark-host-cpu-shield.sh capture OUTPUT_JSON [BACKUP_DIR]
  benchmark-host-cpu-shield.sh verify before|active|after EVIDENCE PLAN [BEFORE]
  benchmark-host-cpu-shield.sh capability BEFORE PLAN
  benchmark-host-cpu-shield.sh pre-restore EVIDENCE PLAN BEFORE ACTIVE
  benchmark-host-cpu-shield.sh restore PLAN BEFORE ACTIVE PRE_RESTORE AFTER BACKUP_DIR

The apply command requires NODROP_BPF_MANAGED_SHIELD_APPLY=1 and a parent
runner that owns EXIT/INT/TERM restoration. Otherwise it is refused.
EOF
}

benchmark_host_cpu_shield_main()
{
	local command="${1:-}"
	case "${command}" in
	plan)
		[[ "$#" -eq 3 ]] || { benchmark_host_cpu_shield_usage; return 2; }
		plan_host_cpu_shield "$2" "$3"
		;;
	capture)
		[[ "$#" -eq 2 || "$#" -eq 3 ]] || {
			benchmark_host_cpu_shield_usage
			return 2
		}
		capture_host_cpu_shield "$2" "${3:-}"
		;;
	verify)
		[[ "$#" -eq 4 || "$#" -eq 5 ]] || {
			benchmark_host_cpu_shield_usage
			return 2
		}
		verify_host_cpu_shield "$2" "$3" "$4" "${5:-}"
		;;
	capability)
		[[ "$#" -eq 3 ]] || { benchmark_host_cpu_shield_usage; return 2; }
		verify_host_cpu_shield_capability "$2" "$3"
		;;
	pre-restore)
		[[ "$#" -eq 5 ]] || { benchmark_host_cpu_shield_usage; return 2; }
		verify_host_cpu_shield_pre_restore "$2" "$3" "$4" "$5"
		;;
	apply)
		[[ "$#" -eq 5 ]] || { benchmark_host_cpu_shield_usage; return 2; }
		if [[ "${NODROP_BPF_MANAGED_SHIELD_APPLY:-0}" != "1" ]]; then
			echo "standalone Host CPU shield apply is disabled; managed runner opt-in is required" >&2
			return 2
		fi
		HOST_CPU_SHIELD_PLAN="$2"
		HOST_CPU_SHIELD_BEFORE="$3"
		HOST_CPU_SHIELD_ACTIVE="$4"
		HOST_CPU_SHIELD_BACKUP_DIR="$5"
		host_cpu_shield_changed=0
		set_host_cpu_shield
		;;
	restore)
		[[ "$#" -eq 7 ]] || { benchmark_host_cpu_shield_usage; return 2; }
		HOST_CPU_SHIELD_PLAN="$2"
		HOST_CPU_SHIELD_BEFORE="$3"
		HOST_CPU_SHIELD_ACTIVE="$4"
		HOST_CPU_SHIELD_PRE_RESTORE="$5"
		HOST_CPU_SHIELD_AFTER="$6"
		HOST_CPU_SHIELD_BACKUP_DIR="$7"
		host_cpu_shield_changed=1
		restore_host_cpu_shield
		;;
	*)
		benchmark_host_cpu_shield_usage
		return 2
		;;
	esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
	set -euo pipefail
	benchmark_host_cpu_shield_main "$@"
fi
