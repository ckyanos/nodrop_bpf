#!/usr/bin/env bash

# Host CPU governor helpers for the VM benchmark runner.  CPU cpufreq entries
# under cpuN/cpufreq are commonly symlinks, so enumerate the canonical policy
# directories instead of walking cpuN with find(1).

benchmark_host_governor_paths()
{
	local root="${NODROP_BPF_CPU_SYSFS_ROOT:-/sys/devices/system/cpu}"
	local path

	for path in "${root}"/cpufreq/policy*/scaling_governor; do
		[[ -f "${path}" ]] || continue
		printf '%s\n' "${path}"
	done | LC_ALL=C sort
}

capture_host_governors()
{
	local output="$1"
	local path value capture_rc=0

	: >"${output}" || return 1
	while IFS= read -r path; do
		value=""
		if ! IFS= read -r value <"${path}"; then
			capture_rc=1
			continue
		fi
		printf '%s\t%s\n' "${path}" "${value}" >>"${output}" || return 1
	done < <(benchmark_host_governor_paths)
	return "${capture_rc}"
}

verify_host_governors()
{
	local evidence="$1"
	local expected="$2"
	local path value count=0

	[[ -s "${evidence}" ]] || return 1
	while IFS=$'\t' read -r path value; do
		[[ -n "${path}" && "${value}" == "${expected}" ]] || return 1
		[[ -f "${path}" && "$(<"${path}")" == "${expected}" ]] || return 1
		count=$((count + 1))
	done <"${evidence}"
	((count > 0))
}

set_host_governor()
{
	local requested="$1"
	local path current

	if [[ "${host_governor_changed:-0}" == "1" ]]; then
		verify_host_governors "${HOST_GOVERNORS_ACTIVE}" "${requested}"
		return
	fi

	capture_host_governors "${HOST_GOVERNORS_BEFORE}"
	[[ -s "${HOST_GOVERNORS_BEFORE}" ]] || {
		echo "formal benchmark requires writable Host CPU governor controls" >&2
		return 1
	}
	host_governor_changed=1
	while IFS=$'\t' read -r path current; do
		printf '%s\n' "${requested}" >"${path}"
		[[ "$(<"${path}")" == "${requested}" ]] || {
			echo "failed to set ${path} to ${requested}" >&2
			return 1
		}
	done <"${HOST_GOVERNORS_BEFORE}"
	capture_host_governors "${HOST_GOVERNORS_ACTIVE}"
	verify_host_governors "${HOST_GOVERNORS_ACTIVE}" "${requested}" || {
		echo "Host CPU governors did not settle at ${requested}" >&2
		return 1
	}
}

restore_host_governors()
{
	local before="${HOST_GOVERNORS_BEFORE:-}"
	local after="${HOST_GOVERNORS_AFTER:-${HOST_GOVERNORS_BEFORE:-host-governors.before.tsv}.after}"
	local path value current restore_rc=0

	if [[ "${host_governor_changed:-0}" == "1" ]]; then
		if [[ -z "${before}" || ! -f "${before}" ]]; then
			echo "Host CPU governor restoration evidence is missing" >&2
			restore_rc=1
		else
			while IFS=$'\t' read -r path value; do
				printf '%s\n' "${value}" >"${path}" 2>/dev/null || restore_rc=1
				current=""
				IFS= read -r current <"${path}" 2>/dev/null || restore_rc=1
				[[ "${current}" == "${value}" ]] || restore_rc=1
			done <"${before}"
		fi
	fi

	if [[ -n "${before}" && -f "${before}" ]]; then
		capture_host_governors "${after}" || restore_rc=1
		if ! cmp -s "${before}" "${after}"; then
			echo "Host CPU governors after restore differ from the saved state" >&2
			restore_rc=1
		fi
	elif [[ "${host_governor_changed:-0}" == "1" ]]; then
		restore_rc=1
	fi
	if [[ "${restore_rc}" -eq 0 ]]; then
		host_governor_changed=0
	fi
	return "${restore_rc}"
}
