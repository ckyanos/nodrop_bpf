#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ACTION="${1:?usage: run-vm.sh build|smoke|lua-smoke|falco-smoke|demo-runtime|bench-smoke|bench}"
VM="${VM:-kmod-noble-68}"
VM_SNAPSHOT="${VM_SNAPSHOT:-clean}"
GUEST_USER="${GUEST_USER:-kmoddebug}"
LAB_ROOT="${LAB_ROOT:-/srv/kernel-module-lab}"
SSH_KEY="${SSH_KEY:-/root/.ssh/kernel_module_lab}"
KNOWN_HOSTS="${KNOWN_HOSTS:-/root/.ssh/kernel_module_lab_known_hosts}"
VM_TIMEOUT="${VM_TIMEOUT:-900}"
KEEP_VM_ON_FAILURE="${KEEP_VM_ON_FAILURE:-0}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
TARGET_UID="${TARGET_UID:-1000}"
DURATION_SEC="${DURATION_SEC:-0}"
DEMO_DURATION_SEC="${DEMO_DURATION_SEC:-12}"
ALLOW_MODULE_RELOAD="${ALLOW_MODULE_RELOAD:-0}"
FALCO_VERSION="${FALCO_VERSION:-0.44.1}"
VM_PROXY_URL="${VM_PROXY_URL:-${HTTPS_PROXY:-${https_proxy:-}}}"
REMOTE_DIR="${REMOTE_DIR:-/home/${GUEST_USER}/nodrop_bpf}"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$(git -C "${ROOT_DIR}" rev-parse --short HEAD)"
LOG_DIR="${LAB_ROOT}/logs/nodrop_bpf/${VM}/${RUN_ID}"
LOCK_DIR="${LAB_ROOT}/.locks"
LOCK_FILE="${LOCK_DIR}/vm-runtime.lock"
MARKER="/run/nodrop-bpf-lab-guest"

case "${ACTION}" in
	build|smoke|lua-smoke|falco-smoke|demo-runtime|bench-smoke|bench)
		;;
	*)
		echo "unsupported VM action: ${ACTION}" >&2
		exit 2
		;;
esac

mkdir -p "${LOG_DIR}" "${LOCK_DIR}"
exec 9>"${LOCK_FILE}"
flock -n 9 || {
	echo "another kernel-module VM job owns ${LOCK_FILE}" >&2
	exit 75
}

"${ROOT_DIR}/scripts/lab/host-safety-check.sh" | tee "${LOG_DIR}/host-safety.log"

[[ -r "${SSH_KEY}" ]] || { echo "missing SSH key: ${SSH_KEY}" >&2; exit 1; }
[[ -r "${KNOWN_HOSTS}" ]] || { echo "missing known_hosts: ${KNOWN_HOSTS}" >&2; exit 1; }
virsh -c qemu:///system dominfo "${VM}" >/dev/null
virsh -c qemu:///system snapshot-info "${VM}" "${VM_SNAPSHOT}" >/dev/null

initial_state="$(virsh -c qemu:///system domstate "${VM}" | tr -d '\r')"
if [[ "${initial_state}" != "shut off" ]]; then
	echo "refusing to reuse ${VM}; expected shut off ${VM_SNAPSHOT} baseline, found: ${initial_state}" >&2
	exit 1
fi

host_taint_before="$(< /proc/sys/kernel/tainted)"
host_modules_before="$(awk '$1 ~ /^(nodrop_bpf|nodrop_hybrid|notamper)$/ {print}' /proc/modules)"
run_rc=1
vm_started=0
serial_pid=""

cleanup()
{
	local cleanup_rc=0
	[[ -z "${serial_pid}" ]] || kill "${serial_pid}" 2>/dev/null || true
	if [[ "${run_rc}" -ne 0 && "${KEEP_VM_ON_FAILURE}" == "1" ]]; then
		echo "KEEP_VM_ON_FAILURE=1: ${VM} left running for inspection" | tee -a "${LOG_DIR}/runner.log"
		return
	fi
	if [[ "${vm_started}" == "1" ]]; then
		virsh -c qemu:///system destroy "${VM}" >/dev/null 2>&1 || true
	fi
	virsh -c qemu:///system snapshot-revert "${VM}" "${VM_SNAPSHOT}" >/dev/null 2>&1 || cleanup_rc=1
	final_state="$(virsh -c qemu:///system domstate "${VM}" 2>&1 | tr -d '\r')"
	printf 'final_vm_state=%s\n' "${final_state}" | tee -a "${LOG_DIR}/runner.log"
	[[ "${final_state}" == "shut off" ]] || cleanup_rc=1
	host_taint_after="$(< /proc/sys/kernel/tainted)"
	host_modules_after="$(awk '$1 ~ /^(nodrop_bpf|nodrop_hybrid|notamper)$/ {print}' /proc/modules)"
	printf 'host_taint_before=%s host_taint_after=%s\n' "${host_taint_before}" "${host_taint_after}" | tee -a "${LOG_DIR}/runner.log"
	if [[ "${host_taint_before}" != "${host_taint_after}" || "${host_modules_before}" != "${host_modules_after}" ]]; then
		echo "physical host kernel state changed during VM job" | tee -a "${LOG_DIR}/runner.log" >&2
		cleanup_rc=1
	fi
	if [[ "${cleanup_rc}" -ne 0 && "${run_rc}" -eq 0 ]]; then
		run_rc=70
	fi
}
on_exit()
{
	local original_rc=$?
	trap - EXIT
	if [[ "${run_rc}" -eq 0 && "${original_rc}" -ne 0 ]]; then
		run_rc="${original_rc}"
	fi
	cleanup
	exit "${run_rc}"
}
trap on_exit EXIT

git -C "${ROOT_DIR}" status --short --branch >"${LOG_DIR}/git-status.txt"
git -C "${ROOT_DIR}" diff --binary >"${LOG_DIR}/worktree.patch"
git -C "${ROOT_DIR}" ls-files --others --exclude-standard >"${LOG_DIR}/untracked-files.txt"
if [[ -s "${LOG_DIR}/untracked-files.txt" ]]; then
	git -C "${ROOT_DIR}" ls-files --others --exclude-standard -z |
		tar -C "${ROOT_DIR}" --null -T - -czf "${LOG_DIR}/untracked-files.tar.gz"
fi

python3 - "${LOG_DIR}/metadata.json" "${RUN_ID}" "${VM}" "${VM_SNAPSHOT}" "${ACTION}" "${ROOT_DIR}" <<'PY'
import json, platform, subprocess, sys
from pathlib import Path

out, run_id, vm, snapshot, action, repo = sys.argv[1:]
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
}, indent=2) + "\n")
PY

virsh -c qemu:///system snapshot-revert "${VM}" "${VM_SNAPSHOT}" --running | tee "${LOG_DIR}/snapshot-start.log"
vm_started=1
(timeout "$((VM_TIMEOUT + 120))" virsh -c qemu:///system console "${VM}" --force < /dev/null >"${LOG_DIR}/serial.log" 2>&1 || true) &
serial_pid=$!

SSH_BASE=(ssh -n -i "${SSH_KEY}" -o "UserKnownHostsFile=${KNOWN_HOSTS}" -o StrictHostKeyChecking=yes -o ConnectTimeout=5)
RSYNC_SSH="ssh -i ${SSH_KEY} -o UserKnownHostsFile=${KNOWN_HOSTS} -o StrictHostKeyChecking=yes"
VM_IP=""
for _ in $(seq 1 90); do
	VM_IP="$(virsh -c qemu:///system domifaddr "${VM}" --source lease 2>/dev/null | awk '/ipv4/ {sub(/\/.*/, "", $4); print $4; exit}')"
	if [[ -n "${VM_IP}" ]] && "${SSH_BASE[@]}" "${GUEST_USER}@${VM_IP}" true 2>/dev/null; then
		break
	fi
	sleep 2
done
[[ -n "${VM_IP}" ]] || { echo "failed to obtain ${VM} DHCP address" >&2; exit 1; }
SSH=("${SSH_BASE[@]}" "${GUEST_USER}@${VM_IP}")
SSH_RUN=("${SSH[@]}")
guest_proxy_url=""
if [[ "${VM_PROXY_URL}" =~ ^https?://(127\.0\.0\.1|localhost):([0-9]+)/*$ ]]; then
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
"${SSH[@]}" true || { echo "SSH did not become ready for ${VM_IP}" >&2; exit 1; }

"${SSH[@]}" "printf '%s\n' 'nodrop-bpf-lab:${RUN_ID}' | sudo tee '${MARKER}' >/dev/null && sudo chmod 0644 '${MARKER}'"
"${SSH[@]}" "systemd-detect-virt --vm; cloud-init status --wait 2>/dev/null || true; test -f /lib/modules/\$(uname -r)/build/Makefile; test -r /sys/kernel/btf/vmlinux; command -v clang bpftool cargo cmake make python3" \
	>"${LOG_DIR}/guest-preflight.log" 2>&1

"${SSH[@]}" "mkdir -p '${REMOTE_DIR}'"
rsync -a --delete -e "${RSYNC_SSH}" \
	--exclude .git --exclude '/build*/' --exclude '/musl/' \
	--exclude '/lua/' --exclude '/monitor/musl.specs' --exclude '/bench/' --exclude '__pycache__/' \
	"${ROOT_DIR}/" "${GUEST_USER}@${VM_IP}:${REMOTE_DIR}/" \
	>"${LOG_DIR}/rsync.log" 2>&1
"${SSH[@]}" "mkdir -p '${REMOTE_DIR}/lab-results/${RUN_ID}'"
"${SSH[@]}" "cd '${REMOTE_DIR}' && if test ! -f monitor/musl.specs || test ! -f musl/lib/libc.a; then bash scripts/getmusl.sh '${REMOTE_DIR}'; fi" \
	>"${LOG_DIR}/guest-bootstrap.log" 2>&1
"${SSH[@]}" "cd '${REMOTE_DIR}' && if test ! -f lua/lua.h || test ! -f lua/lapi.c; then bash scripts/getlua.sh '${REMOTE_DIR}'; fi" \
	>>"${LOG_DIR}/guest-bootstrap.log" 2>&1

guest_target="guest-${ACTION}"
remote_result="${REMOTE_DIR}/lab-results/${RUN_ID}"
runtime_duration="${DURATION_SEC}"
if [[ "${ACTION}" == "demo-runtime" ]]; then
	runtime_duration="${DEMO_DURATION_SEC}"
fi
remote_command="cd '${REMOTE_DIR}' && sudo -E env PATH=\"\$PATH\" NODROP_BPF_GUEST_MARKER='${MARKER}' BUILD_DIR=build-vm BUILD_TYPE='${BUILD_TYPE}' TARGET_UID='${TARGET_UID}' DURATION_SEC='${runtime_duration}' ALLOW_MODULE_RELOAD='${ALLOW_MODULE_RELOAD}' FALCO_VERSION='${FALCO_VERSION}' BENCH_OUT='${remote_result}/bench' BENCH_SMOKE_OUT='${remote_result}/bench-smoke' make '${guest_target}'"
if [[ -n "${guest_proxy_url}" ]]; then
	remote_command="cd '${REMOTE_DIR}' && sudo -E env PATH=\"\$PATH\" HTTP_PROXY='${guest_proxy_url}' HTTPS_PROXY='${guest_proxy_url}' http_proxy='${guest_proxy_url}' https_proxy='${guest_proxy_url}' NO_PROXY='127.0.0.1,localhost' no_proxy='127.0.0.1,localhost' NODROP_BPF_GUEST_MARKER='${MARKER}' BUILD_DIR=build-vm BUILD_TYPE='${BUILD_TYPE}' TARGET_UID='${TARGET_UID}' DURATION_SEC='${runtime_duration}' ALLOW_MODULE_RELOAD='${ALLOW_MODULE_RELOAD}' FALCO_VERSION='${FALCO_VERSION}' BENCH_OUT='${remote_result}/bench' BENCH_SMOKE_OUT='${remote_result}/bench-smoke' make '${guest_target}'"
fi

"${SSH[@]}" "uname -a; cat /etc/os-release; clang --version | head -n1; bpftool version; cmake --version | head -n1; git --version; sudo cat /proc/sys/kernel/tainted" \
	>"${LOG_DIR}/guest-environment.log" 2>&1
"${SSH[@]}" "sudo dmesg -T" >"${LOG_DIR}/dmesg-before.log" 2>&1 || true
"${SSH[@]}" "lsmod | grep -E '^(nodrop_bpf|nodrop_hybrid|notamper)\\b' || true; test ! -e /proc/nodrop_bpf; ! pgrep -af '[n]odrop(_bpf_collector)? .*--live'" \
	>"${LOG_DIR}/guest-safety-before.log" 2>&1 || {
	echo "Guest clean baseline contains an active project runtime" >&2
	exit 1
}
for kind in prog map link; do
	"${SSH[@]}" "sudo bpftool -j ${kind} show" >"${LOG_DIR}/bpf-${kind}-before.json" 2>/dev/null || true
done

set +e
timeout "${VM_TIMEOUT}" "${SSH_RUN[@]}" "${remote_command}" >"${LOG_DIR}/test.log" 2>&1
run_rc=$?
set -e

"${SSH[@]}" "sudo dmesg -T" >"${LOG_DIR}/dmesg-after.log" 2>&1 || true
"${SSH[@]}" "test ! -f '${REMOTE_DIR}/build-vm/nodrop_bpf.ko' || modinfo '${REMOTE_DIR}/build-vm/nodrop_bpf.ko'; sudo sh -c 'cat /proc/nodrop_bpf 2>/dev/null || true'; sudo bpftool -j link show 2>/dev/null || true" \
	>"${LOG_DIR}/runtime-state.txt" 2>&1 || true
for kind in prog map link; do
	"${SSH[@]}" "sudo bpftool -j ${kind} show" >"${LOG_DIR}/bpf-${kind}-after.json" 2>/dev/null || true
	state_matches=0
	if cmp -s "${LOG_DIR}/bpf-${kind}-before.json" "${LOG_DIR}/bpf-${kind}-after.json"; then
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
		echo "Guest BPF ${kind} state was not restored" | tee -a "${LOG_DIR}/runner.log" >&2
		[[ "${run_rc}" -ne 0 ]] || run_rc=71
	fi
done
if "${SSH[@]}" "lsmod | grep -Eq '^(nodrop_bpf|nodrop_hybrid|notamper)\\b' || test -e /proc/nodrop_bpf"; then
	echo "Guest project module/control state was not restored" | tee -a "${LOG_DIR}/runner.log" >&2
	[[ "${run_rc}" -ne 0 ]] || run_rc=72
fi
"${SSH[@]}" "sudo sh -c 'mkdir -p \"${remote_result}/buf\" \"${remote_result}/analysis\"; cp -a /tmp/nodrop-strict-helloworld-smoke.*.log /tmp/nodrop-lua-smoke.* /tmp/nodrop-lua-smoke-cases /tmp/nodrop-falco-smoke.* \"${remote_result}/\" 2>/dev/null || true; find /tmp/nodrop -maxdepth 1 -type f -name \"*.buf\" -printf \"%T@ %p\\n\" 2>/dev/null | sort -nr | head -n5 | cut -d\" \" -f2- | xargs -r -I{} cp -a \"{}\" \"${remote_result}/buf/\"; find /tmp/nodrop -maxdepth 1 -type f -name \"*.analysis.jsonl\" -exec cp -a {} \"${remote_result}/analysis/\" \\; 2>/dev/null || true; lsmod | grep -E \"^(nodrop_bpf|nodrop_hybrid|notamper)\\b\" > \"${remote_result}/final-modules.txt\" || true; cat /proc/sys/kernel/tainted > \"${remote_result}/kernel-tainted.txt\"'; sudo chown -R '${GUEST_USER}:${GUEST_USER}' '${remote_result}'" \
	>/dev/null 2>&1 || true
rsync -a -e "${RSYNC_SSH}" "${GUEST_USER}@${VM_IP}:${remote_result}/" "${LOG_DIR}/guest-results/" >/dev/null 2>&1 || true

if [[ "${run_rc}" -eq 124 ]]; then
	echo "VM action timed out after ${VM_TIMEOUT}s" | tee -a "${LOG_DIR}/runner.log" >&2
elif [[ "${run_rc}" -ne 0 ]]; then
	echo "VM action failed with rc=${run_rc}" | tee -a "${LOG_DIR}/runner.log" >&2
else
	echo "PASS: ${ACTION} completed in ${VM} (${RUN_ID})" | tee -a "${LOG_DIR}/runner.log"
fi
echo "artifacts=${LOG_DIR}" | tee -a "${LOG_DIR}/runner.log"
exit "${run_rc}"
