#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
TARGET_UID="${TARGET_UID:-1000}"
DURATION_SEC="${DURATION_SEC:-1}"

if [[ "$(id -u)" -ne 0 ]]; then
	echo "smoke requires root because it loads and unloads nodrop_bpf.ko" >&2
	exit 1
fi

before_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
before_collector="$(pgrep -f 'nodrop(_bpf_collector)? .*--live' || true)"
echo "smoke_before module=${before_module:-absent} collector_pids=${before_collector:-none}"

BUILD_DIR="${BUILD_DIR}" \
TARGET_UID="${TARGET_UID}" \
DURATION_SEC="${DURATION_SEC}" \
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh"

after_module="$(lsmod | awk '$1 == "nodrop_bpf" {print $1}')"
after_collector="$(pgrep -f 'nodrop(_bpf_collector)? .*--live' || true)"
echo "smoke_after module=${after_module:-absent} collector_pids=${after_collector:-none}"
