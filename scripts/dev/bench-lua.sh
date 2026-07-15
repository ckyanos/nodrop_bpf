#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
OUT_DIR="${BENCH_OUT:-${ROOT_DIR}/bench/lua_overhead_$(date +%Y%m%d_%H%M%S)}"
SOURCE_COMMIT="${NODROP_BPF_SOURCE_COMMIT:?NODROP_BPF_SOURCE_COMMIT must describe the host worktree}"
SOURCE_DIRTY="${NODROP_BPF_SOURCE_DIRTY:?NODROP_BPF_SOURCE_DIRTY must be 0 or 1}"

if [[ "$(id -u)" -ne 0 ]]; then
	echo "lua benchmark requires root inside the dedicated performance Guest" >&2
	exit 1
fi

args=(
	--suite lua-overhead
	--repeats "${BENCH_REPEATS:-10}"
	--seed "${BENCH_SEED:-20260713}"
	--out-dir "${OUT_DIR}"
	--build-dir "${BUILD_DIR}"
	--nodrop-ebpf-bin "${BUILD_DIR}/nodrop"
	--nodrop-bpf-ctl "${BUILD_DIR}/nodrop_bpf_ctl"
	--nodrop-bpf-ko "${BUILD_DIR}/nodrop_bpf.ko"
	--io-producer "${BUILD_DIR}/scripts/tests/nodrop_io_bench"
	--latency-isolation-bin "${BUILD_DIR}/scripts/tests/latency_isolation"
	--latency-samples "${BENCH_LATENCY_SAMPLES:-20000}"
	--source-commit "${SOURCE_COMMIT}"
	--source-dirty "${SOURCE_DIRTY}"
	--vm-name "${NODROP_BPF_VM_NAME:-unknown}"
	--strict-invariants
)

if [[ -n "${BENCH_MODES:-}" ]]; then
	args+=(--modes "${BENCH_MODES}")
fi
if [[ -n "${BENCH_WORKLOADS:-}" ]]; then
	args+=(--workloads "${BENCH_WORKLOADS}")
fi
if [[ -n "${BENCH_ACCEPTED_BASELINE:-}" ]]; then
	args+=(--accepted-baseline "${BENCH_ACCEPTED_BASELINE}")
fi
if [[ -n "${BENCH_WRITE_ACCEPTED_BASELINE:-}" ]]; then
	args+=(--write-accepted-baseline "${BENCH_WRITE_ACCEPTED_BASELINE}")
fi
if [[ -n "${BENCH_HOST_ENVIRONMENT:-}" ]]; then
	args+=(--host-environment "${BENCH_HOST_ENVIRONMENT}")
fi

case "${NODROP_BPF_NOISE_RESTORE_MODE:-}" in
	"")
		;;
	host-clean-snapshot)
		args+=(--noise-restore-mode host-clean-snapshot)
		;;
	*)
		echo "unsupported NODROP_BPF_NOISE_RESTORE_MODE=${NODROP_BPF_NOISE_RESTORE_MODE}" >&2
		exit 1
		;;
esac

python3 "${ROOT_DIR}/scripts/tests/unified_capture_bench.py" "${args[@]}"
