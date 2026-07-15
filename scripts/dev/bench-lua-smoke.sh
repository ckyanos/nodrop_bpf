#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
OUT_DIR="${LUA_BENCH_SMOKE_OUT:-${BENCH_OUT:-${ROOT_DIR}/bench/lua_smoke_$(date +%Y%m%d_%H%M%S)}}"
SOURCE_COMMIT="${NODROP_BPF_SOURCE_COMMIT:?NODROP_BPF_SOURCE_COMMIT must describe the host worktree}"
SOURCE_DIRTY="${NODROP_BPF_SOURCE_DIRTY:?NODROP_BPF_SOURCE_DIRTY must be 0 or 1}"

if [[ "$(id -u)" -ne 0 ]]; then
	echo "lua benchmark smoke requires root inside the disposable Guest" >&2
	exit 1
fi

args=(
	--suite lua-overhead
	--smoke
	--repeats "${BENCH_REPEATS:-1}"
	--seed "${BENCH_SEED:-20260713}"
	--out-dir "${OUT_DIR}"
	--build-dir "${BUILD_DIR}"
	--nodrop-ebpf-bin "${BUILD_DIR}/nodrop"
	--nodrop-bpf-ctl "${BUILD_DIR}/nodrop_bpf_ctl"
	--nodrop-bpf-ko "${BUILD_DIR}/nodrop_bpf.ko"
	--io-producer "${BUILD_DIR}/scripts/tests/nodrop_io_bench"
	--latency-isolation-bin "${BUILD_DIR}/scripts/tests/latency_isolation"
	--source-commit "${SOURCE_COMMIT}"
	--source-dirty "${SOURCE_DIRTY}"
	--strict-invariants
)
if [[ -n "${BENCH_HOST_ENVIRONMENT:-}" ]]; then
	args+=(--host-environment "${BENCH_HOST_ENVIRONMENT}")
fi

python3 "${ROOT_DIR}/scripts/tests/unified_capture_bench.py" "${args[@]}"
