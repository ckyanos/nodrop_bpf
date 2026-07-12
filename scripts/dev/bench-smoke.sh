#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
OUT_DIR="${BENCH_SMOKE_OUT:-${ROOT_DIR}/bench/smoke_$(date +%Y%m%d_%H%M%S)}"

if [[ "$(id -u)" -ne 0 ]]; then
	echo "bench-smoke requires root because the benchmark manages nodrop_bpf.ko" >&2
	exit 1
fi

python3 "${ROOT_DIR}/scripts/tests/disk_output_bench.py" \
	--out-dir "${OUT_DIR}" \
	--repeats 1 \
	--workloads io \
	--modes nodrop-bpf \
	--workload-sec 2 \
	--capture-sec 4 \
	--nodrop-bin "${BUILD_DIR}/nodrop" \
	--nodrop-bpf-ctl "${BUILD_DIR}/nodrop_bpf_ctl" \
	--nodrop-uid "$(id -u)" \
	--nodrop-bpf-ko "${BUILD_DIR}/nodrop_bpf.ko"

python3 - "${OUT_DIR}/raw_results.csv" <<'PY'
import csv
import sys
from pathlib import Path

path = Path(sys.argv[1])
rows = list(csv.DictReader(path.open()))
if not rows or any(row.get("status") != "ok" for row in rows):
    raise SystemExit(f"benchmark smoke failed; inspect {path}")
for row in rows:
    seen = int(row.get("seen") or 0)
    success = int(row.get("success") or 0)
    dropped = int(row.get("dropped") or -1)
    if seen <= 0 or success <= 0 or dropped < 0 or seen - success != dropped:
        raise SystemExit(
            f"benchmark smoke lacks internally consistent capture evidence; inspect {path}"
        )
print(f"PASS: benchmark smoke completed ({path})")
PY
