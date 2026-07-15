#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORT="${ANALYSIS_ACCEPTANCE_PORT:-19109}"
tmpdir="$(mktemp -d)"
pid=""

cleanup() {
  local rc=$?
  trap - EXIT
  if [[ -n "${pid}" ]]; then
    kill "${pid}" >/dev/null 2>&1 || true
    wait "${pid}" >/dev/null 2>&1 || true
  fi
  rm -rf "${tmpdir}"
  exit "${rc}"
}
trap cleanup EXIT

mkdir -p "${tmpdir}/input" "${tmpdir}/state"
python3 - "${tmpdir}/input" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
for tid, start_us in ((101, 1000), (102, 2000)):
    row = {
        "schema": "nodrop.lua.result/v2",
        "policy": "showcase.lua",
        "type": "syscall_window",
        "timestamp_ns": "2000000000",
        "capture_generation": "42",
        "tgid": 100,
        "process_start_ticks": "900",
        "tid": tid,
        "thread_start_us": str(start_us),
        "fields": {
            "window_start_ns": "1000000000",
            "window_end_ns": "2000000000",
            "syscall": "write",
            "events": 600,
            "result_events": 600,
            "errors": 0,
        },
    }
    (root / f"{tid}-{start_us}.analysis.jsonl").write_text(
        json.dumps(row, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
PY

python3 "${ROOT_DIR}/observability/aggregator/nodrop_bpf_analysis.py" \
  --addr 127.0.0.1 \
  --port "${PORT}" \
  --input-dir "${tmpdir}/input" \
  --snapshot "${tmpdir}/state/analysis.snapshot.json" \
  --poll-sec 0.1 \
  >"${tmpdir}/sidecar.log" 2>&1 &
pid=$!

python3 - "${PORT}" "${tmpdir}/state/analysis.snapshot.json" <<'PY'
import json
import sys
import time
import urllib.request
from pathlib import Path

port = int(sys.argv[1])
snapshot_path = Path(sys.argv[2])
base = f"http://127.0.0.1:{port}"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
last_error = None
for _ in range(100):
    try:
        with opener.open(base + "/healthz", timeout=1) as response:
            health = json.load(response)
        if health.get("status") == "healthy":
            break
    except Exception as exc:  # service startup retry
        last_error = exc
    time.sleep(0.05)
else:
    raise SystemExit(f"analysis sidecar did not become healthy: {last_error}")

with opener.open(base + "/api/v1/snapshot", timeout=2) as response:
    snapshot = json.load(response)
with opener.open(base + "/metrics", timeout=2) as response:
    metrics = response.read().decode("utf-8")

assert snapshot["schema"] == "nodrop.analysis.snapshot/v1"
assert snapshot["capture_generation"] == "42"
assert snapshot["global"]["events"] == 1200
assert snapshot["global"]["high_rate"] is True
assert len(snapshot["processes"]) == 1
assert snapshot["processes"][0]["events"] == 1200
assert snapshot["processes"][0]["high_rate"] is True
assert len(snapshot["threads"]) == 2
assert sum(row["events"] for row in snapshot["threads"]) == 1200
assert all(row["high_rate"] is False for row in snapshot["threads"])
assert 'nodrop_analysis_window_events{scope="global",syscall="write"} 1200' in metrics
assert 'nodrop_analysis_scope_window_high_rate{scope="global"} 1' in metrics
assert 'nodrop_analysis_scope_recent_high_rate{scope="global"} 1' in metrics
assert metrics.count('nodrop_analysis_window_events{process="100:900"') == 1
assert 'scope="thread"' not in metrics
assert snapshot_path.is_file()
assert json.loads(snapshot_path.read_text())["global"]["events"] == 1200
print("OK: sidecar API and atomic snapshot preserve thread/process/global conservation")
print("OK: two 600 events/s threads stay below threshold while process/global cross 1000 events/s")
print("OK: Prometheus exports global/process data without thread labels")
PY

echo "PASS: NoDrop BPF analysis sidecar runtime acceptance passed"
