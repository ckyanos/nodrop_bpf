#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
TARGET_UID="${TARGET_UID:-1000}"
DURATION_SEC="${DURATION_SEC:-12}"
NODROP_BPF_MAINTENANCE_WINDOW="${NODROP_BPF_MAINTENANCE_WINDOW:-0}"
PROMETHEUS_URL="${PROMETHEUS_URL:-http://localhost:9090}"
ANALYSIS_URL="${ANALYSIS_URL:-http://localhost:9109}"
PREREQ_STATE_FILE="${PREREQ_STATE_FILE:-/run/nodrop-bpf-observability-prereqs.state}"
module_loaded_before=0
stack_started=0
docker_active_before=1
containerd_active_before=1

if [[ -r "${PREREQ_STATE_FILE}" ]]; then
  # The Guest provisioner writes only these two numeric assignments.
  source "${PREREQ_STATE_FILE}"
fi

cleanup() {
  local original_rc=$?
  local cleanup_rc=0

  trap - EXIT
  if [[ "${stack_started}" == "1" ]]; then
    docker compose -f observability/docker-compose.yml down --remove-orphans >/dev/null 2>&1 || cleanup_rc=1
  fi
  nodrop_bpf stop >/dev/null 2>&1 || true
  if [[ "${module_loaded_before}" == "0" ]] &&
     lsmod | awk '{print $1}' | grep -qx nodrop_bpf; then
    rmmod nodrop_bpf || cleanup_rc=1
  fi
  if [[ "${docker_active_before}" == "0" ]]; then
    systemctl stop docker.service docker.socket >/dev/null 2>&1 || cleanup_rc=1
  fi
  if [[ "${containerd_active_before}" == "0" ]]; then
    systemctl stop containerd.service >/dev/null 2>&1 || cleanup_rc=1
  fi

  if [[ "${original_rc}" -eq 0 && "${cleanup_rc}" -ne 0 ]]; then
    echo "FAIL: observability runtime cleanup did not restore Guest state" >&2
    exit 1
  fi
  if [[ "${cleanup_rc}" -ne 0 ]]; then
    echo "FAIL: observability runtime cleanup encountered an error after test failure" >&2
  fi
  exit "${original_rc}"
}

trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

json_num() {
  local key="$1"
  local input="$2"
  printf '%s\n' "$input" |
    sed -n "s/.*\"${key}\":\\([0-9][0-9]*\\).*/\\1/p" |
    head -n1
}

parse_final_stats() {
  local nodrop_log="$1"
  python3 - "$nodrop_log" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(errors="replace")
matches = re.findall(r"nodrop-final stats ([^\n]+)", text)
if not matches:
    print(f"FAIL: missing nodrop-final stats in {sys.argv[1]}", file=sys.stderr)
    raise SystemExit(1)
stats = {}
for part in matches[-1].split():
    if "=" in part:
        key, value = part.split("=", 1)
        if value.isdigit():
            stats[key] = int(value)
seen = stats.get("seen", 0)
emitted = stats.get("emitted", 0)
dropped = stats.get("dropped", -1)
drop_build_fail = stats.get("drop_build_fail", 0)
if seen <= 0:
    print(f"FAIL: seen did not grow: {matches[-1]}", file=sys.stderr)
    raise SystemExit(1)
if emitted <= 0:
    print(f"FAIL: emitted did not grow: {matches[-1]}", file=sys.stderr)
    raise SystemExit(1)
if dropped != 0:
    print(f"FAIL: dropped is not zero: {matches[-1]}", file=sys.stderr)
    raise SystemExit(1)
if drop_build_fail != 0:
    print(f"FAIL: drop_build_fail is not zero: {matches[-1]}", file=sys.stderr)
    raise SystemExit(1)
print(f"OK: runtime smoke final stats {matches[-1]}")
PY
}

prometheus_query_value() {
  local query="$1"
  python3 - "$PROMETHEUS_URL" "$query" <<'PY'
import json
import sys
import urllib.parse
import urllib.request

base, query = sys.argv[1], sys.argv[2]
url = base.rstrip("/") + "/api/v1/query?" + urllib.parse.urlencode({"query": query})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(url, timeout=5) as response:
    data = json.load(response)
if data.get("status") != "success":
    print(f"FAIL: Prometheus query failed: {query}", file=sys.stderr)
    raise SystemExit(1)
result = data.get("data", {}).get("result", [])
if not result:
    print("0")
else:
    print(result[0].get("value", [None, "0"])[1])
PY
}

require_prometheus_runtime_sample() {
  local seen emitted dropped
  # Wait one scrape interval so the just-finished workload is visible to the dashboard data source.
  sleep 6
  seen="$(prometheus_query_value 'max_over_time(nodrop_bpf_seen_total[30s])')"
  emitted="$(prometheus_query_value 'max_over_time(nodrop_bpf_emitted_total[30s])')"
  dropped="$(prometheus_query_value 'max_over_time(nodrop_bpf_dropped_total[30s])')"
  python3 - "$seen" "$emitted" "$dropped" <<'PY'
import sys

seen, emitted, dropped = (float(v) for v in sys.argv[1:4])
if seen <= 0:
    print(f"FAIL: Prometheus did not observe seen growth in the last 30s: {seen}", file=sys.stderr)
    raise SystemExit(1)
if emitted <= 0:
    print(f"FAIL: Prometheus did not observe emitted growth in the last 30s: {emitted}", file=sys.stderr)
    raise SystemExit(1)
if dropped != 0:
    print(f"FAIL: Prometheus observed dropped events in the last 30s: {dropped}", file=sys.stderr)
    raise SystemExit(1)
print(f"OK: Prometheus runtime sample seen={seen:g} emitted={emitted:g} dropped={dropped:g}")
PY
}

require_analysis_runtime_sample() {
  local analysis_list="$1"
  sleep 2
  python3 - "$ANALYSIS_URL" "$analysis_list" <<'PY'
import json
import sys
import urllib.request
from pathlib import Path

base = sys.argv[1].rstrip("/")
analysis_list = Path(sys.argv[2])
files = [Path(line) for line in analysis_list.read_text().splitlines() if line]
if len(files) < 3:
    raise SystemExit(f"FAIL: showcase runtime expected at least 3 per-thread files, saw {len(files)}")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(base + "/healthz", timeout=5) as response:
    health = json.load(response)
with opener.open(base + "/api/v1/snapshot", timeout=5) as response:
    snapshot = json.load(response)
with opener.open(base + "/metrics", timeout=5) as response:
    metrics = response.read().decode("utf-8")

if health.get("status") != "healthy" or snapshot.get("status") != "healthy":
    raise SystemExit(f"FAIL: analysis sidecar is not healthy: health={health} reasons={snapshot.get('reasons')}")
threads = snapshot.get("threads", [])
processes = snapshot.get("processes", [])
global_view = snapshot.get("global", {})
if len(threads) < 3 or len(processes) != 1:
    raise SystemExit(f"FAIL: unexpected aggregation dimensions threads={len(threads)} processes={len(processes)}")
thread_events = sum(int(row.get("events", 0)) for row in threads)
process_events = sum(int(row.get("events", 0)) for row in processes)
global_events = int(global_view.get("events", 0))
if global_events <= 0 or thread_events != process_events or process_events != global_events:
    raise SystemExit(
        f"FAIL: aggregation conservation mismatch thread={thread_events} process={process_events} global={global_events}"
    )
if int(global_view.get("errors", 0)) <= 0:
    raise SystemExit("FAIL: showcase runtime produced no error-rate evidence")
if "nodrop_analysis_window_events" not in metrics or "scope=\"thread\"" in metrics:
    raise SystemExit("FAIL: analysis Prometheus metrics are missing or expose thread labels")
print(
    "OK: real showcase aggregation "
    f"files={len(files)} threads={len(threads)} processes={len(processes)} "
    f"events={global_events} errors={global_view.get('errors')}"
)
PY
}

cd "${ROOT_DIR}"

[[ "$(id -u)" -eq 0 ]] || fail "run as root; runtime acceptance loads/starts NoDrop BPF"
command -v docker >/dev/null 2>&1 || fail "docker is required"

if lsmod | awk '{print $1}' | grep -qx nodrop_hybrid; then
  fail "nodrop_hybrid is loaded; refusing to alter module state"
fi
if lsmod | awk '{print $1}' | grep -qx nodrop_bpf; then
  module_loaded_before=1
fi

cmake --build "${BUILD_DIR}" --target bpf -j"$(nproc)"
cmake --build "${BUILD_DIR}" --target install_nodrop_bpf -j"$(nproc)"
command -v nodrop_bpf >/dev/null 2>&1 || fail "nodrop_bpf install did not provide the control wrapper"

if lsmod | awk '{print $1}' | grep -qx nodrop_bpf; then
  if [[ ! -s /sys/kernel/btf/nodrop_bpf ]]; then
    if [[ "${NODROP_BPF_MAINTENANCE_WINDOW}" != "1" ]]; then
      fail "nodrop_bpf is loaded but /sys/kernel/btf/nodrop_bpf is missing; rerun with NODROP_BPF_MAINTENANCE_WINDOW=1 to reload"
    fi
    nodrop_bpf stop || true
    rmmod nodrop_bpf
    nodrop_bpf load
  fi
else
  nodrop_bpf load
fi

[[ -s /sys/kernel/btf/nodrop_bpf ]] || fail "/sys/kernel/btf/nodrop_bpf is missing or empty after load"
scripts/tests/nodrop_bpf_kfunc_selfcheck.sh

observability/run_analysis_acceptance.sh
mkdir -p /tmp/nodrop /tmp/nodrop_bpf
chmod 1777 /tmp/nodrop
find /tmp/nodrop -maxdepth 1 -type f -name '*.analysis.jsonl' -delete
stack_started=1
docker compose -f observability/docker-compose.yml up -d
observability/check_observability_demo.sh

before_json="$(nodrop_bpf status --json || true)"
before_seen="$(json_num seen "${before_json}")"
before_emitted="$(json_num emitted "${before_json}")"
before_dropped="$(json_num dropped "${before_json}")"
before_seen="${before_seen:-0}"
before_emitted="${before_emitted:-0}"
before_dropped="${before_dropped:-0}"

smoke_output="$(
  BUILD_DIR="${BUILD_DIR}" \
  TARGET_UID="${TARGET_UID}" \
  DURATION_SEC="${DURATION_SEC}" \
  TIMEOUT_SEC="$((DURATION_SEC + 8))" \
  TARGET_HOLD_AFTER_WRITE_SEC=10 \
  LUA_TARGET_STOP_TIMEOUT_SEC=30 \
  LUA_POLICY="${ROOT_DIR}/scripts/lua/showcase.lua" \
  LUA_REQUIRE_ANALYSIS=1 \
  LUA_THREADS=1 \
  LUA_RATE_EVENTS=1100 \
  LUA_ERROR_EVENT=1 \
  LUA_ALLOW_NOISY=1 \
  NODROP_BPF_ALLOW_MODULE_RELOAD=0 \
  scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
)"
printf '%s\n' "${smoke_output}"

nodrop_log="$(printf '%s\n' "${smoke_output}" | sed -n 's/^nodrop_log=//p' | tail -n1)"
[[ -n "${nodrop_log}" && -f "${nodrop_log}" ]] || fail "strict smoke did not report a readable nodrop_log"
analysis_list="$(printf '%s\n' "${smoke_output}" | sed -n 's/^lua_analysis_list=//p' | tail -n1)"
[[ -n "${analysis_list}" && -f "${analysis_list}" ]] || fail "showcase smoke did not report a readable analysis list"
parse_final_stats "${nodrop_log}"
python3 scripts/tests/check_lua_analysis.py \
  --files-from "${analysis_list}" \
  --policy-check showcase \
  --expect-type syscall_window \
  --min-tids 3
require_analysis_runtime_sample "${analysis_list}"
require_prometheus_runtime_sample

after_json="$(nodrop_bpf status --json || true)"
after_seen="$(json_num seen "${after_json}")"
after_emitted="$(json_num emitted "${after_json}")"
after_dropped="$(json_num dropped "${after_json}")"
after_seen="${after_seen:-0}"
after_emitted="${after_emitted:-0}"
after_dropped="${after_dropped:-0}"

if (( after_seen < before_seen || after_emitted < before_emitted || after_dropped < before_dropped )); then
  echo "WARN: status counters decreased across smoke; using nodrop-final stats as smoke evidence" >&2
else
  echo "OK: status counters before seen=${before_seen} emitted=${before_emitted} dropped=${before_dropped}"
  echo "OK: status counters after seen=${after_seen} emitted=${after_emitted} dropped=${after_dropped}"
fi

observability/check_observability_demo.sh
echo "PASS: NoDrop BPF observability runtime acceptance passed"
