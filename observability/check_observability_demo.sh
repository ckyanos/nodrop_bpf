#!/usr/bin/env bash
set -euo pipefail

EXPORTER_URL="${EXPORTER_URL:-http://localhost:9108}"
ANALYSIS_URL="${ANALYSIS_URL:-http://localhost:9109}"
PROMETHEUS_URL="${PROMETHEUS_URL:-http://localhost:9090}"
GRAFANA_URL="${GRAFANA_URL:-http://localhost:3000}"
GRAFANA_AUTH="${GRAFANA_AUTH:-admin:admin}"

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "FAIL: missing required command: $1" >&2
    exit 1
  fi
}

fetch() {
  curl --noproxy '*' -fsS "$@"
}

fetch_with_retry() {
  local output="$1"
  local label="$2"
  shift 2
  local attempt

  for attempt in $(seq 1 60); do
    if fetch "$@" >"$output" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "FAIL: ${label} did not become ready" >&2
  return 1
}

fetch_and_check_with_retry() {
  local output="$1"
  local label="$2"
  local checker="$3"
  shift 3
  local check_log="${output}.check"
  local attempt

  for attempt in $(seq 1 60); do
    if fetch "$@" >"$output" 2>/dev/null &&
       "$checker" "$output" >"$check_log" 2>&1; then
      cat "$check_log"
      return 0
    fi
    sleep 1
  done
  [[ ! -s "$check_log" ]] || cat "$check_log" >&2
  echo "FAIL: ${label} did not become ready" >&2
  return 1
}

require_metric() {
  local metrics="$1"
  local name="$2"
  if ! grep -Eq "^${name}(\\{| )[0-9.-]+" <<<"$metrics"; then
    echo "FAIL: missing metric ${name}" >&2
    exit 1
  fi
}

require_prometheus_target() {
  local target_json="$1"
  python3 - "$target_json" <<'PY'
import json
import sys
from pathlib import Path

required = {"nodrop-bpf", "nodrop-analysis"}
data = json.loads(Path(sys.argv[1]).read_text())
targets = data.get("data", {}).get("activeTargets", [])
seen = set()
for target in targets:
    labels = target.get("labels", {})
    job = labels.get("job")
    if job not in required:
        continue
    if target.get("health") != "up":
        print(f"FAIL: {job} target is {target.get('health')}", file=sys.stderr)
        raise SystemExit(1)
    seen.add(job)
    print(f"OK: prometheus target {target.get('scrapeUrl')} is up")
missing = sorted(required - seen)
if missing:
    print("FAIL: Prometheus targets not found: " + ", ".join(missing), file=sys.stderr)
    raise SystemExit(1)
PY
}

require_analysis_health() {
  local health_json="$1"
  python3 - "$health_json" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
if data.get("status") not in {"healthy", "degraded"}:
    print(f"FAIL: invalid analysis health payload: {data}", file=sys.stderr)
    raise SystemExit(1)
print(f"OK: analysis sidecar status={data['status']}")
PY
}

require_analysis_snapshot() {
  local snapshot_json="$1"
  python3 - "$snapshot_json" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
if data.get("schema") != "nodrop.analysis.snapshot/v1":
    print("FAIL: unexpected analysis snapshot schema", file=sys.stderr)
    raise SystemExit(1)
for key in ("global", "processes", "threads", "source", "summary"):
    if key not in data:
        print(f"FAIL: analysis snapshot missing {key}", file=sys.stderr)
        raise SystemExit(1)
print("OK: analysis snapshot API exposes global/process/thread views")
PY
}

require_prometheus_rules() {
  local rules_json="$1"
  python3 - "$rules_json" <<'PY'
import json
import sys
from pathlib import Path

required = {
    "NoDropBpfDropDetected",
    "NoDropBpfGateDown",
    "NoDropBpfCollectorDead",
    "NoDropBpfInvariantViolation",
    "NoDropBpfNoEvents",
    "NoDropAnalysisDegraded",
    "NoDropAnalysisHighRateDetected",
}
data = json.loads(Path(sys.argv[1]).read_text())
seen = set()
for group in data.get("data", {}).get("groups", []):
    for rule in group.get("rules", []):
        name = rule.get("name")
        if name:
            seen.add(name)
missing = sorted(required - seen)
if missing:
    print("FAIL: missing Prometheus rules: " + ", ".join(missing), file=sys.stderr)
    raise SystemExit(1)
print("OK: all NoDrop BPF Prometheus rules are loaded")
PY
}

require_grafana_dashboard() {
  local search_json="$1"
  python3 - "$search_json" <<'PY'
import json
import sys
from pathlib import Path

required = {
    "nodrop-bpf-overview",
    "nodrop-bpf-overview-zh",
    "nodrop-bpf-analysis",
    "nodrop-bpf-analysis-zh",
}
data = json.loads(Path(sys.argv[1]).read_text())
seen = {item.get("uid") for item in data}
missing = sorted(required - seen)
if missing:
    print("FAIL: Grafana dashboards not found: " + ", ".join(missing), file=sys.stderr)
    raise SystemExit(1)
print("OK: English and Chinese overview/analysis dashboards are loaded")
PY
}

require_grafana_datasource_health() {
  local health_json="$1"
  python3 - "$health_json" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
if str(data.get("status", "")).upper() != "OK":
    print(f"FAIL: Grafana Prometheus datasource is not healthy: {data}", file=sys.stderr)
    raise SystemExit(1)
print("OK: Grafana Prometheus datasource UID and health are valid")
PY
}

require_grafana_query() {
  local query_json="$1"
  python3 - "$query_json" <<'PY'
import json
import sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
if data.get("status") != "success" or not data.get("data", {}).get("result"):
    print(f"FAIL: Grafana datasource proxy query returned no data: {data}", file=sys.stderr)
    raise SystemExit(1)
print("OK: Grafana can query live Prometheus data through UID Prometheus")
PY
}

require_cmd curl
require_cmd grep
require_cmd python3

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

fetch_with_retry "${tmpdir}/metrics.txt" "NoDrop BPF exporter" "${EXPORTER_URL}/metrics"
metrics="$(<"${tmpdir}/metrics.txt")"
require_metric "$metrics" nodrop_bpf_up
require_metric "$metrics" nodrop_bpf_seen_total
require_metric "$metrics" nodrop_bpf_emitted_total
require_metric "$metrics" nodrop_bpf_dropped_total
require_metric "$metrics" nodrop_bpf_gate
require_metric "$metrics" nodrop_bpf_collector_alive
require_metric "$metrics" nodrop_bpf_invariant_violation
require_metric "$metrics" nodrop_bpf_lua_status_available
require_metric "$metrics" nodrop_bpf_lua_ready
require_metric "$metrics" nodrop_bpf_lua_loads_ok_total
require_metric "$metrics" nodrop_bpf_lua_load_errors_total
require_metric "$metrics" nodrop_bpf_lua_init_errors_total
require_metric "$metrics" nodrop_bpf_lua_events_seen_total
require_metric "$metrics" nodrop_bpf_lua_events_processed_total
require_metric "$metrics" nodrop_bpf_lua_runtime_errors_total
require_metric "$metrics" nodrop_bpf_lua_unknown_fields_total
require_metric "$metrics" nodrop_bpf_lua_results_emitted_total
require_metric "$metrics" nodrop_bpf_lua_result_errors_total
echo "OK: exporter exposes required NoDrop BPF metrics"

fetch_and_check_with_retry \
  "${tmpdir}/analysis-health.json" \
  "NoDrop analysis health" \
  require_analysis_health \
  "${ANALYSIS_URL}/healthz"

fetch_and_check_with_retry \
  "${tmpdir}/analysis-snapshot.json" \
  "NoDrop analysis snapshot" \
  require_analysis_snapshot \
  "${ANALYSIS_URL}/api/v1/snapshot"

fetch_with_retry "${tmpdir}/analysis-metrics.txt" "NoDrop analysis metrics" "${ANALYSIS_URL}/metrics"
analysis_metrics="$(<"${tmpdir}/analysis-metrics.txt")"
require_metric "$analysis_metrics" nodrop_analysis_up
require_metric "$analysis_metrics" nodrop_analysis_degraded
require_metric "$analysis_metrics" nodrop_analysis_generation_available
require_metric "$analysis_metrics" nodrop_analysis_process_aggregation_available
require_metric "$analysis_metrics" nodrop_analysis_high_rate_threshold
require_metric "$analysis_metrics" nodrop_analysis_retention_windows
require_metric "$analysis_metrics" nodrop_analysis_invalid_records
require_metric "$analysis_metrics" nodrop_analysis_duplicate_records
require_metric "$analysis_metrics" nodrop_analysis_thread_limit_records
require_metric "$analysis_metrics" nodrop_analysis_process_limit_records
require_metric "$analysis_metrics" nodrop_analysis_syscall_limit_records
require_metric "$analysis_metrics" nodrop_analysis_fact_limit_records
require_metric "$analysis_metrics" nodrop_analysis_threads
require_metric "$analysis_metrics" nodrop_analysis_processes
require_metric "$analysis_metrics" nodrop_analysis_syscalls
require_metric "$analysis_metrics" nodrop_analysis_latest_window_fresh
require_metric "$analysis_metrics" nodrop_analysis_latest_window_age_seconds
echo "OK: analysis sidecar exposes bounded aggregation health metrics"

fetch_and_check_with_retry \
  "${tmpdir}/targets.json" \
  "NoDrop BPF Prometheus target" \
  require_prometheus_target \
  "${PROMETHEUS_URL}/api/v1/targets"

fetch_and_check_with_retry \
  "${tmpdir}/rules.json" \
  "NoDrop BPF Prometheus rules" \
  require_prometheus_rules \
  "${PROMETHEUS_URL}/api/v1/rules"

fetch_and_check_with_retry \
  "${tmpdir}/grafana-search.json" \
  "NoDrop BPF Grafana dashboard" \
  require_grafana_dashboard \
  -u "${GRAFANA_AUTH}" \
  "${GRAFANA_URL}/api/search?query=NoDrop%20BPF"

fetch_and_check_with_retry \
  "${tmpdir}/grafana-datasource-health.json" \
  "Grafana Prometheus datasource health" \
  require_grafana_datasource_health \
  -u "${GRAFANA_AUTH}" \
  "${GRAFANA_URL}/api/datasources/uid/Prometheus/health"

fetch_and_check_with_retry \
  "${tmpdir}/grafana-query.json" \
  "Grafana Prometheus datasource query" \
  require_grafana_query \
  -u "${GRAFANA_AUTH}" \
  "${GRAFANA_URL}/api/datasources/proxy/uid/Prometheus/api/v1/query?query=nodrop_bpf_up"

echo "OK: observability demo stack acceptance passed"
