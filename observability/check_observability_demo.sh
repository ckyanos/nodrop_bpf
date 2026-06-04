#!/usr/bin/env bash
set -euo pipefail

EXPORTER_URL="${EXPORTER_URL:-http://localhost:9108}"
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

data = json.loads(Path(sys.argv[1]).read_text())
targets = data.get("data", {}).get("activeTargets", [])
for target in targets:
    labels = target.get("labels", {})
    if labels.get("job") == "nodrop-bpf":
        if target.get("health") == "up":
            print(f"OK: prometheus target {target.get('scrapeUrl')} is up")
            raise SystemExit(0)
        print(f"FAIL: nodrop-bpf target is {target.get('health')}", file=sys.stderr)
        raise SystemExit(1)
print("FAIL: nodrop-bpf Prometheus target not found", file=sys.stderr)
raise SystemExit(1)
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

data = json.loads(Path(sys.argv[1]).read_text())
for item in data:
    if item.get("uid") == "nodrop-bpf-overview":
        print("OK: Grafana dashboard nodrop-bpf-overview is loaded")
        raise SystemExit(0)
print("FAIL: Grafana dashboard nodrop-bpf-overview not found", file=sys.stderr)
raise SystemExit(1)
PY
}

require_cmd curl
require_cmd grep
require_cmd python3

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

metrics="$(fetch "${EXPORTER_URL}/metrics")"
require_metric "$metrics" nodrop_bpf_up
require_metric "$metrics" nodrop_bpf_seen_total
require_metric "$metrics" nodrop_bpf_emitted_total
require_metric "$metrics" nodrop_bpf_dropped_total
require_metric "$metrics" nodrop_bpf_gate
require_metric "$metrics" nodrop_bpf_collector_alive
require_metric "$metrics" nodrop_bpf_invariant_violation
echo "OK: exporter exposes required NoDrop BPF metrics"

fetch "${PROMETHEUS_URL}/api/v1/targets" >"${tmpdir}/targets.json"
require_prometheus_target "${tmpdir}/targets.json"

fetch "${PROMETHEUS_URL}/api/v1/rules" >"${tmpdir}/rules.json"
require_prometheus_rules "${tmpdir}/rules.json"

fetch -u "${GRAFANA_AUTH}" "${GRAFANA_URL}/api/search?query=NoDrop%20BPF" >"${tmpdir}/grafana-search.json"
require_grafana_dashboard "${tmpdir}/grafana-search.json"

echo "OK: observability demo stack acceptance passed"
