#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

python3 -m unittest discover -s observability/exporter -p 'test_*.py'
python3 -m unittest discover -s observability/aggregator -p 'test_*.py'
python3 -m unittest discover -s scripts/tests -p 'test_showcase_live.py'
./observability/run_analysis_acceptance.sh
python3 - <<'PY'
import json
from pathlib import Path

for path in Path("observability/grafana/dashboards").glob("*.json"):
    json.loads(path.read_text())
    print(f"OK: valid dashboard JSON: {path}")
PY

python3 - <<'PY'
from pathlib import Path

try:
    import yaml
except ImportError as exc:
    raise SystemExit("PyYAML is required for static observability validation") from exc

paths = [Path("observability/docker-compose.yml")]
paths += list(Path("observability/prometheus").glob("*.yml"))
paths += list(Path("observability/grafana/provisioning").rglob("*.yml"))
for path in paths:
    yaml.safe_load(path.read_text())
    print(f"OK: valid YAML: {path}")
PY

echo "PASS: observability configuration checks completed without a runtime stack"
