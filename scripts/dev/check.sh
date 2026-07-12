#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
python3 -m unittest discover -s observability/exporter -p 'test_*.py'
python3 -m compileall -q scripts observability

while IFS= read -r script; do
	bash -n "${script}"
done < <(git ls-files --cached --others --exclude-standard '*.sh')

python3 scripts/dev/check_markdown_links.py
git diff --check

echo "PASS: NoDrop BPF deterministic checks completed"
