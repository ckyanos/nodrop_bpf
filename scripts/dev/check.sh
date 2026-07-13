#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
python3 -m unittest discover -s observability/exporter -p 'test_*.py'
python3 -m compileall -q scripts observability
python3 scripts/dev/check_documentation_structure.py
python3 -m unittest discover -s scripts/tests -p 'test_markdown_links.py'

abi_test="$(mktemp /tmp/nodrop-bpf-abi-layout.XXXXXX)"
trap 'rm -f "${abi_test}"' EXIT
cc -std=c11 -Wall -Wextra -Werror -I"${ROOT_DIR}/include" \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_abi_layout.c" -o "${abi_test}"
"${abi_test}"

while IFS= read -r script; do
	bash -n "${script}"
done < <(git ls-files --cached --others --exclude-standard '*.sh')

python3 scripts/dev/check_markdown_links.py
git diff --check

echo "PASS: NoDrop BPF deterministic checks completed"
