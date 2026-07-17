#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
python3 -m unittest discover -s observability/exporter -p 'test_*.py'
python3 -m unittest discover -s observability/aggregator -p 'test_*.py'
python3 -m unittest discover -s scripts/tests -p 'test_lua_analysis.py'
python3 -m unittest discover -s scripts/tests -p 'test_benchmark_workload_budget.py'
python3 -m unittest discover -s scripts/tests -p 'test_lua_overhead_suite.py'
python3 -m unittest discover -s scripts/tests -p 'test_lua_benchmark_vm_runner.py'
python3 -m unittest discover -s scripts/tests -p 'test_host_safety_check.py'
python3 -m unittest -q scripts.tests.test_codex_hook_guard
python3 -m unittest -q scripts.tests.test_nodrop_build_dependencies
python3 -m unittest discover -s scripts/tests -p 'test_sysdig_comparison_suite.py'
python3 -m unittest discover -s scripts/tests -p 'test_public_results.py'
python3 -m unittest discover -s scripts/tests -p 'test_runtime_acceptance.py'
python3 -m unittest discover -s scripts/tests -p 'test_showcase_live.py'
python3 -m unittest discover -s scripts/tests -p 'test_monitor_mt_smoke.py'
python3 -m unittest discover -s scripts/tests -p 'test_watermark_smoke.py'
python3 -m unittest discover -s scripts/tests -p 'test_raw_output_failure_smoke.py'
python3 -m unittest discover -s scripts/tests -p 'test_armed_stop_smoke.py'
python3 -m unittest discover -s scripts/tests -p 'test_collector_teardown.py'
python3 -m unittest discover -s scripts/tests -p 'test_ctl_shutdown_contract.py'
python3 -m unittest discover -s scripts/tests -p 'test_proc_control_security.py'
python3 -m unittest discover -s scripts/tests -p 'test_monitor_output_paths.py'
python3 -m unittest discover -s scripts/tests -p 'test_monitor_startup_binding.py'
python3 -m unittest discover -s scripts/tests -p 'test_threadlet_lossless_safety.py'
python3 -m compileall -q scripts observability
python3 scripts/dev/check_documentation_structure.py
python3 -m unittest discover -s scripts/tests -p 'test_markdown_links.py'

abi_test="$(mktemp /tmp/nodrop-bpf-abi-layout.XXXXXX)"
trap 'rm -f "${abi_test}"' EXIT
cc -std=c11 -Wall -Wextra -Werror -I"${ROOT_DIR}/include" \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_abi_layout.c" -o "${abi_test}"
"${abi_test}"

while IFS= read -r script; do
	[[ -e "${script}" ]] || continue
	bash -n "${script}"
done < <(git ls-files --cached --others --exclude-standard '*.sh')

python3 scripts/dev/check_markdown_links.py
git diff --check

echo "PASS: NoDrop BPF deterministic checks completed"
