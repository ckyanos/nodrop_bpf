#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

required=(
	AGENTS.md
	README.md
	README.zh-CN.md
	docs/README.md
	docs/README.zh-CN.md
	docs/user/README.md
	docs/user/README.zh-CN.md
	docs/developer/README.md
	docs/developer/README.zh-CN.md
	docs/agent/README.md
	docs/decisions/README.md
	docs/development-workflow.md
	docs/development-record-template.md
	docs/development-records/README.md
	docs/development-records/archive-inventory.json
	docs/archive/README.md
	docs/research/README.md
	docs/research/README.zh-CN.md
	.agents/skills/nodrop-build-smoke/SKILL.md
	.agents/skills/nodrop-event-schema/SKILL.md
	.agents/skills/nodrop-kernel-debug/SKILL.md
	.agents/skills/nodrop-benchmark/SKILL.md
	.agents/skills/nodrop-development-workflow/SKILL.md
	.githooks/pre-commit
	.githooks/prepare-commit-msg
	.githooks/commit-msg
	.githooks/pre-push
	.githooks/post-commit
	scripts/dev/development_record.py
	scripts/dev/codex-kernel-safety-guard.py
	scripts/dev/check_documentation_structure.py
	scripts/dev/install-hooks.sh
	scripts/tests/test_development_workflow.py
	scripts/tests/test_codex_hook_guard.py
	scripts/tests/test_markdown_links.py
	scripts/lab/run-vm.sh
	scripts/dev/xstate-smoke.sh
	scripts/tests/check_xstate_smoke.py
	scripts/tests/test_xstate_smoke.py
	scripts/lab/benchmark-host-cpu-shield.py
	scripts/lab/benchmark-host-cpu-shield.sh
	scripts/lab/guest-guard.sh
	.codex/hooks/hooks.json
	.github/workflows/checks.yml
	.github/workflows/vm-runtime.yml
)
for path in "${required[@]}"; do
	[[ -e "${path}" ]] || { echo "missing required workflow file: ${path}" >&2; exit 1; }
done

git check-ignore -q .agents/skills/nodrop-build-smoke/SKILL.md && {
	echo "nodrop-build-smoke Skill is incorrectly ignored" >&2
	exit 1
}

while IFS= read -r path; do
	[[ -z "${path}" ]] && continue
	[[ -e "${path}" ]] || continue
	mode="$(stat -c '%a' "${path}")"
	case "${path}" in
		*.sh|.githooks/*) [[ "${mode}" == 755 ]] || { echo "executable workflow file must be 0755: ${path} (${mode})" >&2; exit 1; } ;;
		*.md|*.json|*.yaml|*.yml) [[ "${mode}" == 644 ]] || { echo "workflow text must be 0644: ${path} (${mode})" >&2; exit 1; } ;;
	esac
done < <(
	git ls-files --cached --others --exclude-standard \
		'AGENTS.md' 'README.md' 'README.zh-CN.md' \
		'**/AGENTS.md' 'docs/*.md' 'docs/**/*.md' 'docs/development-records/**' 'results/**/*.md' '.agents/**' '.codex/**' \
		'.githooks/**' '.github/**' 'scripts/dev/**' 'scripts/lab/**'
)

[[ "$(stat -c '%a' scripts/dev/development_record.py)" == 755 ]] || {
	echo "development_record.py must be executable" >&2
	exit 1
}
[[ "$(stat -c '%a' scripts/dev/codex-kernel-safety-guard.py)" == 755 ]] || {
	echo "codex-kernel-safety-guard.py must be executable" >&2
	exit 1
}
[[ "$(stat -c '%a' scripts/lab/benchmark-host-cpu-shield.py)" == 755 ]] || {
	echo "benchmark-host-cpu-shield.py must be executable" >&2
	exit 1
}
[[ "$(stat -c '%a' scripts/tests/test_development_workflow.py)" == 644 ]] || {
	echo "workflow unittest must be 0644" >&2
	exit 1
}

while IFS= read -r path; do
	[[ "$(stat -c '%a' "${path}")" == 644 ]] || {
		echo "AGENTS.md must be 0644: ${path}" >&2
		exit 1
	}
	rg -q 'development.record|development-record' "${path}" || {
		echo "AGENTS.md omits mandatory development-record workflow: ${path}" >&2
		exit 1
	}
done < <(find . -name AGENTS.md -not -path './.git/*' -print | sort)

python3 - <<'PY'
import re
from pathlib import Path

for skill_path in sorted(Path('.agents/skills').glob('*/SKILL.md')):
    text = skill_path.read_text(encoding='utf-8')
    if not text.startswith('---\n'):
        raise SystemExit(f'invalid Skill frontmatter: {skill_path}')
    try:
        end = text.splitlines().index('---', 1)
    except ValueError:
        raise SystemExit(f'unclosed Skill frontmatter: {skill_path}')
    meta = {}
    for line in text.splitlines()[1:end]:
        key, sep, value = line.partition(':')
        if not sep or not key.strip() or not value.strip():
            raise SystemExit(f'invalid Skill frontmatter line: {skill_path}: {line!r}')
        meta[key.strip()] = value.strip()
    if set(meta) != {'name', 'description'}:
        raise SystemExit(f'Skill frontmatter keys must be name/description only: {skill_path}')
    name = meta['name']
    if name != skill_path.parent.name or not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', name):
        raise SystemExit(f'Skill name/folder mismatch: {skill_path}')
    metadata_path = skill_path.parent / 'agents' / 'openai.yaml'
    if not metadata_path.is_file():
        raise SystemExit(f'missing Skill openai.yaml: {metadata_path}')
    metadata = metadata_path.read_text(encoding='utf-8')
    for field in ('display_name', 'short_description', 'default_prompt'):
        if not re.search(rf'^  {field}:\s+"[^"\n]+"\s*$', metadata, re.MULTILINE):
            raise SystemExit(f'invalid {field} in {metadata_path}')
    if f'${name}' not in metadata:
        raise SystemExit(f'default_prompt must name ${name}: {metadata_path}')
PY

for hook in pre-commit prepare-commit-msg commit-msg pre-push post-commit; do
	[[ -x ".githooks/${hook}" ]] || { echo "Git Hook is not executable: ${hook}" >&2; exit 1; }
	rg -q 'scripts/dev/development_record.py' ".githooks/${hook}" || {
		echo "Git Hook does not call the record enforcer: ${hook}" >&2
		exit 1
	}
done
rg -q 'git diff --cached --check' .githooks/pre-commit
rg -q 'make check' .githooks/pre-commit
rg -q 'make agent-check' .githooks/pre-commit
rg -q 'DEFAULT_BRANCH' .github/workflows/checks.yml
rg -q 'REF_TYPE' .github/workflows/checks.yml
rg -q -- '--require-accepted' .github/workflows/checks.yml
rg -Fq '[[ -e "${path}" ]] || continue' scripts/dev/agent-check.sh
rg -Fq '[[ -e "${script}" ]] || continue' scripts/dev/check.sh

python3 scripts/dev/development_record.py check --all
python3 scripts/dev/development_record.py history-audit --lab-root /nonexistent --allow-missing-lab
python3 scripts/dev/check_documentation_structure.py
python3 scripts/dev/check_markdown_links.py
python3 -m unittest discover -s scripts/tests -p 'test_markdown_links.py'
python3 -m unittest discover -s scripts/tests -p 'test_development_workflow.py'
python3 -m unittest -q scripts.tests.test_codex_hook_guard
python3 -m unittest discover -s scripts/tests -p 'test_xstate_smoke.py'

make -n dev-start dev-resume dev-check dev-finalize workflow-heartbeat hooks-install hooks-test history-audit \
	vm-build smoke lua-smoke falco-smoke demo-runtime demo-showcase monitor-mt-smoke \
	watermark-smoke raw-output-failure-smoke armed-stop-smoke xstate-smoke bench-smoke \
	lua-bench-smoke lua-bench >/dev/null
make -n bootstrap | rg -q 'scripts/dev/install-hooks.sh'
./scripts/lab/guest-guard.sh >/dev/null 2>&1 && {
	echo "guest guard unexpectedly allowed execution on the physical host" >&2
	exit 1
}

if printf '%s' '{"tool":"unified_exec","cmd":"sudo rmmod nodrop_bpf"}' |
	./scripts/dev/codex-kernel-safety-guard.py >/dev/null 2>&1; then
	echo "Codex kernel guard unexpectedly allowed direct host rmmod" >&2
	exit 1
fi
printf '%s' '{"tool":"unified_exec","cmd":"make smoke VM=kmod-noble-68"}' |
	./scripts/dev/codex-kernel-safety-guard.py >/dev/null

echo "PASS: Agent workflow checks completed"
