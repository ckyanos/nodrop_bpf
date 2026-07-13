#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${ROOT_DIR}"

required=(
	AGENTS.md
	README.md
	docs/architecture.md
	docs/development.md
	docs/runbook.md
	docs/testing.md
	.agents/skills/nodrop-build-smoke/SKILL.md
	.agents/skills/nodrop-event-schema/SKILL.md
	.agents/skills/nodrop-kernel-debug/SKILL.md
	.agents/skills/nodrop-benchmark/SKILL.md
	scripts/lab/run-vm.sh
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
	mode="$(stat -c '%a' "${path}")"
	case "${path}" in
		*.sh) [[ "${mode}" == 755 ]] || { echo "shell script must be 0755: ${path} (${mode})" >&2; exit 1; } ;;
		*.md|*.json|*.yaml|*.yml) [[ "${mode}" == 644 ]] || { echo "workflow text must be 0644: ${path} (${mode})" >&2; exit 1; } ;;
	esac
done < <(
	git ls-files --cached --others --exclude-standard \
		'AGENTS.md' 'README.md' 'CHANGELOG.md' 'CONTRIBUTING.md' \
		'docs/*.md' '.agents/**' '.codex/**' 'scripts/dev/**' 'scripts/lab/**'
)

for skill in .agents/skills/*/SKILL.md; do
	python3 - "${skill}" <<'PY'
import sys
from pathlib import Path
text = Path(sys.argv[1]).read_text()
if not text.startswith("---\n") or "\nname:" not in text or "\ndescription:" not in text:
    raise SystemExit(f"invalid Skill frontmatter: {sys.argv[1]}")
PY
done

make -n vm-build smoke lua-smoke falco-smoke demo-runtime bench-smoke >/dev/null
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
