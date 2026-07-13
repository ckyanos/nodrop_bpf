#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(git rev-parse --show-toplevel)"
FORCE="${FORCE:-0}"
cd "${ROOT_DIR}"

required=(pre-commit prepare-commit-msg commit-msg pre-push post-commit)
for hook in "${required[@]}"; do
	path=".githooks/${hook}"
	[[ -f "${path}" ]] || {
		echo "missing tracked Git Hook: ${path}" >&2
		exit 1
	}
	[[ -x "${path}" ]] || {
		echo "tracked Git Hook is not executable: ${path}" >&2
		exit 1
	}
done

current="$(git config --get core.hooksPath || true)"
case "${current}" in
	""|.githooks|./.githooks|"${ROOT_DIR}/.githooks")
		;;
	*)
		if [[ "${FORCE}" != "1" ]]; then
			echo "refusing to replace existing core.hooksPath=${current}" >&2
			echo "rerun with make hooks-install FORCE=1 to select .githooks explicitly" >&2
			exit 1
		fi
		;;
esac

git config --local core.hooksPath .githooks
echo "PASS: repository Git Hooks installed via core.hooksPath=.githooks"
