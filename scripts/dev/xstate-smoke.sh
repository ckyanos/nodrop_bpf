#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
EVIDENCE_DIR="${XSTATE_EVIDENCE_DIR:-/tmp/nodrop-xstate-smoke}"
REAL_NODROP="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
LUA_POLICY="${XSTATE_LUA_POLICY:-${ROOT_DIR}/scripts/lua/calc.lua}"
STAGED_LUA_POLICY="${EVIDENCE_DIR}/staged-policy.lua"
CHECKER="${ROOT_DIR}/scripts/tests/check_xstate_smoke.py"
WATERMARK_SMOKE="${ROOT_DIR}/scripts/dev/watermark-smoke.sh"
ARMED_STOP_SMOKE="${ROOT_DIR}/scripts/dev/armed-stop-smoke.sh"
WRAPPER="${EVIDENCE_DIR}/nodrop-with-lua"
PROOF="${EVIDENCE_DIR}/verification.json"

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

[[ "$(id -u)" -eq 0 ]] || fail "xstate smoke requires root inside the disposable Guest"
[[ -x "${REAL_NODROP}" ]] || fail "missing nodrop binary: ${REAL_NODROP}"
[[ -r "${LUA_POLICY}" ]] || fail "missing Lua policy: ${LUA_POLICY}"
[[ -x "${CHECKER}" || -r "${CHECKER}" ]] || fail "missing XSTATE checker: ${CHECKER}"
[[ -x "${WATERMARK_SMOKE}" ]] || fail "missing watermark smoke: ${WATERMARK_SMOKE}"
[[ -x "${ARMED_STOP_SMOKE}" ]] || fail "missing armed-stop smoke: ${ARMED_STOP_SMOKE}"

rm -rf "${EVIDENCE_DIR}"
mkdir -p "${EVIDENCE_DIR}"
chmod 0755 "${EVIDENCE_DIR}"
install -m 0644 "${LUA_POLICY}" "${STAGED_LUA_POLICY}"

cat >"${WRAPPER}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
exec "${XSTATE_REAL_NODROP:?}" "$@" --script "${XSTATE_LUA_POLICY:?}"
EOF
chmod 0755 "${WRAPPER}"

export XSTATE_REAL_NODROP="${REAL_NODROP}"
export XSTATE_LUA_POLICY="${STAGED_LUA_POLICY}"

run_mode()
{
	local mode="$1"
	local nodrop_bin="${REAL_NODROP}"
	local expect_lua=0
	local mode_dir="${EVIDENCE_DIR}/${mode}"

	if [[ "${mode}" == "lua" ]]; then
		nodrop_bin="${WRAPPER}"
		expect_lua=1
	fi
	mkdir -p "${mode_dir}"
	printf 'mode\thandoff\tstatus\tevidence\n' >"${mode_dir}/matrix.tsv"

	WATERMARK_EVIDENCE_DIR="${mode_dir}/watermark" \
	NODROP_BIN="${nodrop_bin}" \
	BUILD_DIR="${BUILD_DIR}" \
	TARGET_UID="${TARGET_UID:-1000}" \
	WATERMARK_TIMEOUT_SEC="${WATERMARK_TIMEOUT_SEC:-90}" \
	WATERMARK_READY_TIMEOUT_SEC="${WATERMARK_READY_TIMEOUT_SEC:-20}" \
	WATERMARK_EXPECT_LUA="${expect_lua}" \
	NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
		"${WATERMARK_SMOKE}" \
		> >(tee "${mode_dir}/watermark.stdout.log") \
		2> >(tee "${mode_dir}/watermark.stderr.log" >&2)
	printf '%s\twatermark\tpass\t%s\n' \
		"${mode}" "${mode_dir}/watermark" >>"${mode_dir}/matrix.tsv"

	ARMED_STOP_EVIDENCE_DIR="${mode_dir}/armed-stop" \
	NODROP_BIN="${nodrop_bin}" \
	BUILD_DIR="${BUILD_DIR}" \
	TARGET_UID="${TARGET_UID:-1000}" \
	ARMED_STOP_PROBE_CALLS="${ARMED_STOP_PROBE_CALLS:-256}" \
	ARMED_STOP_TIMEOUT_SEC="${ARMED_STOP_TIMEOUT_SEC:-30}" \
	ARMED_STOP_READY_TIMEOUT_SEC="${ARMED_STOP_READY_TIMEOUT_SEC:-20}" \
	ARMED_STOP_EXPECT_LUA="${expect_lua}" \
	NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
		"${ARMED_STOP_SMOKE}" \
		> >(tee "${mode_dir}/armed-stop.stdout.log") \
		2> >(tee "${mode_dir}/armed-stop.stderr.log" >&2)
	printf '%s\tstop\tpass\t%s\n' \
		"${mode}" "${mode_dir}/armed-stop" >>"${mode_dir}/matrix.tsv"
}

run_mode raw
run_mode lua

python3 "${CHECKER}" --evidence-root "${EVIDENCE_DIR}" \
	--proof-output "${PROOF}"

echo "PASS: raw/Lua runtime original-stack and XSTATE sentinel matrix verified"
echo "evidence=${EVIDENCE_DIR}"
