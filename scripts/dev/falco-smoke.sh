#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
FALCO_VERSION="${FALCO_VERSION:-0.44.1}"
FIFO="/tmp/nodrop.fifo"
CONFIG="/tmp/nodrop-falco-smoke.config.yaml"
RULES="/tmp/nodrop-falco-smoke.rules.yaml"
FALCO_LOG="/tmp/nodrop-falco-smoke.falco.log"
INSTALL_LOG="/tmp/nodrop-falco-smoke.install.log"
VERSION_LOG="/tmp/nodrop-falco-smoke.version.log"
falco_pid=""

cleanup()
{
	if [[ -n "${falco_pid}" ]] && kill -0 "${falco_pid}" 2>/dev/null; then
		kill "${falco_pid}" 2>/dev/null || true
		wait "${falco_pid}" 2>/dev/null || true
	fi
	rm -f "${FIFO}" "${CONFIG}" "${RULES}"
}
trap cleanup EXIT

fail()
{
	echo "FAIL: $*" >&2
	[[ ! -f "${FALCO_LOG}" ]] || tail -120 "${FALCO_LOG}" >&2
	exit 1
}

if [[ "$(id -u)" -ne 0 ]]; then
	fail "Falco smoke requires root inside the disposable Guest"
fi

FALCO_VERSION="${FALCO_VERSION}" "${ROOT_DIR}/scripts/lab/provision-falco-guest.sh" \
	>"${INSTALL_LOG}" 2>&1

falco --version >"${VERSION_LOG}" 2>&1
grep -Fq "${FALCO_VERSION}" "${VERSION_LOG}" ||
	fail "installed Falco version does not match ${FALCO_VERSION}"

export GOPROXY="${GOPROXY:-https://goproxy.cn,direct}"
export GOSUMDB="${GOSUMDB:-sum.golang.google.cn}"
make -C "${ROOT_DIR}/falco_plugin" test >>"${INSTALL_LOG}" 2>&1
make -C "${ROOT_DIR}/falco_plugin" build >>"${INSTALL_LOG}" 2>&1
[[ -s "${ROOT_DIR}/falco_plugin/libnodrop_bpf.so" ]] ||
	fail "Falco plugin was not built"

rm -f "${FIFO}" "${FALCO_LOG}"
mkfifo -m 0600 "${FIFO}"
chown "${TARGET_UID:-1000}:${TARGET_UID:-1000}" "${FIFO}"

cat >"${CONFIG}" <<EOF
rules_files: []
load_plugins: [nodrop-bpf]
plugins:
  - name: nodrop-bpf
    library_path: ${ROOT_DIR}/falco_plugin/libnodrop_bpf.so
    init_config: ""
    open_params: ${FIFO}
plugins_hostinfo: false
json_output: false
stdout_output:
  enabled: true
syslog_output:
  enabled: false
file_output:
  enabled: false
program_output:
  enabled: false
EOF

cat >"${RULES}" <<'EOF'
- rule: NoDrop Falco Write Smoke
  desc: Verify the NoDrop source plugin reaches the Falco rule engine
  condition: nodrop.type = write and nodrop.fd = "1"
  output: "NODROP_FALCO_SMOKE type=%nodrop.type fd=%nodrop.fd tid=%nodrop.tid"
  priority: NOTICE
  source: nodrop
EOF

timeout 45 falco -c "${CONFIG}" -r "${RULES}" --disable-source syscall >"${FALCO_LOG}" 2>&1 &
falco_pid=$!
for _ in $(seq 1 100); do
	if ! kill -0 "${falco_pid}" 2>/dev/null; then
		wait "${falco_pid}" || true
		falco_pid=""
		fail "Falco exited before NoDrop capture"
	fi
	grep -Eqi 'nodrop|started|initialized' "${FALCO_LOG}" && break
	sleep 0.1
done

LUA_POLICY="${ROOT_DIR}/scripts/lua/falco.lua" \
LUA_REQUIRE_ANALYSIS=0 \
BUILD_DIR="${BUILD_DIR}" \
TARGET_UID="${TARGET_UID:-1000}" \
DURATION_SEC="${DURATION_SEC:-0}" \
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}" \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh"

for _ in $(seq 1 100); do
	grep -Fq 'NODROP_FALCO_SMOKE' "${FALCO_LOG}" && break
	sleep 0.1
done
grep -Fq 'NODROP_FALCO_SMOKE' "${FALCO_LOG}" ||
	fail "Falco rule did not fire for the NoDrop write event"
grep -Fq 'type=write fd=1' "${FALCO_LOG}" ||
	fail "Falco output did not contain extracted NoDrop fields"

kill "${falco_pid}" 2>/dev/null || true
wait "${falco_pid}" 2>/dev/null || true
falco_pid=""

echo "PASS: Falco ${FALCO_VERSION} installed and NoDrop plugin rule fired"
echo "falco_log=${FALCO_LOG}"
echo "falco_version_log=${VERSION_LOG}"
echo "falco_install_log=${INSTALL_LOG}"
