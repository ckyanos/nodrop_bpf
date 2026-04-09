#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
OUT_DIR="/tmp/nodrop_bpf"
META_DIR="/tmp/nodrop_bpf_meta/coop_smoke"

PIN_PATH="${PIN_PATH:-/sys/fs/bpf/nodrop_thread_rings}"
CTRL_DURATION_SEC="${CTRL_DURATION_SEC:-4}"
DEMO_DURATION_SEC="${DEMO_DURATION_SEC:-7}"
DEMO_WORKERS="${DEMO_WORKERS:-3}"

RUN_ID="$(printf "%s-%s" "$$" "$(date +%s%6N)")"
CTRL_STDOUT="${META_DIR}/${RUN_ID}.ctrl.stdout.log"
CTRL_STDERR="${META_DIR}/${RUN_ID}.ctrl.stderr.log"
DEMO_STDOUT="${META_DIR}/${RUN_ID}.demo.stdout.log"
DEMO_STDERR="${META_DIR}/${RUN_ID}.demo.stderr.log"

mkdir -p "${OUT_DIR}"
mkdir -p "${META_DIR}"
rm -f "${PIN_PATH}" || true

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "${BUILD_DIR}" --target nodrop coop_self_consume_demo -j2 >/dev/null

"${BUILD_DIR}/bpf_framework/coop_self_consume_demo" \
  --workers "${DEMO_WORKERS}" \
  --duration-sec "${DEMO_DURATION_SEC}" \
  --pin-path "${PIN_PATH}" \
  >"${DEMO_STDOUT}" 2>"${DEMO_STDERR}" &
DEMO_PID=$!

sleep 1

timeout "$((CTRL_DURATION_SEC + 8))s" \
  "${BUILD_DIR}/bpf_framework/nodrop" \
  --live \
  --pid "${DEMO_PID}" \
  --thread-isolation-enable 1 \
  --strict-thread-isolation-enable 1 \
  --coop-self-consume-enable 1 \
  --coop-thread-rings-pin "${PIN_PATH}" \
  --duration-sec "${CTRL_DURATION_SEC}" \
  --format text \
  >"${CTRL_STDOUT}" 2>"${CTRL_STDERR}"

wait "${DEMO_PID}" || true

if ! grep -Eq ':[[:space:]]*(openat|read|write|syscall)\(' "${DEMO_STDOUT}"; then
  echo "FAIL: cooperative demo did not consume events from per-thread rings" >&2
  echo "  demo_stdout=${DEMO_STDOUT}" >&2
  echo "  demo_stderr=${DEMO_STDERR}" >&2
  exit 1
fi

echo "PASS: cooperative self-consume smoke verified"
echo "  pin_path=${PIN_PATH}"
echo "  controller_stderr=${CTRL_STDERR}"
echo "  demo_stdout=${DEMO_STDOUT}"
