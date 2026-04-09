#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
OUT_DIR="/tmp/nodrop_bpf"
META_DIR="/tmp/nodrop_bpf_meta/runtime_smoke"
RUN_ID="$(printf "%s-%s" "$$" "$(date +%s%6N)")"
OUT_LOG="${META_DIR}/${RUN_ID}.stdout.log"
ERR_LOG="${META_DIR}/${RUN_ID}.stderr.log"

DURATION_SEC="${DURATION_SEC:-2}"
DATA_SNAPLEN="${DATA_SNAPLEN:-16}"
DROP_POLICY="${DROP_POLICY:-prefer-integrity}"

mkdir -p "${OUT_DIR}"
mkdir -p "${META_DIR}"

latest_before="$(
  ls -1t "${OUT_DIR}"/*.buf 2>/dev/null | head -n1 || true
)"

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j2 >/dev/null

timeout "$((DURATION_SEC + 6))s" \
  "${BUILD_DIR}/bpf_framework/nodrop" \
  --live --self \
  --duration-sec "${DURATION_SEC}" \
  --drop-policy "${DROP_POLICY}" \
  --data-snaplen "${DATA_SNAPLEN}" \
  >"${OUT_LOG}" 2>"${ERR_LOG}"

latest_after="$(
  ls -1t "${OUT_DIR}"/*.buf 2>/dev/null | head -n1 || true
)"

if [[ -z "${latest_after}" ]]; then
  echo "FAIL: no .buf log file found under ${OUT_DIR}" >&2
  exit 1
fi

if [[ "${latest_before}" == "${latest_after}" ]]; then
  echo "FAIL: no new log file generated (latest unchanged: ${latest_after})" >&2
  exit 1
fi

if [[ ! -s "${latest_after}" ]]; then
  echo "FAIL: generated log file is empty: ${latest_after}" >&2
  exit 1
fi

echo "PASS: runtime smoke verified"
echo "  log_file=${latest_after}"
echo "  stdout_log=${OUT_LOG}"
echo "  stderr_log=${ERR_LOG}"
