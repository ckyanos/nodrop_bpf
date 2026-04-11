#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
OUT_DIR="/tmp/nodrop_bpf"
BENCH_DIR="${OUT_DIR}/bench"
META_DIR="/tmp/nodrop_bpf_meta/drop_policy_bench"
PRODUCER="${ROOT_DIR}/scripts/tests/bpf_super_producer.sh"
NODROP_BIN="${BUILD_DIR}/bpf_framework/nodrop"

DURATION_SEC="${DURATION_SEC:-4}"
TIMEOUT_SEC="$((DURATION_SEC + 8))"
PRODUCER_WORKERS="${PRODUCER_WORKERS:-4}"
PRODUCER_BLOCK_SIZE="${PRODUCER_BLOCK_SIZE:-4096}"
PRODUCER_BLOCK_COUNT="${PRODUCER_BLOCK_COUNT:-1}"
THREAD_ISOLATION_ENABLE="${THREAD_ISOLATION_ENABLE:-0}"
THREAD_BUDGET_EVENTS="${THREAD_BUDGET_EVENTS:-1000}"
THREAD_RESERVED_EVENTS="${THREAD_RESERVED_EVENTS:-200}"
THREAD_BUCKET_COUNT="${THREAD_BUCKET_COUNT:-64}"
THREAD_BUCKET_BUDGET_EVENTS="${THREAD_BUCKET_BUDGET_EVENTS:-4000}"
ISOLATION_CHANNELS="${ISOLATION_CHANNELS:-1}"
THREAD_WINDOW_MS="${THREAD_WINDOW_MS:-1000}"

mkdir -p "${BENCH_DIR}"
mkdir -p "${META_DIR}"

cmake -S "${ROOT_DIR}" -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "${BUILD_DIR}" --target bpf -j2 >/dev/null

declare -a CASES=(
  "prefer-detail 80"
  "prefer-detail 16"
  "prefer-integrity 16"
)

RESULT_TSV="${BENCH_DIR}/drop_policy_results.tsv"
{
  echo -e "policy\tsnaplen\tisolation_enable\tbudget\treserved\tbucket_count\tbucket_budget\tchannels\twindow_ms\tworkers\tblock_size\tblock_count\tseen\temitted\tdropped\tskipped\tisolated\tlog_bytes\tstderr_log\tevent_log"
} > "${RESULT_TSV}"

parse_stats() {
  local file="$1"
  local line
  line="$(grep -E "nodrop-final stats seen=[0-9]+ emitted=[0-9]+ dropped=[0-9]+ skipped=[0-9]+ isolated=[0-9]+" "${file}" | tail -n1 || true)"
  if [[ -z "${line}" ]]; then
    echo -e "0\t0\t0\t0\t0"
    return
  fi
  echo "${line}" | sed -E 's/.*seen=([0-9]+) emitted=([0-9]+) dropped=([0-9]+) skipped=([0-9]+) isolated=([0-9]+).*/\1\t\2\t\3\t\4\t\5/'
}

for case_item in "${CASES[@]}"; do
  policy="${case_item%% *}"
  snaplen="${case_item##* }"
  run_id="$(printf "%s-%s-%s-%s" "$$" "$(date +%s%6N)" "${policy}" "${snaplen}")"
  stdout_log="${META_DIR}/${run_id}.stdout.log"
  stderr_log="${META_DIR}/${run_id}.stderr.log"
  event_log=""

  rm -f "${stdout_log}" "${stderr_log}"

  timeout "${TIMEOUT_SEC}s" \
    "${NODROP_BIN}" \
    --live \
    --duration-sec "${DURATION_SEC}" \
    --drop-policy "${policy}" \
    --data-snaplen "${snaplen}" \
    --thread-isolation-enable "${THREAD_ISOLATION_ENABLE}" \
    --thread-budget-events "${THREAD_BUDGET_EVENTS}" \
    --thread-reserved-events "${THREAD_RESERVED_EVENTS}" \
    --thread-bucket-count "${THREAD_BUCKET_COUNT}" \
    --thread-bucket-budget-events "${THREAD_BUCKET_BUDGET_EVENTS}" \
    --isolation-channels "${ISOLATION_CHANNELS}" \
    --thread-window-ms "${THREAD_WINDOW_MS}" \
    --output "${BENCH_DIR}/" \
    >"${stdout_log}" 2>"${stderr_log}" &
  nodrop_pid=$!

  "${PRODUCER}" "${DURATION_SEC}" "${PRODUCER_WORKERS}" "${PRODUCER_BLOCK_SIZE}" "${PRODUCER_BLOCK_COUNT}" >/dev/null || true
  wait "${nodrop_pid}"

  # Compatible with both old format:
  #   event output: /path/to/file
  # and current per-thread format:
  #   event output (tid=123): /path/to/file
  event_log="$(sed -n -E 's/^event output(:| \(tid=[0-9]+\):) (.*)$/\2/p' "${stderr_log}" | tail -n1 || true)"
  if [[ -z "${event_log}" ]]; then
    echo "FAIL: event log path was not reported for policy=${policy} snaplen=${snaplen}" >&2
    exit 1
  fi

  if [[ ! -s "${event_log}" ]]; then
    echo "FAIL: missing or empty event log for policy=${policy} snaplen=${snaplen}" >&2
    exit 1
  fi
  if [[ ! "$(basename "${event_log}")" =~ ^[0-9]+-[0-9]+\.buf$ ]]; then
    echo "FAIL: event log name does not match nodrop rule (<tid>-<timestamp_us>.buf): ${event_log}" >&2
    exit 1
  fi

  stats="$(parse_stats "${stderr_log}")"
  seen="$(echo "${stats}" | awk '{print $1}')"
  emitted="$(echo "${stats}" | awk '{print $2}')"
  dropped="$(echo "${stats}" | awk '{print $3}')"
  skipped="$(echo "${stats}" | awk '{print $4}')"
  isolated="$(echo "${stats}" | awk '{print $5}')"
  log_bytes="$(wc -c < "${event_log}")"

  echo -e "${policy}\t${snaplen}\t${THREAD_ISOLATION_ENABLE}\t${THREAD_BUDGET_EVENTS}\t${THREAD_RESERVED_EVENTS}\t${THREAD_BUCKET_COUNT}\t${THREAD_BUCKET_BUDGET_EVENTS}\t${ISOLATION_CHANNELS}\t${THREAD_WINDOW_MS}\t${PRODUCER_WORKERS}\t${PRODUCER_BLOCK_SIZE}\t${PRODUCER_BLOCK_COUNT}\t${seen}\t${emitted}\t${dropped}\t${skipped}\t${isolated}\t${log_bytes}\t${stderr_log}\t${event_log}" >> "${RESULT_TSV}"
done

echo "PASS: benchmark completed"
echo "result_file=${RESULT_TSV}"
echo
echo "policy | snaplen | isolation | budget | reserved | bucket_count | bucket_budget | channels | window_ms | workers | block_size | block_count | seen | emitted | dropped | skipped | isolated | log_bytes"
echo "--- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | ---"
tail -n +2 "${RESULT_TSV}" | while IFS=$'\t' read -r policy snaplen isolation budget reserved bucket_count bucket_budget channels window_ms workers block_size block_count seen emitted dropped skipped isolated log_bytes _ _; do
  echo "${policy} | ${snaplen} | ${isolation} | ${budget} | ${reserved} | ${bucket_count} | ${bucket_budget} | ${channels} | ${window_ms} | ${workers} | ${block_size} | ${block_count} | ${seen} | ${emitted} | ${dropped} | ${skipped} | ${isolated} | ${log_bytes}"
done
