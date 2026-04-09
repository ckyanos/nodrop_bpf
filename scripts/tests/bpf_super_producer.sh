#!/usr/bin/env bash
set -euo pipefail

DURATION_SEC="${1:-4}"
WORKERS="${2:-4}"
BLOCK_SIZE="${3:-4096}"
BLOCK_COUNT="${4:-1}"
WORK_DIR="/tmp/nodrop_bpf_super_producer"

mkdir -p "${WORK_DIR}"

if [[ "${WORKERS}" -lt 1 ]]; then
  echo "invalid WORKERS: ${WORKERS}" >&2
  exit 2
fi

worker_loop() {
  local worker_id="$1"
  local target_file="${WORK_DIR}/payload_${worker_id}.bin"
  local end_ts i

  : > "${target_file}"
  end_ts=$(( $(date +%s) + DURATION_SEC ))
  i=0

  while [[ "$(date +%s)" -lt "${end_ts}" ]]; do
    dd if=/dev/zero of="${target_file}" bs="${BLOCK_SIZE}" count="${BLOCK_COUNT}" oflag=append conv=notrunc status=none
    head -c "${BLOCK_SIZE}" "${target_file}" >/dev/null || true
    i=$((i + 1))
  done

  echo "${i}" > "${WORK_DIR}/worker_${worker_id}.loops"
}

for worker_id in $(seq 1 "${WORKERS}"); do
  worker_loop "${worker_id}" &
done

wait

total_loops=0
for worker_id in $(seq 1 "${WORKERS}"); do
  loops=0
  if [[ -f "${WORK_DIR}/worker_${worker_id}.loops" ]]; then
    loops="$(cat "${WORK_DIR}/worker_${worker_id}.loops")"
  fi
  total_loops=$((total_loops + loops))
done

echo "producer_workers=${WORKERS}"
echo "producer_loops=${total_loops}"
