#!/usr/bin/env bash
set -euo pipefail

real_bin="/root/bpf2/nodrop_bpf/benchmark/redis/redis_/src/redis-benchmark"

args=()
skip_next=0
for arg in "$@"; do
    if [[ "$skip_next" -eq 1 ]]; then
        skip_next=0
        continue
    fi
    if [[ "$arg" == "-n" ]]; then
        skip_next=1
        continue
    fi
    args+=("$arg")
done

exec "$real_bin" "${args[@]}" -n 100000
