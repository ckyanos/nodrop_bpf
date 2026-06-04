#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD_DIR="${BUILD_DIR:-${ROOT_DIR}/build}"
NODROP_BIN="${NODROP_BIN:-${BUILD_DIR}/nodrop}"
NODROP_BPF_KO="${NODROP_BPF_KO:-${BUILD_DIR}/nodrop_bpf.ko}"
TARGET_BIN="${TARGET_BIN:-/tmp/nodrop-bpf-resource-overhead-target}"
TARGET_UID="${TARGET_UID:-$(id -u)}"
ROUNDS="${NODROP_BPF_OVERHEAD_ROUNDS:-5}"
ITERATIONS="${NODROP_BPF_OVERHEAD_ITERATIONS:-4000}"
PAUSE_US="${NODROP_BPF_OVERHEAD_PAUSE_US:-100}"
RUN_STORM="${NODROP_BPF_OVERHEAD_RUN_STORM:-1}"
STORM_ROUNDS="${NODROP_BPF_OVERHEAD_STORM_ROUNDS:-3}"
STORM_ITERATIONS="${NODROP_BPF_OVERHEAD_STORM_ITERATIONS:-60000}"
STORM_PAUSE_US="${NODROP_BPF_OVERHEAD_STORM_PAUSE_US:-0}"
THRESHOLD_PCT="${NODROP_BPF_OVERHEAD_THRESHOLD_PCT:-2.0}"
ARTIFACT_JSON="${ARTIFACT_JSON:-/tmp/nodrop-bpf-resource-overhead-smoke.json}"
TIMEOUT_SEC="${TIMEOUT_SEC:-20}"
NODROP_BPF_ALLOW_MODULE_RELOAD="${NODROP_BPF_ALLOW_MODULE_RELOAD:-0}"
DMESG_BAD_RE="${DMESG_BAD_RE:-Oops|BUG|WARNING|WARN|invalid opcode|segfault|RCU stall|verifier|invalid access|stack bounds|unbounded loop|invalid mem size}"

target_pid=""
nodrop_pid=""
inserted_module=0
result_file=""
dmesg_since=""

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

cleanup()
{
	if [[ -n "${nodrop_pid}" ]] && kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
		wait "${nodrop_pid}" 2>/dev/null || true
	fi
	if [[ -n "${target_pid}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
		kill -CONT "${target_pid}" 2>/dev/null || true
		kill "${target_pid}" 2>/dev/null || true
		wait "${target_pid}" 2>/dev/null || true
	fi
	[[ -n "${result_file}" ]] && rm -f "${result_file}"
	rm -f "${TARGET_BIN}"
	if [[ "${inserted_module}" == "1" ]]; then
		for _ in $(seq 1 5); do
			rmmod nodrop_bpf 2>/dev/null && break
			sleep 0.2
		done
	fi
}
trap cleanup EXIT

wait_stopped()
{
	local pid="$1"
	local state=""

	for _ in $(seq 1 50); do
		state="$(awk '{print $3}' "/proc/${pid}/stat" 2>/dev/null || true)"
		[[ "${state}" == "T" ]] && return 0
		sleep 0.05
	done
	return 1
}

wait_gate()
{
	local log_file="$1"

	for _ in $(seq 1 100); do
		if grep -q 'nodrop-bpf-threadlet=1' "${log_file}" 2>/dev/null; then
			return 0
		fi
		if [[ -n "${nodrop_pid}" ]] && ! kill -0 "${nodrop_pid}" 2>/dev/null; then
			return 1
		fi
		sleep 0.05
	done
	return 1
}

read_stat_value()
{
	local path="$1"
	local key="$2"

	sed -n "s/^${key}=//p" "${path}" 2>/dev/null | tail -n1
}

run_one()
{
	local label="$1"
	local mode="$2"
	local run_idx="$3"
	local iterations="$4"
	local pause_us="$5"
	local target_out=""
	local nodrop_log=""
	local stats_file=""
	local elapsed_ns=""
	local dropped=""
	local args=()

	target_out="$(mktemp /tmp/nodrop-bpf-overhead-target.XXXXXX.out)"
	nodrop_log="$(mktemp /tmp/nodrop-bpf-overhead-nodrop.XXXXXX.log)"
	stats_file="$(mktemp /tmp/nodrop-bpf-overhead-stats.XXXXXX.env)"

	"${TARGET_BIN}" "${iterations}" "${pause_us}" >"${target_out}" 2>&1 &
	target_pid=$!
	wait_stopped "${target_pid}" ||
		fail "target did not stop before ${label}/${mode} run ${run_idx}"

	args=(
		"${NODROP_BIN}"
		--live
		--pid "${target_pid}"
		--uid "${TARGET_UID}"
		--duration-sec 0
		--stats-interval-sec 0
		--stats-file "${stats_file}"
	)
	if [[ "${mode}" == "aware" ]]; then
		args+=(--resource-aware)
	fi

	timeout "${TIMEOUT_SEC}s" "${args[@]}" >"${nodrop_log}" 2>&1 &
	nodrop_pid=$!
	wait_gate "${nodrop_log}" || {
		cat "${nodrop_log}" >&2 || true
		fail "nodrop gate did not become ready for ${label}/${mode} run ${run_idx}"
	}

	kill -CONT "${target_pid}"
	wait "${target_pid}" || {
		cat "${target_out}" >&2 || true
		fail "target failed for ${label}/${mode} run ${run_idx}"
	}
	target_pid=""
	for _ in $(seq 1 100); do
		if ! kill -0 "${nodrop_pid}" 2>/dev/null; then
			break
		fi
		sleep 0.02
	done
	if kill -0 "${nodrop_pid}" 2>/dev/null; then
		kill "${nodrop_pid}" 2>/dev/null || true
	fi
	wait "${nodrop_pid}" 2>/dev/null || true
	nodrop_pid=""

	elapsed_ns="$(sed -n 's/.*elapsed_ns=\([0-9][0-9]*\).*/\1/p' "${target_out}" | tail -n1)"
	[[ -n "${elapsed_ns}" ]] || {
		cat "${target_out}" >&2 || true
		fail "missing elapsed_ns for ${label}/${mode} run ${run_idx}"
	}
	dropped="$(read_stat_value "${stats_file}" dropped)"
	[[ -n "${dropped}" ]] || dropped=0
	[[ "${dropped}" == "0" ]] ||
		fail "${label}/${mode} run ${run_idx} dropped events: $(cat "${stats_file}")"

	printf '%s,%s,%s,%s\n' "${label}" "${mode}" "${run_idx}" "${elapsed_ns}" >>"${result_file}"
	rm -f "${target_out}" "${nodrop_log}" "${stats_file}"
}

cd "${ROOT_DIR}"

cmake --build "${BUILD_DIR}" --target bpf nodrop_bpf_kmodule nodrop -j"$(nproc)" >/dev/null
cc -O2 -Wall -Wextra \
	"${ROOT_DIR}/scripts/tests/nodrop_bpf_threadlet_resource_overhead_target.c" \
	-o "${TARGET_BIN}"

[[ -x "${NODROP_BIN}" ]] || fail "missing nodrop binary: ${NODROP_BIN}"
[[ -f "${NODROP_BPF_KO}" ]] || fail "missing nodrop_bpf kernel module: ${NODROP_BPF_KO}"

if lsmod | awk '{print $1}' | grep -qx nodrop_bpf; then
	if [[ "${NODROP_BPF_ALLOW_MODULE_RELOAD}" == "1" ]]; then
		rmmod nodrop_bpf
		insmod "${NODROP_BPF_KO}"
		inserted_module=1
	fi
else
	insmod "${NODROP_BPF_KO}"
	inserted_module=1
fi

result_file="$(mktemp /tmp/nodrop-bpf-overhead-results.XXXXXX.csv)"
dmesg_since="$(date '+%Y-%m-%d %H:%M:%S')"

for i in $(seq 1 "${ROUNDS}"); do
	run_one ordinary baseline "${i}" "${ITERATIONS}" "${PAUSE_US}"
	run_one ordinary aware "${i}" "${ITERATIONS}" "${PAUSE_US}"
done

if [[ "${RUN_STORM}" == "1" ]]; then
	for i in $(seq 1 "${STORM_ROUNDS}"); do
		run_one storm baseline "${i}" "${STORM_ITERATIONS}" "${STORM_PAUSE_US}"
		run_one storm aware "${i}" "${STORM_ITERATIONS}" "${STORM_PAUSE_US}"
	done
fi

python3 - "${result_file}" "${ARTIFACT_JSON}" "${THRESHOLD_PCT}" \
	"${ROUNDS}" "${ITERATIONS}" "${PAUSE_US}" \
	"${RUN_STORM}" "${STORM_ROUNDS}" "${STORM_ITERATIONS}" "${STORM_PAUSE_US}" <<'PY'
import json
import statistics
import sys

(
    result_path,
    artifact_path,
    threshold_s,
    rounds_s,
    iterations_s,
    pause_s,
    run_storm_s,
    storm_rounds_s,
    storm_iterations_s,
    storm_pause_s,
) = sys.argv[1:11]
threshold = float(threshold_s)
values = {}
with open(result_path, "r", encoding="utf-8") as f:
    for line in f:
        label, mode, run, elapsed = line.strip().split(",")
        values.setdefault(label, {"baseline": [], "aware": []})[mode].append(int(elapsed))

def summarize(label):
    samples = values.get(label, {"baseline": [], "aware": []})
    if not samples["baseline"] or not samples["aware"]:
        raise SystemExit(f"missing {label} overhead samples")
    baseline = statistics.median(samples["baseline"])
    aware = statistics.median(samples["aware"])
    overhead_pct = ((aware - baseline) / baseline) * 100.0 if baseline else 0.0
    return {
        "baseline_ns": samples["baseline"],
        "aware_ns": samples["aware"],
        "baseline_median_ns": baseline,
        "aware_median_ns": aware,
        "overhead_pct": overhead_pct,
    }

ordinary = summarize("ordinary")
artifact = {
    "assertion": "resource-aware ordinary-workload median overhead is within threshold and dropped=0",
    "threshold_pct": threshold,
    "ordinary": {
        "rounds": int(rounds_s),
        "iterations": int(iterations_s),
        "pause_us": int(pause_s),
        **ordinary,
    },
}
if run_storm_s == "1":
    artifact["storm"] = {
        "rounds": int(storm_rounds_s),
        "iterations": int(storm_iterations_s),
        "pause_us": int(storm_pause_s),
        "assertion": "super-producer overhead is reported for evaluation, not used as the ordinary gate",
        **summarize("storm"),
    }
with open(artifact_path, "w", encoding="utf-8") as f:
    json.dump(artifact, f, sort_keys=True)
    f.write("\n")

if ordinary["overhead_pct"] > threshold:
    raise SystemExit(
        f"resource-aware overhead {ordinary['overhead_pct']:.3f}% exceeded threshold {threshold:.3f}%"
    )
print(f"ordinary_overhead_pct={ordinary['overhead_pct']:.3f}")
if "storm" in artifact:
    print(f"storm_overhead_pct={artifact['storm']['overhead_pct']:.3f}")
PY

dmesg_delta="$(dmesg --since "${dmesg_since}" || true)"
if printf '%s\n' "${dmesg_delta}" | rg -q "${DMESG_BAD_RE}"; then
	echo "FAIL: dmesg contains kernel/verifier error after ${dmesg_since}" >&2
	printf '%s\n' "${dmesg_delta}" >&2
	exit 1
fi

echo "PASS: nodrop_bpf threadlet resource overhead smoke verified"
echo "artifact: ${ARTIFACT_JSON}"
