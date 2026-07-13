English | [简体中文](benchmarking.zh-CN.md)

# Benchmarking

## Purpose and limits

The benchmark suite measures capture behavior and workload impact across selected NoDrop and comparison modes. It is designed to produce reproducible regression evidence with explicit capture/drop semantics. A result from the default 2-vCPU/4-GiB debug Guest is useful for functional regression detection, not for publication-quality performance claims.

The measured NoDrop path is:

```text
eBPF event builder
  -> typed kfunc
  -> nodrop_bpf.ko per-thread data plane
  -> monitor
  -> disk output
```

## Entry points

Run a short NoDrop-only I/O case in the disposable Guest:

```bash
make bench-smoke VM=kmod-noble-68
```

Run the unified suite in a prepared, dedicated performance VM:

```bash
make bench VM=performance-vm
```

Choose a unique output path:

```bash
make bench VM=performance-vm \
  BENCH_OUT=/path/to/results/run-001
```

The short Guest target accepts `BENCH_SMOKE_OUT` inside the Guest environment. The VM runner's normal log directory remains the durable orchestration evidence.

## Before a run

1. Pass deterministic checks, build, and strict runtime smoke for the exact commit.
2. Use a stable VM definition, snapshot, vCPU/memory allocation, storage, governor, and workload toolchain.
3. Verify free disk space and comparison-tool artifacts.
4. Define selected modes, workloads, repeats, warm-up, duration, filtering scope, and acceptance thresholds before observing results.
5. Record whether each mode is `global` or `targeted` and whether its comparison is primary or extended.
6. Use a unique marker and output directory; never append ambiguous rows to an older run.

## Comparability

Do not present global Sysdig capture and targeted NoDrop capture as equivalent. Preserve the benchmark's comparability label in raw data, summaries, tables, and conclusions. Compare workload throughput only when workload, duration, CPU/memory, capture scope, output destination, warm-up, and run count are aligned.

Filtering fewer events can be a valid product mode, but it is not an unexplained performance win over global capture. Likewise, successful event submission and bytes written are different measurements; report both when available.

## Required measurements

For every mode/workload/run, retain:

- commit, dirty state, kernel/config, CPU/memory, toolchain, and run index;
- tool/mode, comparison scope, filter, workload command, and throughput metric;
- driver/event seen count, userspace success, drops and drop categories;
- attach success/failure, skipped/filtered events, timeouts, and active threads where applicable;
- capture-success ratio and output bytes;
- stdout/stderr, status, dmesg delta, and invariant violations;
- cleanup result and final module state.

The full runner emits raw runs, primary and extended summaries, iteration deltas, a merged CSV, and invariant violations. Keep the raw table as the source for derived charts.

## Run discipline

- Warm up each selected mode before recorded repetitions.
- Keep mode order and cooldown policy stable or record randomization explicitly.
- Record disk availability before and after each case.
- Stop only processes and modules owned by the benchmark.
- Treat retries as visible data; do not silently replace a failed run.
- Keep small logs and metadata, but remove large `.buf`, `.scap`, and full event streams unless retention was explicitly requested.
- Never run module lifecycle operations on the physical host.

## Acceptance and reporting

A benchmark run is acceptable when every selected case completes or has a concrete failure reason, required outputs parse, invariant checks pass, dmesg contains no unexpected oops/panic/BUG/verifier rejection, and cleanup reaches the declared final state.

Report medians and dispersion across repeats rather than choosing the best run. Separate capture correctness from workload throughput, state the comparison scope next to every result, and label debug-VM numbers as regression evidence. When a baseline differs in kernel, toolchain, workload, or capture scope, report it as a new series rather than a direct delta.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
