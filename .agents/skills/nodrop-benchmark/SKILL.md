---
name: nodrop-benchmark
description: Prepare, run, validate, and report reproducible NoDrop BPF capture and disk-output benchmarks. Use for short performance smoke, full NoDrop versus Sysdig comparisons, regression analysis, throughput/drop measurements, workload changes, or benchmark result audits.
---

# NoDrop Benchmark

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before benchmark setup, validation, or repository changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, and artifact or log path. Record benchmark comparability decisions when they are made.
3. Before completion, record final module/process state, retained and removed artifacts, unrun cases, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Workflow

1. After the active record is valid, read `AGENTS.md`, every applicable nested `AGENTS.md`, and `docs/developer/benchmarking.md`.
2. Record commit, kernel, CPU, toolchain, module state, free disk, workloads, modes, and comparison scope.
3. Run `make check`, `make vm-build`, and `make smoke` before a long benchmark.
4. Use `make bench-smoke VM=kmod-noble-68` for one NoDrop I/O Guest case.
5. Use `make bench VM=<dedicated-performance-vm>` only when all configured NoDrop and comparison artifacts exist.
6. Preserve per-run stdout, stderr, status, workload output, dmesg delta, metrics, comparability labels, and small event samples.
7. Confirm invariant results and remove large capture artifacts unless retention was explicitly enabled.
8. Report initial and final module/process state. Module unload/reload is permitted benchmark setup and cleanup.

## Interpretation

- Keep global and targeted results explicitly labeled.
- Report seen, emitted/userspace success, drops, filtering, output bytes, and workload throughput together.
- Do not generalize from one kernel or one run.
- Treat missing artifacts, parser failures, kernel warnings, or cleanup failures as failed cases rather than silently dropping rows.
