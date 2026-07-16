---
name: nodrop-benchmark
description: Prepare, run, validate, and report reproducible NoDrop BPF performance evidence. Use for Lua internal-overhead experiments, system-global NoDrop versus Sysdig kmod/modern-BPF comparisons, regression analysis, workload or runner changes, accepted-series audits, and public benchmark result publication.
---

# NoDrop Benchmark

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before benchmark setup, validation, or repository changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, and artifact or log path. Record benchmark comparability decisions when they are made.
3. Before completion, record final module/process state, retained and removed artifacts, unrun cases, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Workflow

1. After the active record is valid, read `AGENTS.md`, every applicable nested `AGENTS.md`, and `docs/developer/benchmarking.md`.
2. Record commit, kernel, CPU, toolchain, module state, free disk, workloads, modes, and comparison scope.
3. Run `make check`, `make vm-build VM=kmod-noble-68`, and `make smoke VM=kmod-noble-68` before a formal benchmark.
4. Use `make lua-bench-smoke VM=kmod-noble-68` for internal-overhead functional regression, then `make lua-bench VM=nodrop-perf-68 BENCH_REPEATS=10 BENCH_SEED=<seed>` for formal evidence.
5. Provision the pinned comparison bundle with `make sysdig-bench-provision VM=nodrop-compare-68`; provisioning may use the network, but formal execution must use only the verified offline bundle.
6. Run `make sysdig-bench-smoke VM=nodrop-compare-68` before `make sysdig-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=<seed>`. Do not use the deprecated `make bench*` aliases in new work.
7. Require the Sysdig matrix to remain `baseline`, `nodrop-global`, `sysdig-kmod`, and `sysdig-modern-bpf`. NoDrop must explicitly use `--uid all`; a global safety failure blocks the comparison and must not fall back to targeted capture.
8. Preserve every warm-up, measurement, failure row, stdout, stderr, workload output, dmesg delta, cgroup evidence, native-capture hash, oracle row, cleanup result, and Host/Guest restoration artifact.
9. Accept NoDrop only with zero drop/skip/filter/attach/invariant categories, final receipt/raw-line/threadlet conservation, and a 1.0 common-event oracle. Accept Nginx rows only when a manifest-authenticated case-owned document root passes HTTP 200 plus exact body identity and wrk reports zero non-2xx/3xx and socket errors. Preserve Sysdig missing events and reported drops as results, but fail startup, workload-validity, parse, artifact, or cleanup errors.
10. Publish with `make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...` only after both clean, conclusive, non-overwritable series carry accepted runner attestations; run `make results-check` afterward.
11. Report initial and final module/process/VM/taint state. Module unload/reload is permitted benchmark setup and cleanup only inside the disposable Guest.

## Interpretation

- Keep global and targeted results explicitly labeled.
- Report seen, emitted/userspace success, drops, filtering, output bytes, and workload throughput together.
- Treat `.buf` and `.scap` bytes only as native I/O cost; do not claim cross-format encoding efficiency.
- Report workload and collector CPU together because NoDrop same-thread monitor cost is charged to workload CPU while Sysdig daemon cost is charged to collector CPU.
- Do not generalize from one kernel or one run.
- Treat dirty source, partial matrices, fewer than ten repeats, inconclusive CV blocks, missing artifacts, parser failures, kernel warnings, attestation gaps, or cleanup failures as non-publishable rather than silently dropping rows.
