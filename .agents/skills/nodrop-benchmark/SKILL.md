---
name: nodrop-benchmark
description: Prepare, run, validate, and report reproducible NoDrop BPF performance evidence. Use for Lua internal-overhead experiments, controlled workload-filtered and paced normal-load NoDrop versus Sysdig comparisons, system-global NoDrop versus Sysdig kmod/modern-BPF comparisons, regression analysis, workload or runner changes, accepted-series audits, and public benchmark result publication.
---

# NoDrop Benchmark

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before benchmark setup, validation, or repository changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, and artifact or log path. Record benchmark comparability decisions when they are made.
3. Before completion, record final module/process state, retained and removed artifacts, unrun cases, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Phases and hard stops

Keep these active-record fields current for benchmark work:

```yaml
benchmark_phase: triage|focused|complete-smoke|formal|publication|not-applicable
benchmark_failure_gate: open|clear
benchmark_blocker: <correction-id>|none
benchmark_focused_evidence: pending|<durable-artifact-path>
benchmark_focused_commit: pending|<source-commit>
benchmark_complete_smoke_evidence: pending|<durable-artifact-path>
benchmark_complete_smoke_commit: pending|<source-commit>
benchmark_candidate_commit: pending|SELF|<frozen-source-commit>
```

1. On any native crash, verifier/kernel warning, parser failure, conservation mismatch, cleanup failure, restoration failure, or unexplained invariant, stop the current phase immediately. Set `benchmark_phase: triage`, open the failure gate, record the correction ID, reset both evidence/commit pairs and the candidate to `pending`, and do not launch another complete or formal matrix.
2. Before rerunning, preserve the first failure and add the missing discriminating evidence. Native failures require the available core, signal/register/FS/GS/XSTATE, mappings, journal and dmesg boundary; parser failures require the exact raw input before parsing. A later PASS is a counterexample, not a replacement for the failure. A run performed before evidence capture and the reproducer contract are ready is not admissible focused evidence.
3. Define every reproducer before execution: one falsifiable hypothesis, one runtime oracle, exact mode/workload, maximum cases/attempts, and a wall-clock budget. Start Sysdig comparison diagnosis with exactly one smoke mode and one workload. If evidence proves a sequence-dependent trigger, expand one dimension at a time under a newly recorded hypothesis, oracle and bound; never escalate to the complete 40-row smoke or 220-case formal matrix. Budget exhaustion leaves the task in `triage` with the failure gate open and requires a newly justified bounded experiment.
4. Clear the failure gate only after a focused pre-fix failure or equivalent discriminator, the confirmed root cause, the fix, and a post-fix focused oracle are recorded. An adjacent defect does not close the original correction.
5. Enter `complete-smoke` only with a clear failure gate, no blocker, concrete focused evidence and the commit that produced it. Open the phase in a clean commit with `benchmark_candidate_commit: SELF`; the Hook permits one complete smoke and requires the current source to differ from the focused commit only in the active record. Audit every failure and restoration artifact, then stop before advancing. Any failure returns to `triage`, opens the failure gate, records a blocker, and resets complete-smoke evidence/commit and the candidate to `pending`.
6. After an audited complete-smoke PASS, make one record-only formal-transition commit: record its durable evidence, set `benchmark_complete_smoke_commit` and replace `SELF` with that actual frozen candidate hash. The Hook requires HEAD to be source-equivalent to that candidate except for the active record and rejects later source changes or a stale formal phase. Any kernel, monitor, runner, workload, validator, provision, or benchmark-contract change invalidates the candidate.
7. Treat the predeclared Lua and system-global Sysdig runs as one formal batch on the same candidate without repository changes. Audit the first suite from its durable out-of-tree evidence before starting the second, but do not edit the repository between them. Update the record after both suites complete or immediately after the first failure. A failure returns to `triage`, opens the gate, resets the candidate to `pending`, and forbids direct retry or selective row replacement.
8. Advance to `publication` only after both series are accepted and audited, retaining the actual frozen source commit in the record. Do not automatically chain any other long-run phases in one uninterrupted turn: audit and record the completed phase before authorizing the next. For crash, core, monitor-context, or restoration work, also load `nodrop-kernel-debug` and keep the investigation in the coordinating Agent unless the user explicitly delegates it.

## Workflow

1. After the active record is valid, read `AGENTS.md`, every applicable nested `AGENTS.md`, and `docs/developer/benchmarking.md`.
2. Record commit, kernel, CPU, toolchain, module state, free disk, workloads, modes, and comparison scope.
3. Apply the development workflow's proportional-validation rule. Skill/Hook/record maintenance does not advance a benchmark phase and does not itself justify a build, VM run, complete smoke, formal matrix, publication, or repeated repository-wide acceptance gate.
4. Run `make check`, `make vm-build VM=kmod-noble-68`, and `make smoke VM=kmod-noble-68` before opening the complete-smoke phase.
5. Use `make lua-bench-smoke VM=kmod-noble-68` for internal-overhead functional regression. Run `make lua-bench VM=nodrop-perf-68 BENCH_REPEATS=10 BENCH_SEED=<seed>` only from the clean formal candidate.
6. Provision the pinned comparison bundle with `make sysdig-bench-provision VM=nodrop-compare-68`; provisioning may use the network, but formal execution must use only the verified offline bundle.
7. Use both `SYSDIG_BENCH_SMOKE_MODES=<one-mode>` and `SYSDIG_BENCH_SMOKE_WORKLOADS=<one-workload>` for focused diagnosis. Run the unscoped `make sysdig-bench-smoke VM=nodrop-compare-68` only in the complete-smoke phase, then run `make sysdig-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=<seed>` only in the formal phase. Do not use the deprecated `make bench*` aliases in new work.
8. For the system-global suite, require the matrix `baseline`, `nodrop-global`, `sysdig-kmod`, and `sysdig-modern-bpf`. NoDrop must explicitly use `--uid all`; a global safety failure blocks the comparison and must not fall back to targeted capture.
9. For the separately authorized burst-oriented controlled-targeted suite, use only its fixed `common_event_oracle` workload and modes (`baseline`, `nodrop-targeted`, `sysdig-kmod-filtered`, `sysdig-modern-bpf-filtered`) through `make sysdig-targeted-bench-smoke`/`make sysdig-targeted-bench`. NoDrop must use `--mode targeted --name <comm>` and must not enter the global stop-pending/bpftool armed-map resolver. Sysdig's `proc.name=<comm>` is a userspace output filter in 0.41.4; record driver-global events/drops separately and never describe it as kernel-side targeted capture.
10. Keep the independent workload-scoped paced/no-intentional-super-producer suites on distinct profiles. `normal-1k` runs only through `make sysdig-targeted-normal-bench-smoke`/`make sysdig-targeted-normal-bench`, records `oracle_interval_us=1000` and `oracle_target_events_per_sec=1000.000000`, uses one thread with 100 smoke or exactly 60,000 formal marked `pwrite64` calls, and remains sealed when inconclusive. `normal-5k` runs only through `make sysdig-targeted-normal-5k-bench-smoke`/`make sysdig-targeted-normal-5k-bench`, records `oracle_interval_us=200` and `oracle_target_events_per_sec=5000.000000`, and uses one thread with 300 smoke or exactly 300,000 formal calls. Both use monotonic absolute deadlines without catch-up, approximately sixty-second formal cases, one warm-up per mode, exactly ten seed-balanced measured runs, zero retries, formal achieved-rate ratio `0.80–1.20`, smoke ratio `0.50–1.50`, and `noise_mutation=none`; this does not claim the Guest has no ambient producer. Never aggregate paced profiles with each other or with the burst `common_event_oracle` series. Sysdig ingestion remains global, NoDrop remains targeted, and these suites must not invoke `nodrop-global`, `--uid all`, the system-global runner, or correction-109 stop-pending resolution.
11. Use the profile-scoped `nodrop.benchmark.controlled-targeted/v4` manifest with `oracle_profile` as the discriminant (`burst`, `normal-1k`, or `normal-5k`). Paced normal profiles emit only `manifest.json`, `raw_runs.tsv`, `summary.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, `paired_overhead.tsv`, `overhead_summary.tsv`, and per-case logs; `common_event_oracle.tsv` and `artifact_manifest.json` belong to the system-global suite. NoDrop requires `oracle_success_ratio == 1.0` with its existing conservation and zero-loss gates. For either paced normal profile, a Sysdig filtered-output row requires `oracle_success_ratio >= 0.999`, `oracle_duplicates=0`, `oracle_unexpected=0`, and `driver_drops=0`; preserve the exact ratio and missing count. The burst profile retains its prior diagnostic missing/drop semantics. Only `extra_single_core_pct_cv > 0.20` marks a paced normal mode `inconclusive-cv`; `relative_overhead_pct` and its CV are diagnostic only. Retain all paired rows, do not selectively rerun or publish an inconclusive block, and require any rerun to be a fresh complete four-mode batch with warm-ups and exactly ten measured repetitions. No controlled-targeted profile is an input to `make results-publish`, the system-global accepted-series validator, or README performance claims unless a separate task explicitly changes those publication contracts.
12. Preserve every warm-up, measurement, failure row, stdout, stderr, workload output, dmesg delta, cgroup evidence, native-capture hash, oracle row, cleanup result, and Host/Guest restoration artifact.
13. Accept NoDrop only with zero drop/skip/filter/attach/invariant categories, final receipt/raw-line/threadlet conservation, and a 1.0 common-event oracle. Accept Nginx rows only when a manifest-authenticated case-owned document root passes HTTP 200 plus exact body identity and wrk reports zero non-2xx/3xx and socket errors. Preserve Sysdig missing events and reported drops as results, but fail startup, workload-validity, parse, artifact, or cleanup errors.
14. Publish with `make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...` only after both clean, conclusive, non-overwritable Lua and system-global Sysdig series carry accepted runner attestations; run `make results-check` afterward.
15. Report initial and final module/process/VM/taint state. Module unload/reload is permitted benchmark setup and cleanup only inside the disposable Guest.

## Interpretation

- Keep global and targeted results explicitly labeled.
- Treat a controlled workload-filtered comparison as deliberate factor isolation, not a defect; state its exact workload identity and the Sysdig userspace-filter/driver-global boundary.
- For each paced normal profile, pair every non-baseline row with the baseline row having the same `run_idx`. Use steady-window `workload CPU + collector CPU` as the primary CPU cost; report `100 * (C_mode - C_baseline) / C_baseline` as diagnostic relative CPU overhead and `100 * ((C_mode / T_mode) - (C_baseline / T_baseline))` as additional single-core occupancy percentage points. `paired_overhead.tsv` must retain both `mode_workload_elapsed_us` and `baseline_workload_elapsed_us`. Preserve workload and collector lifecycle CPU separately, use achieved event rate only as a pacing-validity gate, and apply the 20% CV stability gate only to additional single-core occupancy.
- Report seen, emitted/userspace success, drops, filtering, output bytes, and workload throughput together.
- Treat `.buf` and `.scap` bytes only as native I/O cost; do not claim cross-format encoding efficiency.
- Report workload and collector CPU together because NoDrop same-thread monitor cost is charged to workload CPU while Sysdig daemon cost is charged to collector CPU.
- Do not generalize from one kernel or one run.
- Treat dirty source, partial matrices, fewer than ten repeats, inconclusive CV blocks, missing artifacts, parser failures, kernel warnings, attestation gaps, or cleanup failures as non-publishable rather than silently dropping rows.
