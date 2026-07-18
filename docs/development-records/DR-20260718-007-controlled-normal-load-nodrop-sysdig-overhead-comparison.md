---
record_id: DR-20260718-007-controlled-normal-load-nodrop-sysdig-overhead-comparison
title: controlled normal-load NoDrop Sysdig overhead comparison
status: in_progress
type: benchmark
created_at: 2026-07-18T20:25:02Z
updated_at: 2026-07-18T21:47:08Z
branch: observability
base_commit: fe3c4323f7b0d5bc4a62171aa2edf56843928f9f
completion_commit: pending
risk_level: high
runtime_validation: normal-load smoke passed; ten-repeat formal batch completed but strict overhead acceptance failed on Sysdig kmod oracle completeness and CV
benchmark_phase: triage
benchmark_failure_gate: open
benchmark_blocker: normal-kmod-oracle-incomplete-001
benchmark_focused_evidence: pending
benchmark_focused_commit: pending
benchmark_complete_smoke_evidence: pending
benchmark_complete_smoke_commit: pending
benchmark_candidate_commit: pending
---

# Goal and success criteria

Measure NoDrop BPF and Sysdig overhead under a workload-scoped paced workload
with no intentional super-producer, without entering the
system-global/correction-109 path.

Success requires:

- a fixed `normal-1k` workload profile that emits one uniquely identifiable
  `pwrite64` event per millisecond for 10,000 events in each measured case;
- the four controlled modes `baseline`, `nodrop-targeted`,
  `sysdig-kmod-filtered`, and `sysdig-modern-bpf-filtered` on
  `nodrop-compare-68`, with one warm-up and ten seed-balanced repetitions;
- a successful four-mode smoke followed by a clean measured series;
- paired per-run workload-plus-collector CPU overhead, reported as relative
  percent and additional single-core percent, with workload/collector splits;
- exact NoDrop event conservation and zero loss/skip/filter/attach/invariant
  categories, complete common-event oracles, recorded Sysdig driver drops, and
  clean module/process/VM restoration; and
- results retained only as internal evidence and this development record, with
  no README/public-results publication.

# Scope and invariants

- In scope: the common-event oracle pacing option, the controlled-targeted
  runner and validator, VM/Make wiring for a locked normal-load entry point,
  focused tests, the bilingual developer benchmark contract, the benchmark
  Skill, and the resulting internal evidence.
- Explicitly excluded: system-global NoDrop, correction 109 and its impact
  tests, the global Sysdig formal matrix, `results-publish`, README performance
  sections, public claims, and unrelated benchmark workloads.
- Preserve the `eBPF -> typed kfunc -> per-thread buffer -> same-thread monitor`
  architecture and all ABI/generated files. No kernel or eBPF data-path change
  is planned.
- No module load, BPF attach, or Sysdig runtime is allowed on the physical
  Host. Runtime work uses only the disposable `nodrop-compare-68` Guest and its
  `clean` snapshot.
- Sysdig `proc.name` remains a userspace output filter while its driver ingests
  globally; this boundary must remain visible in evidence and interpretation.
- A crash, kernel warning, parser/oracle/conservation/cleanup/restoration
  failure, or `STOP_PENDING` stops the benchmark phase immediately with no
  direct retry.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `fe3c4323f7b0d5bc4a62171aa2edf56843928f9f` |
| Initial worktree | Clean at task start; this record was then created as the only untracked path. |
| Host environment | Ubuntu, Linux `6.8.0-110-generic`, x86-64 |
| Toolchain | Python `3.12.3`; GCC `13.3.0`; Clang `18.1.3`; CMake `3.28.3`; GNU Make `4.3` |
| Initial Host module/BPF/taint | `nodrop_bpf` absent; `scap` absent; no project collector process found; taint `0` |
| Initial collector/monitor | No NoDrop or Sysdig collector process found on the Host. |
| Initial VM/Guest/taint | `kmod-noble-68`, `nodrop-perf-68`, and `nodrop-compare-68` all `shut off` at `clean`; Guest kernel/taint will be captured by the VM runner before runtime. |

# Plan and key decisions

1. Add an absolute-clock, no-catch-up pacing option to the existing exact
   common-event oracle, then lock a separate `normal-1k` profile in the
   controlled-targeted runner and VM entry point.
2. Keep the existing burst profile and targets unchanged so historical
   super-producer evidence cannot be relabeled as normal-load evidence.
3. Use one producer thread, 10,000 events, and a 1,000-microsecond interval for
   measured cases. Smoke uses the same profile with a short event budget.
4. Snapshot cgroup CPU immediately before and after the workload window. Pair
   every tool row with the baseline row having the same `run_idx`; headline
   the difference between mode and baseline CPU-time/elapsed-time ratios as
   additional single-core percent and retain relative CPU percent plus
   workload/collector splits. Do not use paced throughput as the main
   performance conclusion.
5. Run focused compile/unit/static checks, then the dedicated four-mode smoke.
   Only after audited smoke evidence and a clean source commit, run ten balanced
   measured repetitions on `nodrop-compare-68`.
6. Reuse the pinned Sysdig `0.41.4` offline bundle already present under
   `/srv/kernel-module-lab/artifacts/nodrop_bpf/sysdig/`; the Guest target must
   verify it before execution.
7. Keep evidence internal. Do not publish benchmark results or add public
   README performance text.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-18 20:25 | `make dev-start TITLE="controlled normal-load NoDrop Sysdig overhead comparison" TYPE=benchmark RISK=high` followed by `make dev-check`. | Created and activated this record; `make dev-check` passed. |
| 2026-07-18 20:27 | Read root `AGENTS.md`, `nodrop-development-workflow`, `nodrop-benchmark`, and both benchmarking pages; inspected the controlled-targeted runner, common-event oracle, VM wiring, tests, Host/VM state, and existing Sysdig bundle. | Confirmed the existing workload is an unpaced burst and cannot answer the user request without a bounded runner change. |
| 2026-07-18 20:31 | Two parallel read-only audits compared extending `common_event_oracle` with reusing `latency_isolation`. | Both selected the common-event oracle because it preserves the existing cross-tool exact event oracle and requires the smaller safety surface. |
| 2026-07-18 20:33 | Recorded Host/toolchain/VM baseline and locked the `normal-1k` method before implementation. | Host taint `0`; modules absent; all lab VMs shut off at `clean`; approximately 96 GiB free; no runtime state changed. |
| 2026-07-18 20:39 | Implemented the pacing/profile contract, steady-window CPU snapshots, paired overhead outputs, normal-load VM entry point, Hook guard, and bilingual benchmark contract. | Syntax, shell, `git diff --check`, oracle workload tests, and Hook tests passed; focused runner/VM tests were then started. |
| 2026-07-18 20:40 | `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_controlled_targeted_comparison` | Failed only because the legacy validator fixture did not yet create the newly required `paired_overhead.tsv` and `overhead_summary.tsv`; no Guest/runtime state was changed. Correction `normal-profile-validator-fixture-001` opened for test-contract update. |
| 2026-07-18 20:45 | Re-ran focused tests after updating the fixture. Controlled runner (12/12), Hook (23/23), syntax, shell, and diff checks passed. The 79-test Lua VM-runner suite exposed an unset-variable failure in the extracted `validate_controlled_targeted_selection` fixture. | Fixed the new profile lookup to default safely when the function is tested in isolation; no Guest/runtime state was changed. Correction `normal-profile-hook-default-001` opened and fixed in `scripts/lab/run-vm.sh`. |
| 2026-07-18 20:48 | Added normal-profile assertions to the VM-runner and Hook tests and rechecked the pacing/oracle compatibility tests. | Focused code paths are ready for the complete local test pass; Guest execution remains pending. |
| 2026-07-18 20:55 | `cmake --build build --target nodrop_common_event_oracle -j$(nproc)`; `make check`; `make agent-check`. | Oracle build passed. `make check` and `make agent-check` passed; no Guest/runtime state changed. |
| 2026-07-18 21:01 | `make vm-build VM=kmod-noble-68` | PASS; Guest returned to `shut off`/`clean`, Host taint remained `0`. Evidence: `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260718T210124Z-fe3c432/`. |
| 2026-07-18 21:02 | `make smoke VM=kmod-noble-68` | PASS; module/collector lifecycle smoke completed and Guest returned to `shut off`/`clean`; Host taint remained `0`. Evidence: `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260718T210211Z-fe3c432/`. |
| 2026-07-18 21:04 | `make sysdig-bench-provision VM=nodrop-compare-68` | Refused with the expected immutable-artifact guard because the pinned bundle already exists at `/srv/kernel-module-lab/artifacts/nodrop_bpf/sysdig/0.41.4-7f09646f010f257f3854bc7a6cfbf432c85897d3/provision-v2/nodrop-compare-68`; no VM/runtime state changed. Correction `sysdig-provision-existing-immutable-001` recorded. |
| 2026-07-18 21:05 | Direct Host invocation of `provision-sysdig-bench.sh verify --bundle ...` | Refused because the bundle records Guest kernel `6.8.0-124-generic` while the Host is `6.8.0-110-generic`; this verifier is Guest-context-only. No retry was made; the VM-backed smoke path already performs the correct Guest verification. Correction `sysdig-host-verify-kernel-context-001` recorded. |
| 2026-07-18 21:10 | Read-only diff review by a parallel reviewer. | Identified and fixed exact-ten normal repeat locking, strict oracle/driver-drop completeness, achieved-rate gate, CPU-window elapsed denominator, overhead-CV classification, and controlled-output documentation wording before runtime comparison. |
| 2026-07-18 21:15 | Focused regression pass after the review fixes: Python compile, shell syntax, diff check, controlled runner (16/16), oracle workload (7/7), and Hook (23/23). | PASS. Burst profile keeps optional cgroup/paired accounting behavior; normal-1k alone is strict about steady-window overhead fields and exact ten repeats. |
| 2026-07-18 21:16 | A follow-up `py_compile` after tightening the normal stability validator failed with `IndentationError` at the newly added manifest gate. | The patch had one extra indentation level; corrected immediately before any runtime command. Correction `normal-validator-indent-001` recorded. |
| 2026-07-18 21:35 | Committed the focused candidate with `Dev-Record: DR-20260718-007-controlled-normal-load-nodrop-sysdig-overhead-comparison` at `2047d47b4a2d484053f5f93426b0b5c4e2881226`; reran the repository acceptance Hook checks during commit. | Source tree is clean; candidate is frozen for one normal-load complete smoke. |
| 2026-07-18 21:45 | `make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68` on the frozen candidate; audited `manifest.json`, `summary.tsv`, `paired_overhead.tsv`, `overhead_summary.tsv`, raw rows, runner log, and restoration evidence. | PASS. Profile is `normal-1k`; all eight rows succeeded; oracle ratio is 1.0; NoDrop conservation/drop fields are zero; both Sysdig modes report zero driver drops and complete oracle; overhead stability is `conclusive`; Guest/Host restoration is clean. Evidence: `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T213057Z-d71d0ac/`. Candidate is advanced to the formal phase without source changes. |
| 2026-07-18 21:47 | `make sysdig-targeted-normal-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=20260713` | The complete 4 warm-up + 40 measured matrix ran and all case lifecycle, dmesg, module, BPF, cgroup, and restoration checks were clean. The strict result gate failed: Sysdig kmod matched 99,964/100,000 oracle events (36 missing across 8/10 measured rows) despite driver drops `0`; NoDrop and Sysdig modern-BPF each matched 100,000/100,000. The overhead blocks also exceeded the 20% CV gate where recorded. No retry was launched. Evidence: `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T213453Z-29ea392/`. Correction `normal-kmod-oracle-incomplete-001` opened; benchmark returned to triage and candidate fields were reset. |

# Change summary

Added a profile-scoped controlled-targeted v2 benchmark contract. The existing
burst path remains available, while `normal-1k` uses monotonic absolute pacing,
one uniquely marked `pwrite64` per millisecond, exact normal smoke/formal
budgets, VM-backed Make targets, fail-closed Hook selection, steady-window
cgroup CPU deltas, paired relative and single-core percentages, explicit
oracle/drop completeness, CV classification, and bilingual developer/Skill
documentation. No kernel/eBPF data-path, ABI, generated table, README, or
public result changed.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Repeated before writes/commits; active record valid. |
| `cmake --build build --target nodrop_common_event_oracle -j$(nproc)` | pass | Local userspace oracle build. |
| `python3 scripts/tests/test_benchmark_workload_budget.py` | pass | 7/7 tests. |
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_controlled_targeted_comparison` | pass | Final focused run 16/16. |
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_codex_hook_guard` | pass | 23/23. |
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_lua_benchmark_vm_runner` | pass | 79/79. |
| `python3 -m py_compile ...`; `bash -n scripts/lab/run-vm.sh`; `git diff --check` | pass | Final focused syntax/shell/diff checks. |
| `make check` | pass | Full deterministic checks and documentation/link validation. |
| `make agent-check` | pass | Agent workflow checks. |
| `make workflow-heartbeat` | pass | 352 correction IDs checked after the formal failure was recorded. |
| `make vm-build VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260718T210124Z-fe3c432/` |
| `make smoke VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260718T210211Z-fe3c432/` |
| `make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T213057Z-d71d0ac/` |
| `make sysdig-targeted-normal-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=20260713` | fail/inconclusive | Complete batch retained at `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T213453Z-29ea392/`; strict gate rejected incomplete Sysdig kmod oracle and CV. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| normal-profile-validator-fixture-001 | failure | Existing controlled-targeted validator fixture failed after the output contract gained paired overhead artifacts. | The test fixture modeled the old v1 result bundle and omitted the two new required TSVs. | Update the fixture and assertions to create/validate the v2 normal/burst output contract; rerun focused tests. | Controlled runner unittest now 12/12. | test; promoted to `scripts/tests/test_controlled_targeted_comparison.py` |
| normal-profile-hook-default-001 | failure | Full Lua VM-runner unit suite returned 127 in the extracted controlled-selection function after adding the profile variable. | The test executes the shell function without the script's top-level variable initialization, so an unset profile was not safe under the test shell contract. | Use `${CONTROLLED_TARGETED_PROFILE:-burst}` in the function and add normal-profile target assertions. | Focused test now passes; no Guest/runtime state changed. | test; promoted to `scripts/lab/run-vm.sh` and `scripts/tests/test_lua_benchmark_vm_runner.py` |
| sysdig-provision-existing-immutable-001 | failure | Provision target refused to overwrite an existing pinned Sysdig bundle. | Provisioning is intentionally no-replace; this is an artifact-state guard, not a tool/runtime failure. | Verify and reuse the existing pinned bundle; do not delete or overwrite it. | Existing manifest path is present; Guest smoke will run the bundle verifier before capture. | none-with-reason; immutable artifact reuse is the safe in-scope resolution |
| sysdig-host-verify-kernel-context-001 | failure | Host-side bundle verification rejected the Guest-pinned bundle because Host and Guest kernels differ. | The verifier compares against the active runtime kernel and must run inside the matching disposable Guest. | Do not retry on Host; rely on the VM-backed target's Guest verifier. | No runtime state changed; `kmod-noble-68` smoke already restored cleanly. | none-with-reason; context-bound verifier behavior is intentional |
| normal-validator-indent-001 | failure | Python syntax check failed after adding the strict normal stability gate. | A validator block retained one extra indentation level. | Align the block and rerun focused syntax/unit tests. | Subsequent focused tests, `make check`, and commit Hooks passed; no Guest/runtime state changed. | test; promoted to `scripts/tests/controlled_targeted_comparison.py` |
| normal-kmod-oracle-incomplete-001 | failure | The ten-repeat formal batch returned `incomplete-overhead` after all 40 measured rows completed. | Sysdig kmod's userspace-filtered capture missed 36 of 100,000 expected workload events across 8/10 rows while reporting driver drops `0`; the batch also exceeded strict overhead CV limits. No NoDrop loss, kernel warning, parser crash, cleanup failure, or restoration failure occurred. | Preserve and report the first batch; do not retry or selectively replace rows. Any later attempt requires a new bounded hypothesis and acceptance decision. | `manifest.json`, `raw_runs.tsv`, `paired_overhead.tsv`, `overhead_summary.tsv`, and runner/restoration logs under `20260718T213453Z-29ea392`; measured rows: NoDrop 100000/100000, kmod 99964/100000, modern-BPF 100000/100000. | none-with-reason; this is measured comparison behavior already caught by the strict gate, not a workflow/code defect established in this task |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

The physical Host never loaded NoDrop/Sysdig modules or attached project BPF.
Host taint remained `0`, Host governors and CPU shield were restored, and Host
safety checks passed after every VM run. `kmod-noble-68` and
`nodrop-compare-68` both ended `shut off` at `clean`; the formal batch reports
all 40 measured rows with `cleanup_status=ok`, `module_loaded_after=0`, and
`dmesg_bad_count=0`. Guest final module inventory was empty and Guest taint was
`12288`, the expected module-load taint already represented in the retained
evidence before clean-snapshot restoration.

# Tests not run

- System-global NoDrop/Sysdig comparison, correction-109 impact tests,
  `results-publish`, `results-check`, Lua formal benchmark, and README/public
  performance updates: intentionally out of scope.
- No formal retry or selective row replacement was run after the strict
  normal-load batch failed.

# Risks and follow-up

- At 1,000 events/s the absolute CPU delta may be small relative to VM noise;
  paired raw values and CV must be retained and negative deltas must not be
  clipped.
- Sysdig driver ingestion remains global despite the userspace output filter;
  the experiment isolates the reported workload stream, not kernel-side scope.
- This experiment does not test or close correction 109 or system-global
  NoDrop behavior.
- The formal batch is diagnostic, not accepted: NoDrop's mean additional
  single-core occupancy was `0.984189%`, Sysdig kmod's diagnostic mean was
  `0.961346%`, and Sysdig modern-BPF's mean was `4.883651%`; the first two have
  high CV and kmod is additionally incomplete on the event oracle. These values
  must not be presented as a conclusive ranking.

# Completion

The workflow and one full ten-repeat normal-load batch are complete, but the
record remains `in_progress` in `triage` because the predeclared strict success
criteria were not met. The retained batch is suitable for a qualified
diagnostic report only. No public result was written, no retry was launched,
and all Host/Guest runtime state was restored.
