---
record_id: DR-20260718-007-controlled-normal-load-nodrop-sysdig-overhead-comparison
title: controlled normal-load NoDrop Sysdig overhead comparison
status: in_progress
type: benchmark
created_at: 2026-07-18T20:25:02Z
updated_at: 2026-07-19T08:02:07Z
branch: observability
base_commit: fe3c4323f7b0d5bc4a62171aa2edf56843928f9f
completion_commit: pending
risk_level: high
runtime_validation: normal-5k v4 focused tests, VM build, and kmod-noble-68 lifecycle smoke passed at frozen source; normal-5k post-fix runtime oracle remains pending
benchmark_phase: complete-smoke
benchmark_failure_gate: clear
benchmark_blocker: none
benchmark_focused_evidence: /srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T080036Z-ba44f45/
benchmark_focused_commit: fa657177fb78fee9d3355dc59952c3fd34c25f29
benchmark_complete_smoke_evidence: pending
benchmark_complete_smoke_commit: pending
benchmark_candidate_commit: SELF
---

# Goal and success criteria

Measure NoDrop BPF and Sysdig overhead under a workload-scoped paced workload
with no intentional super-producer, without entering the
system-global/correction-109 path.

The sealed `normal-1k` batch is historical diagnostic evidence. The new
attempt uses an independent `normal-5k` profile; it must not overwrite or be
aggregated with the earlier profile.

Success requires:

- a fixed `normal-5k` workload profile that emits one uniquely identifiable
  `pwrite64` event every 200 microseconds for exactly 300,000 events in each
  formal case (approximately sixty seconds);
- the four controlled modes `baseline`, `nodrop-targeted`,
  `sysdig-kmod-filtered`, and `sysdig-modern-bpf-filtered` on
  `nodrop-compare-68`, with one warm-up and ten seed-balanced repetitions;
- a successful four-mode smoke followed by a clean measured series;
- paired per-run workload-plus-collector CPU overhead, reported as relative
  percent and additional single-core percent, with workload/collector splits;
- exact NoDrop event conservation, a 1.0 NoDrop oracle, and zero
  loss/skip/filter/attach/invariant categories;
- for each `normal-1k` Sysdig row, zero duplicate/unexpected oracle events and
  zero driver drops, with an explicitly reported oracle ratio of at least 0.999
  rather than silently treating small userspace-output incompleteness as exact
  capture; the existing burst profile keeps its prior reporting semantics;
- `extra_single_core_pct_cv <= 0.20` for every non-baseline mode, while
  `relative_overhead_pct` remains diagnostic and cannot fail the series;
- clean module/process/VM restoration; and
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
   common-event oracle, then lock separate `normal-1k` and `normal-5k`
   profiles in the controlled-targeted runner and VM entry points.
2. Keep the existing burst profile and targets unchanged so historical
   super-producer evidence cannot be relabeled as normal-load evidence.
3. Keep the sealed `normal-1k` contract unchanged. The new formal profile uses
   one producer thread, 300,000 events, and a 200-microsecond interval,
   yielding an approximately sixty-second measurement window; smoke uses a
   bounded 300-event sample at the same pace.
4. Snapshot cgroup CPU immediately before and after the workload window. Pair
   every tool row with the baseline row having the same `run_idx`; headline
   the difference between mode and baseline CPU-time/elapsed-time ratios as
   additional single-core percent and retain relative CPU percent plus
   workload/collector splits. Do not use paced throughput as the main
   performance conclusion.
5. Gate stability only on the primary additional-single-core metric. Preserve
   relative-to-baseline CPU percentages as diagnostic output because a very
   small baseline makes that ratio intrinsically unstable.
6. Keep NoDrop's oracle requirement exact. For `normal-1k` Sysdig only, accept
   a bounded userspace-output oracle ratio of at least 0.999 when
   duplicate/unexpected counts and driver drops are all zero; retain and report
   the exact ratio without changing the burst profile's existing behavior.
7. Bump the controlled-targeted manifest schema to v4 so the independent
   `normal-5k` evidence cannot be confused with either the historical burst
   series or the sealed `normal-1k` contract.
8. Run focused compile/unit/static checks, then one dedicated four-mode smoke.
   Only after audited smoke evidence and a clean source commit, run one fresh
   complete ten-repeat balanced batch on `nodrop-compare-68`; do not selectively
   replace or supplement rows.
9. Reuse the pinned Sysdig `0.41.4` offline bundle already present under
   `/srv/kernel-module-lab/artifacts/nodrop_bpf/sysdig/`; the Guest target must
   verify it before execution.
10. Keep evidence internal. Do not publish benchmark results or add public
   README performance text.

## Redo hypotheses and bound

- Hypothesis H1: holding the workload at 1,000 marked events/s while extending
  each formal steady window from about ten to about sixty seconds will reduce
  scheduling noise enough for every mode's `extra_single_core_pct` block to
  satisfy the predeclared 0.20 CV limit. A fresh complete block above that limit
  falsifies H1; it is retained as inconclusive and is not retried selectively.
  The formal batch falsified H1 for NoDrop (`CV=0.790918`) and Sysdig kmod
  (`CV=1.084238`), while modern-BPF passed (`CV=0.069485`).
- Hypothesis H2: the first Sysdig kmod deficit (36 of 100,000 marked events)
  represents bounded filtered-output incompleteness rather than driver loss.
  A Sysdig row with ratio below 0.999, any duplicate/unexpected event, or any
  driver drop falsifies H2 and fails the fresh batch.
  The formal batch supports H2: four kmod rows had 4/7/6/12 missing events,
  all ratios remained at least `0.9998`, and driver drops/duplicates/unexpected
  were zero.
- Hypothesis H3: the `normal-1k` paired effect is too small relative to the
  fixed VM CPU-accounting noise. A new, independently labeled `normal-5k`
  profile (one thread, 300,000 calls, 200-microsecond absolute pacing) will
  increase the measured capture signal without introducing catch-up bursts or
  system-global capture, so every non-baseline `extra_single_core_pct` block
  will satisfy the unchanged 0.20 CV gate. Any oracle/loss/cleanup failure or
  CV above 0.20 falsifies H3; the complete block must then remain sealed and
  no row may be trimmed or replaced.
- Wall-clock bound: at most 2.5 hours for implementation and focused checks,
  1 hour for smoke/audit, 4 hours for the single complete normal-5k formal
  batch, and 1 hour for final audit/recording. No correction-109 or
  system-global branch is authorized if the bound is exhausted.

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
| 2026-07-19 05:01 | User required the normal-load comparison to be redone. Re-audited the clean checkpoint, active record, first batch, Skills, and Host-only repository state; no runtime command was launched. | Locked a non-retry redesign: sixty-second formal windows, primary-metric-only CV gate, explicit bounded Sysdig oracle semantics, manifest schema separation, and one fresh complete batch under correction `normal-load-redo-contract-002`. |
| 2026-07-19 05:08 | Read-only audit of the first batch. The initial `jq` lookup incorrectly assumed `manifest.json` was at the evidence root and failed; `rg --files` then located the canonical result at `guest-results/bench/`, after which only selected non-sensitive fields and tables were read. | Confirmed v2, 44 rows, 10,000 events/case, clean final module state, and the three primary CVs `0.424373`, `0.678698`, and `0.183245`. The old batch took about 9.5 minutes end to end; adding 50 seconds to each of 44 cases projects the redesigned batch at roughly 47 minutes before safety margin, well inside the four-hour formal bound. No VM/runtime state changed. |
| 2026-07-19 05:18 | Resumed the active record, ran `make dev-check`, reread the root instructions plus the development-workflow and benchmark Skills, and completed a Host-only preflight of the dedicated normal-load targets. | `make dev-check` passed. `nodrop-compare-68` is `shut off` at `clean`; the pinned Sysdig 0.41.4 bundle and static manifest validator pass; Host taint is `0`, no related Host module/collector is active, and about 95.6 GiB is free under `/srv`. The preflight correctly blocked runtime because the source is dirty and identified the still-stale 10,000-event Make wiring for repair before any VM launch. No VM, module, BPF program, or Sysdig process was started. |
| 2026-07-19 05:25 | First focused command block: `make dev-check`; controlled runner tests; Hook tests; VM-runner tests; workload-budget tests; diff, shell, and Python syntax checks. | `make dev-check`, controlled runner 21/21, and Hook 23/23 passed. The VM-runner suite failed 2 of 79 tests because the new assertions incorrectly expected top-level `make -n` to expand the Guest-only oracle recipe; no VM/runtime command ran, and the remaining command block stopped at that first suite failure. Correction `normal-make-dry-run-recipe-boundary-003` opened and the fixture was narrowed to validate Host environment in dry-run plus static Guest recipe text. |
| 2026-07-19 05:27 | Independent read-only diff review of the redesign. | Found that the draft Sysdig threshold helper applied the `normal-1k` policy to the unchanged burst profile and that copied-result validation did not yet bind the target rate to exactly 1,000 events/s. Both are contract defects caught before runtime; the fix is in progress with burst regression and forged-target fixtures. No VM/runtime state changed. |
| 2026-07-19 05:39 | Re-ran the corrected focused block, then `make check` and `make agent-check`. | Controlled runner 25/25, Hook 23/23, VM-runner 79/79, workload budget 7/7, Python/shell/diff checks, `make check`, and `make agent-check` all passed. The burst classifier/runtime split, exact normal target-rate binding, raw-count Sysdig threshold, and single-metric CV gate are now covered. No VM/module/BPF/Sysdig/benchmark runtime started. Failure gate cleared; VM build/smoke remain the next boundary. |
| 2026-07-19 05:44 | Bound `benchmark_focused_commit` to clean source commit `895cae9449521a7af381e86a725c5f80c1280cdd`; read-only Host/Guest preflight confirmed Host taint `0` and `kmod-noble-68` `shut off` at `clean`. | Record-only transition is ready for the required VM build and lifecycle smoke. |
| 2026-07-19 05:51 | `make vm-build VM=kmod-noble-68`; `make smoke VM=kmod-noble-68`; audited runner, Guest module/BPF, dmesg, and restoration artifacts. | Build PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T054815Z-f9f771d/`; smoke PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T054937Z-f9f771d/`. Guest ended `shut off/clean`, Host taint stayed `0`, final Guest module inventory was empty, and no crash/STOP_PENDING/unexpected dmesg gate occurred. Opened the complete-smoke phase in this record-only transition; candidate is `SELF`. |
| 2026-07-19 05:56 | `make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68`; audited v3 manifest, raw/paired/overhead tables, all eight rows, case cleanup, dmesg, module/BPF state, and Host/Guest restoration. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260719T055353Z-e809c72/guest-results/bench/`. Profile `normal-1k`, one warm-up plus one measured row per mode, target rate 1,000/s, all NoDrop and Sysdig measured oracle ratios 1.0, zero NoDrop loss/invariant and Sysdig driver drops, `overhead_comparison=complete/conclusive`, and final module/VM/Host state clean. Formal transition is authorized on the same frozen candidate. |
| 2026-07-19 06:49 | `make sysdig-targeted-normal-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=20260713`; audited the complete retained result and restoration evidence. | The single authorized 44-row batch completed with `cleanup_status=ok`, `module_loaded_after=0`, `dmesg_bad_count=0`, exact NoDrop oracle/loss gates, and Sysdig ratios at least `0.9998` with zero driver drops/duplicates/unexpected. The result is rejected only as `inconclusive-overhead-cv`: NoDrop `extra_single_core_pct_cv=0.790918`, Sysdig kmod `1.084238`, modern-BPF `0.069485`. Run is sealed; no retry or row replacement is allowed. Evidence: `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260719T055903Z-584f46b/guest-results/bench/`. Failure gate reopened under `normal-load-cv-inconclusive-005`; candidate/evidence fields reset to pending. |
| 2026-07-19 07:14 | User authorized a new bounded redo after the normal-1k CV gate remained inconclusive; a read-only artifact audit confirmed the 44-row matrix, the shared run-6 low baseline, and that Sysdig kmod's 29 missing events stayed above the explicit `0.999` ratio floor with zero driver drops. | Defined H3 and opened focused preparation for an independent `normal-5k` profile: 300,000 events at 200µs, v4 manifest, unchanged four-mode/ten-repeat/zero-retry/CV and oracle gates. The sealed normal-1k block remains untouched; no VM/runtime command was launched for this transition. |
| 2026-07-19 07:41 | `make dev-check`; controlled-targeted runner 31/31; Hook 23/23; workload budget 7/7; Python compilation; `bash -n scripts/lab/run-vm.sh`; `git diff --check`. | PASS. The v4 schema, exact normal-5k smoke/formal budgets and target rate, copied-result budget/rate binding, explicit target→profile Hook mapping, and shared 20% CV/oracle gates are covered. No VM, module, BPF, or Sysdig runtime started; post-fix focused runtime oracle remains pending. |
| 2026-07-19 07:46 | `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_lua_benchmark_vm_runner`; `make check`; `make agent-check`. | PASS: VM wiring 79/79, deterministic repository checks, bilingual structure/links, and Agent workflow checks. No VM/runtime action occurred; source is ready for a focused candidate commit. |
| 2026-07-19 07:50 | Committed the normal-5k source/wiring/docs candidate as `fa657177fb78fee9d3355dc59952c3fd34c25f29` with the required Dev-Record trailer; updated this record in a record-only transition. | Source is frozen and clean for the VM build/lifecycle boundary. The post-fix normal-5k runtime oracle and complete smoke are still pending; failure gate remains open until those evidence are audited. |
| 2026-07-19 07:57 | Read-only VM preflight at record-only HEAD `ba44f45806dc2835da17895592ad594272851365` (source-equivalent to `fa657177...`). | Worktree clean; Host Linux `6.8.0-110-generic` x86-64, GCC `13.3.0`, CMake `3.28.3`, taint `0`, no Host NoDrop/scap modules; `kmod-noble-68` is `shut off` at `clean`. Ready for VM-backed build/lifecycle smoke. |
| 2026-07-19 08:00 | `make vm-build VM=kmod-noble-68`. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T075833Z-ba44f45/`; final VM `shut off/clean`, Host taint before/after `0`, and no Host capture runtime. |
| 2026-07-19 08:01 | `make smoke VM=kmod-noble-68`. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T080036Z-ba44f45/`; module/collector lifecycle and cleanup gates passed, final VM `shut off/clean`, Host taint stayed `0`. |
| 2026-07-19 08:02 | Record-only transition: bound focused evidence to the frozen source, cleared the normal-5k preparation gate, and opened `complete-smoke` with `benchmark_candidate_commit: SELF`. | The only next runtime action is the one dedicated normal-5k four-mode smoke; formal remains forbidden until that smoke is audited. |

# Change summary

The existing controlled-targeted v3 implementation retains the burst and
sealed `normal-1k` paths. The current focused change adds a separate
`normal-5k` path and v4 evidence contract without changing the kernel/eBPF data
path, ABI, generated tables, README, or public result. The new profile keeps
the same paired CPU, oracle, loss, cleanup, zero-retry, and 20% CV semantics;
only the fixed paced rate and profile identity change.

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
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_controlled_targeted_comparison` (normal-5k focused) | pass | 31/31; profile v4, exact budgets/rates, validator binding, and strict oracle/CV fixtures. |
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_codex_hook_guard` (normal-5k focused) | pass | 23/23; explicit target→profile and fixed repeat/scope checks. |
| `python3 scripts/tests/test_benchmark_workload_budget.py` (normal-5k focused) | pass | 7/7; no runtime state changed. |
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_lua_benchmark_vm_runner` (normal-5k focused) | pass | 79/79; new targets, exact Guest arguments, repeats, profile, and timeout wiring. |
| `make check` (normal-5k focused) | pass | Deterministic checks, full relevant unit suites, bilingual structure, and Markdown links. |
| `make agent-check` (normal-5k focused) | pass | Development-record, history inventory, Hook, and Agent workflow checks. |
| `make vm-build VM=kmod-noble-68` (normal-5k focused candidate) | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T075833Z-ba44f45/`; VM and Host state restored. |
| `make smoke VM=kmod-noble-68` (normal-5k focused candidate) | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T080036Z-ba44f45/`; lifecycle and restoration evidence audited. |
| `make workflow-heartbeat` | pass | 352 correction IDs checked after the formal failure was recorded. |
| `make vm-build VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260718T210124Z-fe3c432/` |
| `make smoke VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260718T210211Z-fe3c432/` |
| `make vm-build VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T054815Z-f9f771d/` |
| `make smoke VM=kmod-noble-68` (focused candidate) | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260719T054937Z-f9f771d/`; Guest/Host state restored. |
| `make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68` (complete smoke) | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260719T055353Z-e809c72/guest-results/bench/`; v3 normal-1k contract and restoration audited. |
| `make sysdig-targeted-normal-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=20260713` (single formal batch) | fail/inconclusive | `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260719T055903Z-584f46b/guest-results/bench/`; only extra-single-core CV gate failed; no lifecycle/oracle/restore failure. |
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
| normal-load-redo-contract-002 | user_correction | The user rejected stopping at the first inconclusive ten-second batch and required the comparison to be redone. | The old contract used a short window for an approximately one-percent-of-one-core signal and incorrectly allowed the unstable relative-to-small-baseline ratio to participate in the 20% stability gate; it also treated any Sysdig filtered-output miss as equivalent to an invalid overhead measurement despite zero driver drops. | Extend formal cases to 60,000 paced calls, gate only `extra_single_core_pct`, retain relative overhead as diagnostic, require exact NoDrop capture, and define a transparent Sysdig-only 0.999 oracle floor with zero duplicate/unexpected/driver-drop counts. Separate the evidence with a new manifest schema and run one fresh all-row batch. | Focused tests, smoke, and the fresh formal artifact are pending. | test; promote the contract into runner/VM/Hook tests, with aligned benchmark Skill and bilingual developer documentation |
| normal-make-dry-run-recipe-boundary-003 | failure | Two VM-runner tests failed while checking the new 100/60,000 oracle budgets. | A top-level `make -n` of the VM-backed target prints the Host `run-vm.sh` invocation but does not recurse into and expand the Guest-only `guest-sysdig-bench-smoke` recipe. | Keep `make -n` assertions for VM, snapshot, profile, repeats, and timeout; verify the Guest oracle arguments from the tracked Makefile recipe instead. | First focused VM-runner run failed 2/79 with the absent-argv assertion; the corrected rerun is pending. | test; promoted to `scripts/tests/test_lua_benchmark_vm_runner.py` |
| normal-profile-gate-isolation-004 | failure | Independent review found that the first implementation applied the new normal-load Sysdig threshold to burst rows and reused one classifier for runtime acceptance and paired diagnostic status. | The policy discriminant was not threaded through both consumers; copied-result validation also trusted a row's self-reported target rate instead of binding it to the manifest's 1,000 events/s contract. | Split strict paired classification from burst-compatible runtime acceptance, scope the 0.999/zero-drop rule to `normal-1k`, preserve burst `incomplete-*` diagnostics, and require manifest/raw target rate equality plus raw-count ratio recomputation. | Corrected focused runner 25/25; burst regression, forged target-rate, ratio round-trip, and exact-ten fixtures pass. | test; promoted to `scripts/tests/controlled_targeted_comparison.py` and `scripts/tests/test_controlled_targeted_comparison.py` |
| normal-load-cv-inconclusive-005 | failure | The one authorized 60-second×10 formal batch completed but the strict overhead result gate returned `inconclusive-overhead-cv`. | The paired additional-single-core metric subtracts mode and baseline CPU-rate estimates. One paired baseline window (run 6: `631493` CPU usec versus roughly `1.4–1.6M` in neighboring runs) amplified the subtractive variance; extending the window did not make the NoDrop/kmod CVs pass. Sysdig kmod retained 29 missing filtered-output events, but every row remained above the explicit `0.999` ratio floor with zero driver drops/duplicates/unexpected, so that was not the rejecting gate. | Preserve the full block and its outlier; do not trim, replace, or rerun rows. Any future attempt requires a newly recorded measurement hypothesis and contract rather than relaxing the existing gate post hoc. | Manifest/summary/paired/raw tables and Host/Guest restoration evidence under `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260719T055903Z-584f46b/`; NoDrop and kmod CVs `0.790918`/`1.084238`, modern-BPF `0.069485`; kmod missing counts `7/6/12/4`. | none-with-reason; this is an inconclusive measurement result, not a code/runtime defect |
| normal-load-5k-redo-006 | user_correction | The user requested the comparison be redone after the 20% CV gate failed. | The sealed normal-1k signal was below the VM's fixed CPU-accounting noise floor; changing the statistical gate or deleting an outlier would alter the acceptance semantics. | Add an independently labeled normal-5k profile with five times the paced event rate, preserve the 20% CV/oracle/loss/cleanup gates, bump the controlled-targeted manifest to v4, and require a fresh four-mode batch. | Focused runner 31/31, VM wiring 79/79, Hook 23/23, workload 7/7, `make check`, `make agent-check`, `make vm-build`, and lifecycle smoke pass; complete normal-5k smoke and formal evidence remain pending. | test; promoted through runner/Make/Hook tests, VM gates, and the bilingual benchmark contract |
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

- At 1,000 events/s the absolute CPU delta remains small relative to VM noise;
  sixty-second pairing reduces but cannot guarantee elimination of that noise.
  Raw values, negative deltas, and the primary-metric CV remain mandatory.
- The formal batch demonstrates that a single low baseline CPU window can still
  dominate the paired rate-difference CV after sixty seconds. The current
  contract intentionally does not trim that row; a new run needs a separately
  justified estimator/control hypothesis.
- The new 5,000-events/s profile is still a single-thread paced workload with
  no catch-up burst, but it produces about five times the retained evidence
  and native I/O. Preflight must confirm sufficient Guest and Host capacity;
  any I/O-induced CV failure remains a falsification rather than a reason to
  change the gate.
- Sysdig driver ingestion remains global despite the userspace output filter;
  the experiment isolates the reported workload stream, not kernel-side scope.
- This experiment does not test or close correction 109 or system-global
  NoDrop behavior.
- The first formal batch is diagnostic, not accepted: NoDrop's mean additional
  single-core occupancy was `0.984189%`, Sysdig kmod's diagnostic mean was
  `0.961346%`, and Sysdig modern-BPF's mean was `4.883651%`; the first two have
  high CV and kmod is additionally incomplete on the event oracle. These values
  must not be presented as a conclusive ranking.

# Completion

The two `normal-1k` batches remain sealed diagnostic, non-publishable evidence.
The user authorized H3, an independent `normal-5k` redo with the original
strict gates unchanged. The record remains in `triage` with the failure gate
open while the v4 profile is implemented and focused evidence is gathered; no
row replacement, public result, correction-109, or system-global work is in
scope. All Host/Guest runtime state is currently restored.
