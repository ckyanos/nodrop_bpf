---
record_id: DR-20260718-003-controlled-targeted-nodrop-sysdig-performance-comparison
title: Controlled targeted NoDrop Sysdig performance comparison
status: in_progress
type: benchmark
created_at: 2026-07-18T10:59:14Z
updated_at: 2026-07-18T13:03:11Z
branch: observability
base_commit: cdb9b48e35d9289f41d08f5fc20f4ae82bd5e318
completion_commit: pending
risk_level: high
runtime_validation: controlled-targeted smoke passed; formal matrix completed but rejected by CV gate
benchmark_phase: triage
benchmark_failure_gate: open
benchmark_blocker: controlled-formal-throughput-cv-127
benchmark_focused_evidence: pending
benchmark_focused_commit: pending
benchmark_complete_smoke_evidence: pending
benchmark_complete_smoke_commit: pending
benchmark_candidate_commit: pending
---

# Goal and success criteria

Produce a reproducible controlled-targeted NoDrop-versus-Sysdig performance comparison and publish its bounded result in the English and Simplified Chinese README Performance sections.

Success requires:

1. Compare `baseline`, NoDrop targeted capture, Sysdig kmod with an equivalent workload-output filter, and Sysdig modern-BPF with the same filter on `nodrop-compare-68`.
2. Use one predeclared `common_event_oracle` workload, the same reported workload/process identity, snaplen 80, output filesystem, VM resources, warm-up, ten measured repetitions, seeded balanced ordering, and zero silent row replacement.
3. Prove the NoDrop path does not invoke the system-global correction-109 stop/poll/bpftool-JSON path; require zero NoDrop loss/skip/filter/attach/invariant categories and exact final conservation.
4. Require every selected row to complete, every capture to parse, cleanup/restoration to pass, and the throughput block for every mode to remain within the declared 5% CV gate before placing numeric conclusions in README.
5. Label the result as a controlled workload-filtered comparison that isolates unrelated activity from the reported event stream. State that stock Sysdig 0.41.4 applies `proc.name` in userspace while its driver still ingests global events; do not claim kernel-side scope equivalence, system-global NoDrop safety, or correction-109 closure.
6. Preserve raw captures and large logs outside Git; commit only the minimal runner/tests/workflow wording, bilingual README result, and this record after Host/Guest safety is restored.

# Scope and invariants

- In scope: the smallest reproducible controlled-targeted comparison runner and focused tests; the benchmark entrypoint/VM wiring needed to execute it; benchmark guidance needed to distinguish this track from the existing global suite; bilingual root README Performance tables; this record.
- Explicitly excluded: correction 109 diagnosis or reproduction, `nodrop-global`, whole-system collection, Redis/Nginx/application matrices, the complete 40-row smoke, the 220-case global formal matrix, broad result publication machinery, ABI/event/schema/kernel-path changes, and physical-Host runtime.
- Preserve the existing global Sysdig suite and its global-to-global contract unchanged. The controlled-targeted track is a separate experiment, not a fallback result relabeled as global.
- Preserve the `eBPF -> typed kfunc -> nodrop_bpf.ko per-thread buffer -> same-thread monitor` path, per-thread ownership, exit flushing, and lossless acceptance contract.
- The Sysdig filter and NoDrop selector must name the same workload identity. NoDrop admits only that `comm`; Sysdig writes only matching events after its userspace filter, while driver-global events/drops remain separate diagnostics and must not be normalized against NoDrop target counters.
- Compare workload and collector CPU together. Treat `.buf` and `.scap` sizes as native I/O cost only, not cross-format encoding efficiency.
- Never load a project or Sysdig module or attach BPF on the physical Host. All runtime actions must use repository-owned VM targets and restore the disposable Guest to its `clean` snapshot.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` tracking `origin/observability` |
| Base commit | `cdb9b48e35d9289f41d08f5fc20f4ae82bd5e318` |
| Initial worktree | Clean at the base commit; only this new development record was untracked after `make dev-start`. Deferred correction-109 diagnostics remain isolated in `stash@{0}` and will not be applied. |
| Host environment | Ubuntu 24.04.4 LTS, Linux `6.8.0-110-generic`, x86-64; Intel Core i5-12400F, 12 logical CPUs; 98 GiB free on the lab filesystem. |
| Toolchain | GCC 13.3.0; Clang 18.1.3; CMake 3.28.3; Python 3.12.3; Git 2.43.0; GNU Make 4.3 |
| Initial Host module/BPF/taint | Repository Host safety check passed: no active NoDrop/Sysdig/scap kernel runtime; Host taint `0`. |
| Initial collector/monitor | No project or Sysdig collector/monitor runtime active according to the Host safety gate. |
| Initial VM/Guest/taint | `kmod-noble-68`, `nodrop-perf-68`, and `nodrop-compare-68` all `shut off`; `nodrop-compare-68` has the `clean` snapshot. Guest kernel/taint will be recorded by the VM runner. |

# Plan and key decisions

1. Audit the existing Lua targeted runner, Sysdig comparison runner, VM wiring, validators, provision bundle, and README publisher without executing a VM; select the smallest path that keeps both capture scopes identical and bypasses correction 109.
2. Implement a separate `controlled-targeted` comparison contract rather than weakening or relabeling the existing system-global suite. Predeclare `common_event_oracle` and four modes: `baseline`, `nodrop-targeted`, `sysdig-kmod-filtered`, and `sysdig-modern-bpf-filtered`.
3. Add focused unit/static tests proving exact NoDrop `--mode targeted --name <comm>` selection, exact Sysdig `proc.name=<comm>` output filtering, snaplen/output parity, the documented Sysdig driver-global boundary, absence of the global stop-pending resolver, balanced ordering, conclusive gates, and README-safe summaries.
4. Run proportional deterministic/build validation, then exactly one focused smoke mode/workload at a time. Stop immediately on a native crash, kernel/verifier warning, parse/conservation/cleanup/restoration failure, or unexpected invariant; do not retry over a failure.
5. Only after focused evidence passes, freeze the source and run one bounded formal controlled matrix on `nodrop-compare-68`: one warm-up and ten measured repetitions for each of the four modes, with a fixed seed and no retries.
6. Audit every row and final state. Insert numeric results into both README files only if all declared acceptance gates pass; otherwise keep the README placeholder and report the exact blocker.
7. Run only the final checks appropriate to changed runner/docs/workflow files, heartbeat, finalization, and a trailer-bearing commit. Do not run the unrelated Lua formal suite or global Sysdig matrix.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-18 10:59 | Inspected the branch/worktree and ran `make dev-check` before repository changes. | Worktree was clean at `cdb9b48`; the check failed as designed because no active development record existed. |
| 2026-07-18 10:59 | Ran `make dev-start TITLE="Controlled targeted NoDrop Sysdig performance comparison" TYPE=benchmark RISK=high`, followed by `make dev-check`. | Created this record; active-record validation passed with status `in_progress`. |
| 2026-07-18 11:00 | Loaded the development and benchmark Skills, read the benchmark guidance, and captured the Host/toolchain/disk/module/VM baseline. | Host safety passed with taint `0`; 98 GiB is free; all lab VMs are shut off and `nodrop-compare-68` retains `clean`; correction-109 stash remains untouched. |
| 2026-07-18 11:01 | Began read-only runner/design/publication audits, including three bounded parallel reviews. | Existing Sysdig suite is explicitly global-only and its NoDrop stop path includes the correction-109 boundary; a separate controlled-targeted contract is required unless the audit finds an already isolated reusable path. No VM or runtime command has run. |
| 2026-07-18 11:05 | Completed the three independent read-only audits and locked the minimal experiment. | Use one fixed `common_event_oracle` workload, four workload-filtered modes, one warm-up plus ten measurements, and a dedicated runner with no bpftool/global armed-map path. The pinned Sysdig provision-v2 bundle and `nodrop-compare-68` clean snapshot are reusable, but all numeric rows must be freshly paired. Sysdig `proc.name` is a userspace output filter, so driver events/drops remain global diagnostics and the README must disclose that asymmetry. |
| 2026-07-18 11:10 | Updated the benchmark Skill and paired developer guide for the separately authorized controlled-targeted track. | The existing system-global matrix remains mandatory for global claims; the new guidance fixes the controlled modes/entrypoints, forbids the global stop/bpftool resolver, discloses Sysdig userspace filtering and driver-global ingestion, and keeps controlled evidence outside `results-publish`. Runner and VM wiring implementation is proceeding in two path-owned parallel slices. |
| 2026-07-18 11:12 | Ran the Skill Creator validator and focused bilingual/link checks. | `nodrop-benchmark` Skill is valid; bilingual documentation structure and Markdown links pass. No VM or runtime action occurred. |
| 2026-07-18 12:05 | Audited the first runner implementation against the existing Sysdig/Lua lifecycle before Guest execution. | Found and corrected output-root mismatch, weak NoDrop receipt/final-stat checks, missing Sysdig exit/EOF failure gate, missing throughput validation, non-enforced CV conclusion, non-fail-fast cleanup, missing cgroup-root cleanup, and modular-test import path. Added a lightweight copied-result validator and recorded provenance/provision hashes. No VM, module, or physical-Host runtime action occurred. |
| 2026-07-18 12:20 | Tightened the Host wrapper for the non-smoke controlled measurement. | It now requires a clean source/clean snapshot, performance governor and CPU-control lifecycle, stopped peer VMs, source-tree final check, result-rsync failure closure, and controlled-result validation, while remaining outside the system-global attestation/publisher path. |
| 2026-07-18 12:25 | Focused unit batch exposed a regression in an existing cleanup fixture after adding `performance_control` gates. | The extracted cleanup function is tested in isolation without the new global variable, so `set -u` treated the unset variable as a fatal error. | Use a defaulted performance-control expansion that falls back to the legacy formal flag inside the reusable cleanup function and rerun the same focused test. | `test_cleanup_continues_after_virsh_timeout_fixture` first failed with rc=127; the fix is local to the Host wrapper and no runtime action occurred. | test; promoted into the existing cleanup fixture boundary. |
| 2026-07-18 12:28 | Re-ran the focused validation batch after the cleanup-fixture fix. | All 109 controlled-runner, VM-wiring, and Hook tests passed; Python and Shell syntax checks passed. | Proceed to one VM-backed controlled smoke. | Test output above; no module/BPF/Guest runtime action occurred. | none-with-reason; no unresolved focused validation failure. |
| 2026-07-18 12:31 | Ran `make check` and `make agent-check` at the pre-Guest acceptance boundary. | Both passed, including deterministic table/filler, documentation/link, ABI, record/history, Hook, and Agent workflow checks. | Freeze the implementation candidate before the VM smoke. | Command output above; physical Host safety remains unchanged and no Guest runtime action occurred. | none-with-reason; no unresolved static gate. |
| 2026-07-18 12:33 | Committed the implementation candidate as `3112660` with the required development-record trailer. | Worktree is clean; focused evidence and source commit are now bound in this record. No VM or runtime action occurred. |
| 2026-07-18 12:33 | `make dev-check` briefly rejected the updated record. | The record placeholder scanner interpreted a literal shell parameter-expansion example as an unresolved template. | Reworded the correction note without placeholder syntax; `make dev-check` then passed. | The failed check was a record-format issue only; no source or runtime state changed. | docs; retained as a development-record validation lesson. |
| 2026-07-18 12:36 | Opened the one-shot controlled complete-smoke phase on source commit `3112660`; the intervening commit `03c3529` changes only this record. | `benchmark_candidate_commit: SELF`, focused evidence and focused commit are present, the worktree is clean, and the failure gate is clear. |
| 2026-07-18 12:42 | Ran the only authorized complete smoke with `make sysdig-targeted-bench-smoke VM=nodrop-compare-68` on clean commit `4e448a9286a5ffdaf38238866b80ddc94820e825`. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T124248Z-4e448a9`: all four warm-ups and four measured rows completed, the Host-side copied-result validator passed, and no retry or correction-109/global path was used. |
| 2026-07-18 12:52 | Audited the complete-smoke rows and restoration evidence, then opened the formal phase on the frozen candidate. | NoDrop measured `327/327/327` seen/emitted/raw lines with oracle ratio `1.0`, targeted state mode `3`, matching `comm`, and every drop/skip/filter/attach/invariant category zero. Sysdig modern-BPF had oracle ratio `1.0` and zero driver drops. Sysdig kmod had zero driver drops but oracle ratio `0.0` (`1320` driver events, `2` written events); this is retained as an observed completeness result, not hidden or treated as a runner failure. Final Guest modules are absent, project-sensitive BPF additions are empty, VM state is `shut off/clean`, governors match, physical-Host safety passes, and Host taint is `0 -> 0`; Guest taint `12288` is the expected unsigned-module taint erased by snapshot restoration. |
| 2026-07-18 13:00 | Ran the one authorized formal command `make sysdig-targeted-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=20260713` from the frozen record-only candidate `454956c`. | The Guest completed all 4 warm-ups and 40 measured rows with `status=ok`, but the final variability gate rejected the batch: baseline throughput CV `8.5565%`, Sysdig kmod `13.1363%`, and Sysdig modern-BPF `6.3856%` exceeded the declared `5%` threshold; NoDrop's block was `1.3137%`. No row was retried or replaced. The command returned `rc=2` after the result validator reported `failed/inconclusive`. |
| 2026-07-18 13:03 | Audited the first formal failure boundary and reset the benchmark state to triage. | No parse, conservation, dmesg, module unload, Host governor/CPU-shield, VM snapshot, or Host-safety failure accompanied the CV stop. NoDrop measured totals conserve `684865` seen/emitted/raw events with every loss/skip/filter/attach/invariant counter zero and oracle ratio `1.0`; Sysdig modern-BPF matched `400000/400000` oracle events with zero driver drops; Sysdig kmod matched `374021/400000` with zero driver drops and remains an explicit completeness result. Because the comparison block is inconclusive, the README numeric placeholder remains unchanged and no formal retry is authorized. |

# Change summary

The controlled-targeted implementation and complete smoke passed, but the one authorized formal matrix is inconclusive under the declared 5% CV gate. No accepted numeric comparison is added to either README; the existing global suite, kernel/runtime ABI, event schema, generated files, and correction-109 checkpoint remain unchanged.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Active record validated before implementation. |
| `./scripts/lab/host-safety-check.sh` | pass | No physical-Host NoDrop/Sysdig/scap kernel runtime; Host taint `0`. |
| `python3 /root/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/nodrop-benchmark` | pass | Skill frontmatter and structure are valid. |
| `python3 scripts/dev/check_documentation_structure.py` | pass | Bilingual documentation structure is consistent after adding the controlled-track guidance. |
| `python3 scripts/dev/check_markdown_links.py` | pass | Markdown links pass. |
| `make dev-check`; `python3 -m py_compile scripts/tests/controlled_targeted_comparison.py scripts/tests/unified_capture_bench.py scripts/tests/test_controlled_targeted_comparison.py`; `bash -n scripts/lab/run-vm.sh` | pass | Active record, Python syntax, and Host wrapper syntax validated. |
| `PYTHONPATH=scripts/tests python3 -m unittest -q scripts.tests.test_controlled_targeted_comparison scripts.tests.test_lua_benchmark_vm_runner scripts.tests.test_codex_hook_guard` | pass | 109 tests passed in 82.873s; no VM/module action. |
| `make check` | pass | Full deterministic check completed; all suites and documentation/link/ABI checks passed. |
| `make agent-check` | pass | 18 development records, history inventory, paired documentation, and Agent workflow tests passed. |
| `make sysdig-targeted-bench-smoke VM=nodrop-compare-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T124248Z-4e448a9`; 8/8 rows, copied-result validation passed, exact NoDrop conservation and zero error categories, final VM `shut off/clean`, Host taint `0`. |
| `make sysdig-targeted-bench VM=nodrop-compare-68 BENCH_REPEATS=10 BENCH_SEED=20260713` | fail at acceptance gate | `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T125800Z-454956c`; 44/44 rows `ok`, but baseline/kmod/modern-BPF throughput CVs were `8.5565%/13.1363%/6.3856%`; full VM/Host restoration passed. |
| Bilingual README numeric update | not run | Formal comparison is inconclusive; the acceptance contract forbids publishing those numbers or selecting a subset of rows. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| controlled-targeted-scope-isolation-122 | user_correction | The user corrected the claim that a limited Sysdig comparison is inherently a limitation: deliberately excluding unrelated activity is control-variable isolation and can produce a valid comparison. | The previous interpretation conflated system-global claim breadth with experimental internal validity and treated “not yet paired” as “not comparable.” | Create a symmetric controlled-targeted comparison with the same workload identity and environment on both tools; label its scope explicitly and keep it separate from the global suite/correction 109. | User correction in this task; the runner contract and paired guidance now preserve the distinction, with README wording pending real results. | skill; promoted into `.agents/skills/nodrop-benchmark/SKILL.md` with paired developer guidance. |
| sysdig-userspace-filter-semantics-123 | lesson | Source and command audit showed that Sysdig 0.41.4 accepts `proc.name=<comm>` for the written event stream, but evaluates the live filter in userspace after driver ingestion; live `--filter-proclist` cannot provide a kernel-side process selector. | The stock Sysdig driver interface does not expose a NoDrop-equivalent per-`comm` kernel admission selector. Treating the positional filter as driver-level targeting would misstate the experiment and hide background driver work. | Preserve the controlled workload-output filter, record exact argv/filter, keep Sysdig driver events/drops separate, and state the driver-global ingestion boundary in the manifest, benchmark guidance, record, and README. | Read-only audit of the pinned Sysdig source/CLI and existing repository runner; the Skill and paired developer guide now encode the boundary. | skill; promoted into `.agents/skills/nodrop-benchmark/SKILL.md` with paired developer guidance. |
| controlled-runner-acceptance-gaps-124 | lesson | Pre-Guest audit showed that the first runner could report PASS after a Sysdig nonzero exit or throughput CV above 5%, and could continue the matrix after an ordinary case failure. | Row success, summary conclusion, process exit, and suite-fatal cleanup were implemented as separate checks without one final fail-closed decision. | Require positive throughput, zero Sysdig exit status, write evidence after every case, propagate baseline/current inconclusive conclusions, abort on any failed row, and validate the copied result again on the Host. | Focused tests cover CV propagation and copied-result rejection; VM evidence remains pending. | test; promoted into `scripts/tests/test_controlled_targeted_comparison.py` and the Host result validator. |
| controlled-nodrop-output-and-receipt-gap-125 | lesson | The first targeted path passed a case-local `--output-dir` but searched `/tmp/nodrop`, and parsed the completion receipt without the canonical schema/path/run ownership checks or every loss category. | A minimal runner duplicated only the most visible fields from the global suite and let capture creation and capture discovery use different roots. | Use one monitor filesystem, reuse `parse_completion_receipt`, require final stats plus eBPF/threadlet/raw-line conservation and zero drop/skip/filter/attach/invariant categories, and perform at most one authenticated cleanup stop. | Static/unit checks pending; Guest smoke will prove the actual capture/receipt path. | test; promoted into the controlled runner and focused tests. |
| controlled-measurement-smoke-lifecycle-126 | lesson | The non-smoke target reused the smoke VM action, so Host result rsync failure did not fail the command and performance controls/clean-source gates were absent. | Suite selection was separated, but the Host wrapper still keyed all stronger lifecycle gates only on the legacy `formal_benchmark` flag. | Add a separate `controlled_targeted_measurement`/`performance_control` state: clean source/snapshot, stopped peer VMs, performance governor/CPU shield, copied-result validation, rsync failure closure, and final source verification, without entering the system-global publisher. | VM-runner/static tests pending. | test; promoted into `scripts/lab/run-vm.sh` and its focused unit coverage. |
| controlled-formal-throughput-cv-127 | failure | The one authorized 10-repeat formal matrix completed all 44 rows, but baseline throughput CV was `8.5565%`, Sysdig kmod `13.1363%`, and Sysdig modern-BPF `6.3856%`, each above the required `5%` gate. | The run's environmental/scheduling variance is not proven to have a single cause. The runner correctly treated any inconclusive block as a batch failure; selectively keeping NoDrop's conclusive `1.3137%` block would invalidate the paired comparison. | Preserve the complete first formal artifact, open the failure gate and reset formal/complete-smoke evidence fields to `pending`, keep the README numeric placeholder, and do not retry or replace rows without a newly justified focused hypothesis and user authorization. | `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-compare-68/20260718T125800Z-454956c/guest-results/bench/{manifest.json,raw_runs.tsv,summary.tsv,comparisons.tsv,invariant_violations.tsv}`; all rows `status=ok`, no dmesg/module/cleanup/restoration failure, full Host/Guest safety restored. | test; the 5% CV gate stopped publication as designed; no source fix or rerun is authorized in this record. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

The formal run ended with no loaded NoDrop/Sysdig module, no project-sensitive BPF map/link/program residue, and no owned collector. `nodrop-compare-68` was destroyed and reverted to the `clean` snapshot and is `shut off`; Host governors and the logical-CPU shield match their pre-run state, Host safety passes, and Host taint is `0 -> 0`. The disposable Guest reached taint `12288` only because the unsigned NoDrop/Sysdig modules were loaded during the run; the clean-snapshot revert restored that Guest state boundary. The formal result is retained as a failed/inconclusive artifact, not an accepted series.

# Tests not run

- The formal comparison's numeric README update was not run because the first and only matrix failed the declared CV gate; no replacement run is authorized.
- The correction-109 reproducer, system-global Sysdig matrices, Lua formal suite, application matrices, `results-publish`, and `results-check` are explicitly excluded.

# Risks and follow-up

- The existing runner and canonical validator are global-only; the audit must prevent accidental reuse of `_bpftool_json`/global stop handling in the targeted path.
- A Sysdig output filter must cover exactly the same workload threads as the NoDrop `comm` selector; parent/worker name drift would invalidate the reported event stream, and driver-global ingestion must remain visible rather than being described as targeted capture.
- The smoke's Sysdig kmod row wrote only two filtered events and matched none of the 200 oracle events despite zero driver drops. Formal evidence must preserve this completeness result verbatim; throughput alone cannot support a favorable or unfavorable end-to-end capture claim for that row.
- The formal matrix reproduced the same boundary at a larger scale: Sysdig kmod matched `374021/400000` oracle events with zero driver drops, while modern-BPF matched all `400000`; neither row may be reduced to throughput alone.
- The first formal batch has no accepted `runner-attestation`/series and is non-publishable because three throughput blocks are inconclusive. Any future attempt requires a new focused hypothesis and a new candidate phase; this record does not authorize it.
- The prior targeted I/O baseline CV failure means this experiment must establish its own paired baseline and cannot import the earlier baseline-relative result.
- Any inconclusive CV block, native failure, kernel warning, parse error, conservation error, cleanup failure, or restoration failure will stop publication and remain explicit evidence.

# Completion

The implementation and complete smoke are complete, but the one authorized formal comparison is stopped in triage by the declared CV gate. The full failure artifact and complete Host/Guest restoration evidence are preserved; no README numeric comparison, publication, correction-109 work, or retry follows from this record without a new bounded authorization.
