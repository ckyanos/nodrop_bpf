---
record_id: DR-20260717-001-targeted-workload-performance-evidence
title: Targeted workload performance evidence
status: in_progress
type: benchmark
created_at: 2026-07-17T23:27:08Z
updated_at: 2026-07-17T23:42:19Z
branch: observability
base_commit: 16dedc66acf147d6ded0fdb8d4634eb4faeeb32a
completion_commit: pending
risk_level: high
runtime_validation: targeted-workload Lua smoke complete; formal run planned
benchmark_phase: formal
benchmark_failure_gate: clear
benchmark_blocker: none
benchmark_focused_evidence: /srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233512Z-4f4f8ff/guest-results/bench/manifest.json
benchmark_focused_commit: 4f4f8ff0c8c55df40556ba9a2f0f42e5e8b1bc95
benchmark_complete_smoke_evidence: /srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233937Z-c19f20b/guest-results/bench/manifest.json
benchmark_complete_smoke_commit: c19f20bd0cef5c6d892defe0013afff93e7fb144
benchmark_candidate_commit: c19f20bd0cef5c6d892defe0013afff93e7fb144
---

# Goal and success criteria

Produce current-source performance evidence in the finite NoDrop `targeted-workload` scope without entering correction 109's system-global collection path.

Success requires:

- the existing Lua benchmark starts NoDrop with `--mode targeted --name <workload-comm>` and never uses `--uid all` or the Sysdig global runner;
- a current-source targeted smoke passes in `kmod-noble-68` with zero NoDrop drops, skips, filters, attach failures, conservation failures, invariant violations, cleanup failures, or unexpected kernel warnings;
- one clean, source-bound formal run in `nodrop-perf-68` completes all four modes and three workloads with ten measured repetitions, accepted attestation, conclusive variability gates, and restored Host/Guest state;
- reported conclusions are limited to targeted internal overhead. They do not claim correction-109 closure, system-global safety, Redis/Nginx application behavior, Sysdig comparison, encoding efficiency, or public benchmark publication.

# Scope and invariants

- In scope: the already implemented `lua-overhead` suite; `baseline`, `raw`, `lua-count`, and `lua-selective`; `io_super_producer_6s`, `latency_isolation_off`, and `latency_isolation_on`; VM-backed smoke/formal execution; accepted-series audit; this development record.
- Explicitly excluded: correction 109 diagnosis or reproduction, `nodrop-global`, every Sysdig mode, Redis/Nginx/application runner construction, whole-system capture, result publication, source/ABI/schema/kernel-path changes, and edits to benchmark contracts unless a targeted run exposes a defect.
- Preserve the `eBPF -> typed kfunc -> per-thread buffer -> same-thread monitor` path and lossless acceptance. The selector is the workload executable `comm`, not an exact PID; the independent Guest and fixed executable names bound that scope.
- Never load a module or attach BPF on the physical Host. All runtime work uses repository VM Make targets and must restore the VM snapshot, Host taint, governors, CPU controls, modules, BPF objects, collectors, and output ownership.
- Keep raw artifacts out of Git. Retain only sanitized metadata and durable lab paths; the formal runner owns accepted-series promotion and cleanup.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` tracking `origin/observability` |
| Base commit | `16dedc66acf147d6ded0fdb8d4634eb4faeeb32a` |
| Initial worktree | Clean source at the base commit; only this new development record was untracked. The deferred correction-109 diagnostics are preserved separately in `stash@{0}`. |
| Host environment | Ubuntu 24.04, Linux `6.8.0-110-generic`, x86-64 |
| Toolchain | GCC 13.3.0, Clang 18.1.3, CMake 3.28.3, Python 3.12.3, GNU Make 4.3 |
| Initial Host module/BPF/taint | `host-safety-check.sh` passed; no active NoDrop/Sysdig/scap runtime; taint `0`. |
| Initial collector/monitor | No owned collector or monitor runtime active according to the Host safety gate. |
| Initial VM/Guest/taint | `kmod-noble-68`, `nodrop-perf-68`, and `nodrop-compare-68` are `shut off` on `clean`; Guest kernels/taint will be recorded by the VM runners. |

# Plan and key decisions

1. Freeze the scope and confirm statically that Lua uses workload-`comm` targeted capture and does not call the Sysdig global stop-poll/bpftool JSON path.
2. Run only the exact-source deterministic/build/runtime preflight needed for formal internal-overhead evidence: `make check`, `make vm-build VM=kmod-noble-68`, `make smoke VM=kmod-noble-68`, then `make lua-bench-smoke VM=kmod-noble-68`.
3. If the targeted smoke passes, bind it as focused and complete-smoke evidence, make the required record-only clean-candidate transitions, and run exactly one formal `make lua-bench VM=nodrop-perf-68 BENCH_REPEATS=10 BENCH_SEED=20260713`.
4. Stop immediately on a crash, warning, loss/invariant, cleanup/restoration failure, or inconclusive CV block. Do not substitute rows or expand into Sysdig/application work.
5. Audit the accepted series, record exact medians/latencies/variability and safety state, then finalize this record. Public Sysdig/result placeholders remain unchanged.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-17 23:22 | Superseded the blocked system-global record and preserved correction-109 diagnostics in `stash@{0}`. | Global/Sysdig/publication work remains unclaimed; Host safety passed with taint `0` and all lab VMs `shut off/clean`. |
| 2026-07-17 23:27 | Created this replacement record and reloaded the development and benchmark Skills. | `make dev-check` passed. Static review and two independent read-only audits identified the mature Lua `targeted-workload` path as the only bounded current runner that avoids the known 109 boundary. |
| 2026-07-17 23:31 | Ran `make check` on clean commit `3847c3c9f1c9d6361c6cd6b5922a9012428da10d`. | PASS: active/table/schema, benchmark/runner/validator, workflow, documentation/link, ABI and deterministic suites completed; the longest reported suite was 76 tests in 79.067 seconds. No VM, module or BPF runtime was started. |
| 2026-07-17 23:32 | Ran `make vm-build VM=kmod-noble-68` on clean commit `028d811e8811fabe368a78ff2342dd13dee35503`. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233138Z-028d811`; metadata SHA256 `549f60f3626a6e9f9b877f798d9e8a9e762637319081806c8a268d667061b3b2`. VM restored to `shut off/clean`; Host taint `0 -> 0`; physical-Host safety passed. |
| 2026-07-17 23:34 | Ran `make smoke VM=kmod-noble-68` on clean commit `67fc5ce794ea7e06717f3596ed740a4efaae2c6b`. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233316Z-67fc5ce`; metadata SHA256 `b702b0f8a3a8845ee859dcaf5ad0fc04481c82f934e68c360b78000f5880b9bb`. Strict `.buf` smoke passed; final module/collector state is absent. Dmesg delta contains only expected unsigned out-of-tree module taint/install/hook/uninstall lines; Guest taint is `12288`. VM restored to `shut off/clean`; Host taint `0 -> 0`. |
| 2026-07-17 23:39 | Audited targeted Lua smoke `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233512Z-4f4f8ff` and opened the clean candidate transition. | 24/24 rows passed (12 warmups + 12 measured), all comparability values are `targeted-workload`, all 18 non-baseline commands use workload `comm` selectors, and eBPF/threadlet/raw-line totals are each 486,997 with zero drop/skip/filter/attach/invariant counts. The record now enters `complete-smoke`; one candidate-only targeted smoke remains before formal. |
| 2026-07-17 23:42 | Ran and audited the candidate-only targeted smoke on commit `c19f20bd0cef5c6d892defe0013afff93e7fb144`. | PASS at `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233937Z-c19f20b`; metadata SHA256 `0f1019721a3ab4ccd9aa248747e4178e9eb18f6e8029af7b752feae98716efd1`. All 24 rows passed with `targeted-workload`; eBPF/threadlet/raw-line totals are each 487,000 and every loss/invariant category is zero. VM restored to `shut off/clean`, Guest taint is expected `12288`, and Host taint is `0`. The record advances to one formal Lua run on this frozen source candidate. |

# Change summary

No product or benchmark source change is planned. This record changes only the delivery boundary: current-source Lua internal-overhead evidence is allowed to complete independently, while global Sysdig, correction 109 and publication remain deferred and explicitly unclaimed.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Active record validated before runtime work. |
| `make check` | pass | Clean commit `3847c3c9`; PASS: NoDrop deterministic checks completed. |
| `make vm-build VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233138Z-028d811`; clean commit, final VM `shut off/clean`, Host taint `0`. |
| `make smoke VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260717T233316Z-67fc5ce`; strict `.buf` smoke, clean unload, expected Guest module taint only, VM `shut off/clean`, Host taint `0`. |
| `make lua-bench-smoke VM=kmod-noble-68` | pass | Focused evidence `20260717T233512Z-4f4f8ff` and candidate evidence `20260717T233937Z-c19f20b`; both 24/24, targeted selectors, exact conservation, zero loss/invariant categories, VM/Host restored. |
| `make lua-bench VM=nodrop-perf-68 BENCH_REPEATS=10 BENCH_SEED=20260713` | not run | Planned single formal targeted-workload run after candidate freeze. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| targeted-scope-after-global-blocker-120 | user_correction | Exclude scenarios likely to trigger correction 109, avoid whole-system collection, and finish with a finite application/performance scope. | The previous delivery coupled all progress to a blocked system-global Sysdig path even though the mature Lua suite already isolates workload capture. | Use only the existing `targeted-workload` Lua suite; retain the scope label and lossless checks; preserve 109 diagnostics without executing them; leave global/Sysdig/public claims empty. | Static audit confirms `--mode targeted --name <workload-comm>` and no `_bpftool_json()` stop-poll path; this record makes the exclusion and claim boundary explicit. | docs; promoted into this record's goal, scope, plan and completion contract. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

Pending runtime execution. Initial Host taint is `0`, Host safety passes, and all lab VMs are `shut off/clean`.

# Tests not run

Sysdig smoke/formal, correction-109 reproduction, Redis/Nginx targeted runners, publication, `results-publish`, and `results-check` are intentionally out of scope. Final targeted preflight/formal status is recorded in the validation matrix.

# Risks and follow-up

The workload selector is `comm` rather than exact PID, so conclusions apply only to the isolated Guest and fixed workload binaries. Correction 109 remains open; successful targeted evidence is not a counterexample to the global crash. Current public result tooling requires both accepted Lua and Sysdig series, so this record will not publish a result package.

# Completion

Pending targeted smoke, formal execution, accepted-series audit and final safety verification.
