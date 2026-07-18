---
record_id: DR-20260718-001-limited-targeted-performance-report
title: Limited targeted performance report
status: accepted
type: benchmark
created_at: 2026-07-18T00:36:53Z
updated_at: 2026-07-18T00:41:26Z
branch: observability
base_commit: 7b9666c27561bb119305697d706bc82151fcb3c3
completion_commit: SELF
risk_level: low
runtime_validation: read-only audit of durable targeted formal-attempt evidence
benchmark_phase: not-applicable
benchmark_failure_gate: clear
benchmark_blocker: none
benchmark_focused_evidence: pending
benchmark_focused_commit: pending
benchmark_complete_smoke_evidence: pending
benchmark_complete_smoke_commit: pending
benchmark_candidate_commit: pending
---

# Goal and success criteria

Deliver the user's reduced-scope result without pretending that an inconclusive formal batch is accepted: a manually auditable, targeted-workload performance report from the one completed current-source run.

Success requires:

- preserve the complete 12-block table, including the one `inconclusive` block, rather than deleting or replacing it;
- independently verify 132/132 case rows, 11 conclusive blocks, exact event conservation, zero loss/invariant categories, and complete cleanup/restoration;
- report the conclusive block-level observations with the `targeted-workload` scope, Guest/kernel/source identity and explicit non-public/non-baseline-relative limits;
- make no new VM, BPF, Sysdig, correction-109 or publication claim from this report.

# Scope and invariants

- In scope: read-only audit and reporting of `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-perf-68/20260717T234257Z-194dd70`, including `manifest.json`, `summary.tsv`, `raw_runs.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, per-case artifacts, and Host/Guest restoration evidence.
- Explicitly excluded: rerunning or repairing the formal batch, selective row replacement, baseline creation, `results-publish`, Sysdig/global comparison, Redis/Nginx application testing, correction 109, and any source or runtime mutation.
- Preserve the lossless NoDrop contract and the `targeted-workload` label. A block-level observation is not an accepted series, a regression baseline, or a cross-tool result.
- Read-only audit must not load modules, attach BPF, boot a VM, alter Host controls, delete raw failure evidence, or expose credentials/raw event streams in Git.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` tracking `origin/observability` |
| Base commit | `7b9666c27561bb119305697d706bc82151fcb3c3` |
| Initial worktree | Clean source; only this new report record is untracked. |
| Audited source/run | Commit `194dd7079b598ac65b4955109b6c0169dd251f76`; Guest Linux `6.8.0-124-generic`; formal run `20260717T234257Z-194dd70`. |
| Host environment | Ubuntu 24.04, Linux `6.8.0-110-generic`, x86-64; Host taint `0`. |
| Initial Host module/BPF/taint | Read-only Host safety gate passed; no active project module/BPF/collector. |
| Initial collector/monitor | No report-owned runtime was started. |
| Initial VM/Guest/taint | At report start all lab VMs were `shut off` on `clean`; audited Guest taint was expected `12288` during the disposable module run. |

# Plan and key decisions

1. Read the failed-run manifest and every summary/invariant boundary; do not infer from the outer `rc=2` alone.
2. Recompute row counts, status, conservation, artifact identities, settled/final agreement, and restoration/safety predicates with read-only scripts.
3. Preserve all 12 blocks in the report. Mark 11 as conclusive observations and the I/O baseline block as inconclusive; do not derive baseline-relative I/O overhead.
4. Finalize this report record only after the audit and Host safety check pass. Do not launch another benchmark or publication command.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-18 00:27 | Preceding record executed the one formal targeted run and stopped at the declared CV gate. | Durable failed-run artifact exists at `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-perf-68/20260717T234257Z-194dd70`; no retry or row replacement is authorized. |
| 2026-07-18 00:32 | Two independent read-only audits reviewed the formal artifact. | Both identify the same single post-matrix summary violation; all case, conservation, cleanup and restoration evidence is intact. |
| 2026-07-18 00:40 | Created this limited reporting record. | No runtime action is planned; the report retains the full 12-block table and exact claim boundary. |
| 2026-07-18 00:40 | Ran the final read-only artifact assertions, Host safety check, `git diff --check`, and `make dev-check`. | PASS: 132 rows, 11 conclusive blocks, one declared inconclusive block, aggregate conservation `106267759`, zero loss/invariant categories, 132 artifact tables with zero cleanup errors, VM `shut off/clean`, expected absence of attestation, physical-Host safety and taint `0`. No VM or runtime action occurred. |

# Change summary

No product, benchmark, ABI, documentation-navigation or generated-file change is made. This record is the sanitized engineering report for one durable failed formal attempt; raw captures remain outside Git at the lab path.

## Audited block table

| Workload | Mode | Throughput p50 | Throughput CV | P99 latency p50 | P99 CV | Classification |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `io_super_producer_6s` | `baseline` | 6,056,029.079 ops/s | 5.9001012% | — | — | inconclusive; do not use as I/O baseline |
| `io_super_producer_6s` | `raw` | 472,800.573 ops/s | 1.4668889% | — | — | conclusive block observation |
| `io_super_producer_6s` | `lua-count` | 460,710.014 ops/s | 2.0855807% | — | — | conclusive block observation |
| `io_super_producer_6s` | `lua-selective` | 460,312.141 ops/s | 1.6559125% | — | — | conclusive block observation |
| `latency_isolation_off` | `baseline` | 999.995818 wakeups/s | <0.001% | 93,583 ns | 9.0456% | conclusive block observation |
| `latency_isolation_off` | `raw` | 999.995780 wakeups/s | <0.001% | 94,147 ns | 8.1900% | conclusive block observation |
| `latency_isolation_off` | `lua-count` | 999.995786 wakeups/s | <0.001% | 94,122 ns | 1.4969% | conclusive block observation |
| `latency_isolation_off` | `lua-selective` | 999.995799 wakeups/s | <0.001% | 92,767 ns | 5.5574% | conclusive block observation |
| `latency_isolation_on` | `baseline` | 999.995871 wakeups/s | <0.001% | 94,582 ns | 6.2531% | conclusive block observation |
| `latency_isolation_on` | `raw` | 999.995753 wakeups/s | <0.001% | 90,528 ns | 6.8934% | conclusive block observation |
| `latency_isolation_on` | `lua-count` | 999.995719 wakeups/s | <0.001% | 88,524 ns | 8.0197% | conclusive block observation |
| `latency_isolation_on` | `lua-selective` | 999.995793 wakeups/s | <0.001% | 94,717 ns | 6.2068% | conclusive block observation |

The three I/O NoDrop modes are individually below the 5% throughput-CV threshold, but their comparison against `baseline` is not a valid accepted overhead claim because the baseline block is inconclusive. All `comparisons.tsv` results are informational; no regression baseline or public package was promoted.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Active report record validated. |
| Read-only Python artifact audit | pass | Recomputed `/srv/kernel-module-lab/logs/nodrop_bpf/nodrop-perf-68/20260717T234257Z-194dd70`; 132/132 rows, 11 conclusive blocks, one declared inconclusive block, exact conservation and artifact checks. |
| `./scripts/lab/host-safety-check.sh` | pass | Physical Host has no active NoDrop/Sysdig/scap runtime; taint `0`. |
| VM/benchmark rerun | not applicable | Deliberately prohibited after the formal CV gate; source record `DR-20260717-001-targeted-workload-performance-evidence` preserves the exact failed command and artifact. |
| `make results-publish` / `make results-check` | not applicable | No accepted Lua/Sysdig pair exists; publication would violate the evidence contract. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| targeted-scope-after-global-blocker-120 | user_correction | Limit collection to required workload scope and avoid correction-109/global scenarios. | The useful targeted result was coupled to a blocked global record. | Preserve targeted labels and report only bounded observations. | The audited run uses `targeted-workload`; no Sysdig/global path ran. | docs; carried into the report boundary. |
| targeted-io-baseline-throughput-cv-121 | failure | Formal batch's I/O baseline CV was 5.9001%, above the 5% gate. | Environmental/scheduling cause is unproven; two low samples widened the block. | Do not retry or replace rows; retain the full table and exclude baseline-relative I/O conclusions. | Unique `benchmark_group_conclusive` invariant row; 11 other blocks conclusive; all runtime correctness and restoration evidence pass. | docs; carried into the report classification. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

This report performed no runtime mutation. The audited formal run ended with final modules absent, no project-sensitive BPF additions, sealed Guest handoff, `restored-by-clean-snapshot`, VM `shut off/clean`, Host governor/CPU-shield restoration, Host safety PASS and taint `0 -> 0`. Its 363 raw failure-evidence files (16,144,365,444 bytes) remain outside Git and were not deleted.

# Tests not run

No VM build/smoke, benchmark rerun, Sysdig command, correction-109 reproduction, application runner, publication or broad repository acceptance was run in this report. Those omissions are intentional and are not evidence of a successful formal series.

# Risks and follow-up

The report is specific to commit `194dd707…`, Linux 6.8.0-124, the isolated `nodrop-perf-68` Guest and `comm`-targeted capture. It is block-level diagnostic evidence, not an accepted formal result, regression baseline, system-global comparison, Sysdig comparison, application result or publication input. Correction 109 is deferred in the prior record; any future rerun needs a new bounded hypothesis and record.

# Completion

The finite targeted report is complete as a manually audited, non-public block-level evidence package. It retains all 12 summary blocks, identifies 11 conclusive observations and the single 5.9001% I/O-baseline CV exception, and records exact event conservation and restoration. No accepted series, baseline, Sysdig/global claim, correction-109 closure or publication is asserted. The prior formal-attempt record and all raw evidence remain linked for follow-up.
