---
record_id: DR-20260713-002-history-legacy-kprobe-monitor
title: Historical milestone - legacy kprobe and monitor foundation
status: accepted
type: historical
created_at: 2026-07-13T15:00:00Z
updated_at: 2026-07-13T15:30:00Z
branch: historical-mainline
base_commit: 0000000000000000000000000000000000000000
completion_commit: SELF
risk_level: low
runtime_validation: historical-evidence-only
---

# Goal and success criteria

Backfill the 2021-12-12 through 2022-11-02 legacy kprobe and monitor foundation as one auditable milestone without rewriting Git history.

Success criteria are: all 113 commits in this period map exactly once to this record; the legacy design evolution and known fixes are summarized; unavailable environment and runtime evidence remain explicitly unknown; and no legacy behavior is promoted into the current architecture contract merely because it is archived.

# Scope and invariants

- Covers `67952b2b4dcd573cb9c3f4b27439cd0d56a6f61f` through `bba1e4733d00300cb6952198cc0aef7154a12556`, including the merged `procbuf` side history.
- Covers the original syscall kprobe hooks, in-kernel/monitor handoff experiments, Sysdig-format event support, monitor isolation, per-CPU/per-process buffering, process/thread exit handling, protection keys, and early benchmark tooling.
- Excludes later eBPF, typed-kfunc, Linux 6.8, observability, Agent workflow, and Lua/Falco work.
- Preserves commit objects, parents, messages, tags, and archived source exactly; this record is metadata only.
- The current `eBPF -> typed kfunc -> nodrop_bpf.ko per-thread buffer -> same-thread monitor` architecture remains authoritative. Legacy centralized, per-CPU, or per-process experiments are historical context, not current invariants.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | Historical mainline plus the merged `procbuf` side history |
| Base commit | `0000000000000000000000000000000000000000`, the inventory sentinel for a root milestone with no parent |
| Initial worktree | Not preserved for the 2021-2022 development sessions |
| Host environment | Unknown; commit metadata does not identify a reproducible host |
| Toolchain | Unknown; no durable compiler/CMake manifest is present for the full period |
| Initial Host module/BPF/taint | Unknown; no archived state record is available |
| Initial collector/monitor | Unknown; reconstructed only from source changes and commit subjects |
| Initial VM/Guest/taint | Not applicable to the current lab inventory; no VM metadata from this period is archived under `/srv/kernel-module-lab/logs/` |

# Plan and key decisions

1. Select the first 113 commits of the cutover ancestry in reverse topological order and map each hash once.
2. Summarize architectural evolution from commit subjects and tree changes without treating later success as proof of earlier runtime behavior.
3. Preserve failures and fixes visible in Git while marking missing runtime, taint, and cleanup evidence as unknown.
4. Keep raw historical artifacts out of the repository and use the inventory as the exhaustive item-by-item mapping.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2021-12-12 | Created the initial kprobe implementation in `67952b2`. | Root of the archived project history. |
| 2022-02 to 2022-04 | Added Sysdig-format events, monitor parsing, multithread support, static monitor isolation, randomization, and a custom allocator. | Source history records the foundational monitor model and repeated correctness fixes. |
| 2022-05 to 2022-08 | Added per-process buffering, exit flushing, pkeys, broad syscall coverage, benchmarks, and the merged `procbuf` work. | The milestone expanded coverage and ownership models while retaining several legacy designs. |
| 2022-09 to 2022-11 | Updated evaluation scripts and project documentation. | `bba1e47` is the final commit assigned to this milestone. |
| 2026-07-13 | Backfilled the milestone and exhaustive commit mapping. | 113 hashes assigned once in `archive-inventory.json`; no Git object was changed. |

# Change summary

This historical milestone records the repository's initial kprobe-based capture and protected monitor foundation. It includes the evolution from early hook experiments to broad syscall formatting, monitor execution, buffer ownership experiments, exit flushing, pkey isolation, and evaluation tooling. The machine inventory, rather than this narrative, is the complete commit list.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `git rev-list --reverse --topo-order 2f4c9ab` | pass | Entries 1-113 end at `bba1e4733d00300cb6952198cc0aef7154a12556`. |
| `jq 'reduce .commits[] as $item (0; . + (if $item.record_id == "DR-20260713-002-history-legacy-kprobe-monitor" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly 113 mappings for this record. |
| Historical runtime replay | not run | Original kernels, host state, and toolchain were not preserved; replay would not establish the original safety state. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| hist-legacy-monitor-context | failure | Early commits record TLS, stack-alignment, signal, and xstate failures around monitor entry. | Same-thread monitor execution crosses sensitive execution-context boundaries. | The history added stack alignment, signal handling, and xstate preservation fixes. | `3656b83`, `7244633`, `4bb067d`, `5d4f1e0` and their source diffs. | agents; current kernel-safety and monitor invariants require context-restoration evidence. |
| hist-legacy-exit-flush | failure | Buffered events could remain at process exit. | Exit lifecycle handling did not initially guarantee a final flush. | Added explicit process-exit flushing and later ownership cleanup work. | `3bf0180` and subsequent exit-related commits. | docs; current architecture and testing documents require exit-flush validation. |

# Safety and final state

The 2026 backfill performed no module load, BPF attach, collector start, VM boot, or generated-file rewrite. Current Host and Guest runtime state were not changed. Historical module, collector, BPF, taint, dmesg, and cleanup states are unknown because no durable evidence was preserved. Raw logs and binaries were not reconstructed or copied.

# Tests not run

- No legacy kernel build or runtime replay was run because the exact historical kernels, configs, dependencies, and machine state are unavailable.
- No physical-host module operation was run.
- Current `make build` and VM smoke are owned by the active workflow-closure record, not used to retroactively mark this milestone as passing.

# Risks and follow-up

- Commit history proves what changed, not that every intermediate revision built or ran safely.
- Several legacy designs conflict with current architecture and must not be reused without a new development record and current validation.
- Missing runtime evidence remains unknown permanently unless an independently preserved artifact is discovered.

# Completion

Accepted as a complete historical archive: 113 commits are mapped exactly once, the available source evidence and visible corrections are summarized, and unavailable runtime/safety evidence is explicit. Acceptance does not claim a modern build or runtime PASS. The exhaustive mapping is `docs/development-records/archive-inventory.json`; no module or VM state was changed.
