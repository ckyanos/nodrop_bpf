---
record_id: DR-20260713-004-history-ebpf-lkm-hybrid-kernel-68
title: Historical milestone - eBPF and LKM hybrid on Linux 6.8
status: accepted
type: historical
created_at: 2026-07-13T15:02:00Z
updated_at: 2026-07-13T15:30:00Z
branch: historical-mainline
base_commit: 1a492b816a651fe34a6d84588dad006c7badd04e
completion_commit: SELF
risk_level: medium
runtime_validation: historical-evidence-only
---

# Goal and success criteria

Backfill the 2026-02-01 through 2026-04-25 transition to the eBPF/LKM hybrid and Linux 6.8.

Success requires all 26 commits to map once, the architecture transition to be captured without conflating intermediate relay designs with the final path, and the absence of archived VM runs to remain explicit.

# Scope and invariants

- Covers `9c99c37399886a48e38dbc219fc6f52963011bf1` through `a132093a6686f2db314e0068fa9e1fbd40247e13`.
- Covers initial BPF environment/filter work, the eBPF implementation, monitor/runtime integration, syscall/event tables, LKM addition, threadlet work, Linux 6.8 porting, and direct eBPF-to-kmodule routing.
- Excludes May event expansion/restructure and later observability, Agent, and Lua/Falco milestones.
- Intermediate “hybrid_global” and relay experiments are historical; the final invariant is the direct typed-kfunc handoff to the per-thread kernel data plane.
- Generated BPF snapshots are not edited by this backfill.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | Historical mainline, with remote checkpoints under `threadlet-hybrid` and `bpf` |
| Base commit | `1a492b816a651fe34a6d84588dad006c7badd04e` |
| Initial worktree | Unknown for original sessions |
| Host environment | Commit history records a Linux 6.8 switch but not a complete reproducible host manifest |
| Toolchain | Unknown for the full period |
| Initial Host module/BPF/taint | Unknown |
| Initial collector/monitor | Legacy monitor existed; exact process state is unknown |
| Initial VM/Guest/taint | No metadata for this period in the current 54-run archive |

# Plan and key decisions

1. Map the 26 February-April commits in reverse topological order.
2. Identify the final architectural decision at `a132093` while retaining earlier intermediate states as history.
3. Link current architectural documentation to the decision without claiming that every intermediate commit passed.
4. Record missing runtime, verifier, taint, and cleanup evidence as unknown.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-02-01 | Added the BPF environment, filtering, and README updates. | Four commits began the transition. |
| 2026-03-27 | Updated and immediately reverted a submodule change. | Repository dependency state returned to the prior configuration. |
| 2026-04-08 to 2026-04-13 | Added the eBPF implementation, monitor/runtime integration, event/syscall tables, LKM, hybrid path, startup, and counters. | Core hybrid components entered the repository. |
| 2026-04-24 to 2026-04-25 | Updated status docs, switched to Linux 6.8, and routed eBPF capture directly through the kmodule threadlet. | `a132093` establishes the architecture carried forward. |
| 2026-07-13 | Backfilled the record. | 26 commits mapped once; no runtime replay. |

# Change summary

The milestone replaces the purely legacy hook path with a BPF-based capture implementation and an LKM/threadlet data plane. The final commit routes event construction in eBPF directly through the kmodule path, forming the basis of the current typed-kfunc, per-thread, same-thread monitor architecture.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `git rev-list --reverse --topo-order 2f4c9ab` | pass | Entries 127-152 contain the 26 assigned commits. |
| `jq 'reduce .commits[] as $item (0; . + (if $item.record_id == "DR-20260713-004-history-ebpf-lkm-hybrid-kernel-68" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly 26 mappings. |
| Historical Linux 6.8 verifier/module smoke | not run | No contemporaneous metadata exists in the archived VM-run set. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| hist-hybrid-direct-kfunc-path | lesson | Intermediate hybrid designs used extra relay/control concepts before the direct path. | The architecture had not yet fixed a single ownership-preserving handoff. | `a132093` routed BPF capture directly through the kmodule threadlet. | Commit `a132093a6686f2db314e0068fa9e1fbd40247e13` and current ADR 0001. | agents; current Agent instructions prohibit a centralized primary event buffer and preserve the direct typed-kfunc path. |
| hist-submodule-revert | failure | The `.gitmodules` update was reverted minutes later. | The dependency change was not suitable for the branch state. | Reverted the change in `f74e0bc`. | `117b89c` followed by `f74e0bc`. | none-with-reason; the preserved evidence does not identify a reusable technical failure beyond normal revert discipline. |

# Safety and final state

No current module, BPF program, collector, monitor, or VM was started by this backfill. Historical host/Guest taint, verifier output, lifecycle cleanup, and module state are unknown. The current generated directory was not touched.

# Tests not run

- No historical BPF verifier, module load/unload, or threadlet smoke was replayed.
- No physical-host BPF or module operation was run.
- Modern `make vm-build` and `make smoke` results cannot prove intermediate revisions and are therefore not substituted.

# Risks and follow-up

- Intermediate commits may not build on current toolchains or kernels.
- The first durable VM metadata begins later, so runtime claims in this milestone remain source-history claims.
- Any compatibility work on the old relay variants requires a separate record and cannot weaken the current architecture invariants.

# Completion

Accepted as a complete 26-commit historical mapping. The direct eBPF-to-kmodule threadlet decision is recorded, intermediate designs remain historical, and unavailable verifier/runtime/safety evidence remains unknown. No runtime state was changed.
