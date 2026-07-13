---
record_id: DR-20260713-006-history-observability-resource-branch
title: Historical milestone - observability and resource-sensing side branch
status: accepted
type: historical
created_at: 2026-07-13T15:04:00Z
updated_at: 2026-07-13T15:30:00Z
branch: observability-and-nodrop-resource-control
base_commit: f552b09e6f71d07d9ac3f86b1ce391a6cfe8e35d
completion_commit: SELF
risk_level: medium
runtime_validation: historical-evidence-only
---

# Goal and success criteria

Backfill both June 4 children of `f552b09`: the merged observability line and the unmerged resource-sensing side branch.

Success requires `ac714d78762b5ca650b6b1bdf93650612d4ef335` and the explicitly named extra historical commit `1773fa08d86b00021dadfb89e2516da3e71525ff` to map exactly once, branch topology to remain clear, and the unresolved side branch not to be represented as accepted runtime functionality.

# Scope and invariants

- Covers two sibling commits with common parent `f552b09e6f71d07d9ac3f86b1ce391a6cfe8e35d`.
- `ac714d7` adds the exporter, Prometheus rules, Grafana dashboards, demo stack, and runtime acceptance script.
- `1773fa0` is the remote `nodrop-resource-control` tip with resource-sensing ABI, BPF/module/control changes, tests, and documents; its subject is `unsolve` and it is not an ancestor of the cutover commit.
- Excludes later Agent workflow and Lua/Falco changes.
- Observability must remain read-only with respect to the primary event path.
- The resource side branch is archived for traceability only and does not alter current ABI or architecture.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` and remote `nodrop-resource-control` sibling branches |
| Base commit | `f552b09e6f71d07d9ac3f86b1ce391a6cfe8e35d` |
| Initial worktree | Unknown for the original branch sessions |
| Host environment | Unknown for the June commits |
| Toolchain | Unknown |
| Initial Host module/BPF/taint | Unknown |
| Initial collector/monitor | Existing direct hybrid runtime; exact state unknown |
| Initial VM/Guest/taint | No metadata is assigned directly to these clean commits; the first archived runs use dirty worktrees based on `ac714d7` and belong to the following Agent-workflow milestone |

# Plan and key decisions

1. Include the cutover-ancestry observability commit and the explicitly requested extra sibling commit.
2. Preserve their shared-parent topology rather than pretending the resource branch was merged.
3. Treat `unsolve` as unresolved implementation evidence while accepting the archive record itself.
4. Keep later dirty-worktree VM runs with the milestone they were developing, not with the clean base commit.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-06-04 10:30 | Committed the resource-sensing side branch as `1773fa0` with subject `unsolve`. | Large unmerged experiment preserved on `origin/nodrop-resource-control`. |
| 2026-06-04 13:21 | Committed `ac714d7` adding observability. | This commit became the parent of the July mainline work. |
| 2026-07-13 | Added both hashes to the historical inventory. | Two unique mappings; the extra commit is declared in `extra_historical_commits`. |

# Change summary

The mainline child adds project observability and acceptance automation. The sibling resource-control commit records a substantial but explicitly unresolved resource-sensing experiment. The inventory preserves both without merging, rewriting, or declaring the side branch production-ready.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `git merge-base --is-ancestor 1773fa08d86b00021dadfb89e2516da3e71525ff 2f4c9abbd92b588ad15b97a637628c05a1b29eae` | fail | Expected topology result: the extra resource commit is not a cutover ancestor. |
| `git show -s --format=%P ac714d7 1773fa0` | pass | Both commits have parent `f552b09e6f71d07d9ac3f86b1ce391a6cfe8e35d`. |
| `jq 'reduce .commits[] as $item (0; . + (if $item.record_id == "DR-20260713-006-history-observability-resource-branch" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly two mappings. |
| Contemporaneous observability/resource VM acceptance | not run | No matching clean-commit metadata exists in the archived 54 runs. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| hist-resource-branch-unresolved | failure | The extra commit is named `unsolve` and was not merged into the cutover ancestry. | The resource-sensing design had unresolved correctness or integration questions. | Preserve it as a separate historical branch only; do not expose its ABI or behavior as current. | Commit `1773fa08d86b00021dadfb89e2516da3e71525ff` and branch topology. | none-with-reason; promotion would incorrectly legitimize an unresolved, unmerged experiment. |
| hist-observability-readonly | lesson | Metrics and dashboards were introduced around a sensitive kernel data path. | Observability could accidentally become a control or transport dependency. | Keep exporter/demo components outside the primary path and validate through status interfaces. | `ac714d7` tree and current observability documentation. | agents; observability changes must not alter primary event ownership semantics. |

# Safety and final state

The backfill did not run either branch. Current Host module/BPF/collector/taint and VM state were untouched. Historical safety and cleanup state are unknown. No dashboards, images, raw captures, or VM artifacts were copied from the lab.

# Tests not run

- The unresolved resource branch was not built or loaded.
- No June-era observability runtime replay was performed.
- Later demo-runtime PASS results are recorded with Lua P0 and are not used to relabel these June commits.

# Risks and follow-up

- The resource branch changes ABI and threadlet behavior but is not current code; cherry-picking it would require a new architecture and ABI review.
- The observability commit has no contemporaneous clean-commit VM metadata in this archive.
- Branch topology depends on retaining the remote/commit object; `extra_historical_commits` protects it from omission in audits.

# Completion

Accepted as an archive record for two sibling commits. Mainline observability and the unresolved resource side branch are both traceable exactly once, with topology and evidence limitations explicit. This acceptance does not accept the `unsolve` feature as runtime-ready.
