# Development Record Archive

This directory is the human entry point for the historical backfill. The machine source of truth is [archive-inventory.json](archive-inventory.json); the milestone records explain scope, evidence, failures, safety state, and remaining uncertainty.

## Coverage

- Cutover commit: `2f4c9abbd92b588ad15b97a637628c05a1b29eae`.
- Historical commit set: all 181 commits reachable from the cutover, plus the unmerged resource-control commit `1773fa08d86b00021dadfb89e2516da3e71525ff`.
- Total commit mappings: 182, with every hash present exactly once.
- Archived VM metadata: 54 runs, with every run ID and metadata SHA256 present exactly once.
- Run results: 25 `pass`, 28 `failed`, and 1 `unknown`.
- Document mappings: 65 current and archived first-party documents and Agent files.
- Git history and tags were not rewritten. Raw `.buf` files, VM images, captures, and large logs remain outside Git.

## Milestones

| Period | Development record | Commits | VM runs | Evidence summary |
| --- | --- | ---: | ---: | --- |
| 2021-12 to 2022-11 | [Legacy kprobe and monitor foundation](DR-20260713-002-history-legacy-kprobe-monitor.md) | 113 | 0 | Source history only; original runtime state is unknown. |
| 2023-06 to 2025-07 | [Maintenance and kernel porting](DR-20260713-003-history-maintenance-kernel-porting.md) | 13 | 0 | Documentation, licensing, Linux 5.15 maintenance, and targeted fixes; no archived VM metadata. |
| 2026-02 to 2026-04 | [eBPF and LKM hybrid on Linux 6.8](DR-20260713-004-history-ebpf-lkm-hybrid-kernel-68.md) | 26 | 0 | Establishes the direct eBPF-to-kmodule threadlet path; historical runtime proof is unavailable. |
| 2026-05 | [Event coverage and repository restructure](DR-20260713-005-history-event-coverage-restructure.md) | 25 | 0 | Event expansion, obsolete-path removal, multithread fixes, and repository consolidation. |
| 2026-06 | [Observability and resource-sensing side branch](DR-20260713-006-history-observability-resource-branch.md) | 2 | 0 | One observability mainline commit and one explicitly unresolved, unmerged resource-control sibling. |
| 2026-07-12 | [Initial Agent workflow](DR-20260713-007-history-agent-workflow.md) | 1 | 11 | 5 pass, 6 failed. |
| 2026-07-13 | [Initial Lua and Falco integration](DR-20260713-008-history-lua-falco-integration.md) | 1 | 12 | 7 pass, 5 failed. |
| 2026-07-13 | [Lua P0 completion and acceptance](DR-20260713-009-history-lua-p0.md) | 1 | 31 | 13 pass, 17 failed, 1 unknown; canonical P0 acceptance report. |

## Mapping rules

Commit mappings use full object IDs. The cutover commit itself remains historical; only later non-merge commits require a `Dev-Record` trailer.

VM runs are associated with the milestone represented by the dirty worktree, not merely the clean base named in metadata:

- dirty `ac714d7` worktrees became the initial Agent workflow at `2ef063a`;
- dirty `2ef063a` worktrees became the initial Lua/Falco integration at `25b6596`;
- dirty `25b6596` worktrees became Lua P0 at `2f4c9ab`.

A VM run is `pass` only when its `runner.log` has the terminal `PASS: <action> completed` marker. It is `failed` when the runner records `VM action failed`, including cleanup/restoration failures after an inner test passed. The single run without either terminal marker is `unknown`. Later success never upgrades an earlier failed or incomplete run.

Each VM entry records its original run ID, action, base commit, dirty flag, result, log directory, and SHA256 of `metadata.json`. Evidence remains under `/srv/kernel-module-lab/logs/nodrop_bpf/`; the inventory does not copy raw logs or large artifacts.

## Current workflow record

The historical migration and enforcement implementation are owned by [DR-20260713-001-development-workflow-closure](DR-20260713-001-development-workflow-closure.md).
