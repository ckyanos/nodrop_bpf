---
record_id: DR-20260713-003-history-maintenance-kernel-porting
title: Historical milestone - maintenance and kernel porting
status: accepted
type: historical
created_at: 2026-07-13T15:01:00Z
updated_at: 2026-07-13T15:30:00Z
branch: historical-mainline
base_commit: bba1e4733d00300cb6952198cc0aef7154a12556
completion_commit: SELF
risk_level: low
runtime_validation: historical-evidence-only
---

# Goal and success criteria

Backfill the 2023-06-10 through 2025-07-13 maintenance and kernel-porting period as one auditable milestone.

Success requires all 13 commits to map exactly once, the limited nature of the maintenance work to be stated accurately, and absent build/runtime evidence to remain unknown rather than inferred from the later eBPF implementation.

# Scope and invariants

- Covers `072751fec0cd3902379fd10716bf3f7b51cc3113` through `1a492b816a651fe34a6d84588dad006c7badd04e`.
- Covers documentation uploads and edits, license addition, the Linux 5.15 update, monitor UID/fd changes, and targeted bug fixes.
- Excludes the 2026 eBPF/LKM hybrid implementation and every later workflow.
- Preserves historical Git objects without amending messages or tags.
- This maintenance record does not create a compatibility guarantee for Linux 5.15 or any untested kernel.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | Historical mainline |
| Base commit | `bba1e4733d00300cb6952198cc0aef7154a12556` |
| Initial worktree | Unknown for the original development sessions |
| Host environment | Unknown |
| Toolchain | Unknown |
| Initial Host module/BPF/taint | Unknown |
| Initial collector/monitor | Unknown |
| Initial VM/Guest/taint | No archived VM metadata from this period |

# Plan and key decisions

1. Map the 13 commits immediately following the legacy milestone.
2. Distinguish source and documentation maintenance from demonstrated runtime compatibility.
3. Preserve the exact limitations of the evidence and avoid replaying unpinned historical environments.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2023-06 to 2023-09 | Added uploaded material and updated README content. | Six commits archived. |
| 2024-08 | Added and corrected the project license. | Two commits archived. |
| 2025-04 to 2025-07 | Updated for Linux 5.15 and changed monitor UID/fd and filler behavior. | Five commits archived; `1a492b8` closes the milestone. |
| 2026-07-13 | Added the milestone record and exhaustive mappings. | 13 hashes assigned once. |

# Change summary

This milestone is predominantly maintenance: documentation, licensing, a Linux 5.15 source update, and small monitor/filler fixes. No contemporaneous VM metadata or reproducible toolchain manifest is present in the current archive.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `git rev-list --reverse --topo-order 2f4c9ab` | pass | Entries 114-126 are the 13 commits assigned here. |
| `jq 'reduce .commits[] as $item (0; . + (if $item.record_id == "DR-20260713-003-history-maintenance-kernel-porting" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly 13 mappings. |
| Linux 5.15 build/runtime replay | not run | No pinned historical VM, kernel config, or toolchain is preserved. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| none | lesson | The history contains generic “fix some bugs” changes without durable failure artifacts. | Original failure boundaries and commands were not recorded. | The backfill preserves the uncertainty and does not manufacture root causes. | Commit `2faa8ed` and absence of matching lab metadata. | none-with-reason; a new rule cannot be derived safely from unspecified historical failures. |

# Safety and final state

The backfill changed documentation only and did not execute kernel code. Current Host module/BPF/collector state, taint, and VM state were untouched. Original runtime and cleanup state are unknown. No raw logs, modules, captures, or VM images were added.

# Tests not run

- Linux 5.15 compilation and runtime tests were not replayed because the historical environment is not reproducible from preserved evidence.
- No VM smoke or host runtime action was performed for this archive-only record.
- Current workflow checks are owned by the active closure record.

# Risks and follow-up

- “Update for 5.15” is a historical source claim, not an ongoing support promise.
- Sparse commit messages limit root-cause reconstruction.
- Any renewed 5.15 support requires a new record, pinned VM, build, ABI checks, and runtime evidence.

# Completion

Accepted as an archival milestone with exactly 13 commit mappings. Source-history facts are separated from unavailable runtime evidence, and no later PASS is used to reclassify the period. No runtime state was changed.
