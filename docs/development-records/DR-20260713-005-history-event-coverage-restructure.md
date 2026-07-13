---
record_id: DR-20260713-005-history-event-coverage-restructure
title: Historical milestone - event coverage and repository restructure
status: accepted
type: historical
created_at: 2026-07-13T15:03:00Z
updated_at: 2026-07-13T15:30:00Z
branch: bpf-6.8
base_commit: a132093a6686f2db314e0068fa9e1fbd40247e13
completion_commit: SELF
risk_level: medium
runtime_validation: historical-evidence-only
---

# Goal and success criteria

Backfill the 2026-05-03 through 2026-05-14 event-coverage expansion and repository restructure.

Success requires all 25 commits to map exactly once, the removal of obsolete relay/quarantine paths and the per-thread fixes to be represented, archived May design documents to remain traceable, and missing run evidence to stay unknown.

# Scope and invariants

- Covers `40a473fa15d98b157adc82e786ab3d0035aac9e3` through `f552b09e6f71d07d9ac3f86b1ce391a6cfe8e35d`.
- Covers server relocation, strict hello-world testing, broad syscall/event additions, event-table work, removal of obsolete relay/quarantine/raw-event paths, multithread fixes, ioctl cleanup, documentation, and file-structure/CMake reorganization.
- Excludes the June observability/resource side branches and July workflow/Lua work.
- Event semantics and parameter ordering remain in the eBPF/schema layer; this archive does not authorize moving syscall parsing into the module.
- Current per-thread ownership and same-thread monitor execution remain the controlling invariants.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `bpf-6.8` historical line |
| Base commit | `a132093a6686f2db314e0068fa9e1fbd40247e13` |
| Initial worktree | Unknown |
| Host environment | Unknown for the original sessions |
| Toolchain | Unknown |
| Initial Host module/BPF/taint | Unknown |
| Initial collector/monitor | Direct hybrid path present; exact runtime state unknown |
| Initial VM/Guest/taint | No matching metadata in the 54-run archive |

# Plan and key decisions

1. Map the 25 May commits following the hybrid milestone.
2. Summarize event/schema and repository-structure changes while leaving the inventory as the exhaustive list.
3. Preserve archived May documents as historical evidence, not current runbooks.
4. Avoid inferring success from the later July VM runs.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-05-03 to 2026-05-04 | Moved the work to the server, added a hello-world test, and expanded syscall coverage and event tables. | Four commits archived. |
| 2026-05-06 to 2026-05-07 | Updated event tables, removed obsolete tail-call/quarantine/raw relay paths, fixed multithreading, and cleaned the ioctl/docs flow. | Nine commits archived. |
| 2026-05-13 to 2026-05-14 | Reorganized files, submodules, CMake, module/userspace code, scripts, and documentation. | Twelve commits archived; `f552b09` closes the line. |
| 2026-07-13 | Added the milestone mapping and document links. | 25 hashes assigned once. |

# Change summary

The May milestone broadened syscall/event coverage and consolidated the repository around the direct eBPF-to-kmodule design. Obsolete relay concepts were removed, multithread behavior was corrected, the control interface was simplified, and source/docs/build layout was reorganized.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `git rev-list --reverse --topo-order 2f4c9ab` | pass | Entries 153-177 contain the 25 assigned commits. |
| `jq 'reduce .commits[] as $item (0; . + (if $item.record_id == "DR-20260713-005-history-event-coverage-restructure" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly 25 mappings. |
| Historical payload-specific VM smoke | not run | No metadata from May is present in the archived lab run set. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| hist-may-multithread-ownership | failure | Commit history records a multithread failure after the direct path was introduced. | Thread ownership and lifecycle behavior were incomplete during the transition. | Added the multithread fix and removed obsolete raw-event relay state. | `8db6039` and `e7d8e20`. | test; current multithread targets and per-thread ownership checks are required for changes to this path. |
| hist-may-obsolete-relay | lesson | Tail-called relay/quarantine/raw-event components remained after direct kfunc handoff. | Transitional implementations had accumulated duplicate data paths. | Removed `sysdig_tail_called`, quarantine, and raw-event components. | `b20c5e4`, `b2de007`, and `e7d8e20`. | agents; the current primary path cannot add a centralized or duplicate event buffer. |

# Safety and final state

This backfill did not execute or modify the runtime. Historical module/BPF/collector state, taint, and cleanup are unknown. Current Host and VM state were untouched, and generated BPF files were not edited.

# Tests not run

- No May-era payload-specific smoke or unload test was replayed.
- No modern runtime result was back-projected onto these commits.
- Kernel VM validation for the current workflow change remains out of scope unless runtime paths are edited.

# Risks and follow-up

- Broad event coverage in source history is not proof that every payload was validated at the time.
- Archived May documents may describe removed intermediate paths and must remain clearly marked legacy.
- Any regenerated event-table work requires current schema checks, build, and payload-specific smoke under a new record.

# Completion

Accepted as a complete archival record for 25 commits. Event expansion, removal of obsolete paths, multithread corrections, and repository restructuring are traceable; missing runtime proof remains unknown. No module or VM state was changed.
