---
record_id: DR-20260713-007-history-agent-workflow
title: Historical milestone - initial Agent workflow
status: accepted
type: historical
created_at: 2026-07-13T15:05:00Z
updated_at: 2026-07-13T15:30:00Z
branch: observability
base_commit: ac714d78762b5ca650b6b1bdf93650612d4ef335
completion_commit: SELF
risk_level: medium
runtime_validation: archived-vm-evidence
---

# Goal and success criteria

Backfill commit `2ef063af5c13360b657dbac3e37d667d7edb6672`, which introduced the initial repository Agent workflow, Skills, CI, VM runner, safety checks, consolidated documents, and Make interfaces.

Success requires the commit to map once, all 11 dirty-worktree VM runs based on `ac714d7` to map once with honest terminal results, and failed runs to remain failed even though later attempts passed.

# Scope and invariants

- Covers only `2ef063af5c13360b657dbac3e37d667d7edb6672`.
- Covers the initial root/nested Agent instructions, four repository Skills, Codex safety hook, CI workflows, canonical docs/ADRs, deterministic checks, VM runner, strict smoke, and benchmark smoke integration.
- Maps 11 archived runs whose metadata base is `ac714d7` and `dirty=true` because those worktrees were developing the content committed as `2ef063a`.
- Excludes subsequent Lua/Falco and P0 implementation.
- Physical-host kernel runtime remains forbidden; VM evidence is retained by path and digest only.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `ac714d78762b5ca650b6b1bdf93650612d4ef335` |
| Initial worktree | Dirty by metadata for every mapped run; exact patch is retained in each external run directory |
| Host environment | Linux `6.8.0-110-generic` x86_64 |
| Toolchain | Guest logs show Ubuntu 24.04, GCC 13, Clang 18, CMake 3.28-era tooling; exact version varies by captured log |
| Initial Host module/BPF/taint | Host safety logs report no project runtime and taint 0 |
| Initial collector/monitor | No physical-host collector; Guest state captured per run |
| Initial VM/Guest/taint | `kmod-noble-68`; runs restore to shut off; Guest kernel in preserved logs is Ubuntu 6.8 |

# Plan and key decisions

1. Assign `2ef063a` to this record.
2. Map the 11 `ac714d7`-based dirty runs to the work they produced, not to the clean observability base.
3. Classify a run as pass only with `PASS: <action> completed` in `runner.log`, failed with `VM action failed`, and unknown when neither exists.
4. Preserve all intermediate failures and external artifact paths.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-12 22:20 to 22:39 | Ran two Guest builds, three strict smokes, and six benchmark smokes against dirty `ac714d7` worktrees. | 5 pass and 6 failed; all 11 runs are indexed with metadata SHA256. |
| 2026-07-12 22:49 | Committed `2ef063a`. | Initial Agent/Skill/CI/VM workflow became repository history. |
| 2026-07-13 | Backfilled the development record and run inventory. | Commit and runs mapped exactly once. |

# Change summary

The milestone established the first repository-wide Agent workflow: layered instructions, specialized Skills, safety hook, deterministic checks, VM-backed build/smoke/benchmark commands, CI, architecture ADRs, and canonical developer documents. It is the predecessor of the mandatory-record workflow introduced after the cutover.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `git show --stat 2ef063af5c13360b657dbac3e37d667d7edb6672` | pass | Commit contains the initial Agent/Skill/CI/VM workflow. |
| Archived `build` runs | pass | 2/2 passed: `20260712T222014Z-ac714d7` and `20260712T223954Z-ac714d7`. |
| Archived `smoke` runs | fail | 1/3 passed; `20260712T222210Z-ac714d7` and `20260712T222339Z-ac714d7` failed before `20260712T222603Z-ac714d7` passed. |
| Archived `bench-smoke` runs | fail | 2/6 passed; four failed attempts remain failed in the inventory. |
| `jq 'reduce .vm_runs[] as $item (0; . + (if $item.record_id == "DR-20260713-007-history-agent-workflow" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly 11 run mappings. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| agent-vm-guest-rg-dependency | failure | `20260712T222210Z-ac714d7` failed because `rg` was absent and the payload check could not prove output. | Guest dependency preflight did not cover a tool used by the smoke script. | Updated the workflow/worktree so later strict smoke could complete. | Failed runner/test log followed by PASS at `20260712T222603Z-ac714d7`. | test; Guest preflight and strict smoke remain executable workflow checks. |
| agent-vm-enable-race | failure | `20260712T222339Z-ac714d7` reported that NoDrop did not enable before target resume. | Startup synchronization did not prove readiness before releasing the workload. | Tightened the strict smoke sequencing before the passing run. | Failed test log and later `20260712T222603Z-ac714d7` PASS. | test; strict smoke owns the readiness boundary. |
| agent-bench-evidence-contract | failure | Four benchmark smokes failed on missing workload paths, invalid result evidence, or non-zero-drop proof. | Benchmark setup and acceptance evidence were not yet deterministic. | Corrected workload/result paths and required explicit valid zero-drop evidence. | Failed runs `222916`, `223101`, `223215`, `223627`; PASS runs `223450` and `223748`. | skill; the benchmark Skill requires reproducible paths, result parsing, and explicit drop evidence. |

# Safety and final state

Every archived runner reports final VM state `shut off` and Host taint 0. Runtime work occurred in `kmod-noble-68`, not on the physical host. Two failed/partial attempts are not hidden; external run directories retain state, dmesg, runner, and test logs. The backfill itself performed no runtime operation.

# Tests not run

- No new kernel VM run was executed during backfill.
- The historical run set did not include a full benchmark; only `bench-smoke` attempts are represented.
- Current mandatory-record Hook and history checks belong to `DR-20260713-001-development-workflow-closure`.

# Risks and follow-up

- Dirty metadata proves the tested tree differed from `ac714d7` but does not embed the full patch in Git; the external `worktree.patch` is the durable source.
- Six failed attempts remain part of the evidence and may expose additional environment-specific weaknesses.
- The initial workflow did not yet enforce per-task development records; that is addressed by the post-cutover closure record.

# Completion

Accepted with one commit, 11 VM runs, and honest results: 5 pass and 6 failed. Artifact paths and metadata hashes are in the inventory; later success does not overwrite earlier failures. Archived runs restored the VM to shut off and kept Host taint at 0.
