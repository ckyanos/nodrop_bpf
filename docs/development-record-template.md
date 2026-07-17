# Development Record Template

Create records with `make dev-start`; do not copy the template by hand unless bootstrapping the workflow itself. Replace every placeholder with concrete, sanitized information. Keep headings intact so `make dev-check` and `make dev-finalize` can validate the record.

```markdown
---
record_id: {{RECORD_ID}}
title: {{TITLE}}
status: {{STATUS}}
type: {{TYPE}}
created_at: {{CREATED_AT}}
updated_at: {{UPDATED_AT}}
branch: {{BRANCH}}
base_commit: {{BASE_COMMIT}}
completion_commit: {{COMPLETION_COMMIT}}
risk_level: {{RISK_LEVEL}}
runtime_validation: {{RUNTIME_VALIDATION}}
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

TODO: State the user-visible or engineering outcome. List objective, independently checkable success criteria; do not use "works" or a later unrelated PASS as evidence.

# Scope and invariants

- TODO: List the files or subsystems in scope.
- TODO: List explicit exclusions.
- TODO: State the architecture, ABI, generated-file, host-safety, and data-handling invariants that constrain this task.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | TODO: Exact branch name |
| Base commit | TODO: Full commit hash |
| Initial worktree | TODO: Clean, or list exact pre-existing paths without claiming ownership |
| Host environment | TODO: Distribution, kernel release, and architecture |
| Toolchain | TODO: Relevant compiler, linker, CMake, Go, Python, and other versions |
| Initial Host module/BPF/taint | TODO: NoDrop modules, attached project BPF programs, and taint value |
| Initial collector/monitor | TODO: Process and runtime state |
| Initial VM/Guest/taint | TODO: VM name, snapshot, power state, Guest kernel and taint, or `not applicable` |

# Plan and key decisions

1. TODO: Record the implementation and validation sequence before the first change.
2. TODO: Record decisions whose alternatives would materially change behavior, compatibility, evidence, or safety.
3. TODO: Append later scope changes and the reason; do not rewrite away superseded decisions.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| TODO: YYYY-MM-DD HH:MM | TODO: Exact action, command, decision, or observed failure. | TODO: Result and durable evidence or artifact path. |

# Change summary

TODO: Describe the implemented behavior, files and interfaces changed, compatibility effect, and intentionally regenerated outputs.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| TODO: Exact command | TODO: `pass`, `fail`, or `not run` | TODO: Concise result plus durable log/artifact path, or the reason omitted |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| none | lesson | No material failure or correction recorded yet. | N/A | N/A | N/A | none-with-reason; replace this row when a material correction occurs. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

TODO: Record final Host module/BPF/collector state and taint, final Guest module/collector/taint state, VM power/snapshot state, generated-file status, cleanup outcome, and whether every initial state was restored. State explicitly when runtime state was never changed.

# Tests not run

TODO: List every applicable command or validation level omitted and why. Use `None` only after checking the root and subsystem `AGENTS.md` requirements.

# Risks and follow-up

TODO: List remaining limitations, safety or compatibility risks, deferred work, and the record or issue that will own each follow-up. State `None` only when the evidence supports it.

# Completion

TODO: Summarize acceptance against the success criteria, final files, commands and results, artifact locations, correction promotions, final safety state, unrun tests, and unresolved risk. Set `status: accepted`, `updated_at` to the final time, `runtime_validation` to the performed scope, and `completion_commit: SELF` before the closing commit.
```

For a blocked, abandoned, or superseded record, preserve the evidence already collected and explain the terminal condition in `# Completion`. A superseded record must name its replacement.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
