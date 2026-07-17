---
name: nodrop-development-workflow
description: Manage the mandatory NoDrop-BPF development record from task start through implementation, correction handling, validation, commit, and acceptance. Use whenever Codex starts, resumes, changes, tests, or finalizes repository code, documentation, configuration, CI, Hooks, Agent instructions, or Skills; also use when recording a material failure or user correction. Pure read-only analysis is exempt until it becomes a modification task.
---

# NoDrop Development Workflow

## Establish the record

1. Read the root `AGENTS.md`, then inspect `.git/nodrop-active-record` and run `make dev-check` before any repository write or development/validation command.
2. If no valid active record exists, create one with `make dev-start TITLE="..." TYPE=... RISK=...`; use `make dev-resume RECORD=DR-YYYYMMDD-NNN-slug` when continuing an existing task. Run `make dev-check` again after creating or resuming it.
3. After the record is valid, read every applicable nested `AGENTS.md` and load each domain Skill required by the task.
4. Keep one primary record per task or pull request. Do not split a task across records merely because it spans multiple commits.
5. Capture the branch, base commit, worktree, host and Guest environment, toolchain, initial module/VM/taint state, scope, success criteria, invariants, plan, and locked decisions before implementation.

Read-only analysis needs no record. Establish one before the first repository write or development/validation run if the work expands beyond inspection.

## Maintain evidence while working

Update the active record during the task, not as a reconstruction at the end:

- Append material actions and decisions to the chronological log.
- Record each exact build, check, test, benchmark, or diagnostic command with result and evidence/artifact path.
- Record failures immediately. Preserve the first failing boundary and the evidence used to confirm the root cause.
- Give every material user correction or reusable mistake a stable `correction_id`, then record `signal`, `root cause`, `fix`, `evidence`, and one disposition: `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason`.
- Keep scope changes, skipped tests, residual risks, and follow-up work explicit.
- Never copy secrets, private keys, sensitive command arguments, raw captures, VM images, or large logs into Git. Link durable evidence and include hashes where the workflow requires them.

The repository record is authoritative; `.git/nodrop-active-record` is only the local pointer to it. Local Self-Improving memory may retain only a sanitized convenience copy and must not be a CI dependency.

## Validate and finalize

During iteration, use the smallest validation surface that can falsify the current change. For Skill, Hook, development-record schema, or workflow-only maintenance, prefer the affected unit/schema tests, Skill validation, and scoped diff checks. Do not launch builds, VMs, benchmark smoke/formal runs, publication, or repeat repository-wide acceptance gates until an explicit acceptance/finalization boundary or user request requires them; record the broader gates as not run otherwise.

1. Run the validations selected by `AGENTS.md` and the applicable domain Skill. Record commands not run and the reason; do not infer success from a later or unrelated run.
2. Record the final worktree, module/collector/BPF state, VM state, host and Guest taint, dmesg result, artifacts, changed files, remaining risks, and follow-up work.
3. Run `make workflow-heartbeat` and resolve any correction that requires promotion to a test, Agent rule, Skill, Hook, or documentation.
4. Run `make dev-finalize RECORD=DR-YYYYMMDD-NNN-slug`. Mark the record `accepted` only when its required evidence is complete; otherwise leave or set the accurate `in_progress`, `blocked`, `abandoned`, or `superseded` status.
5. Run `make dev-check` and the final repository checks after finalization.
6. Ensure every post-cutover non-merge commit carries `Dev-Record: <record-id>`. Use `completion_commit: SELF` in the commit containing the finalized record to avoid a self-referential hash.

An `in_progress` record may be pushed on a feature branch, but merge readiness requires every related record to be `accepted`. After an accepted record is committed, start a new record before making unrelated changes.

## Completion handoff

Report the record ID, branch/commit, environment, changed files, exact commands and results, artifact locations, corrections and promotion actions, final safety state, unrun tests, and remaining risks. The handoff must agree with the accepted record.
