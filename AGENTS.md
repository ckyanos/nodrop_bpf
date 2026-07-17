# NoDrop BPF Agent Instructions

## Mandatory Development Record

- Use the `nodrop-development-workflow` Skill for every repository-changing task, together with any subsystem-specific Skill that applies.
- Before modifying code, documentation, tests, Skills, Hooks, CI, configuration, or other repository content, create or resume exactly one active record under `docs/development-records/`:

```bash
make dev-start TITLE="..." TYPE=... RISK=...
# or
make dev-resume RECORD=DR-YYYYMMDD-NNN-slug
make dev-check
```

- After the active record passes `make dev-check`, read every applicable nested `AGENTS.md` and load each subsystem-specific Skill before changing or validating that subsystem.
- Read-only analysis is exempt. If an analysis task becomes a modification task, establish the active record before the first write.
- Keep the record current throughout the task. Record the baseline, plan and decisions, chronological implementation notes, exact commands and results, artifact paths, failures, user corrections, safety state, unrun tests, risks, and follow-up work.
- Give each material correction a stable `correction_id`. Its disposition must be `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason`; record the signal, root cause, fix, and evidence.
- Treat repository records as the project source of truth. Local Self-Improving memory may keep a sanitized cache, but must not replace or contradict the repository record.
- Do not put credentials, private keys, sensitive command arguments, raw captures, VM images, or large logs in a record. Link to durable evidence and include hashes when required.
- Before completion, run the applicable validation, update every result in the record, run `make workflow-heartbeat`, and finalize with `make dev-finalize RECORD=...`. A record may be `accepted` only when required evidence and final safety state are present.
- Every post-cutover non-merge commit must contain the trailer `Dev-Record: DR-YYYYMMDD-NNN-slug`. Records may span multiple commits, but merge readiness requires all related records to be `accepted`; use `completion_commit: SELF` for the commit that contains the final record.
- Parallel agents must stay within their assigned path ownership. Unless explicitly delegated, only the coordinating agent updates shared workflow state such as the active development record, canonical document inventory, generated indexes, or final validation evidence.
- After any failed multi-file patch, inspect the actual worktree and diff before retrying; earlier hunks may already be present. Prefer small, ownership-scoped patches for shared workflow files and records.

## Architecture Invariants

- Preserve the `eBPF -> typed kfunc -> nodrop_bpf.ko per-thread buffer -> same-thread monitor` data path.
- Do not add a centralized event buffer to the primary path.
- Keep event semantics and parameter ordering in the eBPF/schema layer; the kernel module must not become a second syscall parser.
- Preserve per-thread ownership and process/thread exit flushing.
- A monitor failure must not silently corrupt kernel runtime state or host context restoration.
- Do not directly edit files under `kmodule/bpf/generated/` without updating and validating their source snapshot.

## Documentation Structure

- Keep human-facing documentation under `docs/user/` and `docs/developer/`. Every English `*.md` page there must have a matching `*.zh-CN.md` page with reciprocal language links near the top; commands, paths, ABI names, and technical meaning must remain aligned.
- Keep `README.md` as the English project entry and `README.zh-CN.md` as its Simplified Chinese counterpart. The same pairing applies to `docs/README.md`.
- Do not place Agent instructions, correction history, development-record details, Hook internals, or milestone labels in the primary user navigation. Link maintainers to `docs/agent/README.md` instead.
- Present NoDrop BPF publicly as a lossless capture system. Any drop or invariant failure is a violation requiring investigation, not an acceptable steady-state result; intentional filtering or skipping must remain explicit policy behavior.
- Preserve the physical paths `docs/development-workflow.md`, `docs/development-record-template.md`, and `docs/development-records/`; scripts, Hooks, CI, Skills, and historical inventory depend on this contract.
- Run the documentation structure and Markdown link checks through `make check`; update the canonical document inventory whenever first-party documentation is added, removed, or moved.

## Required Commands

```bash
make bootstrap
make build
make check
make agent-check
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make lua-smoke VM=kmod-noble-68
```

Run only the commands appropriate to the change, but always report what was and was not run.

## ABI Changes

Changes under `include/nodrop_bpf/` must update every kernel and userspace consumer in the same change. Validate structure sizes, ioctl compatibility, BPF/kfunc parameter ordering, status output, and a runtime path using the changed fields.

## Kernel Safety

- Never load an experimental module, attach project BPF programs, or inject a crash on the physical host.
- Host-shell runtime commands must use the VM-backed Make targets; direct `guest-*` targets are Guest-only.
- `insmod`, `rmmod nodrop_bpf`, and `modprobe -r nodrop_bpf` are allowed only inside the disposable Guest.
- Record initial and final module/collector state around lifecycle tests.
- Use a recoverable VM snapshot for first execution of changes that may panic, deadlock, break context restoration, leak callbacks, or prevent module unload.
- Do not hide kernel warnings, verifier failures, taint changes, or cleanup failures.

## Authorized Kernel Debugging and Delegation

- Treat NoDrop kernel/eBPF verifier, crash, core, register, stack, memory-state, monitor-context, and context-restoration investigation as authorized defensive correctness work only within this repository and its disposable Guests. It does not authorize external targets, exploitation, persistence, credential access, or weakening the physical-Host safety rules above.
- Route this low-level investigation to a GPT-5.5 child Agent with reasoning effort `exhigh`: verifier/load/attach failures, crashes, cores, registers, FS/GS/XSTATE, stacks, memory state, monitor context, context restoration, kernel warnings, and unload/debug reproduction. The coordinating Agent must not perform the low-level diagnosis or Guest reproduction itself.
- The coordinating Agent owns the active record, task scope, path ownership, physical-Host/Guest safety, evidence review, integration decisions and final report. It may inspect the child's evidence and apply separately authorized integration changes, but it must not silently take over the child's diagnostic reasoning.
- When delegation is requested, put the complete scope directly in the child task: the local repository path, defensive correctness purpose, disposable-Guest boundary, absence of external targets/exploitation/persistence, and unchanged physical-Host restrictions. Do not assume the child can read this file or a Skill before platform screening.
- If the current surface cannot select and verify both GPT-5.5 and `exhigh`, stop and report a routing blocker. Do not silently fall back to the coordinator or another model.
- Treat a child model-capacity or platform content-filter refusal as an orchestration interruption, not as NoDrop/Sysdig test evidence. Do not retry-loop the rejected task; preserve the checkpoint and report the remaining blocker.
- Do not add a command Hook merely to address platform content filtering. Hooks may enforce mechanical Host/Guest command boundaries, but cannot override platform screening and must not obstruct legitimate Guest kernel debugging.

## Test Selection

- Documentation or workflow only: during iteration use the affected unit/schema tests, Skill validation, and scoped diff checks; run `make check` and `make agent-check` at an explicit acceptance or finalization boundary.
- Event tables/fillers: active check, table check, build, and a payload-specific smoke.
- Loader/control/status: build plus command/status tests and strict smoke when runtime behavior changes.
- kfunc/threadlet/exit hook/RCU/monitor: `make vm-build` and `make smoke` in `kmod-noble-68` or an equivalent disposable VM.
- Lua/Falco monitor path: VM build, strict smoke, `make lua-smoke`, and Falco plugin unit/build checks.
- Observability: exporter unit tests, `make demo-check`, and runtime acceptance when metrics or status semantics change.
- Internal-overhead benchmark changes: `make lua-bench-smoke VM=kmod-noble-68` before `make lua-bench VM=nodrop-perf-68`.
- Sysdig comparison changes: provision with `make sysdig-bench-provision VM=nodrop-compare-68`, then run `make sysdig-bench-smoke VM=nodrop-compare-68` before `make sysdig-bench VM=nodrop-compare-68`. New work must not use the deprecated `make bench*` aliases or substitute targeted NoDrop capture for a failed global comparison.
- Public benchmark results may be generated only from clean, conclusive, accepted series with `make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...`, followed by `make results-check`.

## Completion Report

Include the development-record ID, branch/commit, kernel and toolchain used, files changed, commands run, results, artifact/log locations, remaining risks, and whether module state was restored.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](docs/development-records/DR-20260713-001-development-workflow-closure.md)
- [DR-20260713-012-bilingual-documentation-structure-reorganization](docs/development-records/DR-20260713-012-bilingual-documentation-structure-reorganization.md)
- [DR-20260715-001-sysdig-comparison-and-public-project-evidence](docs/development-records/DR-20260715-001-sysdig-comparison-and-public-project-evidence.md)
