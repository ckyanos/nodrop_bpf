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

## Architecture Invariants

- Preserve the `eBPF -> typed kfunc -> nodrop_bpf.ko per-thread buffer -> same-thread monitor` data path.
- Do not add a centralized event buffer to the primary path.
- Keep event semantics and parameter ordering in the eBPF/schema layer; the kernel module must not become a second syscall parser.
- Preserve per-thread ownership and process/thread exit flushing.
- A monitor failure must not silently corrupt kernel runtime state or host context restoration.
- Do not directly edit files under `kmodule/bpf/generated/` without updating and validating their source snapshot.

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

## Test Selection

- Documentation or workflow only: `make check` and `make agent-check`.
- Event tables/fillers: active check, table check, build, and a payload-specific smoke.
- Loader/control/status: build plus command/status tests and strict smoke when runtime behavior changes.
- kfunc/threadlet/exit hook/RCU/monitor: `make vm-build` and `make smoke` in `kmod-noble-68` or an equivalent disposable VM.
- Lua/Falco monitor path: VM build, strict smoke, `make lua-smoke`, and Falco plugin unit/build checks.
- Observability: exporter unit tests, `make demo-check`, and runtime acceptance when metrics or status semantics change.
- Benchmark changes: `make bench-smoke` before `make bench`.

## Completion Report

Include the development-record ID, branch/commit, kernel and toolchain used, files changed, commands run, results, artifact/log locations, remaining risks, and whether module state was restored.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](docs/development-records/DR-20260713-001-development-workflow-closure.md)
