---
name: nodrop-kernel-debug
description: Route and diagnose NoDrop BPF kernel module, typed kfunc, eBPF verifier/load/attach, threadlet, context restoration, exit hook, buffer, control path, and missing-event failures through a GPT-5.5 child Agent with `exhigh` reasoning. Use for build errors, insmod/rmmod problems, verifier logs, missing output, drop counters, collector failures, kernel warnings, or unload and cleanup bugs.
---

# NoDrop Kernel Debug

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before running diagnostics, tests, or repository changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, dmesg interval, and artifact or log path. Preserve the first confirmed failing edge and record each hypothesis decision when it is made.
3. Before completion, record the final module/BPF/collector/VM and taint state, cleanup evidence, unrun tests, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Authorized scope and delegation

1. State the scope before low-level crash or context work: this is authorized defensive correctness debugging of the local NoDrop repository, performed only through disposable Guests, with no external target, exploitation, persistence, credential access, or physical-Host module/BPF attachment.
2. Delegate verifier, crash, core, register, FS/GS/XSTATE, stack, memory-state, monitor-context, context-restoration, kernel-warning and unload/reproduction investigation to a GPT-5.5 child Agent with reasoning effort `exhigh`. The coordinating Agent must not perform the low-level diagnosis or Guest reproduction itself.
3. Keep the coordinating Agent responsible for the active record, task scope, path ownership, Host/Guest safety, evidence review, integration decisions and final report. Review child evidence without silently taking over its diagnostic reasoning.
4. Include the complete scope from step 1 directly in the child task. Require the child task to state the selected model (`GPT-5.5`) and reasoning effort (`exhigh`) when the current surface exposes those controls; do not rely on the child reading this Skill or repository Agent instructions before platform screening.
5. If the current surface cannot select and verify GPT-5.5 plus `exhigh`, stop and record a routing blocker. Do not silently use the coordinator or another model.
6. Treat child model-capacity and platform content-filter refusals as orchestration interruptions, not kernel/runtime evidence. Preserve the checkpoint, do not retry-loop or weaken safety constraints, and report the blocker.
7. Do not add or broaden a command Hook to address platform filtering. A Hook may enforce a separately specified mechanical Host/Guest boundary, but it cannot override platform screening and must not block valid Guest diagnostics.

## Evidence Chain

Trace the first failing edge:

```text
source -> build artifact -> module load -> kfunc/BTF -> BPF load/attach
-> workload hook -> event builder/commit -> per-thread buffer
-> monitor invocation -> .buf output -> cleanup/unload
```

## Workflow

1. After the active record is valid, read the root and affected subsystem `AGENTS.md` files plus `docs/developer/debugging.md` and `docs/developer/vm-testing.md`.
2. Record commit, kernel, architecture, headers, BTF, toolchain, module/collector state, and exact failing command.
3. Collect `nodrop_bpf doctor`, `status --json`, `lsmod`, `/proc/nodrop_bpf`, module BTF, bpftool state, collector logs, and the matching dmesg interval.
4. Separate build, load, symbol/BTF/kfunc, verifier, attach, workload, submit, monitor, and teardown failures.
5. Form one falsifiable hypothesis and test the smallest variable.
6. Use `kmod-noble-68` or another recoverable VM for context restoration, ftrace, RCU, panic, deadlock, and unload-risk changes.
7. Re-run the narrow focused test in the Guest, then `make smoke VM=kmod-noble-68` after the root cause is fixed.

## Module Lifecycle

`rmmod nodrop_bpf` is allowed inside the disposable Guest only. Before unload debugging, inspect active collectors, references, task work, ftrace callbacks, RCU state, and in-flight monitor work. A successful command alone does not prove cleanup correctness.

## Report

State the confirmed failure boundary, evidence, root cause or ranked hypotheses, fix, validation, dmesg result, and final module state.
