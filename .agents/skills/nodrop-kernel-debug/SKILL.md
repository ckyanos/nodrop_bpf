---
name: nodrop-kernel-debug
description: Diagnose NoDrop BPF kernel module, typed kfunc, eBPF verifier/load/attach, threadlet, context restoration, exit hook, buffer, control path, and missing-event failures. Use for build errors, insmod/rmmod problems, verifier logs, missing output, drop counters, collector failures, kernel warnings, or unload and cleanup bugs.
---

# NoDrop Kernel Debug

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before running diagnostics, tests, or repository changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, dmesg interval, and artifact or log path. Preserve the first confirmed failing edge and record each hypothesis decision when it is made.
3. Before completion, record the final module/BPF/collector/VM and taint state, cleanup evidence, unrun tests, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Authorized scope and delegation

1. State the scope before low-level crash or context work: this is authorized defensive correctness debugging of the local NoDrop repository, performed only through disposable Guests, with no external target, exploitation, persistence, credential access, or physical-Host module/BPF attachment.
2. Keep verifier, crash, core, register, stack, memory-state, monitor-context, and context-restoration investigation in the coordinating Agent by default. Do not delegate it unless the user explicitly requests delegation.
3. When delegation is explicitly requested, include the complete scope from step 1 directly in the delegated task. Do not rely on the child reading this Skill or repository Agent instructions before platform screening.
4. Treat child model-capacity and platform content-filter refusals as orchestration interruptions, not kernel/runtime evidence. Do not retry-loop a rejected task or weaken safety constraints; continue in the coordinator when safe, otherwise record and report the blocker.
5. Do not add or broaden a command Hook to address platform filtering. A Hook may enforce a separately specified mechanical Host/Guest boundary, but it cannot override platform screening and must not block valid Guest diagnostics.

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
