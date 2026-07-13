# ADR 0001: eBPF, Typed kfunc, and Threadlet Pipeline

## Context

NoDrop BPF needs rich syscall/event semantics while preserving the per-thread NoDrop execution model.

## Decision

Use eBPF trace programs for event selection and parameter construction, typed kfuncs for structured handoff, and `nodrop_bpf.ko` for per-thread buffering, monitor invocation, and lifecycle management.

## Alternatives

- Put syscall parsing in the kernel module.
- Use a BPF ring buffer and a conventional userspace daemon.
- Emit raw syscall records and decode them after capture.

## Consequences

- Event ABI order must stay synchronized across BPF, kfunc, kernel, and monitor.
- Kernel support for the selected kfunc/BTF path must be validated per target.
- The module remains responsible for context-sensitive data-plane operations rather than event semantics.

## Validation

Active/table checks, BPF build, kfunc self-check, strict payload smoke, status counters, and dmesg evidence.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](../development-records/DR-20260713-001-development-workflow-closure.md)
