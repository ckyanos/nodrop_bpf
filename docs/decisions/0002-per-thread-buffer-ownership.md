# ADR 0002: Per-Thread Buffer Ownership

## Context

A centralized event queue would make unrelated producer threads compete for one shared consumer position and would weaken the same-thread processing model.

## Decision

Maintain one kernel-managed buffer and threadlet state object per traced thread. Trigger monitor execution for that thread on watermark, exit, stop, or other defined flush conditions.

## Alternatives

- One global kernel buffer.
- One shared BPF ring buffer.
- Per-CPU buffering with an independent userspace consumer.

## Consequences

- Thread/process lifecycle and cleanup are first-class correctness requirements.
- Memory cost scales with active traced threads.
- Runtime status must expose active-thread and flush behavior.

## Validation

Multithreaded targets, strict payload smokes, exit-event tests, active-thread counters, drop accounting, RCU cleanup, and module unload tests.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](../development-records/DR-20260713-001-development-workflow-closure.md)
