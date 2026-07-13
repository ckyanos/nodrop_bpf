# ADR 0003: Same-Thread Monitor Execution

## Context

The NoDrop data path requires the producer thread to process its own pending records rather than transferring ownership to a conventional daemon.

## Decision

Load a static PIE monitor image, prepare a separated stack and mapped buffer state, transfer control from the traced thread into the monitor, and restore the original thread context after completion.

## Alternatives

- Independent monitor daemon.
- BPF ring-buffer polling loop.
- Kernel-side formatting and file output.

## Consequences

- Monitor startup, mappings, PKEY state, allocator behavior, and context restoration are kernel-facing correctness boundaries.
- The monitor must remain small and predictable.
- First execution of changes to this path requires a recoverable VM.

## Validation

Static PIE build checks, strict payload output, control-byte validation, context restoration, exit flush tests, dmesg inspection, and module unload testing.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](../development-records/DR-20260713-001-development-workflow-closure.md)
