# Monitor Instructions

- Follow the root mandatory development-record workflow before modifying this subsystem. Write monitor lifecycle decisions, exact commands, output artifacts, failures, and context-restoration evidence to the active record as work proceeds.
- The monitor is a static PIE image invoked in the traced thread context; do not treat it as a normal daemon process.
- Preserve the custom startup, separated stack, context handoff, allocator, and optional PKEY behavior.
- Keep event parsing aligned with `include/events.h`, generated schema data, and the kernel buffer format.
- Validate record length and bounds before adding parser behavior.
- Output failures must be visible and must still return through the expected context restoration path.
- Keep the default `.buf` output contract unless a documented format migration is implemented end to end.

Required validation for monitor changes:

```bash
make build
make smoke VM=kmod-noble-68
```

Also inspect generated `.buf` files for formatting, control bytes, target payload, and empty output.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](../docs/development-records/DR-20260713-001-development-workflow-closure.md)
