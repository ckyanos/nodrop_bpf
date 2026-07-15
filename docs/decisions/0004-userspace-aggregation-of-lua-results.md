# ADR 0004: Userspace Aggregation of Per-Thread Lua Results

## Context

NoDrop keeps capture ownership per thread. Lua policies therefore produce independent JSONL files and cannot directly calculate exact process-wide or host-wide Top N, error-rate, or high-rate results.

## Decision

Aggregate Lua analysis results in a separate read-only userspace sidecar after the same-thread monitor has written them. The sidecar consumes versioned JSONL, groups records by capture and process/thread instance, and publishes bounded snapshots and Prometheus metrics.

The aggregator is not part of the capture gate. It does not modify, acknowledge, delete, or replace the per-thread result files, and its failure cannot stop core capture or `.buf` output.

## Alternatives

- A central event buffer in the kernel or primary userspace path.
- Cross-thread shared Lua state inside the monitor.
- Aggregation inside the existing runtime-status exporter.
- An offline report-only script with no live snapshot or metrics endpoint.

## Consequences

- The per-thread data plane and same-thread monitor model remain unchanged.
- Exact process aggregation requires capture-generation and process-instance metadata in the result envelope.
- Detailed thread data stays in the JSON snapshot; Prometheus exports only bounded global and process dimensions.
- Aggregator parse, retention, or resource-limit failures are explicit degraded analysis state, not capture failure.
- Result files remain the analysis source of truth and can be re-read after an aggregator restart.

## Validation

Unit tests prove deterministic Top N, thread-to-process-to-global conservation, event-time windows, error-rate denominators, bounded metric cardinality, partial lines, invalid data, truncation, replacement, and restart rebuilds. VM runtime acceptance proves analysis visibility while every NoDrop drop counter and invariant violation remains zero and cleanup restores the Guest.

## Related Development Record

- [DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo](../development-records/DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo.md)
