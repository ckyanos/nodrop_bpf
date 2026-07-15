# Architecture decisions

Architecture decision records capture design constraints that should not be rediscovered or changed accidentally.

- [0001: eBPF, typed-kfunc, and threadlet pipeline](0001-ebpf-kfunc-threadlet-pipeline.md)
- [0002: Per-thread buffer ownership](0002-per-thread-buffer-ownership.md)
- [0003: Same-thread monitor execution model](0003-monitor-execution-model.md)
- [0004: Userspace aggregation of per-thread Lua results](0004-userspace-aggregation-of-lua-results.md)

For the current system overview, read the [user architecture guide](../user/architecture.md). For implementation changes, read [kernel and ABI development](../developer/kernel-and-abi.md).

New decisions that materially change compatibility, ownership, safety, or the primary data path should receive a new ADR instead of rewriting the reasoning out of an accepted record.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
