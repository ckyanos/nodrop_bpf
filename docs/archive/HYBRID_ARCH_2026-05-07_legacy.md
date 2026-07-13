# Hybrid 架构图（当前实现）

```mermaid
flowchart LR
    A["Target Threads<br/>syscalls"] --> B["eBPF hooks<br/>event build"]
    B --> C["Ringbuf relay channels"]
    C --> D["nodrop --live<br/>hybrid relay"]
    D --> E["/proc/nodrop_hybrid<br/>ioctl"]
    E --> F["nodrop_hybrid.ko<br/>per-thread buffers"]
    F --> G["Threadlet<br/>same-thread consume/flush"]
    F --> H["nodrop_hybrid_ctl<br/>start / stop / status"]
```

## Related Development Record

- [DR-20260713-005-history-event-coverage-restructure](../development-records/DR-20260713-005-history-event-coverage-restructure.md)
