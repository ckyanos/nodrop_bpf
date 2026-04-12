# bpf/lkm

This directory is reserved for hybrid `eBPF + kmodule` integration code.

Scope:
- Bridge code between BPF-side producer and kmodule threadlet consumer.
- Shared ABI/adapters used only by hybrid mode.

Non-scope:
- Do not modify or move the original pure `kmodule/` implementation here.
- Do not place generic `bpf/kernel`, `bpf/user`, or `bpf/common` code here unless it is hybrid-only.

Goal:
- Keep hybrid experiments isolated from the pure NoDrop kmodule path.

Current files:
- `hybrid_abi.h`: shared ioctl ABI for Hybrid control plane.
- `threadlet_relay_abi.h`: shared relay event ABI for Hybrid threadlet-full path.
- `hybrid_kmod.c/.h`: kmodule-side Hybrid runtime bridge (enable/disable/query + attach counters).
- `nodrop_hybrid_ctl.c`: userspace Hybrid control CLI (`start|stop|status`).
