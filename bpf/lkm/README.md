# bpf/lkm

This directory is reserved for nodrop_bpf `eBPF + kmodule` integration code.

Scope:
- Bridge code between BPF-side producer and kmodule threadlet consumer.
- Shared ABI/adapters used only by nodrop_bpf mode.

Non-scope:
- Do not modify or move the original pure `kmodule/` implementation here.
- Do not place generic `bpf/kernel`, `bpf/user`, or `bpf/common` code here unless it is nodrop_bpf-only.

Goal:
- Keep nodrop_bpf experiments isolated from the pure NoDrop kmodule path.

Current files:
- `nodrop_bpf_abi.h`: shared ioctl ABI for NoDrop BPF control plane.
- `threadlet_abi.h`: shared threadlet event ABI for NoDrop BPF threadlet-full path.
- `hybrid_kmod.c/.h`: kmodule-side NoDrop BPF runtime bridge (enable/disable/query + attach counters).
- `nodrop_bpf_ctl.c`: userspace NoDrop BPF control CLI (`start|stop|status`).
