# Kernel Data Plane Instructions

- Preserve per-thread `nod_proc_info` and buffer ownership.
- Keep typed kfunc begin/append/commit validation consistent with the shared event ABI.
- Maintain correct behavior for watermark, event exit, process exit, and stop flush reasons.
- Audit task work, ftrace, RCU, memory mappings, PKEY state, callbacks, and in-flight users before changing teardown.
- Do not weaken context restoration or convert monitor errors into silent success.
- Keep `/proc/nodrop_bpf` ioctl behavior synchronized with `include/nodrop_bpf/nodrop_bpf_abi.h` and userspace control code.

First runtime execution of kfunc registration, exit hook, threadlet scheduling, RCU, or unload changes must occur in a recoverable VM. `rmmod nodrop_bpf` is allowed and should be exercised when teardown behavior changes.

Required validation:

```bash
make build
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
scripts/tests/nodrop_bpf_kfunc_selfcheck.sh
```

Capture the matching dmesg interval and report final module state.
