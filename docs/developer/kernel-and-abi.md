English | [简体中文](kernel-and-abi.zh-CN.md)

# Kernel and ABI Development

## Scope

Kernel-facing changes include the typed kfunc provider, per-thread buffers, task work/threadlet invocation, ftrace exit handling, memory mappings, RCU ownership, teardown, and `/proc/nodrop_bpf` control operations. Shared ABI changes affect both kernel and userspace even when only a header appears in the diff.

The core invariants are:

- one buffer and monitor state per traced thread;
- event layout remains owned by the schema/eBPF layer;
- begin/append/commit validation agrees with the shared event ABI;
- watermark, event-exit, process-exit, and stop flushes preserve ownership;
- monitor errors remain visible and always return through context restoration;
- teardown waits for or safely detaches callbacks and in-flight users;
- no centralized event buffer is introduced into the primary path.

## Shared ABI files

| File | Contract |
| --- | --- |
| `include/nodrop_bpf/nodrop_bpf_abi.h` | Main policy, enable, status, and ioctl control ABI |
| `include/nodrop_bpf/lua_status_abi.h` | Versioned Lua health/status extension ABI |
| `include/nodrop_bpf/threadlet_abi.h` | Kernel-to-monitor/threadlet handoff and shared pages |
| `include/nodrop_bpf/shared_defs.h` | Definitions shared by BPF, kernel, and userspace consumers |

Treat field order, width, alignment, structure size, enum values, ioctl number, ioctl encoding, and parameter order as compatibility-sensitive.

## Change all consumers together

An ABI change must update, in the same task:

- the shared header and compile-time layout assertions;
- kernel ioctl dispatch, copy/validation logic, and runtime storage;
- typed kfunc or threadlet code that reads the fields;
- userspace loader, control CLI, and status JSON;
- exporter metrics when status semantics change;
- tests for structure sizes, ioctl numbers, old-extension fallback, and the changed runtime path;
- user and developer documentation for the public behavior.

Do not renumber an existing ioctl or reinterpret an existing field in place. Prefer a versioned extension or new command when compatibility cannot be maintained, and document intentional migrations as a decision record.

## Compatibility behavior

Keep the existing base status query usable when a new extension is unavailable. Userspace should distinguish “extension unavailable” from a valid disabled or zero-valued status. A new userspace tool talking to an older module must fail or degrade explicitly; an older tool talking to a newer module must not corrupt the base control path.

The module, monitor, and control tool are normally deployed from the same build. That deployment assumption does not remove the need to preserve existing ioctl encodings and bounded copies.

## Kernel lifecycle changes

Before changing exit hooks, thread context restoration, task work, RCU callbacks, memory mappings, PKEY handling, or unload:

1. Identify ownership and every reference transition.
2. Record the initial module, collector, BPF, VM, dmesg, and taint state.
3. Define cleanup behavior for partial initialization and every failure boundary.
4. Use a recoverable clean VM snapshot for the first execution.
5. Exercise stop and unload when teardown behavior is affected.
6. Capture the matching dmesg interval and final module state.

Never hide a warning, verifier rejection, taint change, leaked reference, or cleanup failure behind a later successful run.

## Validation

For a shared ABI or kernel data-plane change, the usual minimum is:

```bash
make check
make build
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

Run `scripts/tests/nodrop_bpf_kfunc_selfcheck.sh` only inside the prepared disposable Guest when the kfunc contract changes. Lua/status extensions additionally require:

```bash
make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

Validation must prove structure layout, ioctl compatibility, BPF/kfunc parameter order, status output, the runtime use of changed fields, clean context restoration, and cleanup. See [VM testing](vm-testing.md) for the physical-host boundary.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
