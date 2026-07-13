# NoDrop BPF Architecture

## Data Path

```text
tracepoint workload
  -> kmodule/bpf syscall dispatch and filler
  -> typed kfunc event builder
  -> nodrop_bpf.ko per-thread state and buffer
  -> threadlet invokes monitor in the traced thread
  -> monitor parses records and writes /tmp/nodrop/*.buf
       + optional Lua callbacks and non-blocking JSONL FIFO emission
  -> kernel restores the host thread context
```

The eBPF layer owns syscall selection, event type, parameter order, and payload capture. It submits a complete event through `nod_bpf_event_begin`, append operations, and `nod_bpf_event_commit`.

The kernel module owns runtime filtering, per-thread state, buffering, flush decisions, monitor loading, monitor invocation, context restoration, exit handling, and status counters. It does not reinterpret syscall semantics.

## Control Plane

The userspace loader opens the BPF object, configures filters, loads and attaches programs, installs active tail fillers, enables `/proc/nodrop_bpf`, and starts recording. The installed `nodrop_bpf` wrapper coordinates the collector and `nodrop_bpf_ctl`.

Supported modes:

- global capture;
- target process ID;
- process-name capture using `task->comm`;
- loader-level UID and TID filtering.

Status includes enabled state, runtime state, target, active threads, capture outcomes, attach results, kfunc/threadlet readiness, flush reasons, last error, invariant violation state, and optional Lua policy metadata. The stable status ioctl remains unchanged; Lua health uses a versioned extension ioctl and is merged into `nodrop_bpf status --json`.

## Per-Thread Ownership

Each traced thread receives its own `nod_proc_info` and buffer. The main path does not aggregate events into a shared central ring. This ownership model prevents unrelated traced threads from competing for a single consumer position and lets the current thread execute its own monitor work.

`threadlet.c` lazily creates per-thread state, appends complete events, triggers watermark flushes, invokes monitor task work, and releases state after thread/process exit.

## Monitor Execution

The monitor is a static PIE executable with a custom entry path. The kernel module maps a separated stack and event buffer into the target process, transfers control to the monitor, and restores the original host context after monitor completion.

The monitor formats event records and writes per-invocation files under `/tmp/nodrop`. When runtime starts with `--script` or its `--lua` alias, the same monitor also runs `on_init`, `on_event`, and `on_capture_end` callbacks. Field extraction remains driven by the shared event schema; the kernel module only stores policy metadata and does not parse syscalls.

Lua uses an embedded VM per traced thread. The monitor saves and restores x87, MXCSR, and XMM state around Lua entry so policy execution does not leak floating-point state into the traced program. Policy errors are reported and counted but do not bypass the normal context-restoration path. The sandbox omits file, process, dynamic-loading, package, and debug libraries.

`output.emit(type, fields)` writes a bounded, flat `nodrop.lua.result/v1` JSON record to a per-thread `.analysis.jsonl` file. It does not accept a path and therefore does not create a centralized result writer. Lua counters live in the existing per-thread shared status page; the kernel aggregates live and retired thread counters for the current capture generation.

The result path is fixed as `/tmp/nodrop/<tid>-<start_us>.analysis.jsonl`. Each line contains `schema`, policy basename, result `type`, decimal-string `timestamp_ns`, numeric `tid`, and `fields`. A result accepts at most 32 flat fields; keys and the result type are bounded to 64 bytes, string values to 512 bytes, and values must be finite numbers, booleans, or strings. The complete JSONL line is at most 4096 bytes. `output.emit()` returns `true` on success or `false, error` while incrementing the result error counter.

`evt.emit_json()` is an optional integration path, not a replacement for the per-thread buffer or analysis result API. It performs a non-blocking write to the fixed `/tmp/nodrop.fifo`; Falco consumes the raw event JSONL through the optional plugin.

## Exit and Flush Lifecycle

Pending records can be flushed for:

- event exit;
- process exit;
- runtime stop;
- buffer watermark.

The x86-64 exit path uses an ftrace IP-modify hook around `x64_sys_call` so `exit` and `exit_group` can run the required final monitor work before the original syscall completes.

## Design Invariants

1. Event ABI order is identical from schema generation through monitor parsing.
2. No central event buffer is introduced into the primary path.
3. Every committed event has one terminal outcome: emitted, dropped, skipped, or filtered.
4. Thread/process exit handles pending records before state release.
5. Monitor execution returns through the expected context restoration path.
6. Runtime and teardown release task work, ftrace hooks, mappings, buffers, and RCU-owned state.

## Decisions

- [eBPF/kfunc/threadlet pipeline](decisions/0001-ebpf-kfunc-threadlet-pipeline.md)
- [Per-thread buffer ownership](decisions/0002-per-thread-buffer-ownership.md)
- [Monitor execution model](decisions/0003-monitor-execution-model.md)

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
