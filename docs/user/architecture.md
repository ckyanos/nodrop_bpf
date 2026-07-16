# Architecture

English | [简体中文](architecture.zh-CN.md)

NoDrop BPF separates event semantics, per-thread transport, and optional analysis so each layer has a clear responsibility.

![NoDrop BPF architecture](../assets/nodrop-bpf-architecture.svg)

## Data Path

```text
tracepoint workload
  -> eBPF syscall dispatch and event fillers
  -> typed kfunc begin / append / commit
  -> nodrop_bpf.ko per-thread state and buffer
  -> same-thread monitor invocation
       +-> /tmp/nodrop/*.buf
       +-> optional Lua callbacks and analysis JSONL
       +-> optional non-blocking Falco FIFO emission
  -> host thread context restoration

per-thread analysis JSONL
  -> read-only userspace aggregator :9109
  -> atomic snapshot + bounded analysis metrics

capture status and counters
  -> read-only capture exporter :9108

capture exporter + analysis sidecar
  -> Prometheus
  -> Grafana analysis dashboard
```

## Responsibilities

| Layer | Responsibility |
| --- | --- |
| eBPF | Select events, define event type and parameter order, and capture payloads |
| Typed kfunc interface | Transfer a structured event synchronously while `current` is still the producer thread |
| `nodrop_bpf.ko` | Own per-thread state, buffer events, schedule threadlet flushes, restore context, and manage lifecycle |
| Same-thread monitor | Parse records, write `.buf` output, and optionally execute Lua callbacks |
| Userspace control plane | Load and attach programs, configure targets, start or stop collection, and report status |
| Analysis sidecar | Read completed Lua result lines and derive bounded thread, process, and global views |
| Capture exporter | Read core status and counters without changing the capture gate |

The kernel module does not reinterpret syscall semantics. This keeps the event ABI defined in one place from schema generation through monitor parsing.

Lossless capture is the data-path contract for events admitted by the active capture policy. Filtering is intentional; any nonzero drop or invariant failure is an explicit contract violation.

## Modern Kernel Evolution

The repository began with a kprobe-based prototype. Its mature Ubuntu 18.04 / Linux 4.15.0-171 baseline used `sys_exit` for ordinary syscall observation and `sys_call_table` interposition for `exit`, `exit_group`, and monitor-memory protection paths. Compatibility branches later covered the Linux 4.17 syscall-wrapper signature, the Linux 5.3+ CR0.WP write path, and Linux 5.7+ symbol lookup.

The current Linux 6.8 baseline moves ordinary event selection and construction to `tp_btf/sys_enter` and `tp_btf/sys_exit`. Typed kfuncs provide the synchronous handoff, but the module still owns register, FS/GS, safety-state, and monitor-context restoration. The `exit/exit_group` control-flow adaptation uses ftrace/IPMODIFY; a separate `do_exit` recovery hook protects monitor-failure cleanup. This history is an architecture transition, not a claim that every kernel between 4.15 and 6.8 is supported.

## Per-Thread Ownership

Each traced thread owns its own runtime state and event buffer. The primary path does not aggregate events into a shared central ring, so unrelated traced threads do not compete for a single consumer position.

The monitor also runs in the traced thread context. After it completes, the kernel restores the original thread context. Pending records are handled during normal event processing, process exit, runtime stop, or a buffer-watermark flush.

The outer assembly boundary saves enabled XCR0 user state before entering C and restores it immediately before the context-return ioctl. This includes the enabled floating-point/vector components and PKRU. It does not cover supervisor `CET_USER`; targets using a CET shadow stack are outside the current validated context-restoration set.

Per-thread ownership does not create a separate address space. Monitor image, separated-stack, and XSTATE mappings remain in the traced process's shared `mm`, so the project does not claim in-process isolation from a malicious or actively remapping sibling thread. The validated workload set also leaves CPUID enabled and default protection key 0 accessible at monitor entry. Within this validated target set, every event admitted by policy remains subject to the lossless contract.

## Trusted Output Handoff

At module initialization, the kernel module opens the fixed, root-owned
`/tmp/nodrop` store in the control namespace. For every monitor invocation it
creates the raw file with the captured root credential and installs exact
file references into the traced thread's descriptor table. The bootstrap
passes the raw-output descriptor and a store-directory descriptor to the
monitor; Lua opens its bounded JSONL result relative to that directory.

This preserves same-thread execution without asking the monitor to resolve a
path inside the target's mount namespace. Exit and restore paths remove only
the exact installed file objects and release their owned references, including
when file-descriptor tables are shared. A service `PrivateTmp` therefore cannot
redirect capture output or retain a procfs inode across namespace teardown.

## Lossless Shutdown Protocol

Stopping capture is a drain protocol, not an immediate gate reset:

```text
close new syscall admission
  -> drain per-CPU sys_enter critical sections
  -> detach sys_enter
  -> wait for every armed syscall to reach its exit
  -> detach sys_exit and pass the tracepoint grace barrier
  -> kernel STOP and final eBPF/threadlet evidence
  -> DISABLE
  -> completion receipt and owned-resource release
```

If an armed syscall remains blocked, the control stop stays pending and preserves the collector, state, BPF links, maps, and kernel control fd needed to retry. It cannot report success until the receipt and live kernel state prove zero loss, one stop flush, disabled runtime, closed gate, and no active threads.

## Optional Lua Analysis

When `--script` is present, each traced thread creates an independent embedded Lua state. Policies read fields from the shared event schema and write bounded, flat JSONL records to that thread's analysis file.

Lua policy errors are counted and isolated from the core capture gate. Floating-point state and the host thread context are restored through the normal monitor return path.

## Optional Analysis Aggregation

The read-only analysis sidecar consumes the versioned per-thread JSONL after monitor writes. It can derive thread, process, and global Top N, error-rate, and high-rate views without sharing Lua state or moving events into a central capture buffer.

Aggregator failure, stale input, or invalid analysis data changes analysis health only. It cannot lower the capture gate, acknowledge events, delete result files, or change `.buf` output. Detailed thread results remain in the JSON snapshot; Prometheus exports bounded global and process dimensions.

## Optional Falco Bridge

`evt.emit_json()` sends raw event JSONL to the fixed `/tmp/nodrop.fifo` path using a non-blocking write. This is an integration branch, not a replacement for `.buf` output or the per-thread analysis result API.

## Design Invariants

1. Event ABI order remains consistent from eBPF schema to monitor parsing.
2. The primary path has no centralized event buffer.
3. Every event admitted by the active capture policy is emitted; filtered or skipped outcomes are explicit control decisions, while any drop violates the lossless contract.
4. Thread and process exit handle pending records before state release.
5. Monitor execution returns through the expected context-restoration path.
6. Stop and unload release task work, hooks, mappings, buffers, and RCU-owned state.
7. Downstream analysis failure never changes the core lossless capture state.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
