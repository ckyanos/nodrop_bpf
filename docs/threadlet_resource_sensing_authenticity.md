# Threadlet Resource Sensing Authenticity Review

This review separates what the current NoDrop-BPF resource-aware path really
measures from what it only approximates. The feature is a threadlet-level
sensing and flush policy. It is not OS resource isolation.

## True Per-Linux-TID Properties

The per-thread identity is the Linux kernel TID:

- the BPF resource map is keyed by `nod_bpf_tid()`, the low 32 bits of
  `bpf_get_current_pid_tgid()`;
- scheduler state uses `task_struct->pid`, which is also the Linux TID;
- each hint kfunc rejects mismatched callers with `tid != current->pid`;
- `threadlet_submit_raw()` stores policy state in `nod_proc_info` for
  `current->pid`;
- `resource-snapshot` reports one row per `nod_proc_info.pid`.

The per-TID smoke proves this with one TGID containing `high`, `low`, `cost`,
and `idle` worker TIDs. It checks both BPF `resource_state` and kmodule
`resource-snapshot` entries in one live capture, then runs selected `--tid`
cases to verify that high/cost pressure does not become sibling state.

## True Signals

These fields are direct per-TID observations inside the NoDrop-BPF execution
path:

- event count and event bytes in a bounded BPF window;
- event size class from the encoded event size;
- syscall latency from syscall enter to successful event commit;
- CPU migration count seen by the event path;
- current cgroup id from `bpf_get_current_cgroup_id()`;
- scheduler switch counters, on-CPU time, off-CPU time, and wake-to-run delay
  accumulated by sched tracepoints;
- syscall stall family and maximum observed latency for FD, FS, and NET
  syscall families.

The rates are policy-window rates. They are suitable for deciding threadlet
flush pressure, but they are not long-term application throughput metrics.

## Contextual Or Approximate Signals

These signals are useful, but should not be described as full resource models:

- wake-to-run latency is scheduler pressure context, not a complete runqueue or
  CPU saturation model;
- off-CPU time includes scheduler delay and blocking time, so it should be read
  with syscall stall context rather than as a pure CPU metric;
- FD-family stalls do not resolve whether the fd is a regular file, pipe,
  socket, or device in v1;
- cgroup id is grouping context only. The system does not measure per-cgroup
  CPU, memory, IO, or pressure-stall totals;
- `resource_pressure_cgroups` is cumulative policy activity, not a current
  distinct-cgroup gauge.

## True Threadlet-Level Response

The action boundary is narrow and local to NoDrop-BPF:

- hint kfuncs validate the caller and store raw fields in
  `nod_proc_info.resource`;
- pressure classification and hysteresis
  state are applied by the threadlet policy path;
- `threadlet_policy_eval()` is the only conversion from sensing state to
  `watermark_bytes`, `event_budget`, and `flush_reason`;
- `threadlet_submit_raw()` consumes that policy when appending to the current
  threadlet buffer;
- resource, cost, cgroup, scheduler, and stall flush counters count policy
  decisions that marked a threadlet for resource-driven flushing.

The response does not change Linux scheduling or resource allocation. There are
no writes to cgroupfs, no `sched_setaffinity`, no `cpu.max` changes, and no
`sched_ext` integration.

## What The Current Tests Prove

- Disabled path: resource-aware off keeps hint counters at zero; when
  `bpftool` is available, the smoke also checks that scheduler sensing links
  are not attached.
- Event pressure: high syscall/event rate can lower the threadlet watermark for
  that TID.
- Cost pressure: large events can lower the per-threadlet event budget.
- Decay: stale resource pressure expires after TTL and returns to normal.
- Scheduler pressure: wake-to-run pressure can trigger scheduler flush policy
  without event-rate or byte-rate pressure.
- Stall pressure: a low-rate blocking syscall can trigger stall flush policy
  without event-rate, byte-rate, scheduler, cost, or cgroup pressure.
- Cgroup context: two pressured producers in one cgroup can trigger cgroup
  fairness policy while a low-pressure producer in another cgroup still records
  decoded `.buf` events.
- Overhead: the ordinary-workload smoke gates resource-aware overhead below the
  configured threshold and requires `dropped=0`.

## Remaining Limits

The current system is paper-grade for threadlet-level eBPF sensing and flush
policy, but not for OS-level resource control. Claims should stay at this
level:

- "per-Linux-TID eBPF sensing drives NoDrop-BPF threadlet flush policy" is
  accurate;
- "eBPF resource isolation" or "CPU/IO control" is not accurate;
- comparing against NoDrop-BPF without resource-aware is valid;
- comparing against a real cgroup/scheduler/resource-controller baseline would
  require a separate baseline and different claims.
