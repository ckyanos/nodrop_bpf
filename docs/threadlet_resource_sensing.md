# NoDrop-BPF Threadlet Resource Sensing

This feature is a sensing-driven threadlet flush policy. It is not resource
isolation: it does not move tasks between cgroups, change affinity, write
`cpu.max`, or use `sched_ext`.

## Boundary

The active data path stays the same:

1. eBPF collects syscall events.
2. eBPF submits event data through typed kfuncs.
3. `nodrop_bpf.ko` stores events in the per-thread threadlet buffer.
4. The monitor drains threadlet buffers to `/tmp/nodrop/*.buf`.

The resource-aware path adds a separate sensing plane:

1. eBPF keeps a per-TID window of event count, event bytes, event size class,
   syscall latency, CPU migrations, cgroup id, scheduler context, and
   syscall-family stall context.
2. eBPF calls `nod_bpf_resource_hint()` at most once per window, or earlier
   when pressure level changes.
3. eBPF calls `nod_bpf_resource_sched_hint()` at most once per scheduler
   window to export on-CPU, off-CPU, and wake-to-run context. The call can
   happen from event commit or from `sched_switch` for the traced TID that is
   being switched out.
4. The kfuncs only validate the hints and store raw fields in
   `nod_proc_info.resource`.
5. `threadlet_policy_eval()` converts current resource state into watermark,
   event budget, and flush reason.

The event ABI is unchanged. Resource data is not embedded in recorded events.

## Switch

The feature is off by default.

Use `--resource-aware` in the collector or `nodrop_bpf_ctl start`:

```bash
build/nodrop --live --pid "$PID" --uid "$(id -u)" --resource-aware
build/nodrop_bpf_ctl start --pid "$PID" --resource-aware
```

When disabled, eBPF returns before looking up the resource map and before
calling the hint kfunc. The scheduler sensing tracepoints are not auto-attached
in the disabled collector path. The resource status counters remain zero.

## Hint ABI

`nod_bpf_resource_hint()` uses fixed scalar arguments:

- `tid`
- `cgroup_id`
- packed `event_rate` and `bytes_rate`
- packed `event_cost_class`, `syscall_latency_ns`, `migration_count`, and
  `window_seq`

The kfunc does not directly set flush flags or classify pressure. It only
stores the raw hint fields and counters; pressure classification happens in
`threadlet_policy_eval()`.

`nod_bpf_resource_sched_hint()` is also fixed-scalar:

- `tid`
- `oncpu_ns`
- `offcpu_ns`
- packed `sched_runqueue_latency_ns`, `sched_switch_count`, and
  `sched_wakeup_count`

Scheduler hints are exported for per-thread observability. They do not by
themselves change OS scheduling, cgroup placement, or CPU limits. They can
drive the internal threadlet flush policy on the next event submit when
wake-to-run latency crosses the scheduler-pressure threshold. They do not
asynchronously flush from the scheduler tracepoint itself. `sched_wakeup` and
switch-in context are first accumulated in the BPF map; the kfunc only accepts
hints for the current Linux TID.

`nod_bpf_resource_stall_hint()` is fixed-scalar as well:

- `tid`
- syscall-family id (`FD`, `FS`, or `NET`)
- maximum observed syscall latency in ns
- packed stall count and window sequence

Stall hints are emitted from the existing post-commit event path. They are
separate from event-rate and byte-rate hints: a low-rate thread can report a
long blocking `read`, `open`, `fsync`, `send`, or `recv` family syscall without
claiming throughput pressure. Voluntary wait/sleep events are not classified as
stall pressure in v1. FD-based syscalls such as `read` and `write` are reported
as FD-family stalls, because eBPF does not resolve the fd target type in this
path.

`event_rate` and `bytes_rate` are measured over the elapsed portion of the
current BPF window. They are policy-rate signals, not long-term process
throughput counters.

## Policy

`threadlet_policy_eval()` is the only place that turns sensing into action.
The actions are deliberately narrow:

- high event rate lowers the threadlet watermark;
- high byte rate or large events lower the event budget;
- multiple pressured producers in the same cgroup mark cgroup pressure.
- scheduler/runqueue pressure lowers the threadlet watermark and event budget
  for that TID on the next submit without changing OS scheduling.
- IO/syscall stall pressure lowers the threadlet watermark and event budget for
  that TID on the next submit when an FD/FS/NET syscall crosses the latency
  threshold, without changing kernel IO scheduling.

Pressure has release-threshold hysteresis plus TTL-based decay. If pressure
drops below the lower release threshold, or if hints stop arriving and the TTL
expires, the thread resource state returns to normal.

## Status Fields

`nodrop_bpf_ctl status --json` exposes:

- `resource_aware`
- `hint_generated`, `hint_seen`, `hint_dropped`, `hint_applied`, `hint_expired`
- `sched_hint_seen`, `sched_hint_dropped`
- `stall_hint_seen`, `stall_hint_dropped`
- `resource_pressure_threads`, `resource_pressure_cgroups`
- `resource_watermark_bytes`
- `pressure_normal`, `pressure_high`
- `flush_resource_pressure`, `flush_cost_pressure`,
  `flush_cgroup_fairness`, `flush_sched_pressure`, `flush_stall_pressure`

These are observability fields for the sensing policy. They should not be read
as OS-level resource-control evidence. The resource-specific `flush_*` counters
count policy decisions that marked a threadlet for resource-driven flushing;
they are not separate proof that the monitor was loaded successfully.
`hint_generated` counts all resource/scheduler/stall kfunc hint attempts;
`hint_seen` and `hint_dropped` are the event-window resource-hint counters,
with scheduler and stall using their own `*_hint_seen` / `*_hint_dropped`
fields.

## Validation

Run the structural checks:

```bash
cmake --build build --target nodrop_bpf_active_check nodrop_bpf_table_check -j2
```

Run the resource sensing smoke:

```bash
scripts/tests/nodrop_bpf_threadlet_resource_sensing_smoke.sh
```

The smoke verifies:

- baseline without `--resource-aware` keeps hint counters at zero;
- when `bpftool` is available, baseline without `--resource-aware` also shows
  that scheduler sensing links are not attached;
- high event rate produces hints and resource-pressure flush decisions;
- large payloads produce cost-pressure flush decisions;
- pressure naturally expires after the TTL;
- when writable cgroup v2 is available, two high-pressure producers in one
  cgroup trigger cgroup-fairness policy while a low-pressure producer in another
  cgroup still records events without resource policy counters.

Run the scheduler policy smoke:

```bash
scripts/tests/nodrop_bpf_threadlet_scheduler_policy_smoke.sh
```

The scheduler smoke pins one low-event-rate writer and several CPU burners to
one allowed CPU. It verifies that wake-to-run pressure can trigger
`NOD_THREADLET_FLUSH_SCHED_PRESSURE` for the writer TID while event-rate,
byte-rate, cost, and cgroup policy counters remain normal.

Run the stall policy smoke:

```bash
scripts/tests/nodrop_bpf_threadlet_stall_policy_smoke.sh
```

The stall smoke uses one Linux TID doing low-rate blocking pipe reads. It
verifies `NOD_THREADLET_FLUSH_STALL_PRESSURE` for that TID while `hint_valid`,
event-rate, byte-rate, resource, cost, cgroup, and scheduler policy counters
remain normal. This proves stall pressure is a real per-TID syscall-latency
signal, not an event-rate proxy.

Run the per-TID authenticity smoke:

```bash
scripts/tests/nodrop_bpf_threadlet_resource_per_tid_smoke.sh
```

The per-TID smoke starts one process with high-rate, low-rate, cost-heavy, and
idle worker threads. It first traces the whole target TGID without `--tid`, then
collects two independent snapshots: the BPF `resource_state` map from `bpftool`
and the kmodule `resource-snapshot` ioctl from `nodrop_bpf_ctl`. This proves
that all worker TIDs have separate BPF resource windows and separate kmodule
threadlet policy state in one live session. It then traces the target TGID plus
one selected Linux TID with `--pid` and `--tid`, verifying that the selected
high/cost TID triggers policy while the selected low-rate TID does not.

`--tid` is currently an eBPF rodata filter. It prevents non-selected Linux TIDs
from entering the event/hint kfunc path, but the `nodrop_bpf.ko` enable ABI does
not have a separate TID mode. The smoke therefore passes both `--pid` and
`--tid`: the kmodule runtime gate is the target TGID, and the TID selectivity
comes from eBPF.

On success the smoke also writes a machine-readable artifact, defaulting to
`/tmp/nodrop-bpf-resource-per-tid-smoke.json`. Override it with
`ARTIFACT_JSON=/path/to/file` when collecting evidence for a report. The
artifact records `simultaneous.role_states` from the BPF `resource_state` map,
`simultaneous.kmodule_role_states` from the kmodule snapshot ioctl, then the
selected TID, sibling idle TID, and final status counters for the high-rate,
low-rate, and cost-heavy cases.

The kmodule snapshot includes `hint_valid`, `event_rate`, `bytes_rate`,
`event_cost_class`, `pressure_level`, `window_seq`, `sched_hint_valid`,
`sched_oncpu_ns`, `sched_offcpu_ns`, `sched_runqueue_latency_ns`,
`sched_switch_count`, `sched_wakeup_count`, `stall_hint_valid`,
`stall_family`, `stall_latency_ns`, `stall_count`, `last_policy_reason`,
`last_policy_watermark_bytes`, `last_policy_event_budget`, and per-TID policy
counters. The global status counters remain useful only as session-level
sanity checks.

The cgroup smoke runs by default when the test is root and cgroup v2 is
writable. Set `NODROP_BPF_RESOURCE_RUN_CGROUP=0` to skip it in environments that
cannot create test cgroups:

```bash
NODROP_BPF_RESOURCE_RUN_CGROUP=0 scripts/tests/nodrop_bpf_threadlet_resource_sensing_smoke.sh
```

Run the ordinary-workload overhead gate:

```bash
scripts/tests/nodrop_bpf_threadlet_resource_overhead_smoke.sh
```

This alternates NoDrop-BPF baseline and `--resource-aware` runs, requires
`dropped=0`, and fails when the resource-aware median exceeds the baseline
median by more than `NODROP_BPF_OVERHEAD_THRESHOLD_PCT` percent. The default
threshold is `2.0`. By default it also reports a super-producer storm workload
for evaluation context, without using that storm result as the ordinary-workload
gate. Set `NODROP_BPF_OVERHEAD_RUN_STORM=0` to skip the storm report. The JSON
artifact defaults to `/tmp/nodrop-bpf-resource-overhead-smoke.json`.

See `docs/threadlet_resource_sensing_plan.md` for the paper-grade completion
plan, including the required cgroup and overhead gates. See
`docs/threadlet_resource_sensing_authenticity.md` for the review boundary
between true per-TID sensing, contextual approximations, and threadlet-only
responses.
