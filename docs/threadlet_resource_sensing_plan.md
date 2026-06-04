# Paper-Grade Threadlet Resource Sensing Plan

This plan tracks the path from the current sensing-driven flush policy to a
paper-grade per-Linux-TID resource sensing system. The boundary is explicit:
eBPF observes resource pressure and `nodrop_bpf.ko` adapts threadlet flushing.
No stage moves tasks, writes cgroup controls, changes affinity, or replaces the
Linux scheduler.

## Target Definition

The final system must prove these properties:

- true per-Linux-TID state: every sensing window is keyed by the kernel TID
  (`current->pid` / low 32 bits of `bpf_get_current_pid_tgid()`);
- threadlet-scoped response: hints update `nod_proc_info.resource`, and policy
  decisions are consumed by `threadlet_submit_raw()`;
- low overhead disabled path: `resource_aware=0` does not look up the resource
  map and does not call resource hint kfuncs;
- low overhead enabled path: ordinary workloads stay within a measured overhead
  budget, initially less than 2%;
- explainable pressure model: every status field has current-state or cumulative
  semantics documented and verified;
- clean boundary: kfunc ingestion only writes per-TID resource state and
  counters; cgroup aggregates and flush reasons are maintained by the threadlet
  policy path;
- complete validation: baseline, multi-thread, pressure, decay, cgroup context,
  overhead, dmesg, and NoDrop main-path regression checks.

## Current State

Implemented:

- per-TID event window in eBPF for event count, event bytes, event size class,
  syscall latency, CPU migration count, and cgroup id;
- fixed-scalar `nod_bpf_resource_hint()` ABI;
- fixed-scalar `nod_bpf_resource_sched_hint()` and
  `nod_bpf_resource_stall_hint()` ABIs for scheduler and syscall-stall
  sensing;
- hint ingestion into `nod_proc_info.resource`;
- `threadlet_policy_eval()` for watermark, event budget, and flush reason;
- `--resource-aware` / `resource_aware` gates for user, runtime, and eBPF;
- baseline, resource-pressure, cost-pressure, scheduler, syscall-stall, per-TID,
  cgroup, TTL, and overhead smoke coverage.

Known gaps:

- cgroup context is used only as a peer grouping signal, not as a measured
  cgroup resource model;
- `resource_pressure_cgroups` is currently cumulative policy activity, not a
  distinct current cgroup gauge;
- resource-specific `flush_*` fields currently count policy decisions, not
  monitor-success completions.

## Signal Plan

### Plane A: NoDrop Data-Plane Pressure

Status: implemented v1.

- event rate per TID;
- bytes rate per TID;
- event cost class from encoded event size;
- syscall latency measured from enter to commit;
- migration count per sensing window.

Policy use:

- high event rate lowers the per-threadlet watermark;
- high bytes/cost lowers the per-threadlet event budget;
- pressure expires by TTL.

The rate fields are computed over the elapsed portion of the current BPF
window. Early pressure-change hints therefore report a bounded policy-rate
signal, not a long-term throughput average.

### Plane B: CPU and Scheduler Context

Status: implemented as sensing, threadlet snapshot state, and bounded
threadlet flush policy.

The verifier-bounded sched tracepoint programs are:

- `sched_switch`: track on-CPU runtime per TID and off-CPU intervals;
- `sched_wakeup` / `sched_wakeup_new`: approximate runnable wait until the next
  `sched_switch` onto CPU;
- CPU migration: keep the current event-path CPU-change counter, but report it
  as migration context, not as CPU pressure by itself.

`sched_switch` can emit a scheduler hint directly for the traced Linux TID that
is being switched out. Switch-in and wakeup information for other TIDs is first
accumulated in the BPF map and exported when that TID next reaches a valid
current-TID hint point.

Classification:

- true per-TID: on-CPU runtime delta, off-CPU duration, wake-to-run delay;
- context/approximation: runqueue pressure inferred from wake-to-run delay and
  local CPU, not a full scheduler queue model.

Policy use:

- high wake-to-run pressure can lower the per-threadlet watermark and event
  budget through `NOD_THREADLET_FLUSH_SCHED_PRESSURE` on the next event
  submit;
- scheduler pressure can trigger independently from event-rate/byte-rate
  pressure, but only affects the internal threadlet flush policy;
- high CPU pressure alone must not trigger OS-level scheduling actions.

### Plane C: IO and Syscall Stall Context

Status: implemented as sensing, threadlet snapshot state, and bounded
threadlet flush policy.

Current syscall latency is classified by syscall family in the existing event
builder path:

- FD-like families such as read, write, close, fstat, flock, fdatasync, and
  fsync, because the BPF path does not resolve fd target type;
- FS-like families such as open, path metadata, rename, link, and unlink
  syscalls;
- NET-like families such as socket send/recv/connect/accept/message syscalls;
- maximum observed latency and stall count exported through
  `nod_bpf_resource_stall_hint()`.

Classification:

- true per-TID: syscall-family latency windows;
- approximation: kernel IO device saturation is not directly measured in v1.

Policy use:

- high FD/FS/NET syscall latency can lower the per-threadlet watermark and
  event budget through `NOD_THREADLET_FLUSH_STALL_PRESSURE` on the next event
  submit;
- stall pressure can trigger independently from event-rate/byte-rate pressure;
- voluntary sleeps and wait-only syscalls are not classified as stall pressure
  in v1.

### Plane D: Cgroup Context

Status: implemented for peer grouping; still contextual, not enforcement.

Keep cgroup id as context, not control. Improve accounting:

- kmodule keeps a per-cgroup pressured-producer aggregate so
  `threadlet_policy_eval()` does not scan all producers in the submit path;
- `resource_pressure_cgroups` remains cumulative policy activity, not a current
  distinct-cgroup gauge;
- the resource smoke creates two writable cgroup v2 groups when available: two
  high-pressure producers in one group and one low-pressure producer in another.

Classification:

- true per-TID: each hint carries the current task cgroup id;
- context: pressure grouping by cgroup id is not cgroup enforcement.

Policy use:

- same-cgroup multi-producer pressure can lower watermark for those threadlets;
- no writes to cgroupfs or scheduler APIs.

## Implementation Phases

### Phase 0: Correctness Hardening

- reset per-proc resource state on enable, start, stop, and disable;
- serialize stop flush reason updates with the submit-path lock;
- align policy flush counters with documented semantics;
- document the release-threshold hysteresis bands and TTL decay semantics;
- add a later monitor-success counter if the paper needs to separate
  policy-requested flushes from monitor-loaded flushes;
- clear `resource_watermark_bytes` when pressure expires globally;
- update docs so cumulative fields are not described as gauges.

### Phase 1: Real Per-TID Proof

- add a multi-thread target with two worker threads and asymmetric event rates;
- expose debug/status counters sufficient to prove hints are keyed by TID;
- verify one high-pressure thread does not force the sibling thread's policy.

Initial artifact:

- `scripts/tests/nodrop_bpf_threadlet_resource_per_tid_target.c` creates one
  TGID with high-rate, low-rate, cost-heavy, and idle worker TIDs;
- `scripts/tests/nodrop_bpf_threadlet_resource_per_tid_smoke.sh` first traces
  the whole target TGID without `--tid`, dumps the BPF `resource_state` map,
  and queries the kmodule `resource-snapshot` ioctl, then traces the target
  TGID plus individual TIDs with `--pid` and `--tid` to verify high/cost
  positive cases plus a low-rate negative case;
- the smoke writes `/tmp/nodrop-bpf-resource-per-tid-smoke.json` by default,
  or `ARTIFACT_JSON=/path/to/file`, with simultaneous BPF role states,
  kmodule role states, selected TIDs, sibling TIDs, expected assertions, and
  final status snapshots.

Pass/fail requirements:

- the target must publish a role-to-TID map for `high`, `low`, `cost`, and
  `idle`, and all roles must share one TGID;
- the simultaneous no-`--tid` snapshot must show distinct BPF `resource_state`
  and kmodule `resource-snapshot` entries for all worker TIDs, with `high` and
  `cost` pressured while `low` and `idle` remain normal, and with scheduler
  hints exported for each role;
- the kmodule snapshot must show per-TID policy attribution: high-rate policy
  applied to the high TID, cost-pressure policy applied to the cost TID, and no
  resource policy counters applied to the low/idle TIDs;
- tracing `high` must produce events, accepted hints, resource-pressure policy
  decisions, `resource_pressure_threads > 0`, and `dropped=0`;
- tracing `low` must produce events but no accepted hints, no applied resource
  policy, no resource/cost/cgroup policy decisions, and `dropped=0`;
- tracing `cost` must produce accepted hints, cost-pressure policy decisions,
  and `dropped=0`;
- dmesg must be clean for the whole smoke.

This proves the current eBPF sensing map and kmodule policy snapshot are keyed
by real Linux TIDs in a single live capture, and that the selected-TID
event/hint path honors Linux TID filtering. Remaining paper-grade gaps are no
longer basic per-TID authenticity, basic scheduler/off-CPU sensing, decoded
storage-level evidence, or overhead gates.

### Phase 2: Scheduler Sensing

- done: add BPF sched tracepoint state keyed by TID for wake timestamp,
  switch-in timestamp, on-CPU runtime, off-CPU runtime, and wake-to-run delay;
- done: export bounded scheduler metrics through a second fixed scalar kfunc
  into the per-TID kmodule `resource-snapshot`;
- done: emit scheduler hints from `sched_switch` for the traced TID being
  switched out, while preserving current-TID validation at the kfunc boundary;
- done: add scheduler-pressure policy thresholds, TTL, status counters, and a
  CPU-contention smoke proving scheduler policy without event/byte pressure.

### Phase 3: IO/Stall Sensing

- done: add syscall-family stall classification in the post-commit filler
  helper path;
- done: export bounded per-TID stall hints through a third fixed scalar kfunc;
- done: add stall-pressure policy thresholds, TTL, status counters, and a
  blocking-pipe smoke proving stall policy without event/byte pressure.

### Phase 4: Cgroup Context and Fairness Evidence

- keep the existing hint/expire-maintained per-cgroup aggregate O(1) in
  `threadlet_policy_eval()`;
- done: add decoded `.buf` evidence for the low-pressure cgroup in the resource
  sensing smoke;
- optionally add a current distinct-cgroup gauge if cumulative
  `resource_pressure_cgroups` is too ambiguous for evaluation plots.

### Phase 5: Measurement and Paper Evidence

- done: add ordinary-workload overhead smoke comparing NoDrop-BPF baseline and
  `--resource-aware`, with configurable threshold and JSON artifact;
- done: report high-pressure/super-producer overhead in the same JSON artifact
  for evaluation plots, without using it as the ordinary-workload gate;
- require dropped=0 for ordinary workload;
- require clean dmesg after every smoke;
- compare against NoDrop-BPF without resource-aware, not against OS isolation;
- done: write `docs/threadlet_resource_sensing_authenticity.md` to separate
  true per-TID metrics, contextual approximations, and threadlet-only
  responses.

## Completion Gates

The system is not complete until all gates pass:

- structural checks: `active_check`, `table_check`, build of BPF/kmodule/ctl;
- strict helloworld `.buf` smoke;
- resource sensing smoke: baseline, hint, cost, decay, cgroup context when
  writable cgroup v2 is available;
- multi-thread TID independence smoke with BPF and kmodule scheduler snapshot
  evidence;
- scheduler policy smoke proving `NOD_THREADLET_FLUSH_SCHED_PRESSURE` without
  event-rate or byte-rate pressure;
- stall policy smoke proving `NOD_THREADLET_FLUSH_STALL_PRESSURE` without
  event-rate, byte-rate, scheduler, cost, or cgroup pressure;
- cgroup context smoke;
- ordinary-workload overhead check with target less than 2%;
- dmesg clean;
- code review confirms no OS-level resource isolation claims or actions.
