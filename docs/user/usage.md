# Usage

English | [简体中文](usage.zh-CN.md)

The installed `nodrop_bpf` command coordinates the kernel module, control tool, and collector.

## Capture Lifecycle

```bash
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
sudo nodrop_bpf status --json
sudo nodrop_bpf stop
```

`load` is idempotent when the installed and loaded module versions match. `start` creates the runtime directories, starts the collector, configures the capture gate, and forwards capture options to the control plane.

## Capture Modes

Capture the system-global event set across all UIDs:

```bash
sudo nodrop_bpf start --mode global --uid all
```

Capture the global event set for one UID:

```bash
sudo nodrop_bpf start --mode global --uid 1000
```

Capture one numeric PID:

```bash
sudo nodrop_bpf start --mode targeted --pid 1234 --uid 1000
```

Capture tasks whose `task->comm` matches a process name:

```bash
sudo nodrop_bpf start --mode targeted --name helloworld --uid all
```

Process-name targeting remains active for matching tasks; it is not a one-time lookup that resolves the name to a single PID.

`--uid all` maps to the disabled UID filter. Numeric UIDs preserve the existing filter behavior. Omitting `--uid` preserves the previous selector semantics: global/PID capture defaults to UID 1000, while a process-name selector without an explicit UID remains unfiltered by UID. Formal system-global runs always pass `--uid all` explicitly. A legacy control state file without `target_uid` is still read as UID 1000.

## Run a Lua Policy

Pass an absolute, readable policy path with `--script`:

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua

sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua
```

`--lua` remains a compatibility alias. Lua is optional, and a Lua failure does not disable the core capture gate. `showcase.lua` emits complete one-second per-thread syscall facts for the optional thread/process/global analysis sidecar; it does not centralize or reduce raw capture.

## Inspect Status

```bash
sudo nodrop_bpf status --json
sudo nodrop_bpf doctor
```

Status reports the enabled and runtime states, PID/name target, `target_uid`, human-readable `uid_scope`, collector state, gate readiness, active threads, capture outcomes, attach results, flush reasons, invariant state, last error, and optional Lua health. `uid_scope` is `all`, a numeric UID, or `unknown` when no control state exists and the unchanged kernel ABI cannot supply it. Important counters include `seen`, `emitted`, `dropped`, `skipped`, and `filtered`. A nonzero `dropped` count is a lossless-contract violation and must be investigated, not treated as an acceptable steady-state outcome.

## Read Aggregated Analysis

Start the optional observability stack after `showcase.lua` capture is running:

```bash
make demo-up
curl http://localhost:9109/healthz
curl http://localhost:9109/api/v1/snapshot
curl http://localhost:9109/metrics
```

The read-only sidecar scans completed JSONL lines and atomically updates `/tmp/nodrop_bpf/analysis.snapshot.json`. The snapshot contains bounded thread, process, and global views; Prometheus receives global data and at most 20 active processes, without TID labels. Sidecar failure cannot close the capture gate or stop `.buf` output.

## Trusted Output Store

Prepare the fixed store before loading the module:

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
```

Before capture starts, NoDrop opens and validates this root-owned directory.
For each monitor invocation it creates the raw file as root with mode `0600`
and injects that file descriptor plus a trusted store-directory descriptor into
the traced thread. Lua result files are opened relative to the injected
directory descriptor. The monitor therefore never resolves `/tmp/nodrop`
through the traced task's mount namespace, including a systemd `PrivateTmp`.
Changing the directory after module load does not retarget an active module;
stop capture and reload the module after deliberate store replacement.

## Runtime Paths

| Path | Contents |
| --- | --- |
| `/tmp/nodrop/*.buf` | Default event output |
| `/tmp/nodrop/*.analysis.jsonl` | Lua analysis output, one file per traced thread |
| `/tmp/nodrop_bpf/analysis.snapshot.json` | Optional atomic thread/process/global analysis snapshot |
| `/tmp/nodrop.fifo` | Falco bridge created by the integration setup |
| `/tmp/nodrop_bpf/nodrop_bpf_ctl.state` | Control-plane state |
| `/tmp/nodrop_bpf/nodrop_bpf_stats.env` | Latest collector statistics |
| `/tmp/nodrop_bpf/nodrop_bpf_collector.log` | Collector log |
| `/tmp/nodrop_bpf/collector-<run_id>.completion.env` | Verified collector completion receipt for one capture run |

## Verify Lossless Capture

For every acceptance run, pair workload activity with outcome evidence. `seen` and `emitted` must increase for the intended scope; every drop category and invariant violation must remain zero. When Lua analysis is enabled, require Lua ready state, processed-event progress, no Lua/result error increase, and valid analysis JSONL. Analysis-sidecar health is additional evidence and never substitutes for the core zero-drop checks.

## Stop and Maintenance

Stop capture before replacing installed runtime components or unloading the module:

```bash
sudo nodrop_bpf stop
```

Stop first closes new syscall admission, drains in-flight entry sections, waits for every already-armed syscall to complete, detaches exit handling, verifies final lossless counters, disables the runtime, and publishes the completion receipt. Exit status `75` means that safe drain is still pending. Keep the state file and collector alive, release the blocked syscall, and retry stop; do not kill the collector, delete state, or unload the module while it is draining.

Module replacement changes the active kernel path and should be treated as a maintenance operation. Preserve `status --json`, collector logs, and the relevant kernel log interval when diagnosing a failure.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
