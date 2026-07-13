# Usage

English | [简体中文](usage.zh-CN.md)

The installed `nodrop_bpf` command coordinates the kernel module, control tool, and collector.

## Capture Lifecycle

```bash
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
sudo nodrop_bpf stop
```

`load` is idempotent when the installed and loaded module versions match. `start` creates the runtime directories, starts the collector, configures the capture gate, and forwards capture options to the control plane.

## Capture Modes

Capture all events allowed by the loader filters:

```bash
sudo nodrop_bpf start --mode global
```

Capture one numeric PID:

```bash
sudo nodrop_bpf start --mode targeted --pid 1234
```

Capture tasks whose `task->comm` matches a process name:

```bash
sudo nodrop_bpf start --mode targeted --name helloworld
```

Process-name targeting remains active for matching tasks; it is not a one-time lookup that resolves the name to a single PID.

## Run a Lua Policy

Pass an absolute, readable policy path with `--script`:

```bash
sudo nodrop_bpf start --mode global \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`--lua` remains a compatibility alias. Lua is optional, and a Lua failure does not disable the core capture gate.

## Inspect Status

```bash
nodrop_bpf status --json
nodrop_bpf doctor
```

Status reports the enabled and runtime states, target, collector state, gate readiness, active threads, capture outcomes, attach results, flush reasons, invariant state, last error, and optional Lua health. Important counters include `seen`, `emitted`, `dropped`, `skipped`, and `filtered`. A nonzero `dropped` count is a lossless-contract violation and must be investigated, not treated as an acceptable steady-state outcome.

## Runtime Paths

| Path | Contents |
| --- | --- |
| `/tmp/nodrop/*.buf` | Default event output |
| `/tmp/nodrop/*.analysis.jsonl` | Lua analysis output, one file per traced thread |
| `/tmp/nodrop.fifo` | Falco bridge created by the integration setup |
| `/tmp/nodrop_bpf/nodrop_bpf_ctl.state` | Control-plane state |
| `/tmp/nodrop_bpf/nodrop_bpf_stats.env` | Latest collector statistics |
| `/tmp/nodrop_bpf/nodrop_bpf_collector.log` | Collector log |

## Stop and Maintenance

Stop capture before replacing installed runtime components or unloading the module:

```bash
sudo nodrop_bpf stop
```

Module replacement changes the active kernel path and should be treated as a maintenance operation. Preserve `status --json`, collector logs, and the relevant kernel log interval when diagnosing a failure.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
