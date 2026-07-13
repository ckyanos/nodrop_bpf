# Troubleshooting

English | [简体中文](troubleshooting.zh-CN.md)

Start with the control-plane view, then inspect the collector and kernel boundaries in order.

## First Checks

```bash
nodrop_bpf doctor
nodrop_bpf status --json
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

Preserve the first failing boundary. A later successful step does not prove that an earlier load, attach, gate, or emit step worked.

## Module Load Reports a Missing Monitor

The monitor path is compiled into the module. Build and install with the same installed path:

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

Confirm that `/usr/lib/nodrop_bpf/monitor` exists before loading the new module.

## Loaded and Installed Modules Differ

Run `nodrop_bpf doctor` and compare the loaded and installed `srcversion`. Stop capture before replacing the active module:

```bash
sudo nodrop_bpf stop
```

Reloading or replacing the module is a maintenance operation. Test unfamiliar module builds in a recoverable environment.

## No `.buf` Output

Check these boundaries in order:

1. The collector is alive and the runtime is enabled.
2. The selected PID, UID, TID, or `task->comm` filter matches the workload.
3. The BPF programs attached and the kfunc/threadlet gates are ready.
4. `seen` and `emitted` increase while `dropped`, `skipped`, and `filtered` explain other outcomes.
5. `/tmp/nodrop` is writable and the collector log contains no output error.

## Lua Is Not Ready or Produces No Results

- `pending` is normal before the first event reaches the same-thread monitor.
- Confirm the `--script` path is absolute, readable, and an installed regular file.
- Inspect `lua_load_errors`, `lua_init_errors`, `lua_runtime_errors`, `lua_unknown_fields`, and `lua_result_errors`.
- Confirm the policy calls `output.emit()` and inspect `/tmp/nodrop/*.analysis.jsonl`.
- Remember that each thread has independent state and a separate result file.

Lua failure does not imply core capture failure. Check `.buf` output and core counters separately.

## Falco Receives No Events

```bash
ls -l /tmp/nodrop.fifo
```

Confirm that the path is a FIFO, Falco started before NoDrop, `plugins[0].open_params` uses `/tmp/nodrop.fifo`, the plugin loaded, and capture uses `/usr/lib/nodrop_bpf/lua/falco.lua`. The writer is non-blocking, so events are not retained for a reader that starts later.

## Prometheus or Grafana Is Unhealthy

```bash
curl http://localhost:9108/metrics
make demo-check
```

If `nodrop_bpf_up` is `0`, inspect `nodrop_bpf_status_error` and run `nodrop_bpf status --json` directly. Confirm that Prometheus reports the exporter target as up and that Grafana has loaded its provisioned datasource and dashboards.

## Verifier, kfunc, or Cleanup Failure

Capture the complete verifier or kernel log. Verify build, load, attach, workload trigger, kfunc gate, event commit, monitor invocation, output, and context restoration in sequence, stopping at the first unproven boundary.

For cleanup failures, preserve module references, collector processes, active hooks, status output, and dmesg before retrying. Do not repeatedly unload a module when the previous teardown left an unexplained warning or reference.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
