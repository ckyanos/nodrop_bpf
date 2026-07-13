English | [简体中文](debugging.zh-CN.md)

# Debugging

## Find the first unproven boundary

Debug the active path in order instead of jumping from “no output” to a presumed kernel bug:

```text
source/build
  -> module load and kfunc registration
  -> BPF verifier/load
  -> tail-call installation and attach
  -> filter and workload trigger
  -> kfunc begin/append/commit
  -> per-thread buffer and flush
  -> same-thread monitor invocation
  -> parser/policy/output
  -> stop, exit, RCU, and unload cleanup
```

For each stage, identify one observable fact that proves it. Stop at the first stage without evidence and preserve its original error before changing configuration or code.

## Safe baseline

Start with non-runtime checks on the host:

```bash
make check
make build
```

Perform runtime inspection inside the disposable Guest, normally through a VM-backed target. Useful Guest observations include:

```bash
nodrop_bpf doctor
nodrop_bpf status --json
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

Record the commit, build directory, module srcversion, kernel release/BTF, filter mode, workload identity, initial/final module state, and the exact dmesg interval. Do not load or attach the project on the physical host to “quickly reproduce” a Guest failure.

## Boundary guide

| Boundary | Evidence | Typical causes |
| --- | --- | --- |
| Build | expected module, loader, monitor, and BPF artifacts | stale `BUILD_DIR`, mismatched headers/BTF, generated-table drift |
| Module/kfunc | successful load, `/proc` control node, BTF/kfunc visibility | wrong monitor path, unresolved symbols, kernel mismatch, registration failure |
| Verifier/load | complete verifier log and successful object load | unsupported helper/kfunc, invalid bounds, type/signature mismatch |
| Attach/tail calls | attach counters/logs and active filler checks | missing program installation, mapping drift, attachment permissions |
| Trigger/filter | target PID/TID/UID/comm and seen/filtered counters | workload ran before attach, wrong namespace/UID, `task->comm` mismatch |
| Commit/buffer | seen, success/drop, gate, threadlet counters | gate not ready, append mismatch, capacity/watermark, ownership failure |
| Monitor/output | monitor invocation, `.buf`/JSONL path, parser errors | compiled monitor path mismatch, malformed record, output permissions, policy failure |
| Cleanup | stopped collectors, detached programs, unload result, clean dmesg | leaked reference, active task work/RCU callback, unowned process cleanup |

## Common investigations

### Module reports a missing monitor

The monitor path is compiled into `nodrop_bpf.ko`. Build and install with the same installed path:

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

Test the installed pair in a disposable Guest.

### Loaded and built modules differ

Compare srcversion and build provenance. Stop only the task-owned collector, unload the old module inside the Guest, then load the intended artifact through the acceptance path. Preserve status and dmesg before replacement.

### No output file

Confirm, in order: collector liveness, selected filter, gate/kfunc readiness, target execution after attach, seen/emitted/drop counters, monitor invocation, output directory permissions, and the current dmesg interval. A process-name filter matches `task->comm`; it is not a one-time PID lookup.

### Verifier or kfunc failure

Capture the complete verifier/kernel message. Verify signature and BTF identity, parameter ordering, program section/tail-call installation, and the selected kernel. Do not trim the log to only the final generic error.

### Lua policy failure

Inspect `lua_status_available`, `lua_state`, `lua_ready`, load/init/runtime/result errors, events processed, unknown fields, and emitted results. A Lua failure must not clear the core capture gate or suppress the default `.buf` path. Reproduce syntax, init, runtime, and output failures separately.

### Unload or context-restoration failure

Stop further retries, preserve module references, active hooks, pending task work/RCU state, collector processes, status, registers/context evidence where available, taint, and dmesg. Continue only in the recoverable Guest snapshot. A later clean unload does not invalidate the first failure.

## Reporting a diagnosis

A useful diagnosis states:

- the first failing boundary;
- the direct evidence and artifact path;
- the ruled-out earlier boundaries;
- the root cause, not only the observed symptom;
- the smallest fix and the test that prevents recurrence;
- cleanup status and any unresolved warning or risk.

If the evidence cannot distinguish two causes, report the result as unknown and name the next discriminating check.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
