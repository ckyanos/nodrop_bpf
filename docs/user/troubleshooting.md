# Troubleshooting

English | [简体中文](troubleshooting.zh-CN.md)

Start with the control-plane view, then inspect the collector and kernel boundaries in order.

## First Checks

```bash
sudo nodrop_bpf doctor
sudo nodrop_bpf status --json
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

Run `sudo nodrop_bpf doctor` and compare the loaded and installed `srcversion`. Stop capture before replacing the active module:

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
5. `/tmp/nodrop` is a root-owned directory, is not an unsafe writable
   non-sticky directory, and the collector log contains no output-store error.

Check and repair the trusted store before loading or reloading the module:

```bash
stat -c 'type=%F owner=%u:%g mode=%a path=%n' /tmp/nodrop
sudo install -d -o root -g root -m 1777 /tmp/nodrop
```

If a systemd service with `PrivateTmp` produced no output, do not create a
second store in the service namespace. The module must open the host-namespace
store and inject its descriptors before the service is traced. Preserve the
first output-handoff warning and dmesg interval; an unacknowledged handoff is a
capture failure and must not be treated as an empty successful file.

## Lua Is Not Ready or Produces No Results

- `pending` is normal before the first event reaches the same-thread monitor.
- Confirm the `--script` path is absolute, readable, and an installed regular file.
- Inspect `lua_load_errors`, `lua_init_errors`, `lua_runtime_errors`, `lua_unknown_fields`, and `lua_result_errors`.
- Confirm the policy calls `output.emit()` and inspect `/tmp/nodrop/*.analysis.jsonl`.
- Remember that each thread has independent state and a separate result file.
- `showcase.lua` emits completed one-second windows and flushes its current window at capture end; allow event time to advance or stop capture cleanly before declaring the result missing.

Lua failure does not imply core capture failure. Check `.buf` output and core counters separately.

## Analysis Sidecar Is Unavailable or Degraded

```bash
curl http://localhost:9109/healthz
curl http://localhost:9109/api/v1/snapshot
curl http://localhost:9109/metrics
ls -l /tmp/nodrop/*.analysis.jsonl
```

Confirm that the `nodrop-bpf-analysis` container is running and can read `/tmp/nodrop` and write `/tmp/nodrop_bpf`. A v1-only input, malformed or oversized line, missing process-start identity, file replacement/truncation, read/snapshot error, or explicit thread/process/syscall/fact limit makes the sidecar report `degraded` instead of hiding the evidence.

If the snapshot is healthy but live rate or high-rate series are absent, check `nodrop_analysis_latest_window_fresh` and `nodrop_analysis_latest_window_age_seconds`. Live series intentionally expire after the source stops changing; increase `NODROP_ANALYSIS_ACTIVE_WINDOW_GRACE_SEC` only when the workload's normal result interval is longer than the default five seconds.

For exit-batched results, `nodrop_analysis_scope_window_high_rate` may be `0` when the latest bucket is only a partial tail even though a preceding complete bucket crossed the threshold. Check `nodrop_analysis_scope_recent_high_rate` for the bounded fresh alert used by the dashboard, and inspect `global.windows` in the snapshot to identify the exact qualifying bucket. A recent value must still disappear when `nodrop_analysis_latest_window_fresh` becomes `0`.

If capture generation or process identity is unavailable, exact process aggregation is intentionally disabled. Core `.buf` capture is independent of the sidecar; diagnose its drop and invariant counters separately.

## Falco Receives No Events

```bash
ls -l /tmp/nodrop.fifo
```

Confirm that the path is a FIFO, Falco started before NoDrop, `plugins[0].open_params` uses `/tmp/nodrop.fifo`, the plugin loaded, and capture uses `/usr/lib/nodrop_bpf/lua/falco.lua`. The writer is non-blocking, so events are not retained for a reader that starts later.

## Prometheus or Grafana Is Unhealthy

```bash
curl http://localhost:9108/metrics
curl http://localhost:9109/metrics
make demo-check
```

If `nodrop_bpf_up` is `0`, inspect `nodrop_bpf_status_error` and run `sudo nodrop_bpf status --json` directly. If `nodrop_analysis_degraded` is `1`, inspect the snapshot source counters before trusting process or global charts. Confirm that Prometheus reports both exporter and analysis targets as up, that Grafana datasource UID `Prometheus` is healthy, and that Grafana loaded the Overview and Analysis dashboards in both languages.

## Drop or Invariant Evidence Is Nonzero

Any nonzero drop category or invariant failure violates the lossless contract. Preserve `status --json`, exporter metrics, the relevant `.buf`/analysis file identities, collector logs, and a bounded dmesg interval before stopping or retrying. Do not reinterpret intentional `filtered` or `skipped` policy outcomes as drops, and do not clear the evidence by restarting first.

## Stop Is Still Draining or Returns 75

Exit status `75` means the collector has closed new admission but an already-armed syscall or teardown phase is still pending. Preserve the state file and inspect the collector log, live `status --json`, armed/drain evidence, and the configured `completion_receipt` path in state. Do not send SIGKILL, delete state, unload the module, or start a replacement collector. Release the blocked syscall or resolve the reported teardown error, then retry the same stop command. Success requires a matching run ID/PID-start identity, a valid receipt, conserved eBPF/threadlet counters, one stop flush, and live `enabled=0`, `runtime_state=DISABLED`, `gate=0`, and `active_threads=0`.

For the Sysdig comparison Guest, `rsyslog.service` and `systemd-timesyncd.service` are intentionally quiesced before all four modes, while `syslog.socket` remains present. A `passive-pending` drain involving an unexpected background daemon is evidence to preserve and investigate; do not add a broad signal or wake workaround. Check `guest-noise-control.json` for the authenticated two-service policy and use the suite's exact live-restore or clean-snapshot path. This benchmark-only boundary does not imply that an arbitrary production daemon can be stopped within a fixed deadline.

## Benchmark Is Inconclusive or Not Comparable

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

The debug Guest is only a functional regression environment. Internal conclusions require `nodrop-perf-68`; Sysdig comparison conclusions require `nodrop-compare-68`, the pinned offline tool manifest, and true `--uid all` NoDrop scope. Throughput CV above 5%, producer-throughput CV above 5%, or latency-P99 CV above 10% makes the relevant block inconclusive; rerun the complete seeded block after fixing environmental noise instead of replacing selected rows. Preserve failed attempts, dmesg evidence, raw failure artifacts, and cleanup results.

For a common-event failure, inspect `common_event_oracle.tsv`, the case expected/canonical JSONL, and `artifact_manifest.json`. NoDrop requires expected=matched, zero missing/duplicate/unexpected, and a 1.0 ratio. Sysdig missing events or self-reported drops are valid comparison outcomes, but a missing `.scap`, parser failure, stale artifact hash, or incomplete cleanup is a failed case. Do not compare NoDrop and Sysdig internal event counters as an oracle substitute.

For cgroup or storage-noise failures, inspect `manifest.json` for the mount → project → case controller chain, verify all 16 workload/collector fields are non-negative integers, and inspect each case's writeback quiet-state evidence. Missing or malformed controller files, a cleanup error, forced `cgroup.kill`, or an unsettled Dirty/Writeback boundary invalidates the formal run rather than becoming a zero-valued metric.

For background-noise failures, inspect `guest-noise-control.json` and `suite-filesystem-settle.json` before looking at individual cases. Under `timer_discovery`, an uninstantiated `name@.timer` belongs in `timer_template_units`, while any loaded `name@instance.timer` belongs in the concrete timer set; querying the former or omitting the latter is a discovery bug. Inspect `activation_sequence`: timer/scheduler sources must be masked and settled first, trigger services must stay unmasked while active work finishes naturally, and trigger masking must occur only after quiescence. A successful mask/stop return code is not sufficient: `inactive_settle` and `active_attempt` must prove every selected unit inactive, masked, job-free, and reload-clean. Runtime masking may leave a timer that was active at takeover in a latched `failed` state; evidence may show at most one `reset-failed` for that owned transition, while a pre-existing failure or trigger service must never be reset. A non-empty unit-level `Job`, partial/nonzero query, selected-unit disappearance, timeout, late success, unexpected `fuser` return, or real package worker remains a failure. The exact `unattended-upgrade-shutdown --wait-for-signal` process may appear only as the redacted benign service-cgroup role; near misses still block even with `write_bytes=0`. Trigger services and apt/dpkg work must never be stopped or killed. Do not weaken the quiet-state threshold.

For direct Guest execution or non-formal smoke, the default `live` path still uses `restore_settle`: restoration requires two consecutive exact normalized-state samples within 180 seconds, no pending job, inactive trigger services, and reload-clean state. A transient job may settle naturally, but a timeout or late success remains a failed run. This is not the formal benchmark restoration contract.

For a formal run, expect `guest-noise-control.json` schema v2 to end at `handoff-ready` / `awaiting-host-revert`, with no units unmasked or restarted, and expect the manifest to record `runtime_evidence_disposition=provisional-awaiting-host-revert`. Check `guest-handoff.pre-revert.json` for `verified`; it must prove the same sealed projection and be the final SSH command. Next check `guest-restoration.json` for `restored-by-clean-snapshot`, exact VM/snapshot identity, final `shut off`, and successful bounded destroy/revert evidence. The Host must not boot or SSH to the Guest again after the verifier. An internal accepted baseline requires `nodrop.benchmark.runner-attestation/v2` and its exact 16-file bundle; a comparison baseline requires `nodrop.benchmark.sysdig-runner-attestation/v1` and its suite-specific exact bundle. A missing stage, stale digest, post-verifier Guest command, live-restore claim in a formal run, or maintenance unit unmask/restart invalidates the run.

On the Host, compare the CPU-shield before/active/pre-restore/after evidence and the virsh phase/result lines in `runner.log`. Only `system.slice`, `user.slice`, and `init.scope` may be constrained; the CPU-control state of `machine.slice` must remain unchanged. While the formal VM runs, exactly one libvirt scope matching plan-v2 `vm_name` is expected, and its complete inventory, `emulator`, and every `vcpuN` mask must match domain pinning. A wrong name, missing/extra child, default second scope, `iothread`, or unrelated mask is a real failure, not an allowed exception. Host systemctl calls have a five-second default hard timeout and virsh calls a ten-second default; a virsh timeout must not prevent later governor/shield restore attempts. After shutdown, inspect `host-cpu-shield.restore-ready.json` and its `.settle.json` sidecar: the runner waits up to 10 seconds at 100-millisecond intervals for the owned VM scope to disappear and rejects a result that completes after the deadline. `cpuset_nodes_checked` and `cpuset_node_paths_sha256` may differ when default-valued transient cgroups naturally appear or disappear; that churn is recorded and is not a failure by itself. Enabled-controller topology, interface completeness, machine/libvirt scope state, non-target non-default cpusets, target masks, systemd/runtime-control state, and effective CPU semantics must still match their phase contracts. A timeout remains a cleanup failure even though the runner continues its owned recovery attempt. Do not delete libvirt cgroups or try to repair a populated inherited cpuset by manually clearing `cpuset.cpus`: Linux 6.8 rejects that transition. Use the runner-owned restore path; it can resume from the owned sticky partial state where systemd cleared inherited `AllowedCPUs` but the live target cpuset still carries the shield mask, then performs the guarded controller recycle. An unowned partial state remains a failure. Logical shielding does not eliminate SMT, IRQ, or root-cgroup interference, so a remaining CV failure still requires a complete rerun after further isolation.

## Verifier, kfunc, or Cleanup Failure

Capture the complete verifier or kernel log. Verify build, load, attach, workload trigger, kfunc gate, event commit, monitor invocation, output, and context restoration in sequence, stopping at the first unproven boundary.

For cleanup failures, preserve module references, collector processes, active hooks, status output, and dmesg before retrying. Do not repeatedly unload a module when the previous teardown left an unexplained warning or reference.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
