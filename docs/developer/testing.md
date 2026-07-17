English | [简体中文](testing.zh-CN.md)

# Testing

## Select tests by changed behavior

Every mutating task records the commands run, exact result, evidence path, intentionally omitted checks, and final safety state. A later success does not erase an earlier failure; preserve the first failing boundary and the evidence for its resolution.

| Change area | Minimum validation |
| --- | --- |
| Documentation or workflow | `make check`, `make agent-check` |
| Build/CMake/Kbuild | `make check`, `make build`; VM build/runtime when target behavior changes |
| Event tables or fillers | active check, table check, build, strict smoke, focused payload smoke |
| Loader, control, or status | build, deterministic checks, command/status tests, strict smoke for runtime changes |
| kfunc, threadlet, exit hook, RCU, monitor | VM build and strict smoke in a disposable Guest |
| Lua or Falco monitor path | VM build, strict smoke, Lua smoke, and applicable Falco checks |
| Observability or aggregation | exporter/sidecar/config tests, `make demo-check`, and runtime showcase acceptance when semantics change |
| Lua performance method | `make lua-bench-smoke` before a formal `make lua-bench` run |
| Sysdig comparison method | `make sysdig-bench-smoke` before a formal `make sysdig-bench` run |

## Deterministic checks

```bash
make check
make agent-check
```

These checks cover source/schema consistency, active fillers, ABI layouts and ioctl numbers, exporter and analysis-sidecar unit tests, Python and shell syntax, Markdown links, development workflow metadata, Agent/Skill structure, and whitespace. They do not load the module or prove verifier, attach, workload, or output behavior.

For event schema changes, also run the checks directly so failures are easy to attribute:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

## Build validation

```bash
make build
```

Confirm the intended loader, control tool, kernel module, monitor, and BPF artifacts were produced. A compile-only CI result is compatibility evidence for the selected headers, not runtime acceptance.

## Strict runtime smoke

All kernel runtime commands below are entered on the physical host but execute inside the disposable Guest:

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make watermark-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make raw-output-failure-smoke VM=kmod-noble-68
make armed-stop-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

Strict smoke should prove module availability, the `/proc/nodrop_bpf` control path, BPF load/attach, kfunc and gate readiness, workload execution, expected output in a new `.buf`, final statistics, clean dmesg, and restored state.

`watermark-smoke` keeps one and then two producer threads alive across two phases that each exceed one complete per-thread buffer. It requires watermark counters to advance while exit/stop counters remain unchanged, preserves the same output inode and prefix across phases, and finally proves `.buf` lines equal eBPF/threadlet emitted counts with zero drops or invariant failures.

`raw-output-failure-smoke` is the negative acknowledgement path. It makes one already-bound target-owned `.buf` read-only while the producer is stopped, requires the next reopen to produce `-EIO` and an invariant violation without closing the capture gate or losing target context, restores mode `0600`, and then proves exit flushing, collector disable, module unload, and VM cleanup still complete. This run is expected to violate the lossless invariant and therefore cannot be treated as successful capture evidence; it passes only when that violation is explicit and teardown-safe.

`armed-stop-smoke` is the focused shutdown contract. It holds a syscall across stop, requires the first control stop to return `75` while state and collector ownership remain intact, proves no new entry is admitted after enter detach, then releases the syscall and requires exactly one exit event. The control-level pending result is progress rather than a teardown error: queued-work expiry reports `EINPROGRESS`/`nodrop-bpf-drain=stop-pending` without changing `last_error`. A retry succeeds only after the completion receipt, lossless counters, disabled kernel state, and one stop flush are verified; inflight-builder timeout and real errors still fail.

Use `ALLOW_MODULE_RELOAD=1` only when the test intentionally replaces an existing Guest module and records the initial/final state.

## Focused event tests

The strict hello-world target is deliberately narrow. Use or add scripts under `scripts/tests/` for filesystem, process, network, IPC, memory, identity, vector I/O, and other event groups. A focused test should make the payload deterministic and assert field meaning, not merely count any event.

## Lua and Falco

For monitor/Lua behavior:

```bash
make lua-smoke VM=kmod-noble-68
```

The Lua smoke covers policy propagation, strict sandbox behavior, lifecycle and failure isolation, bounded analysis JSONL, health counters, installed policies including `showcase.lua`, multi-thread state isolation, result v2 identity metadata, and preservation of default `.buf` output.

Run the dedicated context sentinel separately:

```bash
make xstate-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

`xstate-smoke` verifies raw and Lua monitor handoffs across repeated watermark flushes and STOP task work. Two threads use different x87 control/status/register, MXCSR, and XMM0-15 patterns; YMM upper halves are included when AVX and the matching XCR0 bits are available. The ordinary Lua smoke does not substitute for this register-level proof.

This XSTATE acceptance does not cover supervisor `CET_USER` state. A CET shadow-stack target must pass a dedicated SSP/context-restoration sentinel before entering the validated target set. The current accepted workloads also keep CPUID enabled and default protection key 0 accessible at monitor entry. Tests for CPUID-disabled or non-default-key bootstrap targets are separate compatibility gates, not evidence inferred from the ordinary smoke.

The monitor's per-thread image and XSTATE area are distinct instances, but they remain mappings in the target's shared `mm`. Multi-thread state-isolation tests prove that ordinary monitor instances do not mix results or saved user state; they do not claim protection against a malicious sibling that writes, changes permissions, or actively replaces another instance's mappings.

For the optional Falco integration:

```bash
make -C falco_plugin test
make falco-plugin
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
```

Plugin unit/build checks do not load a kernel module. `falco-smoke` runs the end-to-end Guest path with Falco's own kernel driver disabled.

## Observability acceptance

```bash
python3 -m unittest discover -s observability/aggregator -p 'test_*.py'
observability/run_analysis_acceptance.sh
make demo-check
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

The deterministic sidecar acceptance uses fixture JSONL and is safe on the development host. `make demo-check` validates exporter/sidecar tests and Prometheus/Grafana configuration without loading a module. `demo-runtime` proves capture metrics; `demo-showcase` must additionally prove deterministic analysis results, Lua and sidecar health, both dashboard languages, zero drops, zero invariant failures, and restored Guest state.

## Benchmark validation

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

The Lua suite compares workload-only, raw capture, Lua counting, and analysis-selective execution while keeping the raw capture scope and `.buf` stream unchanged. The Sysdig suite fixes system-global scope, snaplen 80, native uncompressed outputs, a shared workload matrix, and a common-event oracle across `baseline`, `nodrop-global`, `sysdig-kmod`, and `sysdig-modern-bpf`. The debug Guest is for functional regression only; use the matching pinned performance Guest for formal measurements. See [Benchmarking](benchmarking.md).

The Sysdig provision v2 bundle must include the pinned musl/Lua monitor build archives and tracked recipe hashes. Both comparison smoke and formal runs must materialize those dependencies from the verified bundle; formal must do so after egress isolation is active and retain `build-dependency-materialization.json`. Tests must reject traversal, links, special or duplicate archive members, recipe/archive drift, missing materialization evidence, output-tree drift, and any return to snapshot-backed dependency preservation or network bootstrap.

The Lua suite requires one warm-up per mode, seeded balanced order, ten recorded repetitions for a formal run, visible failure rows, and separate raw/analysis byte counts. It reports P50/P95/P99 and CV; throughput or producer-throughput CV above 5%, or latency-P99 CV above 10%, makes the complete block inconclusive.

A formal Lua run requires a clean source tree. After complete Host/Guest acceptance, the runner atomically retains the exact 16-file bundle under `lua-overhead/accepted-runs/<full-source-commit>/<run-id>/`; the existing `series/<environment-fingerprint>/` directory remains the only regression-baseline input. Tests must prove that `accepted-runs/` is not scanned for regression selection, that repeated accepted runs do not replace the series, and that a pre-commit failure or interruption removes the current run's pending or promoted path.

### Lua Benchmark Evidence Gates

All three NoDrop modes use the same `targeted-workload` selector derived from the workload executable's Linux `comm`; collector, status, orchestration, and unrelated Guest activity are outside the measured capture scope. Formal I/O cases require every default worker to complete exactly 400,000 write/read iterations; debug smoke uses 10,000. Formal isolation cases require one complete 20,000-sample round, common release after both pinned workers are ready, a fixed one-millisecond interval, and the expected producer-off/on behavior. The formal schedule completes all isolation warm-ups and measurements before the high-volume I/O group while retaining the seeded balanced producer-state and mode orders.

### Sysdig Comparison Evidence Gates

Every Nginx comparison case must use a case-owned `nginx-prefix/html/test.html`, not the shared provision path. The case and runtime directories must be plain `0755` directories; the runtime directories and document must be owned by the authenticated non-root worker, and `test.html` plus `nginx.conf` must be plain `0644` files. Before wrk starts, `nginx.document-root.json` must prove HTTP 200 and exact body bytes/SHA256 against both the provisioned document and the case copy. The wrk parser must establish zero non-2xx/3xx responses and zero socket errors; non-zero, duplicate, or malformed error records fail the case.

The document, configuration, proof, wrk stdout, and wrk stderr must be retained and role-bound in `artifact_manifest.json`. Completed-result and accepted-series validation must rehash these files, authenticate the case-owned paths and fixed commands, reparse wrk output, and compare the result with `raw_runs.tsv`. Any historical Nginx run whose requests were all HTTP 403 is invalid workload evidence and must remain excluded rather than being inferred successful from a later run.

Every Redis comparison case must prove the same lifecycle in all four modes: start Redis in the workload cgroup, authenticate readiness before collector start, run the business requests inside capture, reauthenticate and stop the exact Redis leader, prove its case-owned Unix socket has disappeared, and only then stop the collector. Readiness proof requires `TGID == PID`, the exact workload cgroup, stable process/executable identity, and a root-owned listener with permissions exactly `0700`. Formal execution also requires the dedicated Redis-ready filesystem quiet gate to settle before capture; smoke must preserve the explicit `skipped-smoke` evidence rather than claiming that gate ran.

The Sysdig suite has a fixed pre-capture noise contract: it records, runtime-masks, and stops both `rsyslog.service` and `systemd-timesyncd.service` while leaving `syslog.socket` untouched. All four comparison modes use the same inactive service state. Smoke must restore both services and prove the exact takeover projection; formal must keep the masks sealed until the Host restores the `clean` snapshot. A missing, extra, or tampered service entry is a contract failure. This controlled Guest boundary removes the known indefinitely blocked rsyslog drain participant; it does not broaden the product's wake policy or promise bounded stop for arbitrary active daemons.

Formal Redis CPU total/user/system and I/O row values must be cgroup deltas measured immediately before and after the `redis-benchmark` business command. `memory.peak` must be the absolute post-business value. The before/after samples and row semantics are required evidence; full service-lifetime cgroup totals must not be substituted for those business-window fields.

A pending NoDrop stop must keep enter/exit armed-map evidence separate from queued same-thread task-work completion. An empty armed map proves enter/exit pairing only. For a multi-TID set, the runner samples read-only for up to three seconds; map/BTF/owner identity must stay stable and the set must only shrink. A stable remainder becomes zero-wake `passive-pending`, never a broad wake. Its `pending_reason` must deterministically name the final unresolved TID count, and that field is forbidden for other statuses. A singleton may use only the existing exactly authenticated bounded journald adapter.

The phase-2 journald wake test requires a queue-crossing proof in addition to STOP-ioctl observation. After the authenticated journald wait has rearmed, the test establishes a complete `collector.log` baseline containing exactly one `nodrop-bpf-drain=sys-exit-detached` marker and no `retry error=` line. It must then observe a newly appended `nodrop-bpf-drain=stop-pending` after that baseline, proving that a STOP epoch passed through `__proc_queue_stop_flush`. `post_stop_queue_proof` preserves the baseline and the prefix line count, byte count, and SHA256 through that marker. Replacement or truncation of the log, prefix mutation, missing or reordered markers, or a retry-error line fails closed.

The test then reauthenticates the same collector PID/start ticks, executable identity, control FD, STOP request, and `/proc/nodrop_bpf` path. Task state and `wchan` remain diagnostic fields; the `wchan` name alone cannot authorize the datagram and is not compared as stable identity. Before sending, the test must again prove the armed map is empty with the same map/BTF identity and reauthenticate the final journald task and wait resource. If the collector completes naturally at any checkpoint, the wake path sends no phase-2 datagram and continues to final completion/receipt validation; any stable-identity drift fails closed.

Collector settle evidence must use `nodrop.collector.drain-settle/v2`. It gives `armed_pairing` and `stop_and_receipt` separate identity-bound absolute budgets of at most 180 seconds each: the first ends only at the exact sys-exit-detached marker in the same `collector.log`, then one forward-only transition starts the fresh second budget for collector exit plus the matching disabled receipt and live state. Samples must identify the phase and both total and phase-local elapsed time; the artifact must retain both budgets and elapsed values, `collector_log`, `sys_exit_detached_line`, `sys_exit_detached_prefix_bytes`, `sys_exit_detached_prefix_sha256`, and `timeout_phase`. Validation independently rebinds the complete marker line to the final hash-bound log by recomputing its line number, prefix byte count through the newline, and prefix SHA256. PID/start/run identity drift, phase rollback, a late result, or completion only after either deadline fails and cannot be retroactively accepted. This settle transition does not replace or relax the existing phase-2 queue proof described above.

The queued-work STOP wait may report `EINPROGRESS` and `nodrop-bpf-drain=stop-pending` without changing `last_error`; this is recorded progress. Inflight-builder timeout and real errors still fail, and any collector `retry error=` line rejects the case. Acceptance requires pending duration/progress count, per-attempt drain evidence, the v2 `collector.drain-settle.json`, `nodrop.stop-liveness.json`, a matching disabled completion receipt and live state, zero drop/invariant counters, and exact raw newline count equal to `threadlet_emitted`. No test or public result may infer a fixed shutdown latency from the five-second progress interval.

### Shared Formal Evidence Gates

Formal cgroup evidence must show `cpu`, `memory`, and `io` enabled and verified through mount → project → case, plus 16 non-negative integer workload/collector fields. Missing or malformed controller files, writeback quiet-state failure, cgroup cleanup failure, or forced `cgroup.kill` fails the run.

Formal environment isolation is also a hard gate. The Guest first masks and settles timer/scheduler sources, then waits while already-running trigger services remain unmasked and finish naturally, and only after trigger/lock/real-package-worker quiescence does it mask trigger services and perform the final all-unit check. Every timer and previously active scheduler must remain inactive, masked, and job-free for two consecutive 250-millisecond samples within 30 seconds; the suite must also pass the 180-second/eight-sample filesystem gate. Timer discovery must union concrete unit files with all loaded concrete timer instances, record uninstantiated template definitions separately, and fail on malformed inventory instead of querying `name@.timer`. State queries must return zero with every required property; partial/nonzero responses, selected-unit disappearance, command timeout, and late success fail closed. A non-empty unit-level `Job` remains unsettled even when `JobType` is absent. Package quiescence shares one 180-second deadline across trigger-state, `fuser`, and process-role queries. Only the exact `unattended-upgrade-shutdown --wait-for-signal` service-cgroup role is benign; near misses and real workers block even at zero write bytes, and full argv is not retained. One controlled daemon-reload/stop retry is allowed only for timer/scheduler units and shares the same remaining 30-second budget. A timer or originally active scheduler that changes from active at takeover to systemd's latched `failed` state may receive one bounded `reset-failed`; it must then still produce two real inactive samples, and a pre-existing failure or trigger service must never be reset. Trigger services must never be stopped, killed, or reset. `activation_sequence`, `inactive_settle`, and the complete `active_attempt` are required evidence, including failure paths.

The bounded `live` restore preserves the complete raw takeover projection and derives a different target only for an authenticated systemd transient: a present, loaded, active `.timer` captured with `sub_state=running` and at least one listed trigger service captured as present, loaded, and `active` or `activating`. After that trigger naturally quiesces, the exact target for that timer is `active/waiting`. The evidence records the raw and target hashes plus the timer, original/expected states, authenticated trigger state, and normalization reason. Samples are not normalized during comparison; the observed timer must actually be `active/waiting`. Every other field/state and runtime mask remains exact, trigger services must be inactive, jobs empty, daemon-reload clean, and two consecutive exact samples must complete before the single absolute 180-second deadline. Late results remain failures. A final `snapd.snap-repair.service` query crossing that deadline is not a snapd special case and changes none of these gates.

Formal Sysdig network isolation is independently mandatory. The runner must install the dedicated nftables policy only after source/tool handoff, prove both IPv4 and IPv6 reject counters advance on blocked probes, preserve loopback and the exact authenticated SSH management channel, and verify the unchanged live policy after the run, immediately before handoff, and in the final Guest command. The result manifest/fingerprint, pre-handoff evidence, and Sysdig v1 attestation must all bind the same policy. Smoke must report `not-required-smoke`; missing `nft`, an ownership conflict, unsupported syntax, a failed probe, SSH peer drift, or ruleset/counter drift fails closed.

For a formal run, `guest-noise-control.json` must use schema `nodrop.benchmark.guest-noise-control/v2`, end in `handoff-ready`, and report `awaiting-host-revert` without unmasking or restarting maintenance units. The manifest must record `runtime_evidence_disposition=provisional-awaiting-host-revert`. After Host pre-restore evidence is stable, the final read-only SSH verifier must produce a `verified` `guest-handoff.pre-revert.json`; this is the last Guest command. The runner then destroys the domain when necessary, reverts `clean`, proves final `shut off` and exact VM/snapshot identity, and writes `guest-restoration.json` with status `restored-by-clean-snapshot`. Direct Guest and non-formal smoke execution instead retain the default bounded `live` restore and its `restore_settle`; that path cannot create formal performance evidence.

`runtime_evidence_disposition` is derived from the observed noise evidence rather than the configured branch: exact live restoration yields `restored`, a valid sealed deferred handoff yields `provisional-awaiting-host-revert`, and failed, partial, or mismatched evidence yields `not-accepted`. A non-deferred run must not claim restoration unless its live evidence is exact. The disposition does not decide `accepted_baseline_eligible`: Guest candidate eligibility still independently requires suite completion, the full formal contract, cgroup/filesystem gates, and acceptable runtime evidence. After a deferred handoff, final baseline promotion additionally requires the outer Host restoration and attestation gates.

The Host must prove before/active/pre-restore/after logical-CPU shielding for `system.slice`, `user.slice`, and `init.scope`, keep the CPU-control state of `machine.slice` unchanged, and reject unrelated non-default cpuset state. During VM activity it may accept exactly one plan-v2 `vm_name`-matched libvirt scope only when the complete machine-scope inventory, hierarchy, and `emulator`/`vcpuN` masks exactly match domain pinning; wrong names, masks, children, extra/default scopes, or `iothread` state fail validation. All Host systemctl operations are hard-bounded at five seconds by default, and all virsh operations are bounded at ten seconds by default with phase/result evidence. After the VM stops, the runner polls restore readiness for up to 10 seconds at 100-millisecond intervals, gives each query only the remaining budget, rejects late success, and retains `host-cpu-shield.restore-ready.json` plus its `.settle.json` sidecar before restoring the inherited or explicit live cpuset and runtime-control representation. Restore may re-enter from the runner-owned sticky partial state in which systemd has cleared inherited `AllowedCPUs` but the live target cpuset still has the shield mask. Every snapshot records the cpuset node-set count and path digest; natural addition or removal of default-valued transient cgroups is evidence, not a restore failure. Enabled-controller topology, interface completeness, machine/libvirt scope state, non-target non-default cpusets, target masks, systemd/runtime-control state, and effective CPUs still must restore exactly in semantic terms. A virsh failure must mark cleanup failed but cannot skip later governor/shield restoration. Missing evidence, safety-relevant drift, settle timeout, a semantic restore mismatch, or an unexpected writer invalidates the formal run.

Formal storage checks are also hard gates. The Guest derives a remaining-matrix budget from modes, workloads, warm-ups, repeats, retries, fixed work, a 10% margin, largest-case allowance, auxiliary space, and a 5 GiB reserve; the default complete matrix currently requires 25,123,841,536 bytes (23.40 GiB) free. The Host independently groups the VM image, result copy, and pending baseline by filesystem and currently requires 44,946,082,816 bytes (41.86 GiB) when they share one filesystem. Before rsync, it repeats the check using the actual Guest result size. The manifest and Host runner retain all three budget phases.

After the workload exits, a non-baseline case must produce two consecutive identical complete status/statistics pairs while the collector remains running. Collector stop must validate a matching completion receipt and live disabled state without changing the settled counters, and the total newline count across all case `.buf` files must equal `threadlet_emitted`. These checks are acceptance gates, not optional diagnostics.

The accepted-series validator must also parse every collector command with the exact fixed argv grammar and authenticated path suffixes. Token presence alone is insufficient: duplicate controls, reordered or missing NoDrop controls, targeted selectors, executable drift, legacy Sysdig `--bpf`, compression, or a trailing event filter must all be rejected.

A formal internal result is claimable only when `nodrop-perf-68` emits an accepted `nodrop.benchmark.runner-attestation/v2`; a formal comparison requires `nodrop-compare-68` and `nodrop.benchmark.sysdig-runner-attestation/v1`. A new baseline remains in a hidden pending directory while the fixed chain advances from Guest active through `handoff-ready` / `awaiting-host-revert`, Host pre-revert `verified`, and `restored-by-clean-snapshot`. Guest/module/BPF cleanup, Host governor and CPU-shield restoration, source-snapshot and tool-artifact digests, Host safety checks, the suite-specific exact bundle, and conclusive blocks must all pass before atomic promotion. Debug-Guest, smoke, dirty-source, and partial results remain regression or diagnostic evidence.

## Required evidence

For runtime tests, retain or record:

- commit and dirty state, Guest kernel/config and toolchain;
- VM and snapshot, exact command and environment overrides;
- initial/final module, collector, BPF, taint, and VM state;
- status JSON, relevant verifier output, dmesg delta, and output sample;
- benchmark manifest, raw rows, summaries, comparisons, invariant violations, common-event oracle, artifact inventory, and per-case logs when applicable;
- Nginx case-owned document/configuration, `nginx.document-root.json`, HTTP 200 and body identity proof, and wrk stdout/stderr for Nginx comparison rows;
- Redis ready/stop proofs, dedicated pre-capture quiet evidence, and business-window cgroup evidence for Redis comparison rows;
- NoDrop armed-pairing/passive-pending drain proof, pending duration/progress count, identity-bound `collector.drain-settle.json`, baseline/prefix-bound `post_stop_queue_proof`, `nodrop.stop-liveness.json`, completion receipt/disabled state, and exact raw-line/threadlet conservation;
- settled status/statistics pairs, raw artifact line/byte/hash inventory, source snapshot evidence, sealed Guest handoff, `guest-restoration.json`, and runner attestation for a formal benchmark;
- durable log/artifact directory and outcome;
- every skipped test and reason.

Every NoDrop runtime or benchmark case requires all drop categories and invariant violations to remain zero; otherwise it fails the lossless contract. Lua cases also require ready state, `events_seen == events_processed`, no Lua/result errors, and valid result output. Mark a test `failed` or `unknown` when evidence is incomplete. Do not infer a pass from a different mode or a later successful run.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
