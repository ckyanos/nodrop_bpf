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

`armed-stop-smoke` is the focused shutdown contract. It holds a syscall across stop, requires the first control stop to return `75` while state and collector ownership remain intact, proves no new entry is admitted after enter detach, then releases the syscall and requires exactly one exit event. A retry succeeds only after the completion receipt, lossless counters, disabled kernel state, and one stop flush are verified.

Use `ALLOW_MODULE_RELOAD=1` only when the test intentionally replaces an existing Guest module and records the initial/final state.

## Focused event tests

The strict hello-world target is deliberately narrow. Use or add scripts under `scripts/tests/` for filesystem, process, network, IPC, memory, identity, vector I/O, and other event groups. A focused test should make the payload deterministic and assert field meaning, not merely count any event.

## Lua and Falco

For monitor/Lua behavior:

```bash
make lua-smoke VM=kmod-noble-68
```

The Lua smoke covers policy propagation, strict sandbox behavior, lifecycle and failure isolation, bounded analysis JSONL, health counters, installed policies including `showcase.lua`, multi-thread state isolation, result v2 identity metadata, FP/SSE restoration boundaries, and preservation of default `.buf` output.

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
make bench-smoke VM=kmod-noble-68
make bench VM=nodrop-perf-68
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

The original benchmark targets retain the NoDrop/Sysdig comparison suite. The Lua suite compares workload-only, raw capture, Lua counting, and analysis-selective execution while keeping the raw capture scope and `.buf` stream unchanged. The debug Guest is for functional regression only; use the pinned dedicated performance Guest for formal measurements. See [Benchmarking](benchmarking.md).

The Lua suite requires one warm-up per mode, seeded balanced order, ten recorded repetitions for a formal run, visible failure rows, and separate raw/analysis byte counts. It reports P50/P95/P99 and CV; throughput or producer-throughput CV above 5%, or latency-P99 CV above 10%, makes the complete block inconclusive.

### Lua Benchmark Evidence Gates

All three NoDrop modes use the same `targeted-workload` selector derived from the workload executable's Linux `comm`; collector, status, orchestration, and unrelated Guest activity are outside the measured capture scope. Formal I/O cases require every default worker to complete exactly 400,000 write/read iterations; debug smoke uses 10,000. Formal isolation cases require one complete 20,000-sample round, common release after both pinned workers are ready, a fixed one-millisecond interval, and the expected producer-off/on behavior. The formal schedule completes all isolation warm-ups and measurements before the high-volume I/O group while retaining the seeded balanced producer-state and mode orders.

Formal cgroup evidence must show `cpu`, `memory`, and `io` enabled and verified through mount → project → case, plus 16 non-negative integer workload/collector fields. Missing or malformed controller files, writeback quiet-state failure, cgroup cleanup failure, or forced `cgroup.kill` fails the run.

Formal environment isolation is also a hard gate. The Guest first masks and settles timer/scheduler sources, then waits while already-running trigger services remain unmasked and finish naturally, and only after trigger/lock/real-package-worker quiescence does it mask trigger services and perform the final all-unit check. Every timer and previously active scheduler must remain inactive, masked, and job-free for two consecutive 250-millisecond samples within 30 seconds; the suite must also pass the 180-second/eight-sample filesystem gate. Timer discovery must union concrete unit files with all loaded concrete timer instances, record uninstantiated template definitions separately, and fail on malformed inventory instead of querying `name@.timer`. State queries must return zero with every required property; partial/nonzero responses, selected-unit disappearance, command timeout, and late success fail closed. A non-empty unit-level `Job` remains unsettled even when `JobType` is absent. Package quiescence shares one 180-second deadline across trigger-state, `fuser`, and process-role queries. Only the exact `unattended-upgrade-shutdown --wait-for-signal` service-cgroup role is benign; near misses and real workers block even at zero write bytes, and full argv is not retained. One controlled daemon-reload/stop retry is allowed only for timer/scheduler units and shares the same remaining 30-second budget. A timer or originally active scheduler that changes from active at takeover to systemd's latched `failed` state may receive one bounded `reset-failed`; it must then still produce two real inactive samples, and a pre-existing failure or trigger service must never be reset. Trigger services must never be stopped, killed, or reset. `activation_sequence`, `inactive_settle`, and the complete `active_attempt` are required evidence, including failure paths.

For a formal run, `guest-noise-control.json` must use schema `nodrop.benchmark.guest-noise-control/v2`, end in `handoff-ready`, and report `awaiting-host-revert` without unmasking or restarting maintenance units. The manifest must record `runtime_evidence_disposition=provisional-awaiting-host-revert`. After Host pre-restore evidence is stable, the final read-only SSH verifier must produce a `verified` `guest-handoff.pre-revert.json`; this is the last Guest command. The runner then destroys the domain when necessary, reverts `clean`, proves final `shut off` and exact VM/snapshot identity, and writes `guest-restoration.json` with status `restored-by-clean-snapshot`. Direct Guest and non-formal smoke execution instead retain the default bounded `live` restore and its `restore_settle`; that path cannot create formal performance evidence.

The Host must prove before/active/pre-restore/after logical-CPU shielding for `system.slice`, `user.slice`, and `init.scope`, keep the CPU-control state of `machine.slice` unchanged, and reject unrelated non-default cpuset state. During VM activity it may accept exactly one plan-v2 `vm_name`-matched libvirt scope only when the complete machine-scope inventory, hierarchy, and `emulator`/`vcpuN` masks exactly match domain pinning; wrong names, masks, children, extra/default scopes, or `iothread` state fail validation. All Host systemctl operations are hard-bounded at five seconds by default, and all virsh operations are bounded at ten seconds by default with phase/result evidence. After the VM stops, the runner polls restore readiness for up to 10 seconds at 100-millisecond intervals, gives each query only the remaining budget, rejects late success, and retains `host-cpu-shield.restore-ready.json` plus its `.settle.json` sidecar before restoring the inherited or explicit live cpuset and runtime-control representation. Restore may re-enter from the runner-owned sticky partial state in which systemd has cleared inherited `AllowedCPUs` but the live target cpuset still has the shield mask. Every snapshot records the cpuset node-set count and path digest; natural addition or removal of default-valued transient cgroups is evidence, not a restore failure. Enabled-controller topology, interface completeness, machine/libvirt scope state, non-target non-default cpusets, target masks, systemd/runtime-control state, and effective CPUs still must restore exactly in semantic terms. A virsh failure must mark cleanup failed but cannot skip later governor/shield restoration. Missing evidence, safety-relevant drift, settle timeout, a semantic restore mismatch, or an unexpected writer invalidates the formal run.

Formal storage checks are also hard gates. The Guest derives a remaining-matrix budget from modes, workloads, warm-ups, repeats, retries, fixed work, a 10% margin, largest-case allowance, auxiliary space, and a 5 GiB reserve; the default complete matrix currently requires 25,123,841,536 bytes (23.40 GiB) free. The Host independently groups the VM image, result copy, and pending baseline by filesystem and currently requires 44,946,082,816 bytes (41.86 GiB) when they share one filesystem. Before rsync, it repeats the check using the actual Guest result size. The manifest and Host runner retain all three budget phases.

After the workload exits, a non-baseline case must produce two consecutive identical complete status/statistics pairs while the collector remains running. Collector stop must validate a matching completion receipt and live disabled state without changing the settled counters, and the total newline count across all case `.buf` files must equal `threadlet_emitted`. These checks are acceptance gates, not optional diagnostics.

A formal result is claimable only when the `nodrop-perf-68` runner completes the full matrix and emits an `accepted` `nodrop.benchmark.runner-attestation/v2`. A new baseline remains in a hidden pending directory while the fixed chain advances from Guest active through `handoff-ready` / `awaiting-host-revert`, Host pre-revert `verified`, and `restored-by-clean-snapshot`. Guest/module/BPF cleanup, Host governor and CPU-shield restoration, source-snapshot digest checks, Host safety checks, and the exact 16-file accepted bundle must all pass before atomic promotion. Debug-Guest and smoke results must remain labeled as regression evidence.

## Required evidence

For runtime tests, retain or record:

- commit and dirty state, Guest kernel/config and toolchain;
- VM and snapshot, exact command and environment overrides;
- initial/final module, collector, BPF, taint, and VM state;
- status JSON, relevant verifier output, dmesg delta, and output sample;
- benchmark manifest, raw rows, summaries, comparisons, invariant violations, and per-case logs when applicable;
- settled status/statistics pairs, raw artifact line/byte/hash inventory, source snapshot evidence, sealed Guest handoff, `guest-restoration.json`, and runner attestation for a formal benchmark;
- durable log/artifact directory and outcome;
- every skipped test and reason.

Every NoDrop runtime or benchmark case requires all drop categories and invariant violations to remain zero; otherwise it fails the lossless contract. Lua cases also require ready state, `events_seen == events_processed`, no Lua/result errors, and valid result output. Mark a test `failed` or `unknown` when evidence is incomplete. Do not infer a pass from a different mode or a later successful run.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
