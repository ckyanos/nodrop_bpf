English | [简体中文](README.zh-CN.md)

# NoDrop BPF

NoDrop BPF is a lossless Linux system-event capture pipeline for syscall observation and online analysis. eBPF selects events and builds typed payloads. A synchronous typed-kfunc handoff enters the kernel module while `current` is still the event-producing thread. The module then uses NoDrop's per-thread threadlet data plane to run a monitor in that same thread and restore the application context afterward.

The difference from a conventional `eBPF -> ring buffer -> userspace daemon` collector is ownership. Each traced thread owns its capture state and backlog. When its buffer reaches a watermark, the thread is about to exit, or capture is stopped, that thread runs its own monitor before resuming or leaving the system call path. A nonzero drop or invariant failure is a violation of the lossless contract, not an expected operating mode.

## Why NoDrop BPF

The repository began with a kprobe-based prototype. Its mature Ubuntu 18.04 / Linux 4.15.0-171 baseline collected ordinary syscall events mainly from the `sys_exit` tracepoint, while `sys_call_table` interposition handled `exit`, `exit_group`, and monitor-memory protection paths. The legacy implementation accumulated compatibility code for the Linux 4.17 syscall-wrapper change, the Linux 5.3+ CR0.WP write path, and Linux 5.7+ symbol lookup.

The current Linux 6.8 baseline separates capture from the threadlet data plane. `tp_btf/sys_enter` and `tp_btf/sys_exit` programs now own event selection, parameter extraction, filtering, and payload construction. The kernel module keeps the stateful parts that ordinary eBPF maps and asynchronous consumers do not provide: producer-thread identity, per-thread buffers, monitor injection, exit draining, and validated context restoration. The special `exit/exit_group` control-flow path uses ftrace/IPMODIFY.

## Architecture

![NoDrop BPF architecture](docs/assets/nodrop-bpf-architecture.svg)

The primary path has no centralized event ring. Lua, aggregation, Prometheus, Grafana, and Falco are optional outputs. None of them feeds state back into the capture gate.

## Key design decisions

### Why not a normal eBPF ring buffer?

An eBPF ring buffer is an efficient asynchronous transport, but a full buffer can reject a submission. A separate daemon also runs as its own task, so it cannot make the original producer thread consume its backlog or resume that thread from a saved monitor context. NoDrop keeps buffering and consumption local to the producer thread instead.

### Why typed kfunc?

The kfunc call is synchronous inside the traced syscall path. When the module receives `begin`, `append`, and `commit`, `current` is still the producer thread, so the module can locate that thread's state and buffer. The kfunc does not save registers or restore the application; the kernel module owns those operations.

### Why keep a kernel module?

The module is retained for the threadlet data plane, not to duplicate syscall parsing. It owns per-thread state, watermark and exit flushes, monitor ELF and stack setup, register and FS/GS handling, stop/drain, context restoration, and teardown. Event schema and parameter order remain in the eBPF layer.

## Performance

NoDrop BPF keeps three performance evidence tracks separate: internal NoDrop overhead, the release-grade system-global Sysdig comparison, and a controlled workload-filtered stress comparison. The controlled track isolates one workload from unrelated output; it does not replace the global track.

<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->
No clean, accepted release series has been published for this commit yet. Smoke runs and the older attested dirty development snapshot are not substituted for release-facing results.
<!-- END ACCEPTED PERFORMANCE RESULTS -->

### Controlled workload-filtered stress comparison

The table below is diagnostic evidence from ten balanced repetitions on Ubuntu 24.04.4, Linux 6.8.0-124, 4 vCPUs, and 8 GiB RAM. Each measured case runs a two-thread `common_event_oracle` that emits 40,000 `pwrite64` markers. Arithmetic means are shown because variation under this saturating producer is itself part of the result; CV remains visible rather than being used to hide the batch.

| Mode | Mean workload throughput | Versus baseline | Throughput CV | Mean workload + collector CPU | Oracle completeness | Mean native capture |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 1,353,064 events/s | reference | 8.56% | 84.3 ms | N/A | 0 |
| `nodrop-targeted` | 496,682 events/s | -63.3% | 1.31% | 477.2 ms | 100% | 6.52 MB |
| `sysdig-kmod-filtered` | 1,153,911 events/s | -14.7% | 13.14% | 154.7 ms | 93.51% | 10.69 MB |
| `sysdig-modern-bpf-filtered` | 1,132,553 events/s | -16.3% | 6.39% | 673.7 ms | 100% | 10.64 MB |

NoDrop completed all ten runs with exact receipt/threadlet/raw-line conservation and zero drop, skip, filter, attach, or invariant counters. It emitted a mean 62,248 target events per run. Sysdig kmod and modern-BPF wrote means of 127,098 and 123,072 events while their globally ingesting drivers observed 141,971 and 134,090 events; both reported zero driver drops. The kmod path nevertheless missed 25,979 of 400,000 oracle markers across the ten runs.

NoDrop admits the target `comm` in the capture path. Stock Sysdig 0.41.4 applies `proc.name=nodrop_common_e` as a userspace output filter while its driver continues to ingest globally. The table therefore measures a controlled workload-output comparison, not kernel-side selector equivalence. `.buf` and `.scap` sizes are native I/O costs and are not compared as encoding efficiency. These rows are not an accepted release series, a system-global result, or evidence that correction 109 is closed.

### NoDrop overhead without the super producer

A separate NoDrop-only experiment measures ordinary-load overhead rather than saturation throughput. Each case lasts 20 seconds and contains 20,000 absolute one-millisecond wakeups. `producer disabled` performs no active producer writes; `rate-limited producer` performs one 1-byte `/dev/null` write per millisecond, about 1,000 writes/s, without file-I/O pressure. Each mode has ten repetitions. Extra CPU is `(workload CPU + collector CPU) - baseline workload CPU`; the final column expresses that cost as percentage points of one CPU over the 20-second case.

| Workload | Mode | Mean P50 | Mean P99 | P99 CV | P99 versus baseline | Extra total CPU / 20 s | Extra one-CPU utilization |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| producer disabled | `baseline` | 83.67 us | 95.20 us | 9.05% | reference | 0 | 0 |
| producer disabled | `raw` | 83.57 us | 97.42 us | 8.19% | +2.33% | 211.9 ms | +1.06 pp |
| producer disabled | `lua-count` | 83.02 us | 94.30 us | 1.50% | -0.94% | 210.3 ms | +1.05 pp |
| producer disabled | `lua-selective` | 78.95 us | 92.30 us | 5.56% | -3.05% | 176.0 ms | +0.88 pp |
| rate-limited producer | `baseline` | 85.22 us | 95.26 us | 6.25% | reference | 0 | 0 |
| rate-limited producer | `raw` | 81.97 us | 93.47 us | 6.89% | -1.88% | 220.0 ms | +1.10 pp |
| rate-limited producer | `lua-count` | 80.40 us | 92.90 us | 8.02% | -2.48% | 238.2 ms | +1.19 pp |
| rate-limited producer | `lua-selective` | 77.73 us | 93.73 us | 6.21% | -1.61% | 291.3 ms | +1.46 pp |

The fixed wakeup cadence remained approximately 1,000/s in every mode. P99 changes range from -3.05% to +2.33% and do not show a repeatable latency regression; negative deltas are not claimed as improvements. The observed mean resource cost is roughly 0.88-1.46 percentage points of one CPU. CPU variation is retained as diagnostic uncertainty, so these values are not precise regression thresholds. All eight latency blocks completed 10/10 and passed their block gates, but their containing formal batch was not accepted because its separate super-producer baseline had 5.90% throughput CV. `raw` writes the lossless `.buf` stream, while both Lua modes retain that raw stream and add analysis.

The stress and ordinary-load tables are complementary, not one joined ranking: they use different workloads, dedicated VMs, source evidence commits, and mode sets.

The release-grade Sysdig comparison remains global-to-global:

- `baseline`: workload only;
- `nodrop-global`: NoDrop with `--uid all` and snaplen 80;
- `sysdig-kmod`: Sysdig's kernel-module driver;
- `sysdig-modern-bpf`: Sysdig's `--modern-bpf` driver.

NoDrop `.buf` output is formatted text and Sysdig `.scap` output is binary. File and filesystem-write sizes are reported as I/O costs, not as a claim that one encoding is more efficient. Tool-internal event counters are also kept separate; end-to-end completeness is measured with a shared `pwrite64` marker workload.

CPU interpretation uses workload and collector totals together. NoDrop's same-thread monitor cost is charged to the workload cgroup, while Sysdig's daemon cost is charged to the collector cgroup; collector CPU alone is not a fair cross-tool comparison.

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-targeted-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...
make results-check
```

Release-facing numbers are published only from a clean source commit, a conclusive complete matrix, and an accepted Host/Guest attestation. The bounded diagnostic tables above remain outside `results-publish`. See [Benchmarking](docs/developer/benchmarking.md) and [published results](results/linux-6.8-x86_64/README.md).

## Demo

The optional analysis path uses the same lossless capture stream:

```text
same-thread monitor
  +-> raw .buf output
  +-> Lua JSONL facts -> read-only aggregation sidecar (:9109)
  +-> fixed Falco FIFO

capture status/counters -> capture exporter (:9108)
exporter + sidecar -> Prometheus -> Grafana
```

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

The sidecar reads analysis JSONL only. If it stops, capture and raw `.buf` output continue unchanged.

![NoDrop BPF Analysis dashboard in the disposable Guest](docs/assets/nodrop-bpf-analysis.png)

_Captured after `SHOWCASE READY` in disposable `kmod-noble-68`. The red high-rate panel is an analysis-policy alert; the lossless gate, Lua readiness, freshness, degradation, invalid-line, and Lua-error panels remain explicit. This is functional Demo evidence, not a performance result._

## Quick start

Requirements include x86-64 Linux, matching kernel headers, kernel BTF, Clang/LLVM, CMake, bpftool, and recursive Git submodules.

For a compact example of the common libbpf/CO-RE generated-skeleton project layout, see [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap). It is a reference, not an additional NoDrop dependency.

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build
```

Run kernel-facing validation in a recoverable VM:

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

After installation on the intended system or disposable Guest:

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
nodrop_bpf status --json
sudo nodrop_bpf stop
```

The module opens this root-owned output store before capture starts and passes
trusted file descriptors to each same-thread monitor. This keeps raw and Lua
output independent of a traced service's mount namespace or `PrivateTmp`.

See [Getting started](docs/user/getting-started.md) for prerequisites and [Using NoDrop BPF](docs/user/usage.md) for lifecycle details.

## Runtime modes

- System-global capture: `nodrop_bpf start --mode global --uid all`.
- UID-scoped capture: `nodrop_bpf start --mode global --uid N`.
- PID capture: `nodrop_bpf start --mode targeted --pid N --uid N`.
- Process-name capture: `nodrop_bpf start --name COMM --uid all`.

For compatibility, omitting `--uid` preserves the previous selector behavior: global/PID capture defaults to UID 1000, while a process-name selector without an explicit UID remains unfiltered by UID. Use `--uid all` whenever "global" must mean every UID.

## Lua analysis and Falco

Lua runs inside each thread's monitor instance. The sandbox exposes bounded event fields and `output.emit(type, fields)`; it does not expose general file, process, package, or network APIs. Bundled policies provide syscall counts, error rates, high-rate detection, and one-second facts for the showcase aggregator.

Falco uses a separate fixed FIFO bridge. It is optional and does not replace raw output or Lua health accounting.

- [Lua policies](docs/user/lua-policies.md)
- [Falco integration](docs/user/falco-integration.md)

## Observability

`nodrop_bpf status --json` exposes capture, flush, invariant, and Lua health. The optional exporter and aggregation sidecar add Prometheus metrics, an atomic snapshot, and English/Chinese Grafana dashboards without changing kernel capture state.

See [Observability](docs/user/observability.md) for metric meanings and cardinality limits.

## Validation

The normal release path starts with deterministic checks and a disposable-VM smoke:

```bash
make check
make agent-check
make build
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make xstate-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

Formal performance runs add fixed VM topology, CPU pinning, the performance governor, cgroup accounting, filesystem-settle gates, balanced seeded ordering, clean-snapshot restoration, and Host attestation.

## Limitations

- The current public runtime and performance baseline is x86-64 Linux 6.8. Kernel modules, ftrace hooks, and kfunc registration are validated for a specific kernel build; this is not a stable cross-kernel ABI.
- The repository documents an architecture transition from a Linux 4.15 prototype to a Linux 6.8 baseline. It does not claim that every intermediate kernel is supported.
- The outer monitor boundary saves and restores enabled XCR0 user state, including the active floating-point/vector components and PKRU. Supervisor `CET_USER` state is outside that boundary; CET shadow-stack targets have not passed context-restoration acceptance and are outside the current validated target set.
- Monitor image, stack, and XSTATE mappings live in the traced process's `mm`. Per-thread ownership is a data-path property, not an in-process security boundary against a malicious or actively remapping sibling thread.
- Current validated workloads leave CPUID available and protection key 0 accessible during monitor entry. Targets that disable CPUID or restrict the default key require separate context-restoration acceptance before they are considered supported.
- Same-thread Lua analysis consumes producer-thread execution time by design.
- The current project does not provide distributed tracing, cross-host aggregation, long-term event storage, or automated remediation.

## Documentation

- [Documentation home](docs/README.md)
- [User guide](docs/user/README.md)
- [Developer guide](docs/developer/README.md)
- [Architecture](docs/user/architecture.md)
- [Benchmarking](docs/developer/benchmarking.md)
- [VM testing](docs/developer/vm-testing.md)
- [Troubleshooting](docs/user/troubleshooting.md)
- [Architecture decisions](docs/decisions/README.md)

## Repository layout

| Path | Responsibility |
| --- | --- |
| `kmodule/bpf/` | eBPF programs, syscall dispatch, event fillers, and generated schema tables |
| `kmodule/nodrop_bpf/` | typed-kfunc provider, per-thread threadlet data plane, exit handling, and control ABI |
| `user/` | eBPF loader, filters, control process, and final statistics |
| `monitor/` | same-thread monitor, raw formatter, Lua runtime, and context return |
| `observability/` | read-only aggregation, Prometheus export, alerts, and Grafana provisioning |
| `falco_plugin/` | optional Falco source and field-extractor plugin |
| `scripts/` | deterministic checks, VM lifecycle, demos, and benchmark automation |
| `results/` | sanitized accepted summaries, comparisons, provenance, and figures |

## License

See [LICENSE](LICENSE).
