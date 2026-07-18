English | [简体中文](README.zh-CN.md)

# NoDrop BPF

NoDrop BPF is a lossless Linux system-event capture pipeline for syscall observation and online analysis. eBPF selects events and builds typed payloads. A synchronous typed-kfunc handoff enters the kernel module while `current` is still the event-producing thread. The module then uses NoDrop's per-thread threadlet data plane to run a monitor in that same thread and restore the application context afterward.

The difference from a conventional `eBPF -> ring buffer -> userspace daemon` collector is ownership. Each traced thread owns its capture state and backlog. When its buffer reaches a watermark, the thread is about to exit, or capture is stopped, that thread runs its own monitor before resuming or leaving the system call path. A nonzero drop or invariant failure is a violation of the lossless contract, not an expected operating mode.

## Project in four sentences

**Problem.** In system-call auditing, a super-producer can fill a shared asynchronous buffer faster than a daemon can drain it, making capture unstable for unrelated work.

**Why ordinary collectors fall short.** A conventional `eBPF -> ring buffer -> userspace daemon` pipeline does not keep backlog ownership at process or thread level, and its independent daemon cannot make the producer thread drain and resume its own saved context.

**Design trade-off.** eBPF owns syscall selection, parameter extraction, and schema; a synchronous typed-kfunc keeps `current` as the producer while `nodrop_bpf.ko` maintains per-thread buffer/threadlet state and invokes a same-thread monitor at lifecycle flushes before restoring context. This removes a central event ring and duplicate syscall parsing, at the cost of per-thread memory and stricter lifecycle/context-restoration work.

**Verified boundary.** Public functional evidence covers the Linux 6.8 x86-64 syscall-audit path: typed event construction, raw `.buf` output, optional Lua analysis, exact conservation for events admitted by policy, zero-drop/invariant gates, and stop/unload recovery in a disposable Guest.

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

<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->
<!-- END ACCEPTED PERFORMANCE RESULTS -->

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

For a two-to-five-minute review without a kernel lab, open or download the [sanitized functional smoke evidence](docs/assets/nodrop-bpf-quick-start-evidence.txt). Its four short phases show event capture, Lua analysis, the zero-drop/invariant gate, and stop/cleanup recovery.

The commands below are the maintainer reproduction path. `make demo-showcase` requires the configured libvirt-backed disposable Guest.

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

The sidecar reads analysis JSONL only. If it stops, capture and raw `.buf` output continue unchanged.

![NoDrop BPF Analysis dashboard in the disposable Guest](docs/assets/nodrop-bpf-analysis.png)

_Captured after `SHOWCASE READY` in disposable `kmod-noble-68`. The red high-rate panel is an analysis-policy alert; the lossless gate, Lua readiness, freshness, degradation, invalid-line, and Lua-error panels remain explicit._

## Quick start

### Review without a lab

Open the [sanitized functional smoke evidence](docs/assets/nodrop-bpf-quick-start-evidence.txt). It is a small downloadable transcript with aggregate fields only, so a reviewer can follow capture, Lua, conservation, and recovery without installing a kernel module or reproducing the private Guest environment.

### Build and run

Requirements include x86-64 Linux, matching kernel headers, kernel BTF, Clang/LLVM, CMake, bpftool, and recursive Git submodules.

For a compact example of the common libbpf/CO-RE generated-skeleton project layout, see [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap). It is a reference, not an additional NoDrop dependency.

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build
```

The maintainer kernel-facing validation path uses a recoverable libvirt Guest:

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

Formal validation runs add fixed VM topology, CPU pinning, the performance governor, cgroup accounting, filesystem-settle gates, balanced seeded ordering, clean-snapshot restoration, and Host attestation.

## Limitations

- The current public runtime baseline is x86-64 Linux 6.8. Kernel modules, ftrace hooks, and kfunc registration are validated for a specific kernel build; this is not a stable cross-kernel ABI.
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
