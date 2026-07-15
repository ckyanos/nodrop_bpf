English | [简体中文](README.zh-CN.md)

# NoDrop BPF

NoDrop BPF is a lossless Linux system-event capture pipeline built around eBPF event construction, a typed-kfunc handoff, per-thread kernel buffers, and same-thread monitor execution.

```text
syscall tracepoints
  -> eBPF schema and event fillers
  -> typed kfunc begin / append / commit
  -> nodrop_bpf.ko per-thread buffer
  -> same-thread monitor
  -> /tmp/nodrop/*.buf
       + optional Lua analysis JSONL
         -> optional read-only aggregation sidecar
         -> snapshot, Prometheus metrics, and Grafana Analysis dashboard
       + optional Falco FIFO bridge
```

## Why this project

- Event selection, parameter order, and payload construction stay in eBPF.
- Each traced thread owns its capture state and buffer; the primary path has no centralized event ring.
- The monitor runs in the traced thread context and returns through an explicit context-restoration path.
- Capture, filtering, drops, flushes, invariant failures, and Lua health are exposed through structured status.
- Optional Lua policies, Falco integration, Prometheus metrics, and Grafana dashboards build on the same capture path.

Lossless capture is NoDrop BPF's defining contract: events are never silently discarded. Every event has a traceable terminal outcome; any drop or invariant failure is exposed explicitly and treated as a violation of the lossless contract.

## Build

Use a recursive clone on x86-64 Linux with matching kernel headers and BTF:

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build
```

The build produces the eBPF loader, control tool, kernel module, and static monitor. Kernel-facing validation should be performed in a recoverable VM before deployment:

```bash
make vm-build VM=my-disposable-vm
make smoke VM=my-disposable-vm
```

See [Getting started](docs/user/getting-started.md) for prerequisites and installation, or [VM testing](docs/developer/vm-testing.md) for the project test-lab boundary.

## Run

After building and installing inside the intended Linux system or disposable Guest:

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
sudo nodrop_bpf stop
```

Capture can also target a PID or a process name. Output is written beneath `/tmp/nodrop/`; the exact paths and lifecycle are documented in [Using NoDrop BPF](docs/user/usage.md).

## Lua analysis and Falco

Start capture with one of the installed per-thread Lua policies:

```bash
sudo nodrop_bpf start \
  --mode global \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`output.emit(type, fields)` produces bounded JSONL analysis records without accepting a caller-selected output path. The bundled policies cover syscall counts, error rates, high-rate detection, and `showcase.lua`, which emits one-second per-thread syscall facts for downstream thread, process, and global aggregation. A separate fixed FIFO bridge can feed raw event JSONL to the optional Falco plugin.

- [Lua policies](docs/user/lua-policies.md)
- [Falco integration](docs/user/falco-integration.md)

## Observability

The optional observability stack exports `nodrop_bpf status --json` and runtime statistics to Prometheus. A read-only sidecar also turns `showcase.lua` results into an atomic snapshot, bounded Prometheus metrics, and English/Chinese Analysis dashboards:

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

The sidecar listens on `http://localhost:9109`; its snapshot is also written to `/tmp/nodrop_bpf/analysis.snapshot.json`. See [Observability](docs/user/observability.md) for metrics, dashboards, and zero-loss runtime acceptance.

## Performance evidence

Use the disposable debug Guest for a short functional regression run, and a dedicated controlled Guest for formal measurements:

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

The formal suite compares workload-only, raw capture, Lua counting, and analysis-selective modes without reducing the raw capture stream. Results from `kmod-noble-68` are regression evidence only; performance claims belong to the pinned 4-vCPU/8-GiB `nodrop-perf-68` environment. See [Benchmarking](docs/developer/benchmarking.md).

## Documentation

- [Documentation home](docs/README.md)
- [User guide](docs/user/README.md)
- [Developer guide](docs/developer/README.md)
- [Architecture](docs/user/architecture.md)
- [Troubleshooting](docs/user/troubleshooting.md)
- [Architecture decisions](docs/decisions/README.md)

## Repository map

| Path | Responsibility |
| --- | --- |
| `kmodule/bpf/` | eBPF programs, syscall dispatch, fillers, and generated tables |
| `kmodule/nodrop_bpf/` | typed-kfunc provider, per-thread data plane, exit handling, and control interface |
| `include/nodrop_bpf/` | shared kernel/userspace ABI |
| `user/` | loader, control CLI, filters, and statistics |
| `monitor/` | same-thread monitor, event formatter, and Lua runtime |
| `falco_plugin/` | optional Falco source and field-extractor plugin |
| `observability/` | Prometheus exporter, read-only analysis sidecar, alerts, and Grafana provisioning |
| `scripts/` | development, VM, smoke, demo, and benchmark automation |

## Safety and support boundary

The current NoDrop BPF build and runtime baseline is Linux x86-64 with kernel-version-compatible headers, BTF, module interfaces, and eBPF support. First execution of changes to kfunc registration, ftrace exit handling, context restoration, RCU ownership, or module teardown belongs in a disposable VM. VM-backed development and test targets keep module loading and BPF attachment inside the configured Guest; installed `nodrop_bpf load` and `nodrop_bpf start` commands act on the current system and therefore require an explicit operator decision.

## License

See [LICENSE](LICENSE).

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
