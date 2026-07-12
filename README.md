# NoDrop BPF

NoDrop BPF is a Linux system-event capture pipeline that combines eBPF event construction, typed kfunc handoff, a per-thread kernel data plane, and a same-thread monitor for durable event output.

```text
syscall tracepoints
  -> eBPF event schema and fillers
  -> typed kfunc begin/append/commit
  -> nodrop_bpf.ko per-thread buffer
  -> same-thread monitor invocation
  -> /tmp/nodrop/*.buf
```

## Core Properties

- Event semantics and parameter capture stay in eBPF.
- The kernel module owns per-thread buffering, lifecycle, and monitor invocation.
- The main path does not use a centralized ring buffer.
- The monitor runs in the traced thread context and writes formatted `.buf` output.
- The control plane exposes global, PID-targeted, and process-name capture modes.
- Runtime status includes capture, drop, attach, flush, and invariant counters.

## Quick Start

NoDrop BPF requires Linux, matching kernel headers, kernel BTF, CMake, Clang, bpftool, and the repository submodules.

```bash
git clone --recursive <repo-url> /root/nodrop_bpf
cd /root/nodrop_bpf

make bootstrap
make build
make smoke VM=kmod-noble-68
```

The strict smoke verifies the BPF attach path, typed kfunc gate, kernel data plane, target payload, `.buf` output, drop counters, and the corresponding kernel log interval.

## Installed Workflow

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor

sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
sudo nodrop_bpf stop
nodrop_bpf doctor
```

Target a process name with:

```bash
sudo nodrop_bpf start --mode targeted --name helloworld
```

## Validation

```bash
make check
make agent-check
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make demo-up
make demo-check
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make bench-smoke VM=kmod-noble-68
```

The physical host never loads NoDrop BPF or attaches its BPF programs. Runtime Make targets restore a disposable Guest from its `clean` snapshot, execute there, collect evidence, and restore the VM to a shut-off clean state. Direct `insmod`, `rmmod`, and BPF attach operations are Guest-only.

## Observability Demo

The repository includes a Python Prometheus exporter, Prometheus alert rules, and Grafana dashboards for capture throughput, drops, gate state, active threadlets, and flush reasons. `make demo-check` performs static configuration validation on the host; `make demo-runtime` performs live acceptance in the Guest.

```bash
make demo-up
make demo-check
```

See [Observability](docs/observability.md) for the complete runtime acceptance flow.

## Repository Guide

- `kmodule/bpf/`: eBPF programs, syscall dispatch, active fillers, and generated tables.
- `kmodule/nodrop_bpf/`: typed kfunc provider, per-thread data plane, exit handling, and control interface.
- `include/nodrop_bpf/`: shared kernel/userspace ABI.
- `user/`: libbpf loader, runtime control, filters, and statistics.
- `monitor/`: injected same-thread monitor and event formatter.
- `scripts/tests/`: static, payload, runtime, and benchmark tests.
- `observability/`: exporter and dashboard stack.

## Documentation

- [Architecture](docs/architecture.md)
- [Development](docs/development.md)
- [Runbook](docs/runbook.md)
- [Testing](docs/testing.md)
- [Benchmarks](docs/benchmarks.md)
- [Observability](docs/observability.md)
- [Roadmap](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md)

## Project Evolution

- **2026.03-2026.05:** implemented the eBPF capture path, typed kfunc handoff, per-thread kernel data plane, monitor execution model, control interface, event coverage, smoke tests, and benchmark tooling.
- **2026.07:** consolidated developer and Agent rules, unified Make targets, repository Skills, deterministic checks, and layered CI workflows.

NoDrop BPF is Linux-only. Load and runtime tests should use a recoverable VM when changing kfunc registration, thread context restoration, ftrace exit handling, RCU ownership, or module teardown.
