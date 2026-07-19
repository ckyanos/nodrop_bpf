English | [简体中文](README.zh-CN.md)

# NoDrop BPF

NoDrop BPF is a lossless Linux system-event capture pipeline for syscall auditing and online analysis.

A conventional asynchronous eBPF collector sends events from many application threads into a shared buffer and lets a separate daemon consume them. If one thread becomes a super-producer, it can fill that queue faster than the daemon can drain it, causing submissions from unrelated threads to fail as well.

NoDrop changes who owns pending events. Each traced thread has a per-thread buffer. When that buffer must be flushed, the same TID runs the monitor to drain it before resuming or completing an `exit`/`exit_group` call. A nonzero drop or invariant failure is a violation of the lossless contract.

## What is a threadlet?

A threadlet is not a new Linux thread and it is not a background daemon. It is NoDrop's way of temporarily borrowing the event-producing thread to run a user-mode monitor.

When that thread's events need to be drained, NoDrop saves where the application should continue and redirects the same TID to a monitor running on a separate stack. The monitor consumes only that thread's buffer. After an ordinary flush, NoDrop restores the application context and the thread continues from where it stopped. On `exit` or `exit_group`, the monitor drains the buffer before the original exit continues.

The producer owns both the backlog and the work needed to drain it. There is no central event ring in the primary path.

## How an event moves

```text
one syscall thread (TID 42)
  -> eBPF selects the event and builds its typed payload
  -> typed kfunc appends it to the per-thread buffer owned by TID 42
  -> [buffer watermark / exit or exit_group / capture stop]
  -> TID 42 temporarily runs the user-mode monitor on a separate stack
  -> the monitor writes .buf output and can run optional Lua analysis
  -> NoDrop restores the application context or continues the original exit
```

The typed kfunc is the synchronous event handoff. The threadlet runs later, when that TID's buffer needs to be drained.

![NoDrop BPF architecture](docs/assets/nodrop-bpf-architecture.svg)

## Why eBPF and a kernel module?

| Part | Responsibility |
| --- | --- |
| eBPF | Select syscalls, extract parameters, and build payloads according to the event schema |
| typed kfunc | Hand the event to the module synchronously while the producer is still in its syscall path |
| `nodrop_bpf.ko` | Provide the threadlet mechanism and the per-thread event buffer |
| monitor | Drain that thread's events to raw `.buf` output and optional analysis outputs |

The schema/eBPF layer defines events and parameter order; eBPF builds each payload according to that schema. The kernel module makes the threadlet possible. It is not a second syscall parser.

## What has been verified

On Linux 6.8 x86-64, the functional smoke confirms that syscall events admitted by policy reach raw `.buf` and optional Lua output with exact conservation and zero drop/invariant failures, and that capture stops and unloads cleanly.

- [Two-to-five-minute functional smoke evidence](docs/assets/nodrop-bpf-quick-start-evidence.txt)
- [Single-core overhead](docs/user/overhead.md)

<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->
<!-- END ACCEPTED PERFORMANCE RESULTS -->

## See it work

The optional analysis path uses the same lossless capture stream:

```text
same-thread monitor
  +-> raw .buf output
  +-> Lua JSONL facts -> read-only aggregation sidecar (:9109)
  +-> fixed Falco FIFO

capture status/counters -> capture exporter (:9108)
exporter + sidecar -> Prometheus -> Grafana
```

The commands below are the maintainer reproduction path. `make demo-showcase` requires the configured libvirt-backed disposable Guest.

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

The sidecar reads analysis JSONL only. If it stops, capture and raw `.buf` output continue unchanged.

![NoDrop BPF Analysis dashboard in the disposable Guest](docs/assets/nodrop-bpf-analysis.png)

_Dashboard captured in the disposable Guest. The red panel is a high-rate policy alert._

## Quick start

On Ubuntu 24.04, install the build and runtime tools first. The eBPF build requires Clang/LLVM 18 or newer:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake pkg-config clang llvm cargo git python3 \
  wget tar kmod linux-headers-"$(uname -r)" \
  libelf-dev libdw-dev zlib1g-dev libzstd-dev \
  flex bison bc dwarves
```

The build uses the repository's vendored `bpftool`; a system `bpftool` is optional.

Clone, build for the installed monitor path, and install the runtime:

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

For a compact example of the common libbpf/CO-RE generated-skeleton project layout, see [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap). It is a reference, not an additional NoDrop dependency.

The install target places `nodrop_bpf`, `nodrop_bpf_ctl`, and `nodrop_bpf_collector` in `/usr/bin`, and installs the monitor, module, and Lua policies under `/usr/lib/nodrop_bpf`.

Load the module and run a first capture:

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
sudo nodrop_bpf status --json
sudo nodrop_bpf stop
```

`start` also loads the module when needed. After `stop` succeeds, `sudo rmmod nodrop_bpf` unloads it. See [Getting started](docs/user/getting-started.md) for environment checks, exact `/usr/bin` copy commands, and the common command list; see [Using NoDrop BPF](docs/user/usage.md) for lifecycle details.

Optional local web dashboard (Docker Compose v2): start capture with the bundled analysis policy, then bring up Grafana, Prometheus, and the two read-only services:

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua
make demo-up
make demo-check
```

Open [Grafana Overview](http://localhost:3000/d/nodrop-bpf-overview) or [Grafana Analysis](http://localhost:3000/d/nodrop-bpf-analysis); the local login is `admin` / `admin`. Stop the stack with `make demo-down`, and stop capture separately with `sudo nodrop_bpf stop`.

Maintainers can exercise the kernel-facing path in a recoverable libvirt Guest:

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

## Runtime modes

- System-global capture: `sudo nodrop_bpf start --mode global --uid all`.
- UID-scoped capture: `sudo nodrop_bpf start --mode global --uid N`.
- PID capture: `sudo nodrop_bpf start --mode targeted --pid N --uid N`.
- Process-name capture: `sudo nodrop_bpf start --mode targeted --name COMM --uid all`.

For compatibility, omitting `--uid` preserves the previous selector behavior: global/PID capture defaults to UID 1000, while a process-name selector without an explicit UID remains unfiltered by UID. Use `--uid all` whenever "global" must mean every UID.

## Lua analysis and Falco

Lua runs inside each thread's monitor instance. The sandbox exposes bounded event fields and `output.emit(type, fields)`; it does not expose general file, process, package, or network APIs. Bundled policies provide syscall counts, error rates, high-rate detection, and one-second facts for the showcase aggregator.

Falco uses a separate fixed FIFO bridge. It is optional and does not replace raw output or Lua health accounting.

- [Lua policies](docs/user/lua-policies.md)
- [Falco integration](docs/user/falco-integration.md)

## Observability

`sudo nodrop_bpf status --json` exposes capture, flush, invariant, and Lua health. The optional exporter and aggregation sidecar add Prometheus metrics, an atomic snapshot, and English/Chinese Grafana dashboards without changing kernel capture state.

See [Observability](docs/user/observability.md) for metric meanings and cardinality limits.

## Validation

The basic maintainer path runs deterministic checks, builds the project, and exercises the runtime in a disposable VM:

```bash
make check
make build
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

See [Testing](docs/developer/testing.md) and [VM testing](docs/developer/vm-testing.md) for the full validation matrix.

## Current scope

- The current public runtime baseline is x86-64 Linux 6.8. Kernel modules, ftrace hooks, and kfunc registration are validated for a specific kernel build; this is not a stable cross-kernel ABI.
- The same-thread monitor and optional Lua analysis consume time in the producer thread by design.
- The current project does not provide distributed tracing, cross-host aggregation, long-term event storage, or automated remediation.

See [Architecture](docs/user/architecture.md) for the detailed context boundary and supported execution assumptions.

## Documentation

- [Documentation home](docs/README.md)
- [User guide](docs/user/README.md)
- [Developer guide](docs/developer/README.md)
- [Architecture](docs/user/architecture.md)
- [Overhead](docs/user/overhead.md)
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
