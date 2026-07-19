# Getting Started

English | [简体中文](getting-started.zh-CN.md)

This Quick Start builds and runs NoDrop BPF on the current public baseline: Ubuntu 24.04, x86-64, and Linux 6.8 with kernel BTF enabled. The eBPF build requires Clang/LLVM 18 or newer.

## 1. Prepare the Environment

Install the build and runtime tools:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake pkg-config clang llvm cargo git python3 \
  wget tar kmod linux-headers-"$(uname -r)" \
  libelf-dev libdw-dev zlib1g-dev libzstd-dev \
  flex bison bc dwarves
```

Confirm that the running kernel has matching headers and readable BTF:

```bash
test -f /lib/modules/"$(uname -r)"/build/Makefile
test -r /sys/kernel/btf/vmlinux
command -v clang
command -v insmod
command -v modinfo
```

The build uses the repository's vendored `bpftool`; a system `bpftool` is optional and is only needed for additional kernel inspection.

## 2. Clone and Build

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

`make bootstrap` checks the required tools, initializes recursive submodules, and prepares the bundled musl and Lua sources. It does not install missing system packages. A normal rebuild only needs the `make build` command above.

For a compact example of the common libbpf/CO-RE generated-skeleton layout, see [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap). It is a reference, not an additional NoDrop dependency.

## 3. Install the Runtime

The recommended installation command is:

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

It installs:

| Built or source file | Installed path |
| --- | --- |
| `scripts/nodrop_bpf` | `/usr/bin/nodrop_bpf` |
| `build/nodrop_bpf_ctl` | `/usr/bin/nodrop_bpf_ctl` |
| `build/nodrop` | `/usr/bin/nodrop_bpf_collector` |
| `build/monitor/monitor` | `/usr/lib/nodrop_bpf/monitor` |
| `build/lkm_kmodule/src/nodrop_bpf.ko` | `/usr/lib/nodrop_bpf/nodrop_bpf.ko` |
| The eight runtime Lua policies (`example`, `save`, `calc`, `syscall_count`, `error_rate`, `high_rate_detector`, `showcase`, `falco`) | `/usr/lib/nodrop_bpf/lua/*.lua` |

Use `/usr/bin/nodrop_bpf` as the user-facing entry point. `nodrop_bpf_ctl` and `nodrop_bpf_collector` are the control/data-plane helpers called by that wrapper; users normally do not start them directly.

For manual packaging, the equivalent copies are:

```bash
sudo install -D -m 0755 scripts/nodrop_bpf /usr/bin/nodrop_bpf
sudo install -D -m 0755 build/nodrop_bpf_ctl /usr/bin/nodrop_bpf_ctl
sudo install -D -m 0755 build/nodrop /usr/bin/nodrop_bpf_collector
sudo install -D -m 0755 build/monitor/monitor /usr/lib/nodrop_bpf/monitor
sudo install -D -m 0644 build/lkm_kmodule/src/nodrop_bpf.ko \
  /usr/lib/nodrop_bpf/nodrop_bpf.ko
sudo install -d -m 0755 /usr/lib/nodrop_bpf/lua
for policy in example.lua save.lua calc.lua syscall_count.lua error_rate.lua \
  high_rate_detector.lua showcase.lua falco.lua; do
  sudo install -m 0644 "scripts/lua/${policy}" /usr/lib/nodrop_bpf/lua/
done
```

The monitor path is compiled into the kernel module, so build and install with the same `MONITOR_PATH` value.

## 4. Load the Module and Start Capture

Prepare the output directory, load the installed module, and start a system-wide capture:

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
sudo nodrop_bpf status --json
```

Run a small workload in another shell, then inspect the per-thread output files:

```bash
sudo ls -lh /tmp/nodrop/
```

Raw events are written to `/tmp/nodrop/*.buf`. Starting without a Lua policy does not create analysis JSONL.

## 5. Common Commands

| Task | Command |
| --- | --- |
| Load the installed module | `sudo nodrop_bpf load` |
| Capture all UIDs | `sudo nodrop_bpf start --mode global --uid all` |
| Capture one UID | `sudo nodrop_bpf start --mode global --uid 1000` |
| Capture one PID | `sudo nodrop_bpf start --mode targeted --pid 1234 --uid 1000` |
| Capture a process name | `sudo nodrop_bpf start --mode targeted --name nginx --uid all` |
| Run a Lua policy | `sudo nodrop_bpf start --mode global --uid all --script /usr/lib/nodrop_bpf/lua/syscall_count.lua` |
| Show runtime status | `sudo nodrop_bpf status --json` |
| Check installed/runtime paths | `sudo nodrop_bpf doctor` |
| Stop and drain capture | `sudo nodrop_bpf stop` |

`start` loads the module automatically when needed. `stop` stops and drains capture but does not unload the module. If `stop` returns status `75`, draining is still pending; do not unload the module—release the blocked workload and retry `stop`. After `stop` succeeds, unload it explicitly if required:

```bash
sudo rmmod nodrop_bpf
```

The `nodrop_bpf` wrapper has no separate `unload` subcommand.
`make uninstall` removes installed files but does not stop capture or unload an active module; stop and unload first.

## 6. Open the Web Dashboard

NoDrop's web interface is the optional local Grafana/Prometheus stack; the repository does not require a separate hosted frontend. Install Docker Engine and Compose v2 on Ubuntu:

```bash
sudo apt-get install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

Log out and back in once after changing group membership, then confirm that the current user can run:

```bash
docker compose version
```

The Analysis dashboard needs Lua window data. If the first capture is still running, stop it, then restart capture with the bundled showcase policy and start the web stack:

```bash
sudo nodrop_bpf stop
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua

make demo-up
make demo-check
```

Run a workload, then open:

| View | URL |
| --- | --- |
| Overview | `http://localhost:3000/d/nodrop-bpf-overview` |
| Analysis | `http://localhost:3000/d/nodrop-bpf-analysis` |
| 中文总览 | `http://localhost:3000/d/nodrop-bpf-overview-zh` |
| 中文分析 | `http://localhost:3000/d/nodrop-bpf-analysis-zh` |
| Prometheus | `http://localhost:9090` |
| Analysis API | `http://localhost:9109/api/v1/snapshot` |

The local Grafana login is `admin` / `admin`. Change it before exposing port `3000` beyond a local test system. Stop capture and the web stack independently:

```bash
sudo nodrop_bpf stop
make demo-down
sudo rmmod nodrop_bpf
```

Only run `rmmod` after `stop` succeeds. See [Observability](observability.md) for exporter endpoints, dashboard contents, and direct component commands.

## Review Without Installing

The [sanitized functional smoke evidence](../assets/nodrop-bpf-quick-start-evidence.txt) provides a two-to-five-minute view of event capture, Lua analysis, zero-drop conservation, and clean stop/recovery without requiring the kernel lab.

## Next Steps

- See [Usage](usage.md) for lifecycle details and runtime paths.
- Add structured output with [Lua Policies](lua-policies.md).
- Connect NoDrop to [Falco](falco-integration.md) or the [observability stack](observability.md).
- Use [Troubleshooting](troubleshooting.md) when build, load, or capture startup fails.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260715-001-sysdig-comparison-and-public-project-evidence, DR-20260718-006-refresh-quick-start-and-project-narrative, DR-20260718-007-controlled-normal-load-nodrop-sysdig-overhead-comparison -->
