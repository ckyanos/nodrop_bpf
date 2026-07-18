# Getting Started

English | [简体中文](getting-started.zh-CN.md)

This guide first provides a lab-free functional evidence path, then shows how to build NoDrop BPF from source, install its runtime components, and start a global capture.

## Review a Functional Smoke Without a Lab

Open or download the [sanitized functional smoke evidence](../assets/nodrop-bpf-quick-start-evidence.txt). It is designed for a two-to-five-minute review and contains four phases:

1. event movement through runtime, eBPF, threadlet, and raw `.buf` output;
2. Lua readiness, exact Lua event processing, and thread/process/global analysis views;
3. exact four-layer conservation with every drop and invariant gate at zero;
4. exit/stop settling followed by collector, module, service, Guest, and Host recovery.

Only aggregate fields and source hashes are retained. The file contains no raw events, PIDs/TIDs, host paths, network addresses, or private lab details. The full `make demo-showcase` command remains the maintainer reproduction path and requires the configured libvirt-backed disposable Guest.

## Requirements

- x86-64 Linux with matching kernel headers and readable kernel BTF.
- Git, CMake, Make, Python 3, a C compiler, Clang/LLVM, Cargo, pkg-config, bpftool, wget, tar, and `sha256sum`.
- `llvm-objcopy`, or a compatible `objcopy` fallback; recursive repository submodules are initialized by bootstrap.
- Root privileges for installation, module loading, and capture startup.

NoDrop BPF includes a kernel module and eBPF programs. Evaluate a new build in a recoverable test environment before using it on an important system.

## Clone and Build

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

`make bootstrap` validates host tools and kernel inputs, initializes submodules, and prepares the bundled musl and Lua sources. It does not install missing system packages. A normal rebuild only needs `make build`.

## Install

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

The default installation provides:

```text
/usr/bin/nodrop_bpf
/usr/bin/nodrop_bpf_ctl
/usr/bin/nodrop_bpf_collector
/usr/lib/nodrop_bpf/monitor
/usr/lib/nodrop_bpf/nodrop_bpf.ko
/usr/lib/nodrop_bpf/lua/*.lua
```

## Run a First Capture

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
nodrop_bpf status --json
```

`/tmp/nodrop` must be a root-owned directory. Mode `1777` lets ordinary users
and the optional read-only analysis sidecar access their own artifacts while
the sticky bit prevents cross-user deletion. The module opens the directory
before capture and injects trusted raw-output and directory file descriptors
into each same-thread monitor, so a service's mount namespace or `PrivateTmp`
does not redirect capture output.

Run a small workload in another shell, then inspect the output:

```bash
ls -lh /tmp/nodrop/
```

The default capture contract is `/tmp/nodrop/*.buf`. Starting without a Lua policy does not create analysis JSONL and does not change the `.buf` output contract.

## Stop Capture

```bash
sudo nodrop_bpf stop
```

Use `nodrop_bpf doctor` when the load, collector, or status path does not look healthy.

## Next Steps

- Select a PID or process name in [Usage](usage.md).
- Add structured analysis with [Lua Policies](lua-policies.md).
- Connect the capture path to [Falco](falco-integration.md) or the [observability stack](observability.md).

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260715-001-sysdig-comparison-and-public-project-evidence, DR-20260718-006-refresh-quick-start-and-project-narrative -->
