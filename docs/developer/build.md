English | [简体中文](build.zh-CN.md)

# Build

## Prerequisites

The supported development baseline is Linux x86-64 with:

- matching kernel headers and kernel BTF;
- CMake 3.16 or newer and a GCC-compatible host compiler with static PIE support;
- Clang/LLVM for eBPF compilation;
- Python 3, Git, Make, bpftool, Cargo, wget, and tar;
- recursively initialized repository submodules.

The build selects `/lib/modules/<release>/build` and `/sys/kernel/btf/vmlinux` by default. A successful compile against headers does not prove that the module can load or that the runtime path works.

## Prepare and build

Start from the repository root:

```bash
make bootstrap
make configure
make build
```

`make bootstrap` initializes dependencies and selects the tracked Git Hooks when doing so will not overwrite a different `core.hooksPath`. If a different path is configured, decide explicitly whether to keep it or replace it with `make hooks-install FORCE=1`.

`make configure` creates the out-of-tree CMake build under `build/` by default. Change it without modifying the source tree:

```bash
make build BUILD_DIR=build-debug BUILD_TYPE=Debug
```

Do not run CMake in the repository root.

## Build for a specific kernel

Use an internally consistent release, Kbuild tree, and BTF file:

```bash
make build \
  NODROP_KERNEL_RELEASE=6.8.0-124-generic \
  NODROP_KDIR=/path/to/linux-headers-6.8.0-124-generic \
  NODROP_KBUILD_BTF=/path/to/vmlinux.btf
```

Do not mix a release string, headers, generated config, and BTF from different kernels. For the canonical disposable Guest, prefer:

```bash
make vm-build VM=kmod-noble-68
```

## Main artifacts

A normal build produces or updates:

```text
build/nodrop
build/nodrop_bpf_ctl
build/nodrop_bpf.ko
build/monitor/monitor
build/... BPF object and skeleton artifacts
```

The monitor path is compiled into the module. For installed layouts, build and install with the same value:

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

Installation copies artifacts; it does not authorize loading an experimental module on the physical host.

## Optional components

Build the Falco source plugin separately:

```bash
make -C falco_plugin test
make falco-plugin
```

The repository pins its Go dependencies in `falco_plugin/go.mod` and `falco_plugin/go.sum`.

## Build troubleshooting

- Missing headers or BTF: verify `NODROP_KERNEL_RELEASE`, `NODROP_KDIR`, and `NODROP_KBUILD_BTF` as a set.
- Stale configuration: use a new `BUILD_DIR`, or remove only the task-owned build directory with `make clean BUILD_DIR=<dir>`.
- Monitor not found at runtime: rebuild the module with the installed `MONITOR_PATH`.
- Generated table or active-filler check failure: fix the source schema, mappings, and snapshot together; do not patch generated headers as a shortcut.
- Kernel module compiler mismatch: use the project Kbuild target rather than reconstructing kernel compiler flags manually.

After build-related changes, run at least:

```bash
make check
make build
```

Changes that affect runtime behavior also require the tests selected in [Testing](testing.md) and must execute through [VM testing](vm-testing.md).

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
