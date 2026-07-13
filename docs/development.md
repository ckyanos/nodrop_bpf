# NoDrop BPF Development

## Environment

Required baseline:

- Linux x86-64;
- matching kernel headers and kernel BTF;
- CMake 3.16 or newer;
- GCC-compatible host compiler with static PIE support;
- Clang/LLVM for eBPF;
- Python 3, Git, Make, bpftool, Cargo, wget, and tar;
- recursive repository submodules.

Prepare the tree with:

```bash
make bootstrap
make configure
make build
```

For a fixed kernel build tree:

```bash
make build \
  NODROP_KERNEL_RELEASE=6.8.0-124-generic \
  NODROP_KDIR=/path/to/linux-headers-6.8.0-124-generic \
  NODROP_KBUILD_BTF=/path/to/vmlinux.btf
```

## Source Responsibilities

- `tables/`: source event and parameter tables.
- `kmodule/bpf/`: eBPF dispatch, active filler manifest, tail programs, and generated snapshot.
- `include/nodrop_bpf/`: shared ioctl and threadlet ABI.
- `kmodule/nodrop_bpf/`: typed kfunc provider and kernel data plane.
- `user/`: libbpf loader, filters, runtime control, and statistics.
- `monitor/`: injected event consumer and formatter.
- `scripts/lua/`: example and acceptance-test policies.
- `falco_plugin/`: optional Go source/extractor plugin and Falco rules.
- `scripts/tests/`: payload, runtime, observability, and benchmark validation.

## Event Schema Changes

Use this sequence:

1. Update the source schema/table definition.
2. Regenerate or update the bundled generated snapshot using the project generation process.
3. Update syscall mapping and active filler manifest.
4. Implement or update enter/exit tail programs.
5. Preserve parameter order, size, and dynamic-parameter semantics.
6. Add a deterministic payload target and smoke when existing tests do not cover the event.

Validate with:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
make build
make smoke VM=kmod-noble-68
```

Do not directly patch `kmodule/bpf/generated/` to bypass its source or validation.

## ABI Changes

Changes to `nodrop_bpf_abi.h` or `threadlet_abi.h` must update:

- kernel ioctl and runtime code;
- kfunc/threadlet implementation;
- userspace loader and ctl;
- status JSON parsing and observability metrics when fields change;
- build/static checks and a runtime test.

Keep existing ioctl numbers stable unless an intentional compatibility migration is documented in an ADR.

## Kernel Development

Use the project Kbuild target. Do not reconstruct module compiler flags manually. First runtime tests for kfunc registration, ftrace IP modification, thread context restoration, task work, RCU, or unload changes belong in a recoverable VM snapshot.

Module loading and unloading are normal operations inside a disposable Guest only. From the physical host use:

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make lua-smoke VM=kmod-noble-68
```

The VM runner records host and Guest state, restores the `clean` snapshot, resolves the DHCP lease, synchronizes the current worktree, preserves logs, and returns the VM to a shut-off clean state. For manual investigation, SSH into the Guest and perform `insmod`/`rmmod` there.

Lua or monitor changes require `make lua-smoke VM=kmod-noble-68` in addition to the default strict smoke. Falco plugin changes require `make -C falco_plugin test` and `make falco-plugin`; the Go SDK version is pinned in `falco_plugin/go.mod` and `go.sum`.

## Workflow Checks

```bash
make check
make agent-check
git diff --check
```

See [Testing](testing.md) for runtime levels and [Contributing](../CONTRIBUTING.md) for completion requirements.
