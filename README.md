# NoDrop BPF

NoDrop BPF contains an eBPF syscall/event collector, a `nodrop_bpf` kernel-module data path, and the NoDrop monitor used to write event buffers.

Current source layout:

- `kmodule/bpf/`: eBPF programs, fillers, syscall dispatch, and generated event tables.
- `kmodule/nodrop_bpf/`: active `nodrop_bpf.ko` data path.
- `include/nodrop_bpf/`: shared ABI and control headers.
- `tables/`: source event tables used by generation/check scripts.
- `user/`: `nodrop_bpf_collector` userspace loader/runtime.
- `scripts/nodrop_bpf`: installed user-facing control entry.
- `monitor/`: monitor executable used by the kernel module to write `/tmp/nodrop/*.buf`.

## Fresh Clone

The repository is expected to build from its own submodules. Do not copy generated `bpftool`, `libbpf`, or other artifacts from `/root/test/NoDrop`, `/root/libbpf-bootstrap`, or another local checkout.

```bash
git clone --recursive <repo-url> /root/nodrop_bpf
cd /root/nodrop_bpf
git submodule update --init --recursive
git submodule status --recursive
```

The tracked submodules are `libbpf`, `bpftool`, `blazesym`, and `vmlinux.h`.

## Build And Install

For an installed system, configure the monitor path to the installed monitor location. `nodrop_bpf.ko` opens this path during module initialization; if it does not exist, module load fails.

```bash
cd /root/nodrop_bpf

cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DMONITOR_PATH=/usr/lib/nodrop_bpf/monitor

cmake --build build --target bpf -j"$(nproc)"
sudo cmake --build build --target install_nodrop_bpf -j"$(nproc)"
```

Installed files:

```text
/usr/bin/nodrop_bpf
/usr/bin/nodrop_bpf_ctl
/usr/bin/nodrop_bpf_collector
/usr/lib/nodrop_bpf/monitor
/usr/lib/nodrop_bpf/nodrop_bpf.ko
```

## Start

```bash
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
sudo nodrop_bpf stop
```

For the full deployment, smoke-test, and troubleshooting flow, see [docs/start.md](docs/start.md).

## Developer Build

For a local development build without installing, leave `MONITOR_PATH` at its default build-tree path and build the `bpf` target:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bpf -j"$(nproc)"
sudo ./start.sh
```

The `bpf` target builds the eBPF collector, control tool, kernel module, and monitor. A module built with the default configuration requires `build/monitor/monitor` to exist when the module is loaded.

## Validation

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py

BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  sudo -E scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

Smoke output is written under `/tmp/nodrop/*.buf`. Control state and collector logs are under `/tmp/nodrop_bpf/`.

## Configuration

CMake variables:

- `BUFFER_SIZE`: per-thread kernel buffer size. Default: `8*Mib`.
- `MONITOR_PATH`: monitor executable opened by `nodrop_bpf.ko`. Default: `${build}/monitor/monitor`; installed deployments should use `/usr/lib/nodrop_bpf/monitor`.
- `STORE_PATH`: event output directory. Default: `/tmp/nodrop`.
- `PKEY_SUPPORT`: enable Intel Protection Key support when available. Default: `ON`, automatically disabled when the CPU does not expose `pku` and `ospke`.

Example:

```bash
cmake -S . -B build \
  -DBUFFER_SIZE=4*Mib \
  -DMONITOR_PATH=/usr/lib/nodrop_bpf/monitor \
  -DSTORE_PATH=/tmp/nodrop
```
