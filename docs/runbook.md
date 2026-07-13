# NoDrop BPF Runbook

## Build and Install

```bash
cd /root/nodrop_bpf
make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

Installed files:

```text
/usr/bin/nodrop_bpf
/usr/bin/nodrop_bpf_ctl
/usr/bin/nodrop_bpf_collector
/usr/lib/nodrop_bpf/monitor
/usr/lib/nodrop_bpf/nodrop_bpf.ko
```

## Load and Start

```bash
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
```

Start with an installed Lua policy:

```bash
sudo nodrop_bpf start --mode global --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`--lua` is retained as a compatibility alias. Lua starts in `pending` health until the first same-thread monitor invocation loads the policy. A policy failure changes only Lua health; it does not clear the core capture gate.

Target a process name:

```bash
sudo nodrop_bpf start --mode targeted --name helloworld
```

The process-name mode matches `task->comm`; it is not a one-time PID lookup.

## Stop and Unload

Run these commands only after entering the disposable Guest:

```bash
sudo nodrop_bpf stop
sudo rmmod nodrop_bpf
```

Unloading is allowed. Before unload, stop active collectors and preserve status and dmesg when investigating teardown behavior.

## Runtime Paths

```text
/tmp/nodrop/*.buf
/tmp/nodrop/*.analysis.jsonl
/tmp/nodrop.fifo
/tmp/nodrop_bpf/nodrop_bpf_ctl.state
/tmp/nodrop_bpf/nodrop_bpf_stats.env
/tmp/nodrop_bpf/nodrop_bpf_collector.log
```

## Health Checks

```bash
nodrop_bpf doctor
nodrop_bpf status --json
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

Lua health fields include `lua_state`, `lua_ready`, load/init/runtime/result errors, processed events, unknown fields, and emitted results. `lua_status_available=0` means the control tool is talking to an older kernel module without the extension ioctl.

## Strict Smoke

```bash
make smoke VM=kmod-noble-68 TARGET_UID=1000 DURATION_SEC=1
```

The command is entered on the physical host, but module load, BPF attach, workload, dmesg inspection, and cleanup all occur inside the disposable Guest. Set `KEEP_VM_ON_FAILURE=1` only when an engineer needs the failed VM left running:

```bash
make smoke VM=kmod-noble-68 KEEP_VM_ON_FAILURE=1
```

The next automated run refuses to reuse a VM that is not shut off. After manual investigation, destroy it and restore the `clean` snapshot.

## Lua and Falco Smoke

From the physical host:

```bash
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
```

The Lua Guest test verifies policy status, event field extraction, lifecycle callbacks, default `.buf` output, non-blocking JSONL FIFO emission, dmesg, and cleanup. The Falco smoke additionally verifies the official package key, installs the pinned userspace package with its kernel driver disabled, builds the plugin, and requires a real Falco rule trigger. To use Falco manually inside a disposable Guest, build `falco_plugin/libnodrop_bpf.so`, create `/tmp/nodrop.fifo`, load the plugin/rules, and start NoDrop with `/usr/lib/nodrop_bpf/lua/falco.lua`.

The original `clean` snapshot remains the generic baseline. Use `VM_SNAPSHOT=falco-clean` when the Falco/Go preprovisioned baseline is desired.

## Manual Guest Access

```bash
VM=kmod-noble-68
GUEST_USER=kmoddebug
virsh snapshot-revert "$VM" clean --running
VM_IP="$(virsh domifaddr "$VM" --source lease | awk '/ipv4/ {sub(/\/.*/, "", $4); print $4; exit}')"
ssh -i /root/.ssh/kernel_module_lab \
  -o UserKnownHostsFile=/root/.ssh/kernel_module_lab_known_hosts \
  -o StrictHostKeyChecking=yes "$GUEST_USER@$VM_IP"
```

Never use this path to load the module on the physical host.

## Common Failures

### Module load reports missing monitor

The monitor path is compiled into the module. Build installed artifacts with:

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

### Loaded and installed srcversion differ

Run `nodrop_bpf doctor`, stop the collector, unload the old module, and load the newly installed module.

### No output files

Check collector liveness, target filters, gate/kfunc readiness, seen/emitted counters, collector logs, and the current dmesg interval. Confirm the workload ran under the intended UID/PID/comm.

### Verifier or kfunc failure

Capture the full verifier or kernel log. Prove object build, load, attach, workload trigger, kfunc gate, commit outcome, monitor invocation, and output in order; stop at the first unproven boundary.

### Unload or cleanup failure

Preserve module references, active hooks, collector processes, status output, and dmesg. Reproduce teardown changes in the disposable VM before repeating on the host.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
