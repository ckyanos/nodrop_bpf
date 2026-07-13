English | [简体中文](vm-testing.zh-CN.md)

# VM Testing

## Safety boundary

Never load an experimental NoDrop module, attach the project's BPF programs, or inject a crash on the physical host. `insmod`, `rmmod nodrop_bpf`, and `modprobe -r nodrop_bpf` are allowed only inside a disposable Guest.

From the physical host, use the VM-backed Make targets. Targets prefixed with `guest-` are internal Guest-only entry points and are protected by a guard; do not call them directly on the host.

## Standard entry points

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make bench-smoke VM=kmod-noble-68
```

Select only the targets required by the change. Build-only or deterministic checks do not require a VM unless they affect kernel selection or Guest provisioning.

## Runner lifecycle

The VM runner is responsible for:

1. verifying that the selected Guest is in a reusable state;
2. restoring the requested snapshot (default: `clean`);
3. starting the Guest and resolving its DHCP lease;
4. synchronizing the current worktree and relevant build inputs;
5. running the guarded Guest target;
6. collecting metadata, stdout/stderr, status, dmesg, and test artifacts;
7. shutting down and returning the Guest to a clean, known state.

The first execution of changes that may panic, deadlock, break context restoration, leak callbacks, or prevent unload must use a recoverable snapshot.

## Useful controls

| Variable | Purpose |
| --- | --- |
| `VM` | libvirt domain; defaults to `kmod-noble-68` |
| `VM_SNAPSHOT` | snapshot to restore; defaults to `clean` |
| `GUEST_USER` | SSH user inside the Guest |
| `LAB_ROOT` | durable lab metadata/log root |
| `SSH_KEY` | private key used by the runner; never commit it |
| `VM_TIMEOUT` | orchestration timeout |
| `KEEP_VM_ON_FAILURE=1` | leave a failed Guest running for deliberate manual investigation |
| `ALLOW_MODULE_RELOAD=1` | permit an acceptance path to replace an existing Guest module |

Use a pre-provisioned snapshot such as `falco-clean` only when its contents and purpose are recorded. Keep `clean` as the generic baseline.

## Failure handling

By default, let the runner collect evidence and shut the Guest down. Set `KEEP_VM_ON_FAILURE=1` only when someone will inspect it immediately:

```bash
make smoke VM=kmod-noble-68 KEEP_VM_ON_FAILURE=1
```

The next automated run must not silently reuse a still-running failed Guest. After manual investigation, terminate task-owned processes, preserve evidence, shut down/destroy the Guest as appropriate, and restore the clean snapshot before automation resumes.

For manual SSH, use the VM lease and the configured `GUEST_USER`/`SSH_KEY`; retain strict host-key checking. Perform module lifecycle commands only after confirming the shell is inside the Guest.

## Runtime evidence

Record before and after every lifecycle test:

- VM domain, snapshot, Guest IP identity, kernel release/config, and toolchain;
- repository commit and dirty state copied into the Guest;
- module srcversion, collector and BPF attachment state;
- host and Guest taint where applicable;
- status JSON and relevant output file sample;
- verifier log or first failed stage;
- bounded dmesg interval, including warnings;
- final module/collector state and whether the VM was shut off.

Do not report cleanup as successful if module references, hooks, collectors, temporary mounts, or the Guest itself remain unexpectedly active.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
