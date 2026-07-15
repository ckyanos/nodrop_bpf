English | [简体中文](vm-testing.zh-CN.md)

# VM Testing

## Safety boundary

Never load an experimental NoDrop module, attach the project's BPF programs, or inject a crash on the physical host. `insmod`, `rmmod nodrop_bpf`, and `modprobe -r nodrop_bpf` are allowed only inside a disposable Guest.

From the physical host, use the VM-backed Make targets. Targets prefixed with `guest-` are internal Guest-only entry points and are protected by a guard; do not call them directly on the host.

## Standard entry points

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make watermark-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make raw-output-failure-smoke VM=kmod-noble-68
make armed-stop-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
make bench-smoke VM=kmod-noble-68
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

Select only the targets required by the change. Build-only or deterministic checks do not require a VM unless they affect kernel selection or Guest provisioning.

## Debug and Performance Guests

`kmod-noble-68` is the disposable debug Guest for build, strict capture, Lua/Falco, observability, showcase, and short benchmark regression checks. Its default 2-vCPU/4-GiB topology is not a source of formal performance claims.

`nodrop-perf-68` is the dedicated Ubuntu 24.04/kernel 6.8 performance Guest with 4 vCPUs, 8 GiB RAM, fixed vCPU pinning, controlled storage/governor settings, and a clean snapshot. A formal Lua benchmark must record and match the environment fingerprint; a kernel, toolchain, topology, governor, storage, workload, or capture-scope change starts a new result series.

## Runner lifecycle

The VM runner is responsible for:

1. verifying that the selected Guest is in a reusable state;
2. restoring the requested snapshot (default: `clean`);
3. starting the Guest and resolving its DHCP lease;
4. transferring a single hashed source snapshot for a formal benchmark, or synchronizing the current worktree for other actions;
5. running the guarded Guest target;
6. collecting metadata, stdout/stderr, status, dmesg, and test artifacts;
7. for a formal run, performing the last read-only Guest verifier after Host pre-restore evidence is recorded;
8. destroying the domain when necessary, reverting the requested snapshot, and returning the Guest to a clean, known state;
9. writing `guest-restoration.json` and restoring Host-owned controls;
10. promoting a formal accepted baseline only after cleanup and runner attestation succeed.

The first execution of changes that may panic, deadlock, break context restoration, leak callbacks, or prevent unload must use a recoverable snapshot.

## Formal Benchmark Runner Contract

Only `make lua-bench VM=nodrop-perf-68` can produce formal Lua performance evidence. The runner rejects a different VM, a snapshot other than `clean`, a governor request other than `performance`, `KEEP_VM_ON_FAILURE=1`, any concurrently running VM, or a formal Guest that does not expose Linux 6.8, exactly 4 vCPUs, and the expected memory. Host evidence must also prove static, non-overlapping one-CPU vCPU pins, a separate emulator pin, host-passthrough CPU mode, exactly 8 GiB configured memory, and all available governor controls set to `performance`.

The formal runner packages the source once, records its commit and dirty state, and requires the tar snapshot SHA256 to remain identical before transfer, after transfer, and inside the Guest. The Guest must complete all four modes, all three workloads, and at least ten recorded repetitions. Each NoDrop case uses the targeted workload `comm`, completes its fixed work budget, reaches two identical settled status/statistics snapshots after workload exit, validates a matching completion receipt and disabled kernel state, and proves that raw `.buf` line count equals `threadlet_emitted`.

Formal cgroup evidence must verify `cpu`, `memory`, and `io` through the mount, project, and case controller chain and provide all 16 non-negative integer workload/collector fields. The runner also requires the pre-case filesystem writeback quiet state and retains Host governor before/active/after files; the after file must match the initial state exactly.

Before starting a formal Guest, the runner imports the Guest suite's disk estimator and records `guest-disk-plan.json`. The Guest enforces a dynamic remaining-matrix budget before the suite and every case; the default full matrix currently requires 25,123,841,536 bytes. The Host groups writable qcow2 disks, the result copy, and any pending baseline by filesystem and records `host-disk-budget.json`; when they share the current lab filesystem, the initial requirement is 44,946,082,816 bytes. Immediately before rsync, the runner queries actual Guest result bytes and enforces a second Host check. Initial and pre-rsync phases must pass, and completion free space is recorded after VM reversion.

Direct `make guest-lua-bench` execution and non-formal smoke default to bounded `live` noise restoration, including the exact-state `restore_settle` gate. Only the formal outer runner may request `host-clean-snapshot`. In that mode the Guest leaves runner-owned runtime masks in place, seals `guest-noise-control.json` as `handoff-ready` / `awaiting-host-revert`, and records `runtime_evidence_disposition=provisional-awaiting-host-revert` in its manifest; it does not claim restoration.

A completed baseline candidate returned by the Guest is first copied to a target-local hidden pending directory. After Host pre-restore evidence is recorded, the outer runner makes one final read-only SSH call that revalidates every selected unit, runner-owned mask, pending-job/reload/package gate, and the sealed quiet projection. The resulting `guest-handoff.pre-revert.json` must be `verified`, and this call is the final Guest command. The runner then destroys the domain when necessary, reverts `clean`, performs no second boot, proves exact VM/snapshot identity and final `shut off`, and writes `guest-restoration.json` with status `restored-by-clean-snapshot`.

Host CPU-shield restoration compares safety semantics rather than requiring the raw cgroup node set to be byte-identical. The before, readiness, and after snapshots still record `cpuset_nodes_checked` and `cpuset_node_paths_sha256`, but natural addition or removal of transient cgroups with default cpuset values is not a restoration failure. Enabled-controller topology, complete cpuset interfaces, machine/libvirt scope state, all non-target non-default cpusets, target masks, systemd/runtime-control representation, and effective CPU values remain strict. Cleanup is also reentrant from the runner-owned sticky partial state where systemd has already cleared inherited `AllowedCPUs` while the live target cpuset still carries the shield mask; any unowned intermediate state fails closed.

After Guest/module/BPF, Host governor, CPU-shield, disk, and Host safety checks pass, the runner writes an `accepted` `nodrop.benchmark.runner-attestation/v2`. The accepted baseline has exactly 16 regular files: four Guest baseline files, eleven Host/source/governor/shield/restoration evidence files, and `runner-attestation.json`. Only this fixed validated bundle permits an atomic pending-to-accepted rename. Failure before or during promotion removes the pending directory; an accepted baseline without this attestation is invalid.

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
| `DEMO_HOLD_SEC` | keep the showcase dashboards available before cleanup |
| `BENCH_REPEATS` | recorded repetitions for the Lua performance suite |
| `BENCH_SEED` | reproducible balanced mode-order seed |
| `BENCH_GOVERNOR` | requested Host governor; formal Lua runs require `performance` |
| `BENCH_ACCEPTED_BASELINE` | explicit immutable baseline or baseline catalog to compare against |
| `BENCH_WRITE_ACCEPTED_BASELINE` | explicit new baseline destination; it must not already exist |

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
- analysis snapshot/metrics and dashboard acceptance when running the showcase;
- benchmark manifest, raw/summary tables, invariant violations, per-case logs, and cleanup result when measuring performance;
- settled status/statistics evidence, raw artifact line/byte/SHA256 inventory, and source snapshot evidence for Lua performance cases;
- armed-stop pending/disabled status, first and retry stop results, live state, completion receipt, and drain markers when validating shutdown;
- watermark ready/phase/settled status, per-TID inode/size/line/hash snapshots, prefix preservation, flush deltas, and final raw/counter conservation;
- raw-output failure status/process/file snapshots, the single expected unacknowledged-handoff warning, restored exit-file growth, collector disable, and module unload;
- formal cgroup controller/field evidence, per-case writeback quiet state, and Host governor before/active/after files;
- Guest/Host disk-plan evidence, initial/pre-rsync/completion capacity phases, and actual Guest result bytes;
- sealed `guest-noise-control.json`, `guest-handoff.pre-revert.json`, and `guest-restoration.json` for a formal run;
- `runner-attestation.json` schema v2, its exact 16-file bundle, and the final accepted-baseline path for a promoted formal baseline;
- verifier log or first failed stage;
- bounded dmesg interval, including warnings;
- final module/collector state and whether the VM was shut off.

Do not report cleanup as successful if module references, hooks, collectors, temporary mounts, or the Guest itself remain unexpectedly active.

Formal performance runs must retain failed rows and may remove large raw `.buf` captures only after line counts, byte counts, hashes, and required evidence are preserved. Formal numbers may come only from `nodrop-perf-68`; `kmod-noble-68` results are regression evidence. NoDrop runtime acceptance requires all drop categories and invariant violations to remain zero.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
