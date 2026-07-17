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
make xstate-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

Select only the targets required by the change. Build-only or deterministic checks do not require a VM unless they affect kernel selection or Guest provisioning.

## Debug and Performance Guests

`kmod-noble-68` is the disposable debug Guest for build, strict capture, Lua/Falco, observability, showcase, and short benchmark regression checks. Its default 2-vCPU/4-GiB topology is not a source of formal performance claims.

`nodrop-perf-68` is the dedicated Ubuntu 24.04/kernel 6.8 performance Guest with 4 vCPUs, 8 GiB RAM, fixed vCPU pinning, controlled storage/governor settings, and a clean snapshot. A formal Lua benchmark must record and match the environment fingerprint; a kernel, toolchain, topology, governor, storage, workload, or capture-scope change starts a new result series.

`nodrop-compare-68` is the separate Sysdig comparison Guest with the same kernel, CPU, memory, pinning, governor, and clean-snapshot contract. Its transferred immutable provision v2 bundle contains a hash-locked Sysdig 0.41.4 kmod, a modern-BPF-enabled Sysdig binary, Nginx, wrk, Redis workload binaries, their repository-archive identities, and the pinned musl/Lua source inputs plus tracked recipes needed to build the NoDrop monitor. Provisioning may use the network; formal execution must not.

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

Only `make lua-bench VM=nodrop-perf-68` can produce formal internal-overhead evidence, and only `make sysdig-bench VM=nodrop-compare-68` can produce formal comparison evidence. The runner rejects a different VM, a snapshot other than `clean`, a governor request other than `performance`, `KEEP_VM_ON_FAILURE=1`, any concurrently running VM, dirty formal source, or a Guest that does not expose Linux 6.8, exactly 4 vCPUs, and the expected memory. Host evidence must also prove static, non-overlapping one-CPU vCPU pins, a separate emulator pin, host-passthrough CPU mode, exactly 8 GiB configured memory, and all available governor controls set to `performance`.

The formal runner packages the source once, records its commit and clean state, and requires the tar snapshot SHA256 to remain identical before transfer, after transfer, and inside the Guest. The Lua Guest completes four modes, three workloads, and at least ten recorded repetitions using the fixed targeted-workload contract. The Sysdig Guest completes four system-global modes and five logical workload rows, verifies the pinned comparison artifacts offline, and uses zero formal retries. Every NoDrop case reaches two identical settled status/statistics snapshots after workload exit, validates a matching completion receipt and disabled kernel state, and proves that raw `.buf` line count equals `threadlet_emitted`; oracle cases also require a 1.0 common-event ratio.

For the formal Sysdig action, offline execution is enforced after all source, Host-environment and immutable-bundle transfers. The runner installs a run-owned `inet` nftables output chain that permits loopback and established/related traffic to the exact SSH peer, rejects all other IPv4/IPv6 egress through named counters, and proves both counters with blocked probes. It verifies the same ruleset after installation, before the sealed handoff, and inside the final Guest command. The policy is never live-restored; it remains in place until `clean` snapshot reversion. Missing/changed evidence or a lost management identity invalidates the Sysdig v1 attestation without changing the Lua v2 file contract.

After that egress barrier is active, the runner safely materializes musl and Lua from the verified local bundle, generates root-specific `monitor/musl.specs`, revalidates the installed trees, and passes `build-dependency-materialization.json` into the Guest suite. Comparison smoke follows the same materializer path without claiming formal egress evidence. The runner must never preserve ignored dependency trees from `clean`, invoke `getmusl.sh`/`getlua.sh` during the formal action, or use a network fallback.

Every Sysdig Nginx case creates its own `nginx-prefix/html/test.html` and configuration under the case directory. The runtime directories must remain `0755`, the document and configuration `0644`, and a pre-wrk probe must prove HTTP 200 plus exact body bytes/SHA256. The case retains `nginx.document-root.json` and the document/configuration/wrk logs as authenticated artifacts. Completed-result and accepted-series validation repeat these checks and reject any non-2xx/3xx response, socket error, shared-bundle document root, or stale/tampered proof. Earlier all-403 Nginx results are invalid and cannot enter a formal series.

Redis cases add an exact service boundary around capture in every mode. The runner starts Redis in the workload cgroup, authenticates its ready state before collector startup, and proves `TGID == PID`, the exact cgroup identity, stable executable/start identity, and one root-owned `0700` case socket. Formal runs then require `redis.pre-capture-filesystem-settle.json` to be `settled`; smoke retains the same artifact with status `skipped-smoke`. Business requests run entirely inside capture. Before collector stop, the runner reauthenticates and terminates that same Redis leader and proves both the process and Unix socket are gone.

For formal Redis rows, CPU total/user/system and I/O fields come from cgroup counter deltas around the business command, while `memory.peak` is the absolute post-business value. `redis.business-cgroup.json`, `redis.service.ready.json`, and `redis.service.stop.json` preserve the measurement and identity boundaries.

A NoDrop global stop treats the armed map as enter/exit-pairing evidence, not as proof that all queued same-thread task work has completed. A multi-TID map receives only three seconds of read-only sampling: map/BTF/owner identity must remain stable and the TID set must be monotonically non-increasing. A stable remainder is zero-wake `passive-pending`; it never authorizes a broad wake. Its deterministic `pending_reason` must contain the exact final unresolved TID count and must be absent from every other status. A singleton may enter only the exactly authenticated bounded journald adapter.

`collector.drain-settle.json` uses `nodrop.collector.drain-settle/v2` and two identity-bound absolute budgets of at most 180 seconds each. `armed_pairing` waits for the exact sys-exit-detached marker in the same case-owned `collector.log`; one forward-only transition then starts a fresh `stop_and_receipt` budget for collector exit, the matching disabled receipt, and agreeing live state. The evidence retains the two phase budgets and elapsed values, `collector_log`, `sys_exit_detached_line`, `sys_exit_detached_prefix_bytes`, `sys_exit_detached_prefix_sha256`, `timeout_phase`, and samples with the phase, total/phase-local elapsed time, collector state, receipt readiness, and marker-observed state. The validator independently rebinds the complete marker line to the final hash-bound `collector.log` by checking the recorded line number and recomputing the prefix byte count and SHA256 through that line's newline. Collector PID/start ticks/run ID must remain stable. A phase timeout remains failed even if the collector completes later. The existing phase-2 `post_stop_queue_proof` and singleton wake authorization remain unchanged and separate from this settle state transition.

For the adapter's phase-2 journald nudge, a STOP ioctl sample and its `wchan` are insufficient authorization. Once journald has rearmed on the authenticated epoll resource, the runner establishes a complete `collector.log` baseline with exactly one `nodrop-bpf-drain=sys-exit-detached` marker and no `retry error=` line. It then requires a new `nodrop-bpf-drain=stop-pending` appended after that baseline, proving that a STOP epoch has crossed `__proc_queue_stop_flush`. The retained `post_stop_queue_proof` binds the baseline and the prefix line count, byte count, and SHA256 through the new marker. Log replacement, truncation, prefix mutation, missing or reordered markers, and retry-error lines fail closed.

The runner next reauthenticates a STOP ioctl for the same collector PID/start ticks, executable identity, control FD, request, and control path. Task state and `wchan` are retained only for diagnosis; the `wchan` value is not a stable-identity comparison field. The final gates are an unchanged empty armed map and a fresh proof of the same journald task and wait resource, followed by the zero-byte datagram. If the collector completes naturally before any send checkpoint, no phase-2 datagram is sent.

Expiry of the kernel's five-second queued-work wait returns `EINPROGRESS`, emits `nodrop-bpf-drain=stop-pending`, and does not update `last_error`; inflight-builder timeout and real errors remain failures. `nodrop.stop-liveness.json` rejects any collector `retry error=` line regardless of a later successful receipt. Evidence must retain pending duration/progress count, the per-attempt drain file, `collector.drain-settle.json`, receipt/disabled state, and the separate exact `.buf` raw-line equals `threadlet_emitted` gate. This is a progress-and-evidence contract, not a fixed shutdown-latency guarantee.

Formal cgroup evidence must verify `cpu`, `memory`, and `io` through the mount, project, and case controller chain and provide all 16 non-negative integer workload/collector fields, subject to the Redis business-window semantics above. The runner also requires the pre-case filesystem writeback quiet state and retains Host governor before/active/after files; the after file must match the initial state exactly.

Before starting a formal Guest, the runner records `guest-disk-plan.json`. The Lua suite keeps its dynamic remaining-matrix estimator; its current default requirement is 25,123,841,536 bytes. The Sysdig suite uses a one-case high-water contract: 14 GiB before allocating a real 5 GiB cleanup reserve and 9 GiB while it is active. On the current single-filesystem Host layout, the Sysdig initial budget is 29 GiB for qcow2 growth, one failed-result copy, one accepted series, and reserve space. `host-disk-budget.json` records the grouped filesystem decision. Immediately before rsync, the runner replaces the result estimate with actual Guest bytes and checks again; completion free space is recorded after VM reversion.

Direct `make guest-lua-bench` execution and non-formal smoke default to bounded `live` noise restoration. It preserves the raw takeover projection and hash, then derives a restore target with only one permitted normalization: a present, loaded, active `.timer` captured with transient `sub_state=running` may target `active/waiting` only when one of its listed trigger services is authenticated as present, loaded, and `active` or `activating` at takeover and then quiesces naturally. Normalization evidence records the timer, original and expected states, authenticated trigger state, reason, and raw/target hashes. The observed state is not normalized and must actually become `active/waiting`. Every other field/state and mask remains exact; triggers must be inactive, jobs empty, and daemon-reload clean. `restore_settle` requires two consecutive exact samples within one absolute 180-second deadline and rejects late results. A `snapd.snap-repair.service` query crossing that deadline is not special-cased and does not change the target or deadline.

Only the formal outer runner may request `host-clean-snapshot`. In that mode the Guest leaves runner-owned runtime masks in place, seals `guest-noise-control.json` as `handoff-ready` / `awaiting-host-revert`, and records `runtime_evidence_disposition=provisional-awaiting-host-revert` in its manifest; it does not claim restoration.

The manifest classifies the evidence actually achieved: exact live restoration is `restored`, a valid sealed deferred handoff is `provisional-awaiting-host-revert`, and a failed, partial, or mismatched restore is `not-accepted`. Merely taking the non-deferred path cannot produce `restored`. This classification remains independent of baseline eligibility; completed suite status and every formal runtime, filesystem, Host restoration, and attestation gate must still pass before promotion.

A completed baseline candidate returned by the Guest is first copied to a target-local hidden pending directory. After Host pre-restore evidence is recorded, the outer runner makes one final read-only SSH call that revalidates every selected unit, runner-owned mask, pending-job/reload/package gate, and the sealed quiet projection. The resulting `guest-handoff.pre-revert.json` must be `verified`, and this call is the final Guest command. The runner then destroys the domain when necessary, reverts `clean`, performs no second boot, proves exact VM/snapshot identity and final `shut off`, and writes `guest-restoration.json` with status `restored-by-clean-snapshot`.

Host CPU-shield restoration compares safety semantics rather than requiring the raw cgroup node set to be byte-identical. The before, readiness, and after snapshots still record `cpuset_nodes_checked` and `cpuset_node_paths_sha256`, but natural addition or removal of transient cgroups with default cpuset values is not a restoration failure. Enabled-controller topology, complete cpuset interfaces, machine/libvirt scope state, all non-target non-default cpusets, target masks, systemd/runtime-control representation, and effective CPU values remain strict. Cleanup is also reentrant from the runner-owned sticky partial state where systemd has already cleared inherited `AllowedCPUs` while the live target cpuset still carries the shield mask; any unowned intermediate state fails closed.

After Guest/module/BPF, Host governor, CPU-shield, disk, and Host safety checks pass, the Lua runner writes `nodrop.benchmark.runner-attestation/v2`; both its environment baseline and current-run copy keep the existing exact 16-file contract. `series/<environment-fingerprint>/` is created only when that immutable regression series is absent. Every clean formal run is separately promoted to `accepted-runs/<full-source-commit>/<run-id>/`, which may be passed directly to public result publication and is never used for regression selection. The comparison runner writes `nodrop.benchmark.sysdig-runner-attestation/v1`, hash-binding its Guest result and artifact inventories, pinned tool and build-input identities, and the shared Host/source/governor/shield/restoration evidence. Only a matching validated bundle permits an atomic no-replace rename. Failure or interruption before acceptance is committed removes pending state and any current-run path owned by the failed run; a bundle without its suite-specific attestation is invalid.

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
- case-owned Nginx document/configuration, HTTP/body-identity proof, wrk error evidence, and accepted-series revalidation for Sysdig Nginx cases;
- armed-stop pending/disabled status, armed-pairing and passive-pending evidence including the deterministic unresolved-TID `pending_reason`, pending duration/progress count, authenticated singleton wake proof and baseline/prefix-bound `post_stop_queue_proof` where used, identity-bound v2 `collector.drain-settle.json` with both phase budgets/elapsed values, timeout phase, and the line/byte/SHA256 binding to the final `collector.log`, completion receipt, and `nodrop.stop-liveness.json` when validating shutdown;
- watermark ready/phase/settled status, per-TID inode/size/line/hash snapshots, prefix preservation, flush deltas, and final raw/counter conservation;
- raw-output failure status/process/file snapshots, the single expected unacknowledged-handoff warning, restored exit-file growth, collector disable, and module unload;
- formal cgroup controller/field evidence, per-case writeback quiet state, Redis ready/stop identity plus pre-capture quiet evidence, Redis business-window cgroup deltas and post-business `memory.peak`, and Host governor before/active/after files;
- Guest/Host disk-plan evidence, initial/pre-rsync/completion capacity phases, and actual Guest result bytes;
- sealed `guest-noise-control.json`, `guest-handoff.pre-revert.json`, and `guest-restoration.json` for a formal run;
- `runner-attestation.json` schema v2, its exact 16-file bundle, and the final accepted-baseline path for a promoted formal baseline;
- verifier log or first failed stage;
- bounded dmesg interval, including warnings;
- final module/collector state and whether the VM was shut off.

Do not report cleanup as successful if module references, hooks, collectors, temporary mounts, or the Guest itself remain unexpectedly active.

Formal performance runs must retain failed rows and may remove large raw `.buf` or `.scap` captures only after line counts, byte counts, hashes, canonical parsing, and required evidence are preserved. Internal numbers may come only from `nodrop-perf-68`, and comparison numbers only from `nodrop-compare-68`; `kmod-noble-68` results are regression evidence. NoDrop runtime acceptance requires all drop categories and invariant violations to remain zero, no collector `retry error=` line, identity-bound drain/settle/receipt/disabled evidence, and exact raw-line/threadlet conservation. A longer natural queued-work resume is valid only when both recorded drain-settle phase budgets pass; completion after either deadline is diagnostic only and must not be reported as a fixed stop latency or accepted result.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
