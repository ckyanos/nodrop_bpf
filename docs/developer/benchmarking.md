English | [简体中文](benchmarking.zh-CN.md)

# Benchmarking

## Purpose and limits

The benchmark suite measures capture behavior and workload impact across selected NoDrop and comparison modes. It is designed to produce reproducible regression evidence with explicit capture/drop semantics. A result from the default 2-vCPU/4-GiB debug Guest is useful for functional regression detection, not for publication-quality performance claims.

The measured NoDrop path is:

```text
eBPF event builder
  -> typed kfunc
  -> nodrop_bpf.ko per-thread data plane
  -> monitor
  -> disk output
```

## Entry points

Run a short NoDrop-only I/O case in the disposable Guest:

```bash
make bench-smoke VM=kmod-noble-68
```

Run the unified suite in a prepared, dedicated performance VM:

```bash
make bench VM=nodrop-perf-68
```

Choose a unique output path:

```bash
make bench VM=nodrop-perf-68 \
  BENCH_OUT=/path/to/results/run-001
```

The short Guest target accepts `BENCH_SMOKE_OUT` inside the Guest environment. The VM runner's normal log directory remains the durable orchestration evidence.

Run the Lua overhead and producer-isolation smoke in the debug Guest:

```bash
make lua-bench-smoke VM=kmod-noble-68
```

Run the formal suite with a recorded seed and at least ten repetitions:

```bash
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

## Lua Overhead Modes

The primary Lua table uses four modes with the same workload budget and schedule. The three NoDrop modes also use the same capture scope and raw output destination:

| Mode | Meaning |
| --- | --- |
| `baseline` | Workload only; no project module or BPF attachment |
| `raw` | NoDrop capture and `.buf` output without Lua |
| `lua-count` | The same capture path with the bundled `syscall_count.lua` policy |
| `lua-selective` | The same capture path with an analysis-only policy that counts one selected syscall |

`lua-selective` does not filter the raw capture, reduce `.buf` output, or change the capture-policy `filtered` counter. It measures field lookup and selective Lua analysis, not a smaller event stream. Sysdig comparisons remain a separate extended suite.

The formal runner records one warm-up for every workload/mode pair, then uses seeded balanced mode order for each repetition. Warm-ups and failed attempts remain rows with full safety evidence; a later success never replaces them.

### Targeted Workload Capture Scope

Every NoDrop mode in the Lua suite uses the same workload-specific selector:

```text
nodrop_bpf_ctl start --mode targeted --name <workload-comm> ...
```

`<workload-comm>` is derived from the workload executable name and is limited to the Linux task `comm` width. The `raw`, `lua-count`, and `lua-selective` cases therefore capture the same matching workload threads. The collector, status queries, benchmark orchestration, and unrelated Guest processes are deliberately outside this scope. The `baseline` case executes the same workload budget without loading the module or attaching BPF.

Raw rows, summaries, comparisons, and conclusions label this scope as `targeted-workload`. It must not be described as global capture, and the Lua cases must not gain an apparent performance advantage by changing the target selector. The selective Lua policy narrows analysis only; it does not narrow capture.

### Fixed Work Budgets

The formal I/O workload defaults to four workers. Each worker must complete exactly 400,000 iterations, and each iteration performs one 4-KiB `pwrite` followed by one 4-KiB `pread`. The six-second value is a completion deadline, not permission to compare different amounts of work. A worker that misses the deadline or completes a different operation count fails the case. The debug smoke keeps a 10,000-iteration budget so it remains a short functional check.

Each formal isolation case executes one round of exactly 20,000 one-millisecond latency samples. Both pinned workers must report ready before a common release. The producer-on case uses a fixed one-millisecond producer interval and one-byte writes; producer-off must report zero producer syscalls. The exact producer count is recorded because scheduling determines how many intervals complete during the fixed sample budget. The debug smoke reduces the latency sample budget to 1,000 and is not formal performance evidence.

Formal execution completes the isolation warm-ups and all isolation measurements before the high-volume I/O group. Producer-off/on order and mode order remain seed-balanced inside that sequence. This prevents retained raw-output writeback from an earlier I/O group from contaminating the latency experiment; it does not remove the per-case filesystem quiet-state gate.

The manifest records these budgets and includes them in the environment fingerprint. Raw capture event count remains an observed result because setup and teardown syscalls are also in scope; it is validated by conservation checks rather than inferred from the workload budget.

### Strict cgroup and storage evidence

Formal cases enable and read back `cpu`, `memory`, and `io` controllers at the mount, project, and case levels. The controller chain is stored in `manifest.json` and participates in the environment fingerprint. Workload and collector scopes must each provide eight non-negative integer fields: CPU total/user/system time, `memory.peak`, and read/write bytes and operations. A missing or malformed `cpu.stat`, `memory.peak`, or `io.stat`, probe/case cleanup failure, or use of `cgroup.kill` fails the formal run. Smoke may report cgroup accounting as unavailable, but cannot produce formal evidence.

Before each formal case, the Guest synchronizes pending filesystem writes and waits for `Dirty` plus `Writeback` memory to reach the bounded quiet-state contract. The before/after state is retained with the case. Raw and analysis artifacts are moved into their case evidence directory when source and destination share a filesystem, avoiding a second full data write; cross-filesystem retention falls back to copy plus verified removal.

The Guest also derives a disk budget from the complete remaining attempt matrix. The estimate uses the configured modes/workloads, warm-up, repeats, retries, fixed operation/sample counts, 160 bytes per captured event, 256 fixed events per case, a 10% margin, the largest remaining case, 0.5 GiB auxiliary space, and a 5 GiB reserve. With the default formal matrix, the initial requirement is 25,123,841,536 bytes (23.40 GiB), and it decreases only as planned attempts are consumed or unused retries are released. `--min-free-gb` may raise this requirement but cannot reduce it.

The Host uses the same Guest estimator before starting the VM. It groups every writable qcow2 image, the future result copy, and a pending baseline by filesystem device; the current single-filesystem layout requires 44,946,082,816 bytes (41.86 GiB). Immediately before rsync, the runner replaces the result estimate with `du -sb` from the Guest and checks again. `guest-disk-plan.json`, `host-disk-budget.json`, and the initial/pre-rsync/completion logs preserve the decision without recording sensitive path strings in the JSON evidence.

## Producer Isolation

The isolation workload pins a high-rate producer thread and a latency thread to different Guest vCPUs. The latency thread uses one-millisecond absolute sleeps and records exactly 20,000 wakeup-lateness samples in a formal run. Each mode runs both producer-off and producer-on cases and reports P50, P95, P99, maximum, and producer throughput.

This is a per-thread ownership test: both threads remain inside the selected capture scope, so the result measures whether one thread's event rate and monitor work disturb the other traced thread.

## Performance Guest

Formal results use the `nodrop-perf-68` libvirt domain: Ubuntu 24.04.4, Linux 6.8.0-124, 4 vCPU, 8 GiB RAM, host-passthrough CPU, pinned vCPUs, and an internal `clean` snapshot. The 2-vCPU/4-GiB `kmod-noble-68` Guest is for functional smoke only.

When cloning a Guest, raise the persistent maximum vCPU count before setting the current vCPU count. Also replace cloned netplan MAC matches and reset the machine identity before the first network oracle. Do not create the clean snapshot until hostname, DHCP, kernel, BTF, toolchain, taint, vCPU count, memory, and pinning are verified.

Before a formal run, the Host runner refuses concurrent VMs, records the Host topology and libvirt pinning, switches all available CPU governor controls to `performance`, and restores their exact prior values on every exit path. The durable before, active, and after governor files must prove that the restored state is byte-for-byte identical to the initial state.

### Formal noise control

The formal runner treats background work as part of the experiment contract. Inside the dedicated Guest it discovers every system-manager timer, first runtime-masks the timer/scheduler sources, pauses timer units and the active cron scheduler, and proves those sources inactive before touching their trigger services. Already-running trigger services remain unmasked while package services, locks, and real apt/dpkg/unattended-upgrade workers finish naturally; only after two quiet samples does the guard runtime-mask trigger services and perform the final all-unit verification. Discovery combines concrete timer unit files with every loaded concrete timer instance, including instantiated templates and transient/generated units. Uninstantiated `name@.timer` definitions are recorded in the evidence and environment fingerprint but are not queried as runnable units. A successful `systemctl mask` or `systemctl stop` return code is only action evidence: every timer and every scheduler that was active at takeover must remain `ActiveState=inactive`, retain its runtime mask, and have no pending job for two consecutive 250-millisecond samples within 30 seconds. Every state read must return successfully with the complete common and unit-type-specific property set; partial output, a missing selected unit, a command timeout, or a result returned at or after the absolute deadline fails closed. Runtime masking can leave a timer that was active at takeover in systemd's latched `failed` state. Within the same 30-second budget, the guard may issue `reset-failed` once for each such timer or originally active scheduler; this is remediation rather than acceptance, and the following samples must still prove the unit truly inactive. It never resets a failure that existed before takeover or any trigger service. The subsequent 180-second package-quiescence budget is absolute across trigger-state, lock-holder, and process-identity queries. The boot-persistent `unattended-upgrade-shutdown --wait-for-signal` process is treated as benign only when its truncated comm, exact sanitized argv role, and `unattended-upgrades.service` cgroup all match; near misses and real workers remain blocking even when `write_bytes=0`. Full argv is never written to evidence. The runner never stops, kills, or resets a trigger service and never uses `cgroup.kill` to manufacture an idle state. `guest-noise-control.json` records the discovered units, lock holders, redacted process roles, actions, the ordered `activation_sequence`, `inactive_settle` samples, and the complete `active_attempt` on both success and failure.

Direct Guest execution and non-formal smoke keep the default `live` restoration path. That path polls for at most 180 seconds at 500-millisecond intervals and requires two consecutive samples with the exact normalized takeover state, no pending unit-level `Job`, inactive trigger services, and no daemon-reload requirement. `JobType` remains optional diagnostic evidence because it belongs to the job object rather than the unit object. Late success is rejected, and `restore_settle` records the bounded attempt. This live path is a safety contract for direct Guest use; it cannot produce formal performance evidence.

Only the formal outer runner may request `host-clean-snapshot` restoration. The Guest keeps every runner-created runtime mask in place, does not unmask or restart maintenance units, seals its selected-unit inventory and quiet projection, and ends in `handoff-ready` with restore status `awaiting-host-revert`. The Guest manifest records `runtime_evidence_disposition=provisional-awaiting-host-revert`; it cannot claim restoration or acceptance.

After collecting the Guest results and recording Host pre-restore evidence, the Host performs one final read-only SSH verification. It recomputes the sealed projection and proves that every runner-owned mask remains effective, all selected timer/scheduler/trigger units are inactive and job-free, daemon-reload state is clean, package locks and matching maintenance processes are absent, and the live projection matches the Guest seal. The resulting `guest-handoff.pre-revert.json` is `verified`. This verifier is the last permitted Guest command; no further SSH is allowed. The Host then uses bounded libvirt operations to destroy the running domain when necessary, reverts the requested `clean` snapshot, verifies the unchanged VM/snapshot identity and final `shut off` state, and writes `guest-restoration.json` with status `restored-by-clean-snapshot`. It does not boot the Guest again merely to recheck the snapshot.

After the Guest noise guard is active, the suite performs a one-time 180-second filesystem-settle gate that requires eight consecutive 250-millisecond samples at or below 1 MiB Dirty+Writeback. The existing per-case gate remains 30 seconds and two samples. `suite-filesystem-settle.json` and each case's `filesystem-settle.json` are required formal evidence; a timeout remains a failed case or suite, even if a later retry would be quiet.

On the Host, ordinary work in `system.slice`, `user.slice`, and `init.scope` is restricted to the logical-CPU complement of the configured QEMU vCPU pins while the formal VM is active. The CPU-control state of `machine.slice` is observed but never modified; its population naturally changes while the VM runs. Before applying the shield, the runner records the full cpuset-controller topology and refuses unrelated non-default cpuset masks, incomplete interfaces, or a populated machine slice. While the VM is active, the only dynamic cpuset exception is exactly one libvirt scope matching the plan-v2 `vm_name`; its controller hierarchy, `emulator`, and every `vcpuN` child must be complete and must exactly match the domain pinning. A wrong VM name, missing or extra child, wrong mask, `iothread`, second scope, or unrelated non-default cpuset fails the run.

The runner records a stable pre-restore view while the VM is still active, completes the final Guest verifier, then destroys and reverts the VM before restoring Host CPU controls. Every Host `systemctl show`, `set-property`, and `daemon-reload` has a hard timeout of five seconds by default, including signal-masked cleanup. Every libvirt command uses the runner's bounded virsh wrapper, with a ten-second default and a TERM-then-KILL escalation; a libvirt timeout is recorded and cleanup continues toward governor and shield restoration. Because libvirt cgroup removal can lag domain shutdown, restore readiness is polled for up to 10 seconds at 100-millisecond intervals instead of being sampled once; each query receives only the remaining absolute budget, and late success is rejected. Success requires `machine.slice` to be unpopulated, the runner-owned scope to be gone, the machine/libvirt scope contract to be satisfied, and every target unit to be in its verified active state, its restored state, or the runner-owned sticky intermediate state where systemd has cleared inherited `AllowedCPUs` but the live cpuset still carries the shield mask. Cleanup is reentrant from that owned partial state and resumes the guarded controller/runtime-control restoration instead of requiring a pristine restart. `host-cpu-shield.restore-ready.json` and its `.settle.json` sidecar retain the final state, attempt history/status, and last failure boundary. A timeout still fails the run, but cleanup continues through the runner-owned restoration path; users must not delete cgroups manually.

Each snapshot still records the full cpuset node count and path digest. Cgroup v2 may naturally create or remove transient nodes whose cpuset state remains default, so a difference limited to `cpuset_nodes_checked` or `cpuset_node_paths_sha256` is retained as evidence but does not by itself make restore readiness or the final after-state fail. The exception is deliberately narrow: enabled-controller topology, interface completeness, machine/libvirt scope inventory, non-target non-default cpusets, target masks, systemd and runtime-control representation, and effective-CPU semantics remain strict. When the saved state used inherited empty cpusets, Linux 6.8 restoration recycles the recorded cpuset-controller delegation in deepest-disable/shallowest-enable order and restores the exact runtime-control files. Any safety-relevant topology drift or semantic restore mismatch fails the run.

This is logical-vCPU shielding, not full physical-core isolation: SMT siblings, root-cgroup kernel threads, and IRQ handling may still introduce noise. The strict CV gates remain authoritative; if the complete block is inconclusive, preserve it and investigate instead of publishing or deleting outliers.

## Before a run

1. Pass deterministic checks, build, and strict runtime smoke for the exact commit.
2. Use a stable VM definition, snapshot, vCPU/memory allocation, storage, governor, and workload toolchain.
3. Verify the generated Guest/Host disk plans pass and that comparison-tool artifacts are available; do not substitute a fixed free-space guess.
4. Define selected modes, workloads, repeats, warm-up, duration, filtering scope, and acceptance thresholds before observing results.
5. Record whether each mode is `global` or `targeted` and whether its comparison is primary or extended.
6. Use a unique marker and output directory; never append ambiguous rows to an older run.

## Comparability

Do not present global Sysdig capture and targeted NoDrop capture as equivalent. Preserve the benchmark's comparability label in raw data, summaries, tables, and conclusions. Compare workload throughput only when workload, duration, CPU/memory, capture scope, output destination, warm-up, and run count are aligned.

Filtering fewer events can be a valid product mode, but it is not an unexplained performance win over global capture. Likewise, successful event submission and bytes written are different measurements; report both when available.

## Required measurements

For every mode/workload/run, retain:

- commit, dirty state, kernel/config, CPU/memory, toolchain, and run index;
- tool/mode, comparison scope, filter, workload command, and throughput metric;
- driver/event seen count, userspace success, drops and drop categories;
- attach success/failure, skipped/filtered events, timeouts, and active threads where applicable;
- capture-success ratio and output bytes;
- workload and collector cgroup CPU, `memory.peak`, and I/O statistics;
- per-case filesystem writeback quiet-state evidence;
- Guest timer/service noise-control, sealed handoff, final Host verifier, clean-snapshot restoration, and suite-level filesystem-settle evidence;
- Host logical-CPU shield plan, full-tree cpuset gate, before/active/pre-restore/after evidence, recorded default-node churn, and strict controller/runtime-control semantic restoration;
- Guest remaining-matrix disk checks and Host initial/pre-rsync/completion capacity evidence;
- raw `.buf` bytes and analysis JSONL bytes as separate measurements;
- latency P50/P95/P99/max and raw samples for isolation cases;
- stdout/stderr, status, dmesg delta, and invariant violations;
- cleanup result and final module state.

The Lua suite emits `manifest.json`, `raw_runs.tsv`, `summary.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, and per-case logs. The existing comparison suite retains its primary/extended summaries, iteration deltas, and merged CSV. Keep the raw table as the source for derived charts. A formal deferred Guest retains raw capture files as `retained-awaiting-host-attestation`; the Host verifies their line counts, byte counts, and SHA256 values after collection and removes them only after runner attestation and baseline promotion succeed. Failed handoff, restoration, attestation, or promotion keeps the raw evidence.

## Settled Capture Evidence

For every non-baseline Lua benchmark case, the workload must exit completely before capture evidence is accepted. While the collector is still running, the suite polls one status JSON and collector-stats pair until two consecutive complete pairs are byte-for-byte equivalent after canonical normalization. A complete pair requires zero active workload threads, complete counter fields, and agreement between eBPF status and collector statistics.

Only the second identical pair becomes `status.settled.json` and `stats.settled.env`. The collector is then stopped. Control stop succeeds only after a matching completion receipt and live disabled kernel state are verified, and its `nodrop-final` statistics must equal the settled statistics. Across every newly created raw `.buf` file, the newline-delimited event count must equal `threadlet_emitted`; `artifacts.tsv` retains each file's byte count, line count, and SHA256. Any unsettled counter, final-stat change, missing receipt or raw output, or line-count mismatch fails the case.

## Run discipline

- Warm up each selected mode before recorded repetitions.
- Use and record the configured seed; do not alter mode order after observing a result.
- Record disk availability before and after each case.
- Stop only processes and modules owned by the benchmark.
- Treat retries as visible data; do not silently replace a failed run.
- Keep small logs and metadata, but remove large `.buf`, `.scap`, and full event streams unless retention was explicitly requested.
- Never run module lifecycle operations on the physical host.

## Acceptance and reporting

A failed case with a concrete reason can make a run evidence-complete, but it does not make the formal result acceptable. Formal acceptance requires every selected case to succeed, required outputs to parse, dmesg to contain no unexpected oops/panic/BUG/verifier rejection, cleanup to reach the declared final state, and every summary block to be conclusive. Every NoDrop drop category, tail-call/filler skip category, attach failure, and invariant violation must be zero; eBPF and threadlet seen/emitted counts must conserve exactly. Targeted filtering is allowed only when declared in advance and must remain identical across the compared modes.

Report P50/P95/P99 and CV across repeats rather than choosing the best run. Throughput CV above 5%, producer-throughput CV above 5%, or latency-P99 CV above 10% makes the affected block inconclusive and requires a complete rerun, not selective replacement.

Only a completed formal run from `nodrop-perf-68` may supply quoted performance numbers or an accepted baseline. Results from `kmod-noble-68`, smoke mode, a partial mode/workload matrix, or fewer than ten repetitions are functional regression evidence only.

## Accepted Baseline Lifecycle

The first stable formal run establishes an immutable environment-specific baseline under `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-perf-68/lua-overhead/series/<fingerprint>/`. Later matching-environment runs select that series automatically and fail the default regression gate when median throughput falls more than 10% or isolation P99 exceeds `max(1.25 × baseline, baseline + 50 microseconds)`. CPU, memory, and output-size changes are reported but are not hard gates. A changed kernel, toolchain, VM topology, governor, storage, workload, benchmark contract, or capture scope creates a new fingerprinted series without overwriting the previous baseline.

The Host runner creates one source tar snapshot for the formal run and verifies the same SHA256 before transfer, after transfer, and inside the Guest. A completed Guest baseline candidate is copied into a hidden, target-local `.pending-<run-id>` directory. It is not accepted at this stage.

Formal acceptance follows one fixed state chain: Guest noise control active; Guest `handoff-ready` with `awaiting-host-revert`; Host pre-revert verifier `verified`; `guest-restoration.json` `restored-by-clean-snapshot`; and finally `runner-attestation.json` `accepted`. The Host verifies Guest BPF/module cleanup, exact governor and logical-CPU shield restoration, final disk evidence, VM reversion to the requested `clean` snapshot, and unchanged Host safety state before issuing schema `nodrop.benchmark.runner-attestation/v2`.

The accepted directory has an exact 16-file regular-file contract: `manifest.json`, `summary.tsv`, `guest-noise-control.json`, `suite-filesystem-settle.json`, `host-disk-budget.json`, `source-snapshot.json`, `source-provenance.before.json`, `source-provenance.after.json`, `host-governors.before.tsv`, `host-governors.active.tsv`, `host-governors.pre-restore.tsv`, `host-governors.after.tsv`, `host-cpu-shield.pre-restore.json`, `host-cpu-shield.after.json`, `guest-restoration.json`, and `runner-attestation.json`. The attestation hashes every retained file required by its schema and binds the source transport identity, Guest sealed handoff, clean-snapshot restoration, Host shield/governor lifecycle, and cleanup results. Only after this fixed bundle validates does an atomic no-replace rename promote the pending directory. A signal, run, cleanup, handoff, snapshot restoration, attestation, or promotion failure removes runner-owned pending state and must not leave a baseline from the failed run. Existing accepted series are validated and never overwritten.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
