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

Run the internal-overhead smoke in the debug Guest:

```bash
make lua-bench-smoke VM=kmod-noble-68
```

Run the formal suite with a recorded seed and at least ten repetitions:

```bash
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

Provision the comparison toolchain once, then run the short and formal Sysdig suites:

```bash
make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

After provisioning, run the independent paced normal-load comparison through its dedicated entry points:

```bash
make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-targeted-normal-5k-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-5k-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

After the Lua and system-global Sysdig series are accepted, publish and recheck the sanitized package:

```bash
make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...
make results-check
```

`make bench-smoke` and `make bench` are one-release compatibility aliases. New automation and documentation must use the suite-specific entry points. The VM runner's normal log directory remains the durable orchestration evidence; `BENCH_OUT` may select a unique Guest result directory for non-formal debugging.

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

## Controlled Workload-Filtered Comparison

This is a separate, deliberately controlled comparison track. It isolates one workload's reported event stream from unrelated Guest activity; that scope reduction is an experimental control, not a defect or a fallback for the system-global suite.

The first bounded track uses `common_event_oracle` with four modes:

| Mode | Meaning |
| --- | --- |
| `baseline` | Workload only; neither NoDrop nor Sysdig is active |
| `nodrop-targeted` | NoDrop `--mode targeted --name <comm>` for the oracle executable's 15-character Linux task `comm` |
| `sysdig-kmod-filtered` | Sysdig kernel-module driver, snaplen 80, and positional `proc.name=<comm>` output filter |
| `sysdig-modern-bpf-filtered` | Sysdig modern-BPF driver with the same snaplen and output filter |

Run the bounded track only through its dedicated entry points:

```bash
make sysdig-targeted-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

NoDrop admits only the declared workload `comm`. In Sysdig 0.41.4, `proc.name=<comm>` is evaluated in userspace before events are written to `.scap`; the driver still ingests global events. Therefore the report must keep Sysdig driver-event/drop counters separate from the filtered event oracle and must not claim kernel-side scope equivalence.

Every mode uses the same VM, kernel, workload budget, warm-up, seed/order, snaplen, output filesystem, and ten measured repetitions. The runner records exact selectors/argv, workload and collector cgroup CPU/I/O, native capture bytes, oracle completeness, Sysdig driver events/drops, NoDrop loss counters, and cleanup/restoration evidence. A successful controlled series is internal benchmark evidence only: it is not an input to `results-publish`, is not a source for README performance claims, and does not close correction 109 or establish system-global behavior.

### Paced normal-load profiles

`normal-1k` and `normal-5k` are independent workload-scoped paced/no-intentional-super-producer tracks. They control the declared oracle workload, not every process in the Guest: the runner records `noise_mutation=none` and does not claim that ambient Guest activity has no producer. Both use the same four modes listed above, but neither is reused or aggregated with the burst-oriented `common_event_oracle` series or with the other paced profile. Run them only through their dedicated entry points:

```bash
make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-targeted-normal-5k-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-5k-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

`normal-1k` has one workload thread and schedules one uniquely marked `pwrite64` every 1,000 microseconds. The runner records `oracle_interval_us=1000` and `oracle_target_events_per_sec=1000.000000`. A formal case performs exactly 60,000 marked calls; smoke performs 100.

`normal-5k` is an independently labeled higher-signal redo profile, not a relabeling or replacement of `normal-1k`. It has one workload thread and schedules one marked call every 200 microseconds, recording `oracle_interval_us=200` and `oracle_target_events_per_sec=5000.000000`. A formal case performs exactly 300,000 marked calls; smoke performs 300. The fixed rate remains far below an unpaced burst and is not a saturation workload.

Both profiles use `CLOCK_MONOTONIC` absolute deadlines and do not catch up missed ticks. Their formal cases provide approximately sixty-second steady windows (the first call also waits one interval). Each mode has one warm-up followed by exactly ten measured runs in seed-balanced order; the formal paced-normal contract rejects any other measured-repeat count. Smoke is a functional and pacing check, not formal performance evidence.

The achieved-rate gate is the reported `oracle_events_per_sec` divided by the profile's exact target rate: formal rows must remain in `0.80–1.20`, while smoke rows must remain in `0.50–1.50`. A ratio outside its gate invalidates the pacing row. Throughput is only this pacing gate, not a ranking metric or a headline performance result.

The primary CPU metric is steady-window CPU, paired by `run_idx`. Retain workload and collector CPU separately and define their sum for each row as `C = workload CPU + collector CPU`; the absent collector contribution in `baseline` is zero. For each non-baseline mode and its baseline row with the same `run_idx`, report:

```text
relative CPU overhead (%) = 100 * (C_mode - C_baseline) / C_baseline
additional single-core occupancy (%) =
    100 * ((C_mode / T_mode) - (C_baseline / T_baseline))
```

`T_mode` and `T_baseline` are the corresponding measured steady-window wall times. The second value is the added occupancy of one logical CPU, in percentage points, rather than a percentage change relative to a small baseline. `paired_overhead.tsv` records both `mode_workload_elapsed_us` and `baseline_workload_elapsed_us`. Preserve those paired rows and aggregate them in `overhead_summary.tsv`; do not replace pairing with a difference between independently aggregated mode means.

Keep complete workload and collector lifecycle CPU as separate secondary evidence so collector startup, drain, stop, and cleanup cost remains visible. Lifecycle CPU must not replace the steady-window metric. Marked-call count, elapsed time, achieved event rate, and pacing validity are gates proving that every row executed its declared paced profile. After the ten measured rows, `overhead_summary.tsv` marks a mode `inconclusive-cv` only when `extra_single_core_pct_cv > 0.20`. `relative_overhead_pct` and its CV remain diagnostic and never gate stability. Retain every paired row, do not selectively rerun or replace rows, and do not publish an inconclusive block. Any rerun must be a new complete batch of the same profile covering all four modes, their warm-ups, and all ten measured repetitions.

Oracle completion is mode-specific. In either paced profile, NoDrop requires `oracle_success_ratio` to equal exactly `1.0`, together with its existing conservation and zero-loss gates. A Sysdig filtered-output row may satisfy the paced-normal oracle gate with `oracle_success_ratio >= 0.999` only when `oracle_duplicates=0`, `oracle_unexpected=0`, and `driver_drops=0`. Preserve and report the exact Sysdig ratio and `oracle_missing` count; do not round the ratio to `1.0` or hide missing events.

NoDrop remains `--mode targeted --name <comm>`. Sysdig's `proc.name=<comm>` remains a userspace output filter while its driver ingests events globally. Ambient Guest events therefore remain visible in the Sysdig driver event/drop counters, which must be reported separately; do not claim kernel-admission equivalence. These tracks record `noise_mutation=none` and use the profile-scoped `nodrop.benchmark.controlled-targeted/v4` manifest with `oracle_profile` as the discriminant; burst, `normal-1k`, and `normal-5k` evidence are never mixed. They must not invoke `nodrop-global`, `--uid all`, the system-global runner, or correction-109 stop-pending resolution. They neither test nor close correction 109. Their evidence remains in the development record and dedicated internal artifacts; it must not enter `results-publish` or any README performance section.

## Sysdig Comparison

The primary comparison is system-global to system-global. It never substitutes targeted NoDrop capture when the global path fails.

### Modes and capture contract

| Mode | Meaning |
| --- | --- |
| `baseline` | Workload only; neither NoDrop nor Sysdig is active |
| `nodrop-global` | NoDrop with `--uid all`, no PID/TID/comm selector, snaplen 80, and complete `.buf` output |
| `sysdig-kmod` | Sysdig 0.41.4 with its kernel-module driver, snaplen 80, and uncompressed `.scap` output |
| `sysdig-modern-bpf` | The same Sysdig build using `--modern-bpf`, snaplen 80, and uncompressed `.scap` output |

Sysdig is pinned to source commit `7f09646f010f257f3854bc7a6cfbf432c85897d3`. Provisioning records the source, binary, kmod, compiled modern-BPF capability, dependency versions, vermagic, and SHA256 identities. The same immutable bundle contains Nginx 1.21.1, wrk, Redis 6.0.9, `test.html`, and the SHA256 identities of both repository archives and built artifacts. Formal execution is offline and fails if any pinned artifact differs.

Provision contract v2 also carries the pinned musl 1.2.3 and Lua 5.4.6 source archives used to build the NoDrop monitor. The manifest binds both archive identities and the tracked preparation recipes. Comparison smoke and formal execution use the same safe materializer; formal activates the nft egress barrier before materialization, builds only from the transferred archives, generates `monitor/musl.specs` for the actual repository root, and records `build-dependency-materialization.json`. The clean snapshot is not treated as a source of ignored `musl/`, `lua/`, or specs files.

Offline is an enforced runtime property, not an assumption based on predownloaded artifacts. After the source and immutable bundle are transferred, the formal Host runner installs a dedicated fail-closed `inet` nftables output chain in the Guest. It allows loopback plus established/related traffic to the exact SSH management peer and rejects every other IPv4 and IPv6 packet through named counters. Installation must pass counter-backed blocked probes, the live ruleset is verified again before handoff and in the final Guest command, and the table remains active until the Host restores the `clean` snapshot. `guest-egress-isolation.json` and `guest-egress-isolation.pre-handoff.json` are fingerprinted and attested Sysdig evidence; smoke records `not-required-smoke` and cannot claim formal isolation.

The ruleset digest binds table, chain, rule, comment, handle and counter identities, but excludes the named counters' live packet/byte values. Those values are expected to increase when blocked traffic occurs and are validated separately as monotonic evidence, so background rejected packets cannot masquerade as a structural ruleset change.

NoDrop `.buf` and Sysdig `.scap` retain their native formats. Raw file bytes and cgroup filesystem I/O remain useful cost measurements, but they do not establish encoding efficiency. NoDrop and Sysdig internal event counters also use different event definitions, so they are reported separately rather than divided into one cross-tool success ratio.

Interpret CPU with workload and collector totals together. NoDrop monitor work executes in the producer thread and is charged to the workload cgroup; Sysdig capture work runs primarily in its daemon and is charged to the collector cgroup. A collector-only CPU table is therefore not a fair cross-tool comparison.

### Workloads and ordering

The fixed suite contains five logical workload rows:

1. `io_pwrite_6s`: four workers, 4-KiB `pwrite64`, six-second throughput window.
2. `nginx_wrk_6s`: four wrk threads, 200 connections, six seconds, and `--latency`.
3. `redis_get_300k`: 100 clients and 300,000 GET requests.
4. `redis_set_300k`: 100 clients and 300,000 SET requests.
5. `common_event_oracle`: four threads with 10,000 marked `pwrite64` calls each; smoke uses two threads with 100 calls each.

Every workload/mode pair has one warm-up and ten measured repetitions. The runner builds a balanced order from `BENCH_SEED`, records the complete schedule before execution, and uses zero formal case retries. A failure remains a failed row and retained evidence; it cannot be replaced by a successful retry.

### Nginx document and HTTP validity

Every `nginx_wrk_6s` case serves a case-owned copy of the pinned `test.html` from `cases/<case>/nginx-prefix/html/test.html`; Nginx must not serve the shared provision bundle directly. The case directory and every Nginx runtime directory are plain directories with mode `0755`; the runtime directories and document are owned by the authenticated non-root Nginx worker. The document and `nginx.conf` are plain files with mode `0644`. The generated configuration must resolve its only `root` directive to that case-owned `nginx-prefix/html` directory.

Before wrk starts, the runner requests `http://127.0.0.1:8089/test.html` and requires HTTP 200 plus body byte count and SHA256 exactly matching both the immutable provision manifest and the case-owned file. `nginx.document-root.json` records the source identity, worker identity, directory and document metadata, and the HTTP proof under schema `nodrop.benchmark.nginx-document-root/v1`.

The fixed wrk output parser requires zero non-2xx/3xx responses and zero connect, read, write, and timeout socket errors; a non-zero, duplicated, or malformed error line fails the row. The document, configuration, proof, and wrk stdout/stderr are retained in `artifact_manifest.json`. The accepted-series validator independently rechecks their paths, modes, identities, hashes, exact Nginx/wrk commands, HTTP proof, parsed wrk metrics, and agreement with `raw_runs.tsv`. Missing, stale, or tampered Nginx evidence invalidates the series.

Earlier Nginx rows in which every request returned HTTP 403 did not execute the intended workload and are invalid performance evidence, even if the old runner labeled the row `ok`. They must not be summarized, published, or retroactively treated as passing because a later run succeeds.

### Redis lifecycle and measurement window

Both Redis rows use the same lifecycle in every mode. The server starts in the workload cgroup and must reach an authenticated ready state before the collector starts. `redis.service.ready.json` binds the leader's TGID to its PID, its executable and start identity, the exact workload cgroup, and one case-owned Unix listener that is root-owned with permissions exactly `0700`. The runner then applies a separate Redis-ready filesystem quiet-state gate. Formal cases must reach `settled`; smoke deliberately records `skipped-smoke` for this gate.

After that gate, capture starts, all benchmark business requests execute inside the capture interval, and the runner reauthenticates and stops that exact Redis instance while capture is still active. The leader must disappear and its case-owned socket must be removed before NoDrop or Sysdig is stopped. This fixed order is part of the comparison contract:

```text
Redis ready and authenticated
  -> Redis-ready filesystem quiet state
  -> collector start
  -> benchmark business requests
  -> exact Redis stop and socket removal
  -> collector stop
```

For formal Redis rows, workload CPU total/user/system time and read/write I/O bytes and operations are pre/post cgroup deltas around the `redis-benchmark` business command. Redis startup, readiness, and exact shutdown are therefore excluded from those row values even though shutdown remains inside capture. Because cgroup `memory.peak` is not a subtractable counter, the row records its absolute value immediately after the business command. `redis.business-cgroup.json` preserves the before/after samples and these semantics.

### NoDrop global stop-liveness contract

NoDrop treats enter/exit pairing and same-thread task work queued by the STOP ioctl as separate drain predicates. An empty armed map proves that admitted enter markers have reached their paired exit handling; it does not prove that every queued same-thread callback has resumed and completed. Final completion therefore comes from the collector receipt and disabled runtime state, not from the armed map alone.

When an armed snapshot remains non-empty, the runner first permits only read-only samples every 100 milliseconds for up to three seconds whenever more than one TID remains or the singleton has no authorized wake adapter. At least one poll sample must complete inside that absolute budget; if the first sample completes after the deadline, the drain proof is rejected rather than publishing an empty poll. The map/BTF/owner identity must remain stable and the TID set must be monotonically non-increasing. Natural emptying completes this diagnostic phase. A singleton enters the exact journald proof only when its task and epoll resource can be authenticated; otherwise a stable remainder of one or more TIDs is recorded as `passive-pending`, with no wake sent and no success inferred. Once an initial singleton fails pre-authentication, it remains permanently zero-wake for that attempt. Its `tid`, start ticks, comm, executable path, and executable device/inode must remain identical across the initial, passive, and terminal task candidates, and its non-empty `task_authentication_error` must equal the initial authentication failure. The deterministic `pending_reason` is `armed-map has <N> unresolved tasks; continuing authenticated natural drain without broad wake`, where `<N>` must equal the final unresolved TID count; evidence with any other status must not carry this field. Map/BTF/owner drift, task-identity drift, set growth, or loss of an already established journald identity fails closed. Broad wake is never permitted, and the runner never writes to an unknown task's socket. An exactly authenticated singleton journald adapter remains bounded to at most one empty datagram per proven phase and reauthenticates the task and wait resource immediately before each send.

The phase-2 journald nudge is not authorized merely by observing the collector in a STOP ioctl or by matching a wait-channel name. After journald has rearmed on the authenticated epoll resource, the runner establishes a complete `collector.log` baseline that already contains exactly one `nodrop-bpf-drain=sys-exit-detached` marker and no `retry error=` line. It then waits for a new `nodrop-bpf-drain=stop-pending` line appended after that baseline. This append proves that one STOP epoch has passed through `__proc_queue_stop_flush`. The retained `post_stop_queue_proof` records the baseline and authenticated prefix line count, byte count, and SHA256 through the new marker. Log replacement, truncation, prefix mutation, missing or reordered markers, and any retry-error line fail closed.

After the queue-crossing proof, the runner reauthenticates a STOP ioctl with the same collector PID, start ticks, executable identity, control FD, request, and control path. The sampled task state and `wchan` are diagnostic only; a `wchan` value is not an authorization predicate or stable-identity equality gate. Only after that reauthentication, a final proof of the same empty armed map, and a final journald identity/wait-resource proof may the adapter send the zero-byte datagram. If the collector completes naturally at any checkpoint, the runner records that outcome and sends no phase-2 datagram.

Collector completion uses `nodrop.collector.drain-settle/v2` with two independent, identity-bound absolute budgets, each 180 seconds by default. The `armed_pairing` phase waits for the exact complete `nodrop-bpf-drain=sys-exit-detached` line in the same case-owned `collector.log`. Observing that marker permits one forward-only transition to `stop_and_receipt` and starts a fresh budget; the phase cannot move backward or reset either budget. `stop_and_receipt` then requires the original collector to exit, its matching completion receipt to report the disabled state, and the live kernel state to agree. Every sample remains bound to the original collector PID/start ticks and run ID. A changed identity, either phase expiring, a missing receipt, or an active final state fails the case. Completion after a phase deadline is retained as late diagnostic evidence but cannot retroactively turn the failed case into an accepted one.

`collector.drain-settle.json` records `collector_log`, `phase_timeouts_sec`, `phase_elapsed_ms`, `sys_exit_detached_line`, `sys_exit_detached_prefix_bytes`, `sys_exit_detached_prefix_sha256`, `timeout_phase`, total `elapsed_ms`, and the per-attempt `drain_evidence` path. `collector_log` must name the final hash-bound `collector.log`; the accepted-series validator independently finds its one exact complete sys-exit-detached marker and recomputes the marker line number, the byte count through that line's newline, and the SHA256 of that prefix. Each sample records `phase`, total and phase-local elapsed milliseconds, collector state, receipt readiness, and whether the exact marker has been observed. On success, both phase elapsed values and all three marker-binding values must be present and match the final log; on timeout, `timeout_phase` identifies the exhausted phase. This phase split does not alter the singleton phase-2 `post_stop_queue_proof`: its authenticated baseline, newly appended `stop-pending` marker, prefix hashes, STOP reauthentication, and final bounded journald nudge remain separate and unchanged.

The STOP ioctl still has a bounded five-second queued-work wait. Expiry of that wait is progress, not failure: it returns `EINPROGRESS`, emits `nodrop-bpf-drain=stop-pending`, and must not change `last_error`. An inflight-builder timeout or any other real error remains a failure. Any collector `retry error=` line rejects the case even if later evidence looks complete. The retained evidence must include pending duration and progress count, the per-attempt drain proof, `collector.drain-settle.json`, `nodrop.stop-liveness.json`, the matching receipt and disabled state, and exact raw-line/`threadlet_emitted` conservation. This contract does not promise a fixed shutdown latency.

### Common-event oracle

The oracle writes expected JSONL before comparing each capture. Its canonical key is:

```text
TID + syscall + fd + size + offset + marker
```

TGID remains audit metadata because the current NoDrop `pwrite` raw record does not carry TGID. The NoDrop parser reads `.buf`; the Sysdig parser uses the same pinned `sysdig` binary to read `.scap` and selects the completed `pwrite` event direction. Each row reports expected, observed, matched, duplicate, missing, unexpected, success ratio, self-reported drops, and the sealed capture/canonical hashes.

NoDrop formal acceptance requires a 1.0 oracle ratio together with exact raw-line/threadlet conservation and zero drop/invariant categories. Sysdig missing events or reported drops remain valid comparison results and must be shown beside performance. Tool startup, parse, artifact, or cleanup failure still fails the case.

### Result and raw-artifact contract

The system-global Sysdig suite emits `manifest.json`, `raw_runs.tsv`, `summary.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, `common_event_oracle.tsv`, `artifact_manifest.json`, and per-case logs. `common_event_oracle.tsv` and `artifact_manifest.json` belong to that system-global suite; they are not controlled-targeted outputs. A successful system-global native capture is fsynced with its parent directory, hashed twice, parsed completely to EOF twice, checked against the case invariants, and removed only after module/BPF/cgroup/dmesg cleanup succeeds. `artifact_manifest.json` retains the original identity plus a case-verification removal receipt. The first failed system-global formal case retains its raw capture and stops the suite immediately.

The profile-scoped v4 controlled-targeted runner uses `oracle_profile` to distinguish burst, `normal-1k`, and `normal-5k`. Each paced track emits only `manifest.json`, `raw_runs.tsv`, `summary.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, `paired_overhead.tsv`, `overhead_summary.tsv`, and per-case logs; these remain internal evidence and are not publication inputs.

Each retained `collector.command.txt` is validated as an exact mode-specific argv grammar. NoDrop must use the fixed `build-vm/nodrop_bpf_ctl start --mode global --uid all --data-snaplen 80 --ring-size-mb 8` sequence and the authenticated case/output/binary paths. Sysdig must use the pinned `sysdig-artifacts/sysdig`, the exact kmod or `--modern-bpf` flag sequence, `-s 80`, and the case-owned `.scap` path. Missing, reordered, duplicated, legacy, compressed, selector, or trailing filter tokens invalidate the series.

Formal comparison capacity is bounded by one case rather than the complete matrix: 8 GiB for the active native capture, 1 GiB for case evidence, and a physically allocated 5 GiB cleanup reserve. The Guest therefore requires 14 GiB before reserve allocation and 9 GiB while the reserve is active. On the current single-filesystem Host layout, qcow2 growth, one failed-result copy, one accepted series, and the Host reserve require 29 GiB. The reserve is released before failure cleanup and must be absent from an accepted series.

## Producer Isolation

The isolation workload pins a high-rate producer thread and a latency thread to different Guest vCPUs. The latency thread uses one-millisecond absolute sleeps and records exactly 20,000 wakeup-lateness samples in a formal run. Each mode runs both producer-off and producer-on cases and reports P50, P95, P99, maximum, and producer throughput.

This is a per-thread ownership test: both threads remain inside the selected capture scope, so the result measures whether one thread's event rate and monitor work disturb the other traced thread.

## Performance Guest

Internal-overhead results use `nodrop-perf-68`; Sysdig comparison results use `nodrop-compare-68`. Both formal domains use Ubuntu 24.04.4, Linux 6.8.0-124, 4 vCPU, 8 GiB RAM, host-passthrough CPU, static non-overlapping vCPU pins, a separate emulator pin, and an internal `clean` snapshot. The 2-vCPU/4-GiB `kmod-noble-68` Guest is for functional smoke only.

When cloning a Guest, raise the persistent maximum vCPU count before setting the current vCPU count. Also replace cloned netplan MAC matches and reset the machine identity before the first network oracle. Register the Guest's independently verified SSH host key in the runner's strict `KNOWN_HOSTS` file; do not disable host-key checking for a new clone. Do not create the clean snapshot until hostname, DHCP, kernel, BTF, toolchain, taint, vCPU count, memory, pinning, and strict SSH identity are verified.

Before a formal run, the Host runner refuses concurrent VMs, records the Host topology and libvirt pinning, switches all available CPU governor controls to `performance`, and restores their exact prior values on every exit path. The durable before, active, and after governor files must prove that the restored state is byte-for-byte identical to the initial state.

### Formal noise control

The formal runner treats background work as part of the experiment contract. Inside the dedicated Guest it discovers every system-manager timer, first runtime-masks the timer/scheduler sources, pauses timer units and the active cron scheduler, and proves those sources inactive before touching their trigger services. Already-running trigger services remain unmasked while package services, locks, and real apt/dpkg/unattended-upgrade workers finish naturally; only after two quiet samples does the guard runtime-mask trigger services and perform the final all-unit verification. Discovery combines concrete timer unit files with every loaded concrete timer instance, including instantiated templates and transient/generated units. Uninstantiated `name@.timer` definitions are recorded in the evidence and environment fingerprint but are not queried as runnable units. A successful `systemctl mask` or `systemctl stop` return code is only action evidence: every timer and every scheduler that was active at takeover must remain `ActiveState=inactive`, retain its runtime mask, and have no pending job for two consecutive 250-millisecond samples within 30 seconds. Every state read must return successfully with the complete common and unit-type-specific property set; partial output, a missing selected unit, a command timeout, or a result returned at or after the absolute deadline fails closed. Runtime masking can leave a timer that was active at takeover in systemd's latched `failed` state. Within the same 30-second budget, the guard may issue `reset-failed` once for each such timer or originally active scheduler; this is remediation rather than acceptance, and the following samples must still prove the unit truly inactive. It never resets a failure that existed before takeover or any trigger service. The subsequent 180-second package-quiescence budget is absolute across trigger-state, lock-holder, and process-identity queries. The boot-persistent `unattended-upgrade-shutdown --wait-for-signal` process is treated as benign only when its truncated comm, exact sanitized argv role, and `unattended-upgrades.service` cgroup all match; near misses and real workers remain blocking even when `write_bytes=0`. Full argv is never written to evidence. The runner never stops, kills, or resets a trigger service and never uses `cgroup.kill` to manufacture an idle state. `guest-noise-control.json` records the discovered units, lock holders, redacted process roles, actions, the ordered `activation_sequence`, `inactive_settle` samples, and the complete `active_attempt` on both success and failure.

The Sysdig comparison adds one explicit, suite-wide quiescence boundary: `rsyslog.service` and `systemd-timesyncd.service` are both captured, runtime-masked, and stopped before the first workload. `syslog.socket` is left untouched. `baseline`, `nodrop-global`, `sysdig-kmod`, and `sysdig-modern-bpf` all run under that same service state, so this remains a system-global comparison rather than a targeted fallback. Smoke restores both services live and proves the exact takeover projection; formal runs keep the masks sealed and rely on the Host-owned `clean` snapshot restore. This is a controlled benchmark-environment contract that removes a known indefinitely blocked `rsyslogd` drain participant; it is not a universal bounded-stop guarantee for arbitrary active daemons.

Direct Guest execution and non-formal smoke keep the default `live` restoration path. The complete raw takeover projection and its SHA256 remain preserved. The restore target may differ from that raw projection in exactly one narrowly authenticated case: a present, loaded, active `.timer` whose transient takeover `sub_state` is `running` and whose listed trigger service is independently captured as present, loaded, and `active` or `activating` in the same takeover state is expected to stabilize as `active/waiting` after that trigger finishes naturally. `restore_target.normalizations` and the matching restore evidence record the timer, original and expected states, authenticated trigger state, reason, and raw/target projection hashes. Observed restore samples are never normalized; the restarted timer must actually report `active/waiting`.

Every other projected field and unit state remains an exact takeover-state requirement, including runtime masks. Trigger services must be inactive, unit-level `Job` values empty, and daemon-reload state clean. The path polls at 500-millisecond intervals under one absolute 180-second deadline and requires two consecutive exact samples. `JobType` remains optional diagnostic evidence because it belongs to the job object rather than the unit object. A result returned at or after the deadline is rejected even if it otherwise matches. A `snapd.snap-repair.service` query that happens to be the query crossing the deadline is ordinary late diagnostic evidence, not a snapd exception, a reason to extend the budget, or authorization to normalize another state. `restore_settle` records the bounded attempt. This live path is a safety contract for direct Guest use; it cannot produce formal performance evidence.

Only the formal outer runner may request `host-clean-snapshot` restoration. The Guest keeps every runner-created runtime mask in place, does not unmask or restart maintenance units, seals its selected-unit inventory and quiet projection, and ends in `handoff-ready` with restore status `awaiting-host-revert`. The Guest manifest records `runtime_evidence_disposition=provisional-awaiting-host-revert`; it cannot claim restoration or acceptance.

The manifest derives `runtime_evidence_disposition` from the actual noise-control evidence, not from the requested restore path: an exact live restore is `restored`, a valid sealed deferred handoff is `provisional-awaiting-host-revert`, and any failed, partial, or mismatched restore is `not-accepted`. Selecting a non-deferred path therefore never permits the manifest to claim `restored` by itself. This disposition is an evidence classification, not baseline eligibility. `accepted_baseline_eligible` remains a separate strict conjunction of completed suite status, the full formal contract, cgroup and filesystem-settle gates, and acceptable runtime evidence; a deferred candidate still requires the outer Host verifier, clean-snapshot reversion, and runner attestation before promotion.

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
4. Define selected modes, workloads, repeats, warm-up, duration, filtering scope, snaplen, tool artifact hashes, and acceptance thresholds before observing results.
5. Record whether each mode is `global` or `targeted` and whether its comparison is primary or extended.
6. Use a unique marker and output directory; never append ambiguous rows to an older run.

## Comparability

Do not present global Sysdig capture and targeted NoDrop capture as equivalent. The formal comparison uses `nodrop-global` with `--uid all`; a global safety failure blocks the suite rather than changing scope. Preserve the comparability label in raw data, summaries, tables, and conclusions. Compare workload throughput only when workload, duration, CPU/memory, capture scope, snaplen, output filesystem, warm-up, and run count are aligned.

Filtering fewer events can be a valid product mode, but it is not an unexplained performance win over global capture. Likewise, successful event submission and bytes written are different measurements; report both when available.

## Required measurements

For every mode/workload/run, retain:

- commit, dirty state, kernel/config, CPU/memory, toolchain, and run index;
- tool/mode, comparison scope, filter, workload command, and throughput metric;
- driver/event seen count, userspace success, drops and drop categories;
- attach success/failure, skipped/filtered events, timeouts, and active threads where applicable;
- NoDrop capture-success ratio, Sysdig native counters, and output bytes;
- workload and collector cgroup CPU, `memory.peak`, and I/O statistics, with Redis formal rows using business-command CPU/I/O deltas and post-business absolute `memory.peak`;
- per-case filesystem writeback quiet-state evidence;
- Redis ready/stop identity proofs, its dedicated pre-capture quiet-state evidence, and its business-window cgroup evidence;
- NoDrop armed-pairing/passive-drain proofs, pending duration and progress count, identity-bound `collector.drain-settle.json`, the baseline/prefix-bound `post_stop_queue_proof`, and `nodrop.stop-liveness.json`, including zero collector `retry error=` lines;
- Guest timer/service noise-control, sealed handoff, final Host verifier, clean-snapshot restoration, and suite-level filesystem-settle evidence;
- Host logical-CPU shield plan, full-tree cpuset gate, before/active/pre-restore/after evidence, recorded default-node churn, and strict controller/runtime-control semantic restoration;
- Guest remaining-matrix disk checks and Host initial/pre-rsync/completion capacity evidence;
- raw `.buf` bytes and analysis JSONL bytes as separate measurements;
- latency P50/P95/P99/max and raw samples for isolation cases;
- stdout/stderr, status, dmesg delta, and invariant violations;
- cleanup result and final module state.

The Lua suite emits `manifest.json`, `raw_runs.tsv`, `summary.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, and per-case logs. The system-global Sysdig suite adds `common_event_oracle.tsv` and `artifact_manifest.json`. The controlled-targeted paced suites instead use their profile-scoped v4 manifest and emit only `manifest.json`, `raw_runs.tsv`, `summary.tsv`, `comparisons.tsv`, `invariant_violations.tsv`, `paired_overhead.tsv`, `overhead_summary.tsv`, and per-case logs. Keep raw tables as the source for derived charts. The Lua v2 deferred Guest retains raw files for Host-owned post-acceptance housekeeping. The system-global Sysdig suite instead deletes each successful capture in the Guest after complete per-case verification and records `removed-after-case-verification`; the Host attests those receipts after collection. A failed system-global Sysdig case retains at most that first failed raw capture and cannot be attested or published.

## Settled Capture Evidence

For every non-baseline Lua benchmark case, the workload must exit completely before capture evidence is accepted. While the collector is still running, the suite polls one status JSON and collector-stats pair until two consecutive complete pairs are byte-for-byte equivalent after canonical normalization. A complete pair requires zero active workload threads, complete counter fields, and agreement between eBPF status and collector statistics.

Only the second identical pair becomes `status.settled.json` and `stats.settled.env`. The collector is then stopped. Control stop succeeds only after a matching completion receipt and live disabled kernel state are verified, and its `nodrop-final` statistics must equal the settled statistics. Across every newly created raw `.buf` file, the newline-delimited event count must equal `threadlet_emitted`; `artifacts.tsv` retains each file's byte count, line count, and SHA256. Any unsettled counter, final-stat change, missing receipt or raw output, or line-count mismatch fails the case.

For a Redis `nodrop-global` comparison case, “workload complete” means the business command has returned and the authenticated Redis leader plus its Unix socket have been removed while capture remains active. NoDrop stop acceptance then additionally requires the identity-bound drain/settle evidence and `nodrop.stop-liveness.json` to report success. A final receipt cannot override a collector `retry error=` line, a changed collector/run identity, a settle timeout, or a raw-line/threadlet mismatch.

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

Only a completed formal run from `nodrop-perf-68` may supply internal-overhead numbers, and only `nodrop-compare-68` may supply NoDrop/Sysdig comparison numbers. Results from `kmod-noble-68`, smoke mode, dirty source, a partial matrix, fewer than ten repetitions, or an inconclusive block are functional or diagnostic evidence only.

## Accepted Baseline Lifecycle

The first stable formal run establishes an immutable environment-specific baseline under `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-perf-68/lua-overhead/series/<fingerprint>/`. Later matching-environment runs select that series automatically and fail the default regression gate when median throughput falls more than 10% or isolation P99 exceeds `max(1.25 × baseline, baseline + 50 microseconds)`. CPU, memory, and output-size changes are reported but are not hard gates. A changed kernel, toolchain, VM topology, governor, storage, workload, benchmark contract, or capture scope creates a new fingerprinted series without overwriting the previous baseline.

Every clean formal Lua run is also retained independently at `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-perf-68/lua-overhead/accepted-runs/<full-source-commit>/<run-id>/`. This current-run bundle is the path supplied directly to `results-publish`; it does not participate in regression-baseline selection. `series/` remains the immutable environment baseline catalog, while `accepted-runs/` preserves multiple accepted runs from the same environment and commit without replacing the older series. Dirty formal Lua source is rejected before VM access and checked again before source snapshot creation.

The Host runner creates one source tar snapshot for the formal run and verifies the same SHA256 before transfer, after transfer, and inside the Guest. A completed Guest baseline candidate is copied into a hidden, target-local `.pending-<run-id>` directory. It is not accepted at this stage.

Formal acceptance follows one fixed state chain: Guest noise control active; Guest `handoff-ready` with `awaiting-host-revert`; Host pre-revert verifier `verified`; `guest-restoration.json` `restored-by-clean-snapshot`; and finally `runner-attestation.json` `accepted`. The Host verifies Guest BPF/module cleanup, exact governor and logical-CPU shield restoration, final disk evidence, VM reversion to the requested `clean` snapshot, and unchanged Host safety state before issuing schema `nodrop.benchmark.runner-attestation/v2`.

Both Lua destination classes use the same exact 16-file regular-file contract: `manifest.json`, `summary.tsv`, `guest-noise-control.json`, `suite-filesystem-settle.json`, `host-disk-budget.json`, `source-snapshot.json`, `source-provenance.before.json`, `source-provenance.after.json`, `host-governors.before.tsv`, `host-governors.active.tsv`, `host-governors.pre-restore.tsv`, `host-governors.after.tsv`, `host-cpu-shield.pre-restore.json`, `host-cpu-shield.after.json`, `guest-restoration.json`, and `runner-attestation.json`. The attestation hashes every retained file required by its schema and binds the source transport identity, Guest sealed handoff, clean-snapshot restoration, Host shield/governor lifecycle, and cleanup results. Only after this fixed bundle validates does an atomic no-replace rename promote each pending directory. A signal, run, cleanup, handoff, snapshot restoration, attestation, or promotion failure before acceptance is committed removes runner-owned pending state and any current-run path promoted by that failed run. Existing accepted series and accepted-run paths are validated and never overwritten.

The Sysdig series is independent at `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-compare-68/sysdig-comparison/series/<fingerprint>/`. It uses `nodrop.benchmark.sysdig-runner-attestation/v1`, which hash-binds the Guest result and artifact inventories, including the offline dependency materialization evidence, plus the same Host/source/governor/shield/restoration evidence. The Lua v2 16-file contract remains byte-for-byte compatible. Neither series may overwrite an accepted fingerprint.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
