English | [简体中文](analysis-aggregation.zh-CN.md)

# Analysis Aggregation

The analysis aggregator derives bounded cross-thread views from Lua JSONL after the same-thread monitor has completed each write. It is a read-only consumer outside the lossless capture path.

## Data Flow

```text
per-thread Lua JSONL
  -> read-only analysis sidecar
  -> atomic JSON snapshot and bounded Prometheus metrics
  -> Grafana analysis dashboard
```

The sidecar never feeds state back to `nodrop_bpf_gate`, does not acknowledge or delete result files, and does not replace `.buf` output.

## Result Identity

Exact aggregation uses the `nodrop.lua.result/v2` envelope. A record is identified by capture generation, process start identity, TGID, thread start identity, TID, policy, event-time window, and syscall. The current generation is selected from the newest thread instance rather than the largest numeric generation because a module reload restarts the generation counter. This prevents stale files and reused PID/TID values from being silently merged into the current capture.

Version 1 rows remain parseable for compatibility, but they lack enough identity for reliable process or capture-generation aggregation. They are reported as legacy input rather than promoted into exact process results.

## Aggregation Semantics

`showcase.lua` emits one `syscall_window` record for each non-empty per-thread syscall bucket in a fixed one-second event-time window:

```json
{"type":"syscall_window","fields":{"window_start_ns":"1000000000","window_end_ns":"2000000000","syscall":"write","events":600,"result_events":600,"errors":2}}
```

- Top N is ordered by descending `events`, then ascending syscall name.
- Error rate is `errors / result_events`; a zero denominator is unavailable, not zero.
- High-rate detection compares aggregated `events` with the configured per-second threshold independently at thread, process, and global scope.
- For every retained window and syscall, thread totals must equal process totals and process totals must equal the global total.

## Ingestion and Recovery

The sidecar tracks inode, offset, and an incomplete trailing line for each input file. Complete valid lines are incorporated once. A replacement, truncation, or sidecar restart triggers a rebuild from the current capture generation so rows are not double counted.

Malformed or oversized rows increase explicit error counters and set analysis state to `degraded`; valid rows remain available. The default limits are 300 retained windows, 1024 thread instances, 256 process instances, 512 syscall names, and 50,000 retained window facts. Reaching a limit is visible degraded state rather than silent truncation. Compaction runs once after each polling scan, and the container has a 256 MiB memory limit so analysis exhaustion cannot silently expand into the capture path.

Monitor analysis files remain mode `0600`. The container keeps a read-only root filesystem, `no-new-privileges`, `cap_drop: ALL`, a read-only input mount, and no privileged or host-PID mode. It adds only `DAC_READ_SEARCH` so the sidecar can read those per-thread files regardless of the captured task's UID; `DAC_OVERRIDE` is intentionally not granted, and the capability does not authorize writes to the input mount.

## Interfaces and Cardinality

The sidecar listens on port 9109 by default:

```text
GET /healthz
GET /api/v1/snapshot
GET /metrics
```

It also atomically writes `/tmp/nodrop_bpf/analysis.snapshot.json`. The snapshot contains thread, process, and global views. Prometheus contains global series and at most 20 active process views; thread labels are intentionally excluded. Live window series are exported only while the newest source file is fresh (five seconds by default). `nodrop_analysis_latest_window_fresh` and `nodrop_analysis_latest_window_age_seconds` make this boundary visible and prevent a stopped workload from leaving a permanent high-rate alert. Configure it with `NODROP_ANALYSIS_ACTIVE_WINDOW_GRACE_SEC`.

The existing `nodrop_analysis_scope_window_high_rate` gauge remains the exact latest-bucket value. Because one exit flush can reveal several event-time buckets and end with a partial tail, alerting uses the additional `nodrop_analysis_scope_recent_high_rate` gauge. It evaluates fixed bucket timestamps, not list position: with grace `G`, the cutoff is `latest_start - (ceil(G) - 1) * 1s`, and any high-rate scope window at or after that cutoff sets the gauge to `1`. The gauge is omitted when source freshness expires. Runtime acceptance also requires the qualifying window to be newer than the pre-display baseline, so validation history cannot satisfy display readiness.

## Validation

Run static and unit checks with `make demo-check`. Run the full capture-to-dashboard oracle only in a disposable Guest with `make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1`. Acceptance requires valid analysis results, healthy Lua and sidecar state, zero drops, no invariant violation, clean dmesg, and restored module/BPF/VM state.

<!-- Development record: DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
