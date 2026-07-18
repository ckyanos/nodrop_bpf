# Observability

English | [简体中文](observability.zh-CN.md)

The optional observability stack exposes capture health and aggregated Lua analysis without changing NoDrop's kernel data plane. The exporter reads structured runtime status; the analysis sidecar only reads completed per-thread JSONL lines and never acknowledges, deletes, or feeds data back into the capture gate.

## Data Flow

```text
nodrop_bpf status --json + runtime stats file
  -> Prometheus exporter :9108
  -> Prometheus
  -> Overview dashboards and capture alerts

/tmp/nodrop/*.analysis.jsonl
  -> read-only analysis sidecar :9109
  -> /tmp/nodrop_bpf/analysis.snapshot.json
  -> Prometheus
  -> Analysis dashboards and analysis alerts
```

Aggregation is outside the lossless capture path. If the sidecar stops or reports degraded input, core `.buf` capture continues and the condition remains visible as analysis-health evidence.

## Start the Stack

Install and start NoDrop BPF on the intended Linux target or inside a disposable Guest, then run:

```bash
make demo-up
make demo-check
```

`make demo-check` validates exporter and sidecar tests, Prometheus configuration, alert rules, and the English/Chinese Grafana dashboards. It does not create capture traffic by itself.

## Produce Aggregated Analysis

Use the bundled showcase policy when thread, process, and global views are required:

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua
```

`showcase.lua` emits one non-empty record per thread, syscall, and one-second event-time window. The sidecar derives Top syscall counts, result-based error rates, and high-rate state at thread, process, and global scope. Existing per-thread policies remain useful when downstream aggregation is not required.

For a lab-free view of the same acceptance sequence, open or download the [sanitized functional smoke evidence](../assets/nodrop-bpf-quick-start-evidence.txt). It walks through event capture, Lua analysis, the zero-drop/invariant gate, and cleanup recovery without exposing raw captures or lab identities.

For maintainer reproduction in the configured disposable Guest, run:

```bash
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

The target runs a deterministic multi-process, multi-thread workload, prints Grafana access or tunnel information, holds the display for the requested interval, and then restores containers, module/BPF state, taint expectations, and VM state. Ctrl-C follows the same cleanup path.

![Live NoDrop BPF Analysis dashboard](../assets/nodrop-bpf-analysis.png)

This real dashboard was captured after `SHOWCASE READY` in disposable `kmod-noble-68`. It demonstrates live aggregation and visible zero-loss/analysis-health gates.

## Services and Dashboards

| Service or view | URL or path |
| --- | --- |
| Capture exporter | `http://localhost:9108/metrics` |
| Analysis health | `http://localhost:9109/healthz` |
| Analysis snapshot API | `http://localhost:9109/api/v1/snapshot` |
| Analysis metrics | `http://localhost:9109/metrics` |
| Atomic snapshot file | `/tmp/nodrop_bpf/analysis.snapshot.json` |
| Prometheus | `http://localhost:9090` |
| Grafana | `http://localhost:3000` |

The bundled local stack provisions Grafana with `admin` / `admin`; change these credentials before exposing it beyond a local test environment.

The English and Chinese Overview dashboards show capture rate, emit rate, drop evidence, gate health, active threadlets, and flush reasons. The Analysis dashboards add Lua readiness and errors, sidecar health, Global Top 10 syscalls, overall and per-syscall error rates, thread/process/global high-rate state, and a process selector.

## Metrics and Cardinality

The capture exporter includes health, enabled/gate state, collector and kfunc/threadlet readiness, invariant state, capture outcomes, attach results, flush behavior, and Lua status/counters. It continues serving when the status command fails; then `nodrop_bpf_up` is `0` and `nodrop_bpf_status_error` identifies the scrape failure.

The sidecar snapshot retains complete bounded thread, process, and global views for the current capture generation and up to 300 one-second windows by default. Prometheus exports global series and at most 20 active process views; thread identities are intentionally excluded from metric labels. Default limits are 1,024 threads, 256 processes, 512 syscalls, and 50,000 retained window facts.

Live window metrics expire when their source files have not changed for five seconds by default. Check `nodrop_analysis_latest_window_fresh` and `nodrop_analysis_latest_window_age_seconds` when a dashboard has no current rate series. Historical windows remain in the bounded JSON snapshot; stale values are not kept alive as current Prometheus alerts.

`nodrop_analysis_scope_window_high_rate` describes only the latest event-time bucket. Exit-flushed thread files can publish several fixed one-second buckets at once, and the last bucket can be a legitimate partial tail. The dashboard and alert therefore use `nodrop_analysis_scope_recent_high_rate`: while the source is fresh, it is `1` when any scope window in the most recent `ceil(active_window_grace_sec)` event-time buckets crossed the unchanged 1,000 events/s threshold. This bounded recent signal expires with the same freshness gate; it does not turn retained history into a permanent alert.

Version 1 result rows, malformed or oversized lines, unavailable process identity, read/snapshot errors, and explicit limit violations make analysis status `degraded`. Valid rows remain available, but missing identity is never presented as exact process aggregation.

## Zero-Loss Acceptance

A successful runtime demonstration must prove all of the following together:

- a known workload increases `seen` and `emitted` and produces `showcase.lua` results;
- every drop category remains zero and `nodrop_bpf_invariant_violation` remains zero;
- Lua is ready, events are processed, and Lua/runtime/result error counters do not increase;
- the sidecar is available, not degraded, and exposes thread, process, and global views;
- Grafana loads both dashboard languages and Prometheus reports both scrape targets up;
- dmesg contains no new warning, BUG, panic, or verifier failure, and cleanup restores the declared module and VM state.

Any nonzero drop or invariant failure violates NoDrop's lossless contract and fails acceptance. A healthy dashboard alone is not sufficient evidence without workload movement and zero-drop proof.

## Run Components Directly

```bash
python3 observability/exporter/nodrop_bpf_exporter.py --once
python3 observability/exporter/nodrop_bpf_exporter.py \
  --addr 0.0.0.0 --port 9108
curl http://localhost:9108/metrics
```

```bash
python3 observability/aggregator/nodrop_bpf_analysis.py --once
python3 observability/aggregator/nodrop_bpf_analysis.py \
  --addr 0.0.0.0 --port 9109
curl http://localhost:9109/api/v1/snapshot
```

The sidecar defaults to `/tmp/nodrop` input, `/tmp/nodrop_bpf/analysis.snapshot.json` output, a 1,000 events/s high-rate threshold, a five-second live-window grace period, and the `NODROP_ANALYSIS_` environment prefix.

## Stop the Stack

```bash
make demo-down
```

Stopping the observability containers does not change NoDrop's kernel data path. Stop capture separately with `sudo nodrop_bpf stop` when it is no longer required.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence, DR-20260718-006-refresh-quick-start-and-project-narrative -->
