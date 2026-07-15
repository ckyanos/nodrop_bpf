# NoDrop BPF Observability Demo

The maintained user guide is [Observability](../docs/user/observability.md). This file retains directory-local commands and implementation notes for the stack assets below.

This directory turns NoDrop BPF into a small observability portfolio project:

```text
nodrop_bpf status --json
  -> Python stdlib Prometheus exporter
  -> Prometheus scrape and alert rules
  -> Grafana dashboard

/tmp/nodrop/*.analysis.jsonl
  -> read-only Python stdlib analysis sidecar
  -> atomic JSON snapshot + bounded Prometheus process/global metrics
  -> English and Chinese analysis dashboards
```

The demo does not change the kernel module, BPF programs, kfunc path, or threadlet data path.
It observes the existing active path:

```text
eBPF -> typed kfunc -> nodrop_bpf threadlet -> monitor -> /tmp/nodrop/*.buf
```

## Resume Description

Built an eBPF-based Linux observability pipeline with a Prometheus exporter, Grafana dashboards, and alert rules for kernel event throughput, drop accounting, threadlet flush behavior, and capture-path health.

Keywords: eBPF, Linux kernel module, kfunc, Prometheus, Grafana, alerting, syscall workload validation.

Boundary: this is observability for NoDrop BPF's eBPF sensing and threadlet data path. It is not OS-level resource isolation.

## Quick Start

Build and start NoDrop BPF on the intended Linux target or inside a disposable Guest. Do not load the experimental module on the physical development host:

```bash
cd /root/nodrop_bpf
make build
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
```

If `nodrop_bpf` is already loaded, do not unload or replace it during a normal demo.
Reloading the module is a maintenance-window action because it changes the active kernel path.

Start the observability stack:

```bash
make demo-up
```

Check the stack:

```bash
observability/check_observability_demo.sh
```

Open:

- Prometheus: <http://localhost:9090>
- Grafana: <http://localhost:3000> (`admin` / `admin`)
- Analysis health: <http://localhost:9109/healthz>
- Analysis snapshot: <http://localhost:9109/api/v1/snapshot>
- Analysis metrics: <http://localhost:9109/metrics>
- English dashboard: <http://localhost:3000/d/nodrop-bpf-overview/nodrop-bpf-overview>
- 中文 dashboard: <http://localhost:3000/d/nodrop-bpf-overview-zh/20945fe>
- English analysis dashboard: <http://localhost:3000/d/nodrop-bpf-analysis/nodrop-bpf-analysis>
- 中文分析 dashboard: <http://localhost:3000/d/nodrop-bpf-analysis-zh/nodrop-bpf-analysis-zh>

Run a workload:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=12 \
  sudo -E scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

Then inspect the `NoDrop BPF Overview` dashboard for capture rate, emit rate, drop evidence, active threadlets, flush reasons, and gate status.

For the complete multi-process, multi-thread Analysis dashboard showcase inside a disposable Guest:

```bash
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

This target uses `showcase.lua`, checks the analysis snapshot and metrics, prints Grafana access or tunnel information, and restores the Guest and service state after the hold interval or Ctrl-C.

## Runtime Acceptance

A complete runtime demo requires all of the following evidence:

- Prometheus target `nodrop-bpf-exporter:9108` is `UP`.
- Prometheus target `nodrop-bpf-analysis:9109` is `UP`.
- Grafana auto-loads the English and Chinese Overview and Analysis dashboards.
- `/metrics` includes `nodrop_bpf_seen_total`, `nodrop_bpf_dropped_total`, and `nodrop_bpf_gate`.
- Analysis metrics include sidecar health, generation/process availability, bounded source counts, and aggregated window values.
- A syscall workload changes the capture/emit rate.
- `showcase.lua` produces valid thread, process, and global snapshot views.
- Drop evidence stays green: `nodrop_bpf_dropped_total` does not increase and the smoke output reports `dropped=0`.
- `nodrop_bpf_invariant_violation` remains zero; Lua/runtime/result errors do not increase; dmesg and cleanup remain clean.

`observability/check_observability_demo.sh` verifies exporter and sidecar metrics, both Prometheus targets, alert rules, and all provisioned dashboards. It does not replace the workload smoke because only a workload can prove capture/emit and analysis movement with zero-drop evidence.

Run the full runtime acceptance only during a module maintenance window:

```bash
NODROP_BPF_MAINTENANCE_WINDOW=1 observability/run_runtime_acceptance.sh
```

The full runtime acceptance uses a 12-second smoke by default so Prometheus has time to scrape the running capture path. It also checks the last 30 seconds of Prometheus samples for `seen>0`, `emitted>0`, `dropped=0`, and no invariant violation. Preserve the VM run directory as the acceptance evidence rather than copying large raw captures into Git.

Without `NODROP_BPF_MAINTENANCE_WINDOW=1`, the runtime script refuses to reload a loaded module if the module BTF file is missing.

If `/sys/kernel/btf/nodrop_bpf` is missing, reload the newly installed BTF-enabled module only during a maintenance window, then run:

```bash
ls -l /sys/kernel/btf/nodrop_bpf
scripts/tests/nodrop_bpf_kfunc_selfcheck.sh
```

## Exporter

Run the exporter directly:

```bash
python3 observability/exporter/nodrop_bpf_exporter.py --once
python3 observability/exporter/nodrop_bpf_exporter.py --addr 0.0.0.0 --port 9108
curl http://localhost:9108/metrics
```

Defaults:

- status command: `nodrop_bpf status --json`
- stats file: `/tmp/nodrop_bpf/nodrop_bpf_stats.env`
- listen address: `0.0.0.0:9108`

The exporter keeps serving metrics if NoDrop BPF is stopped or the status command fails. In that case `nodrop_bpf_up` is `0`.

## Analysis Sidecar

Run the read-only sidecar directly:

```bash
python3 observability/aggregator/nodrop_bpf_analysis.py --once
python3 observability/aggregator/nodrop_bpf_analysis.py --addr 0.0.0.0 --port 9109
```

Defaults:

- input: `/tmp/nodrop/*.analysis.jsonl`
- atomic snapshot: `/tmp/nodrop_bpf/analysis.snapshot.json`
- listen address: `0.0.0.0:9109`
- retention: 300 one-second event-time windows
- high-rate threshold: 1000 events/s
- retained fact limit: 50,000
- live-window freshness grace: 5 seconds
- environment prefix: `NODROP_ANALYSIS_`

The JSON API contains complete retained thread, process, and global views. Prometheus exports only global data and the 20 most active processes; thread identities never become metric labels. Live window metrics disappear when the newest source file is older than the configured grace period; `nodrop_analysis_latest_window_fresh` and `nodrop_analysis_latest_window_age_seconds` distinguish a stopped workload from an unhealthy sidecar. A v1-only input, malformed line, unavailable process-start identity, read/write error, or explicit cardinality/fact-limit violation is reported as `degraded` without affecting capture.

`nodrop_analysis_scope_window_high_rate` remains the exact latest one-second bucket. `nodrop_analysis_scope_recent_high_rate` is the bounded alert signal used by Grafana and Prometheus rules: while source data is fresh, it reports whether any scope window inside the most recent `ceil(live-window freshness grace)` fixed event-time buckets crossed the configured threshold. This handles exit-batched files whose final bucket is only a partial tail without retaining a stale alert after freshness expires.

The deterministic sidecar acceptance does not load a module and is safe on the development host:

```bash
observability/run_analysis_acceptance.sh
```

## Metrics

Health and gate:

- `nodrop_bpf_up`
- `nodrop_bpf_enabled`
- `nodrop_bpf_gate`
- `nodrop_bpf_collector_alive`
- `nodrop_bpf_invariant_violation`

Throughput and drop accounting:

- `nodrop_bpf_seen_total`
- `nodrop_bpf_emitted_total`
- `nodrop_bpf_dropped_total`
- `nodrop_bpf_dropped_ring_full_total`
- `nodrop_bpf_dropped_not_ready_total`

Filtering and attach:

- `nodrop_bpf_skipped_total`
- `nodrop_bpf_filtered_total`
- `nodrop_bpf_attach_ok_total`
- `nodrop_bpf_attach_fail_total`

Threadlet and flush:

- `nodrop_bpf_active_threads`
- `nodrop_bpf_threadlet_active_threads`
- `nodrop_bpf_flush_event_exit_total`
- `nodrop_bpf_flush_process_exit_total`
- `nodrop_bpf_flush_stop_total`
- `nodrop_bpf_flush_watermark_total`

## Alerts

Prometheus loads `prometheus/alerts.yml` with:

- `NoDropBpfDropDetected`
- `NoDropBpfGateDown`
- `NoDropBpfCollectorDead`
- `NoDropBpfInvariantViolation`
- `NoDropBpfNoEvents`
- `NoDropAnalysisDegraded`
- `NoDropAnalysisHighRateDetected`

For this project, a green smoke, demo, or benchmark requires all drop categories and invariant violations to be zero. Analysis degradation remains visible evidence; it cannot be used to excuse a core lossless-contract failure.

## Tests

Exporter unit tests:

```bash
python3 -m unittest discover -s observability/exporter -p 'test_*.py'
python3 -m unittest discover -s observability/aggregator -p 'test_*.py'
observability/run_analysis_acceptance.sh
observability/check_observability_demo.sh
NODROP_BPF_MAINTENANCE_WINDOW=1 observability/run_runtime_acceptance.sh
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

Project static checks:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

## Related Development Record

- [DR-20260713-006-history-observability-resource-branch](../docs/development-records/DR-20260713-006-history-observability-resource-branch.md)
- [DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo](../docs/development-records/DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo.md)

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
