# NoDrop BPF Observability Demo

The maintained user guide is [Observability](../docs/user/observability.md). This file retains directory-local commands and implementation notes for the stack assets below.

This directory turns NoDrop BPF into a small observability portfolio project:

```text
nodrop_bpf status --json
  -> Python stdlib Prometheus exporter
  -> Prometheus scrape and alert rules
  -> Grafana dashboard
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
docker compose -f observability/docker-compose.yml up
```

Check the stack:

```bash
observability/check_observability_demo.sh
```

Open:

- Prometheus: <http://localhost:9090>
- Grafana: <http://localhost:3000> (`admin` / `admin`)
- English dashboard: <http://localhost:3000/d/nodrop-bpf-overview/nodrop-bpf-overview>
- 中文 dashboard: <http://localhost:3000/d/nodrop-bpf-overview-zh/20945fe>

Run a workload:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=12 \
  sudo -E scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

Then inspect the `NoDrop BPF Overview` dashboard for capture rate, emit rate, drop rate, active threadlets, flush reasons, and gate status.

## Runtime Acceptance

A complete runtime demo requires all of the following evidence:

- Prometheus target `nodrop-bpf-exporter:9108` is `UP`.
- Grafana auto-loads the `NoDrop BPF Overview` dashboard.
- `/metrics` includes `nodrop_bpf_seen_total`, `nodrop_bpf_dropped_total`, and `nodrop_bpf_gate`.
- A syscall workload changes the capture/emit rate.
- Drop evidence stays green: `nodrop_bpf_dropped_total` does not increase and the smoke output reports `dropped=0`.

`observability/check_observability_demo.sh` verifies the exporter metrics, Prometheus target, alert rules, and Grafana dashboard.
It does not replace the workload smoke because only the workload can prove capture/emit movement and `dropped=0`.

Run the full runtime acceptance only during a module maintenance window:

```bash
NODROP_BPF_MAINTENANCE_WINDOW=1 observability/run_runtime_acceptance.sh
```

The full runtime acceptance uses a 12-second smoke by default so Prometheus has time to scrape the running capture path.
It also checks the last 30 seconds of Prometheus samples for `seen>0`, `emitted>0`, and `dropped=0`.
The latest local acceptance run passed with strict smoke `seen=12`, `emitted=12`, `dropped=0`, and Prometheus sample `seen=166`, `emitted=166`, `dropped=0`.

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

For this project, a green smoke or benchmark requires drop evidence: `dropped_total=0` or equivalent `dropped=0`.

## Tests

Exporter unit tests:

```bash
python3 -m unittest discover -s observability/exporter -p 'test_*.py'
observability/check_observability_demo.sh
NODROP_BPF_MAINTENANCE_WINDOW=1 observability/run_runtime_acceptance.sh
```

Project static checks:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

## Related Development Record

- [DR-20260713-006-history-observability-resource-branch](../docs/development-records/DR-20260713-006-history-observability-resource-branch.md)

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
