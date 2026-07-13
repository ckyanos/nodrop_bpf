# Observability

English | [简体中文](observability.zh-CN.md)

The optional observability stack converts NoDrop runtime status into Prometheus metrics and provisions alert rules and Grafana dashboards. It observes the active path without changing the kernel data plane.

## Data Flow

```text
nodrop_bpf status --json + runtime stats file
  -> Python Prometheus exporter
  -> Prometheus
  -> Grafana dashboards and alert rules
```

## Start the Stack

Install and start NoDrop BPF first, then run:

```bash
make demo-up
make demo-check
```

Open:

| Service | URL |
| --- | --- |
| Exporter | `http://localhost:9108/metrics` |
| Prometheus | `http://localhost:9090` |
| Grafana | `http://localhost:3000` |

The bundled local demo provisions Grafana with `admin` / `admin`. Change these credentials before exposing the service outside a local test environment.

## Metric Groups

- Health and readiness: `nodrop_bpf_up`, enabled state, gate, collector liveness, kfunc/threadlet readiness, and invariant state.
- Capture outcomes: seen, emitted, dropped, skipped, and filtered totals.
- Attach and flush behavior: attach outcomes, active threads, and event-exit, process-exit, stop, and watermark flush totals.
- Lua health: status availability, ready state, loads, processed events, callback or field errors, and emitted analysis results.

The exporter continues serving when the status command fails. In that condition, `nodrop_bpf_up` is `0` and `nodrop_bpf_status_error` identifies the scrape failure.

## Alerts and Dashboards

Prometheus provisions alerts for detected drops, gate-down state, collector failure, invariant violations, and a running capture with no events. Grafana includes English and Chinese overview dashboards for capture rate, emit rate, drop rate, active threadlets, flush reasons, and gate health.

A healthy dashboard should show a live exporter target, capture activity for a known workload, and no unexpected increase in drop counters.

## Run the Exporter Directly

```bash
python3 observability/exporter/nodrop_bpf_exporter.py --once
python3 observability/exporter/nodrop_bpf_exporter.py --addr 0.0.0.0 --port 9108
curl http://localhost:9108/metrics
```

The exporter defaults to `nodrop_bpf status --json`, `/tmp/nodrop_bpf/nodrop_bpf_stats.env`, and `0.0.0.0:9108`.

## Stop the Stack

```bash
make demo-down
```

Stopping the observability containers does not change NoDrop's kernel data path. Stop NoDrop separately with `sudo nodrop_bpf stop` when capture is no longer required.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
