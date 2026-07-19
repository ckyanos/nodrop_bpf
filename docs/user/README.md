# NoDrop BPF User Guide

English | [简体中文](README.zh-CN.md)

NoDrop BPF provides lossless Linux system-event capture through an eBPF-to-kernel-module pipeline and writes per-thread file output. An optional Lua layer produces structured analysis results, while optional Falco, aggregation, Prometheus, and Grafana integrations connect the capture path to detection and dashboards.

## Start Here

- [Getting Started](getting-started.md): build, install, run a first capture, and open the local web dashboard.
- [Usage](usage.md): choose a capture target, inspect status, and find runtime output.
- [Architecture](architecture.md): understand the data path and ownership model.
- [Lua Policies](lua-policies.md): run bundled policies and consume analysis JSONL.
- [Falco Integration](falco-integration.md): send raw events to Falco through the fixed FIFO bridge.
- [Observability](observability.md): expose capture health and aggregated Lua analysis through Prometheus and Grafana.
- [Overhead](overhead.md)
- [Troubleshooting](troubleshooting.md): diagnose common load, capture, Lua, and integration problems.

## Project at a Glance

```text
syscall tracepoints
  -> eBPF schema and fillers
  -> typed kfunc handoff
  -> nodrop_bpf.ko per-thread buffer
  -> same-thread monitor
  -> /tmp/nodrop/*.buf
       + optional Lua analysis JSONL
         -> optional read-only thread/process/global aggregation
       + optional non-blocking Falco FIFO
```

The primary path does not use a centralized event buffer. Event meaning and parameter order remain in eBPF; the kernel module manages per-thread state, flushing, monitor execution, and lifecycle cleanup.

## Runtime Outputs

| Output | Purpose |
| --- | --- |
| `/tmp/nodrop/*.buf` | Default formatted capture output |
| `/tmp/nodrop/*.analysis.jsonl` | Per-thread Lua analysis results |
| `/tmp/nodrop_bpf/analysis.snapshot.json` | Atomic optional thread/process/global analysis snapshot |
| `/tmp/nodrop.fifo` | Fixed non-blocking raw-event bridge for Falco |
| `sudo nodrop_bpf status --json` | Capture and Lua health status |
| `http://localhost:9108/metrics` | Optional Prometheus exporter endpoint |
| `http://localhost:9109/api/v1/snapshot` | Optional analysis sidecar API |
| `http://localhost:3000` | Optional Grafana web interface |

For a lab-free review, open or download the [sanitized functional smoke evidence](../assets/nodrop-bpf-quick-start-evidence.txt). It shows capture movement, Lua analysis, exact zero-drop/invariant conservation, and stop/cleanup recovery using aggregate fields only.

Maintainers can reproduce the full dashboard flow with `make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 ALLOW_MODULE_RELOAD=1`. That command requires the configured libvirt-backed disposable Guest; success requires live analysis results, healthy Lua and sidecar state, zero drops, zero invariant failures, and restored runtime state.

For source builds, testing, and subsystem changes, see the [Developer Guide](../developer/README.md).

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260718-006-refresh-quick-start-and-project-narrative -->
