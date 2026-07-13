# NoDrop BPF Observability

The observability stack exports `nodrop_bpf status --json` and the runtime stats file as Prometheus metrics, then provisions Prometheus alerts and Grafana dashboards.

```text
nodrop_bpf status --json
  -> Python standard-library exporter
  -> Prometheus
  -> Grafana dashboards and alert rules
```

It observes the active BPF/kfunc/threadlet path and does not modify the kernel data plane.

## Start and Check

Install and start NoDrop BPF first, then run:

```bash
make demo-up
make demo-check
```

Endpoints:

- exporter: `http://localhost:9108/metrics`;
- Prometheus: `http://localhost:9090`;
- Grafana: `http://localhost:3000`.

## Runtime Acceptance

```bash
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1 DURATION_SEC=12
```

Runtime acceptance verifies:

- Docker and Compose prerequisites are provisioned only inside the disposable Guest;
- when the host exposes a loopback HTTP proxy, the VM runner forwards it only for the test SSH session; Docker uses a configurable registry mirror by default;
- exporter metrics are available;
- Prometheus sees the exporter target;
- alert rules and Grafana dashboards load;
- a strict syscall workload moves seen/emitted counters;
- drop evidence remains zero;
- kfunc BTF/self-check requirements pass.

## Metric Groups

- Health: `up`, enabled state, gate, collector liveness, invariant violations.
- Capture: seen, emitted, drops, skipped, filtered.
- Attach: attach success and failure.
- Threadlet: active threads and flush reasons.
- Lua: status availability, ready state, loads, processed events, callback/field/result errors, and emitted analysis results.

Run exporter unit tests with:

```bash
python3 -m unittest discover -s observability/exporter -p 'test_*.py'
```

Stop the stack with:

```bash
make demo-down
```

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
