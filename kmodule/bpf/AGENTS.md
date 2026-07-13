# eBPF Subsystem Instructions

- Follow the root mandatory development-record workflow before modifying this subsystem. Write schema decisions, generated-snapshot provenance, exact commands, payload evidence, and failures to the active record as work proceeds.
- Keep BPF programs verifier-friendly and preserve explicit enter/exit tail-call programs.
- Update the active filler manifest, tail-call implementation, syscall mapping, and schema together.
- Treat `kmodule/bpf/generated/` as a bundled generated snapshot. Do not patch it to bypass its source tables or checks.
- Preserve event parameter order and sizes expected by the typed kfunc builder and monitor parser.
- Avoid reintroducing userspace ring-buffer or raw-event relay paths into the active data path.

Required validation for event or filler changes:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
make build
make smoke VM=kmod-noble-68
```

Add a focused target and smoke under `scripts/tests/` when the generic strict smoke cannot prove the new payload.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](../../docs/development-records/DR-20260713-001-development-workflow-closure.md)
