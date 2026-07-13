---
name: nodrop-event-schema
description: Implement and validate NoDrop BPF syscall, event schema, parameter, active filler, and tail-call changes. Use when adding events, changing event fields or ordering, updating syscall mappings, modifying generated table snapshots, or debugging missing or malformed event payloads.
---

# NoDrop Event Schema

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before schema analysis that will lead to validation or changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, generated-snapshot provenance, and artifact or payload-evidence path. Record parameter-ordering and ABI decisions when they are made.
3. Before completion, record changed consumers, final safety state, unrun tests, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Workflow

1. After the active record is valid, read `AGENTS.md`, `kmodule/bpf/AGENTS.md`, and `docs/developer/event-development.md`.
2. Identify the source table, event type, parameter ABI, syscall mapping, active filler, enter/exit tail programs, and existing focused smoke.
3. Update source definitions before generated snapshot files.
4. Keep parameter order and sizes identical across schema, BPF append operations, typed kfunc submission, and monitor parsing.
5. Run:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
make build
```

6. Add or update a deterministic target under `scripts/tests/` when existing tests cannot prove the payload.
7. Run the focused Guest smoke and `make smoke VM=kmod-noble-68` when the active path changes.
8. Update canonical development/testing documentation and report audit warnings separately from failures.

## Guardrails

- Do not patch `kmodule/bpf/generated/` as an undocumented shortcut.
- Do not reintroduce raw-event, relay, or userspace ring-consumer paths.
- Stop at the first unproven boundary: mapping, filler selection, verifier/load, attach, kfunc builder, commit, monitor parse, or output.
