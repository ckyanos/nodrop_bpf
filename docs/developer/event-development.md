English | [简体中文](event-development.zh-CN.md)

# Event Development

## Ownership model

An event change crosses several files, but its semantics have one owner: the source schema and eBPF layer. The expected flow is:

```text
source tables
  -> generated schema snapshot
  -> syscall mapping and active filler manifest
  -> explicit enter/exit tail program
  -> typed kfunc event builder
  -> per-thread kernel buffer
  -> monitor parser
```

The kernel module validates and transports encoded events. It must not implement a second syscall parser or reinterpret parameter order.

## Sources of truth

- `tables/events_table.c`: event definitions and ordered parameters;
- `tables/dynamic_params_table.c`: dynamic parameter variants;
- `tables/flags_table.c`: symbolic flag tables;
- `kmodule/bpf/syscall_table.h`: syscall-to-event/filler mapping;
- `kmodule/bpf/nodrop_bpf_active_fillers.h`: active filler contract;
- `kmodule/bpf/tailcalls/programs.h`: installed tail-call programs;
- `kmodule/bpf/tailcalls/*.bpf.c`: enter/exit filler implementations;
- `kmodule/bpf/generated/`: bundled snapshot derived from the source tables.

The generated directory is checked into the repository so builds do not depend on an external table tree. It is not an independent place to redefine an event.

## Change sequence

1. Define the event name, direction, ordered parameters, sizes, and dynamic-parameter rules in the source tables.
2. Regenerate or update the bundled snapshot using the repository generation process. Preserve its provenance and table audit.
3. Update the syscall mapping, active filler manifest, filler IDs, and tail-call installation as one coherent change.
4. Implement or update the explicit enter and/or exit tail program. Keep it verifier-friendly and use the shared filler helpers.
5. Keep typed-kfunc append order identical to the generated schema and monitor expectations.
6. Update every parser, formatter, status consumer, or policy fixture affected by the field contract.
7. Add a deterministic workload target and focused smoke if the strict hello-world smoke cannot prove the payload.

Do not reuse an existing event only because its binary shape is convenient. Event identity, direction, and parameter meaning must remain explicit.

## Parameter rules

- Parameter order is ABI: append fields in exactly the schema order.
- Use the schema's declared width and signedness; do not rely on implicit C conversion.
- Preserve dynamic parameter tags and their allowed payload variants.
- Bound variable-length reads and handle inaccessible userspace memory explicitly.
- Keep enter-only data on the enter path and result-dependent data on the exit path.
- Verify compatibility across native/compat syscall paths when the mapping includes both.
- Do not silently turn an unsupported field into a plausible zero value.

## Deterministic validation

Run from the repository root:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
make build
```

The active check proves that the manifest, filler identifiers, tail programs, syscall mapping, and loader installation remain aligned. The table check proves that the generated headers and audit describe the source snapshot consistently. Neither proves a runtime payload.

## Payload validation

Use the disposable Guest for runtime evidence:

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
```

When the generic strict target cannot exercise the event, add a focused target and smoke under `scripts/tests/`. The test should make one recognizable call, capture both relevant directions when applicable, and assert:

- event type and direction;
- exact parameter count and order;
- representative values, including the syscall result;
- bounds and formatting for strings or byte buffers;
- absence of unexpected events for a narrowly targeted workload;
- clean dmesg and restored module/collector state.

Keep small, sanitized expected output in tests. Store raw `.buf` evidence outside Git and link it from the development record.

## Review checklist

- Source tables and generated snapshot agree.
- Mapping, active manifest, filler ID, tail program, and loader installation agree.
- Enter/exit semantics and parameter order are unchanged or intentionally migrated.
- The kernel module remains a transport/data-plane component rather than a schema parser.
- A focused runtime test proves any field not covered by strict smoke.
- Build, verifier/load, attach, trigger, commit, monitor, and output boundaries are distinguishable in failure evidence.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
