English | [简体中文](repository-layout.zh-CN.md)

# Repository Layout

## First-party components

| Path | Responsibility |
| --- | --- |
| `tables/` | Source event, dynamic-parameter, and flag tables |
| `kmodule/bpf/` | eBPF entry points, syscall mappings, active filler manifest, tail-call programs, and generated table snapshot |
| `include/nodrop_bpf/` | Shared kernel/userspace ioctl, Lua-status, common-definition, and threadlet ABI |
| `kmodule/nodrop_bpf/` | Kernel module, typed kfunc provider, per-thread data plane, monitor scheduling, and teardown |
| `user/` | libbpf loader, runtime filters, attachment lifecycle, and statistics |
| `scripts/ctrl/` | Control/status CLI implementation |
| `monitor/` | Static PIE same-thread event consumer, parser, output, and Lua runtime integration |
| `scripts/lua/` | Installed examples, per-thread policies, `showcase.lua`, smoke policy, and negative-test policies |
| `scripts/tests/` | Deterministic checks, workload targets, focused event smokes, runtime acceptance, latency-isolation workload, and benchmark drivers |
| `scripts/dev/` | Developer entry-point scripts used by Make targets |
| `scripts/lab/` | Host/Guest orchestration and Guest safety guard |
| `falco_plugin/` | Optional Falco source/extractor plugin and rules |
| `observability/` | Capture exporter, read-only analysis sidecar, Prometheus rules/configuration, bilingual Grafana provisioning, and runtime acceptance |
| `benchmark/` | Legacy workload assets and setup helpers used by performance experiments |
| `docs/` | User, developer, Agent/workflow, decision, research, and archive documentation |

## Bundled dependencies

`libbpf/`, `bpftool/`, `blazesym/`, `musl/`, `lua/`, and `vmlinux.h/` are bundled dependency trees or source snapshots. Do not mix broad dependency formatting or upgrades into an unrelated feature change. Preserve submodule provenance and update lockfiles or metadata with the dependency change.

`build/` and alternate `BUILD_DIR` paths contain generated build output and are not sources of truth.

## Where a change belongs

| Change | Primary locations | Coupled locations |
| --- | --- | --- |
| Event name, fields, or parameter order | `tables/`, `kmodule/bpf/` | generated snapshot, monitor schema consumers, payload tests |
| Syscall mapping or filler implementation | `kmodule/bpf/syscall_table.h`, active manifest, `tailcalls/` | loader installation and focused tests |
| ioctl or shared status field | `include/nodrop_bpf/` | kernel module, loader/ctl, exporter, ABI checks, runtime tests |
| Typed kfunc or buffer lifecycle | `kmodule/nodrop_bpf/` | eBPF caller, shared ABI, VM teardown tests |
| Filter or attach behavior | `user/` | CLI/status, strict runtime smoke |
| Event parsing or output | `monitor/` | schema headers, `.buf`/analysis tests, context-restoration checks |
| Lua policy behavior | `scripts/lua/`, `monitor/` when API changes | Lua VM smoke and status counters |
| Analysis aggregation, metrics, or dashboards | `observability/` | Lua result contract, status JSON contract, cardinality tests, and demo acceptance |
| Lua benchmark method | `scripts/tests/`, `scripts/dev/` | workload assets, result schema, VM runner, and benchmark documentation |

## Architectural ownership

The schema/eBPF layer decides what an event means and in which order parameters are encoded. The typed kfunc and kernel module validate and store that event in the calling thread's buffer. The same-thread monitor parses and emits it. Moving parsing into the kernel module or adding a centralized relay to the primary path breaks this ownership model.

The optional analysis sidecar belongs under `observability/aggregator/`. It consumes completed per-thread JSONL after monitor output, derives bounded thread/process/global views, writes an atomic snapshot, and exports low-cardinality metrics. It must remain read-only and outside the capture gate; it is not a destination for raw kernel events.

`kmodule/bpf/generated/` is a bundled, audited snapshot derived from source tables. Update it through the repository generation process and validate both its table audit and active filler manifest. A direct patch that only makes generated output agree with code is not a complete schema change.

## Generated and retained artifacts

Keep source, small fixtures, metadata, and reports in Git. Keep the following outside Git unless a task explicitly defines a small, sanitized fixture:

- `.buf`, `.scap`, and raw event captures;
- VM disks, snapshots, and crash dumps;
- full benchmark output and large service logs;
- credentials, SSH keys, tokens, or host-specific secrets.

Development records should link durable artifact paths and hashes instead of copying large evidence into the repository.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
