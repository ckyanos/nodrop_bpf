English | [简体中文](testing.zh-CN.md)

# Testing

## Select tests by changed behavior

Every mutating task records the commands run, exact result, evidence path, intentionally omitted checks, and final safety state. A later success does not erase an earlier failure; preserve the first failing boundary and the evidence for its resolution.

| Change area | Minimum validation |
| --- | --- |
| Documentation or workflow | `make check`, `make agent-check` |
| Build/CMake/Kbuild | `make check`, `make build`; VM build/runtime when target behavior changes |
| Event tables or fillers | active check, table check, build, strict smoke, focused payload smoke |
| Loader, control, or status | build, deterministic checks, command/status tests, strict smoke for runtime changes |
| kfunc, threadlet, exit hook, RCU, monitor | VM build and strict smoke in a disposable Guest |
| Lua or Falco monitor path | VM build, strict smoke, Lua smoke, and applicable Falco checks |
| Observability | exporter/config tests, `make demo-check`, runtime acceptance when semantics change |
| Benchmark method | `make bench-smoke` before the full benchmark |

## Deterministic checks

```bash
make check
make agent-check
```

These checks cover source/schema consistency, active fillers, ABI layouts and ioctl numbers, exporter unit tests, Python and shell syntax, Markdown links, development workflow metadata, Agent/Skill structure, and whitespace. They do not load the module or prove verifier, attach, workload, or output behavior.

For event schema changes, also run the checks directly so failures are easy to attribute:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

## Build validation

```bash
make build
```

Confirm the intended loader, control tool, kernel module, monitor, and BPF artifacts were produced. A compile-only CI result is compatibility evidence for the selected headers, not runtime acceptance.

## Strict runtime smoke

All kernel runtime commands below are entered on the physical host but execute inside the disposable Guest:

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
```

Strict smoke should prove module availability, the `/proc/nodrop_bpf` control path, BPF load/attach, kfunc and gate readiness, workload execution, expected output in a new `.buf`, final statistics, clean dmesg, and restored state.

Use `ALLOW_MODULE_RELOAD=1` only when the test intentionally replaces an existing Guest module and records the initial/final state.

## Focused event tests

The strict hello-world target is deliberately narrow. Use or add scripts under `scripts/tests/` for filesystem, process, network, IPC, memory, identity, vector I/O, and other event groups. A focused test should make the payload deterministic and assert field meaning, not merely count any event.

## Lua and Falco

For monitor/Lua behavior:

```bash
make lua-smoke VM=kmod-noble-68
```

The Lua smoke covers policy propagation, strict sandbox behavior, lifecycle and failure isolation, bounded analysis JSONL, health counters, installed policies, multi-thread state isolation, FP/SSE restoration boundaries, and preservation of default `.buf` output.

For the optional Falco integration:

```bash
make -C falco_plugin test
make falco-plugin
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
```

Plugin unit/build checks do not load a kernel module. `falco-smoke` runs the end-to-end Guest path with Falco's own kernel driver disabled.

## Observability acceptance

```bash
make demo-check
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

`make demo-check` validates exporter tests and Prometheus/Grafana configuration without requiring a kernel runtime. Runtime acceptance is required when metric or status semantics change.

## Benchmark validation

```bash
make bench-smoke VM=kmod-noble-68
make bench VM=performance-vm
```

Use the short benchmark as a functional/performance regression gate. Use a controlled, dedicated VM for claims or comparisons. See [Benchmarking](benchmarking.md).

## Required evidence

For runtime tests, retain or record:

- commit and dirty state, Guest kernel/config and toolchain;
- VM and snapshot, exact command and environment overrides;
- initial/final module, collector, BPF, taint, and VM state;
- status JSON, relevant verifier output, dmesg delta, and output sample;
- durable log/artifact directory and outcome;
- every skipped test and reason.

Mark a test `failed` or `unknown` when evidence is incomplete. Do not infer a pass from a different mode or a later successful run.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
