# NoDrop BPF Testing

## Workflow Gate

Every mutating task has an active development record before implementation. The record selects the test levels required by the affected `AGENTS.md`, then captures each command, result, evidence path, intentionally omitted test, and final safety state. Validate the workflow metadata with:

```bash
make dev-check
make workflow-heartbeat
make hooks-test
```

`make dev-finalize RECORD=<record-id>` requires concrete validation and risk information before changing a record to `accepted`. Hosted CI validates `Dev-Record` trailers over the complete pull-request commit range and rejects merge while any referenced record remains incomplete. See [Mandatory Development Record Workflow](development-workflow.md).

## Level 1: Deterministic Checks

```bash
make check
make agent-check
```

Coverage:

- active filler manifest;
- generated table snapshot;
- exporter unit tests;
- stable ioctl structure sizes and command numbers;
- every layered `AGENTS.md` file and its `0644` mode;
- repository Skill names, frontmatter, `openai.yaml`, and relative references;
- Hook configuration, development-record template, and historical indexes;
- Python and shell syntax;
- repository Markdown links;
- whitespace errors.

No module is loaded at this level.

## Level 2: Build

```bash
make build
```

Expected artifacts include:

- `build/nodrop`;
- `build/nodrop_bpf_ctl`;
- `build/nodrop_bpf.ko`;
- `build/monitor/monitor`;
- generated BPF object/skeleton artifacts.

A compile-only kernel CI proves compatibility with the selected headers; it does not prove module load, hook activation, or runtime output.

## Level 3: Strict Runtime Smoke

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68
```

The smoke proves:

- module availability;
- `/proc/nodrop_bpf` control path;
- BPF load and attach;
- kfunc and data-plane gate readiness;
- target workload execution;
- expected write payload in a new `.buf` file;
- absence of unexpected noisy events for the strict target;
- final statistics and a clean dmesg interval.

The test may load and unload `nodrop_bpf` inside the Guest. The physical host is limited to libvirt orchestration and artifact collection.

The Lua smoke additionally proves policy propagation through the shared ABI and per-thread proc fd, strict sandboxing, bounded analysis JSONL, health counters, syntax/init/runtime/result failures, the three installed policies, multi-thread state isolation, FP/SSE state restoration boundaries, fixed-path Falco JSONL emission, and preservation of the default `.buf` payload.

## Level 4: Focused Event Smokes

Use the dedicated scripts under `scripts/tests/` for process, filesystem, network, IPC, memory, identity, and vector I/O event groups. New events require a focused smoke when the strict helloworld target cannot prove parameter semantics.

The optional Falco plugin is validated separately with `make -C falco_plugin test` and `make falco-plugin`; those checks do not load a kernel module. `make falco-smoke` performs the full Guest-only acceptance path using Falco userspace with its own kernel driver disabled.

## Level 5: Observability Acceptance

```bash
make demo-up
make demo-check
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

`make demo-check` validates exporter tests and YAML/JSON configuration without a live stack. The VM-backed runtime target verifies exporter metrics, Prometheus target and rules, Grafana dashboard provisioning, runtime counter movement, and zero-drop evidence.

## Level 6: Benchmark

```bash
make bench-smoke VM=kmod-noble-68
make bench VM=<dedicated-performance-vm>
```

The short benchmark runs one NoDrop I/O case in the disposable Guest. The full benchmark requires a dedicated performance VM and the configured comparison-tool artifacts. Module lifecycle operations remain Guest-only.

## VM Boundary

Use the `kmod-noble-68` clean snapshot for every kernel runtime execution, including changes to:

- kfunc registration or signatures;
- ftrace exit handling;
- thread context restoration;
- task work and monitor invocation;
- RCU ownership or teardown;
- module unload behavior.

Archive the exact commit, kernel, config, commands, stdout/stderr, status JSON, verifier log, dmesg delta, and output sample.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
