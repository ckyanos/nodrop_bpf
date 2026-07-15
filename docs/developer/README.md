English | [简体中文](README.zh-CN.md)

# Developer Guide

This section is for people who build, change, test, or investigate NoDrop BPF. It describes the current repository and its engineering constraints. Release phases and internal priority labels are intentionally kept out of the public documentation structure.

## Start here

| Topic | Use it when |
| --- | --- |
| [Build](build.md) | Preparing dependencies, selecting kernel headers/BTF, or producing artifacts |
| [Repository layout](repository-layout.md) | Finding the owner of a component or deciding where a change belongs |
| [Event development](event-development.md) | Adding or changing syscall events, fields, fillers, or mappings |
| [Kernel and ABI](kernel-and-abi.md) | Changing kfuncs, ioctls, shared structures, lifecycle, or teardown |
| [Testing](testing.md) | Selecting the smallest sufficient validation matrix |
| [VM testing](vm-testing.md) | Running any module, BPF, monitor, unload, or runtime acceptance path |
| [Debugging](debugging.md) | Locating the first failing boundary and preserving useful evidence |
| [Benchmarking](benchmarking.md) | Running reproducible smoke or full capture comparisons |
| [Analysis aggregation](analysis-aggregation.md) | Maintaining cross-thread Lua result aggregation, snapshots, metrics, or cardinality bounds |

## System boundary

The primary data path is:

```text
eBPF event builder
  -> typed kfunc
  -> nodrop_bpf.ko per-thread buffer
  -> same-thread monitor
  -> .buf output and optional analysis output
```

Development must preserve these properties:

- event semantics and parameter ordering belong to the schema/eBPF layer;
- the kernel module owns per-thread buffers and must not become a second syscall parser;
- the primary path must not be replaced with a centralized userspace event buffer;
- thread/process exit flushing and same-thread monitor execution remain explicit;
- monitor failure must not corrupt kernel state or context restoration;
- `kmodule/bpf/generated/` is a validated snapshot, not an independent source to patch around its generator.

## Normal change loop

Before the first tracked modification, create or resume one development record for the task or pull request:

```bash
make dev-start TITLE="short task title" TYPE=docs RISK=low
# or
make dev-resume RECORD=DR-YYYYMMDD-NNN-short-task-title
make dev-check
```

Then:

1. Read the root and applicable directory-level `AGENTS.md` files.
2. Record the baseline, scope, success criteria, invariants, and selected tests.
3. Make a subsystem-scoped change and update evidence as work proceeds.
4. Run the checks selected by [Testing](testing.md); run kernel-facing behavior only through [VM testing](vm-testing.md).
5. Record skipped tests and residual risk, run `make workflow-heartbeat`, and finalize the record before merge.

Repository records are the source of truth for commands, failures, corrections, artifacts, and final safety state. Never place credentials, private keys, raw captures, VM images, or large logs in them.

For the enforcement details used by repository tooling, see the [mandatory development workflow](../development-workflow.md).

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
