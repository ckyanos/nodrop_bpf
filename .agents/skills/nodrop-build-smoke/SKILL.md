---
name: nodrop-build-smoke
description: Build and validate the NoDrop BPF repository from dependency preflight through strict runtime smoke. Use for fresh clones, build failures, release readiness, changes to CMake/Make/Kbuild, or changes affecting the eBPF, kfunc, kernel module, userspace loader, or monitor runtime path.
---

# NoDrop Build and Smoke

## Development record

1. Use `nodrop-development-workflow` to create or resume exactly one active record before bootstrap, build, smoke, or repository changes, then run `make dev-check`.
2. Update the record after every material command with the exact command, result, failure evidence, and artifact or log path. Preserve the first failing build or runtime boundary.
3. Before completion, record the final worktree and module/BPF/collector/VM state, unrun tests, risks, and follow-up work. Run `make workflow-heartbeat`, then finalize the record with `make dev-finalize RECORD=...` only when its acceptance evidence is complete.

## Workflow

1. After the active record is valid, read the root `AGENTS.md` and the nearest subsystem `AGENTS.md` files.
2. Record `git status`, commit, kernel release, architecture, headers/KDIR, BTF, compiler, CMake, and submodule status.
3. Run `make bootstrap` only when dependencies or submodules are not prepared.
4. Run `make check`, then `make build`.
5. For kernel-facing changes, run `make vm-build VM=kmod-noble-68` and `make smoke VM=kmod-noble-68`; the host-side runner owns the recoverable VM lifecycle.
6. For Lua or Falco bridge changes, also run `make lua-smoke VM=kmod-noble-68`; for the Go plugin run its unit test and shared-library build, and use `make falco-smoke VM=kmod-noble-68` when the real Falco rule engine must be proven.
7. Inspect the smoke-reported status, `.buf` payload, final counters, dmesg interval, and final module state.
8. Run `make agent-check` and `git diff --check` before completion.

## Kernel Parameters

Use `NODROP_KERNEL_RELEASE`, `NODROP_KDIR`, and `NODROP_KBUILD_BTF` when building against a fixed kernel tree. Do not claim runtime support from compile-only evidence.

## Module Lifecycle

Module load, unload, and reload are allowed inside the disposable Guest only. The physical host must remain free of project modules and BPF attachments. Preserve and report the initial state, change only the state required for validation, and report cleanup failures.

## Completion Evidence

Report the exact commit, kernel, commands, build artifacts, smoke output, dmesg result, module state, and any tests not run.
