# Contributing to NoDrop BPF

## Development Baseline

Use a recursive clone and a Linux system with matching kernel headers and BTF:

```bash
make bootstrap
make build
make check
```

Read the root `AGENTS.md` and the nearest directory-level `AGENTS.md` before changing a subsystem.

## Change Workflow

1. Confirm the current branch, commit, kernel release, headers, BTF, and module state.
2. Make the smallest subsystem-scoped change.
3. Run `make check` and the tests required by the affected `AGENTS.md`.
4. Run kernel-facing tests in a recoverable VM for kfunc, threadlet, exit hook, context restoration, RCU, or module teardown changes.
5. Update the canonical documentation when commands, behavior, ABI, metrics, or validation requirements change.
6. Report commands, kernel version, test results, remaining risks, and artifact paths.

## Definition of Done

- The affected targets build from the intended build directory.
- `make check` and `make agent-check` pass on the host.
- Kernel-facing changes pass `make vm-build VM=kmod-noble-68` and `make smoke VM=kmod-noble-68`; never run their Guest-only internals on the physical host.
- Event schema changes include active/table validation and a payload-specific smoke.
- Kernel data-plane changes include strict runtime smoke and a clean dmesg interval.
- Shared ABI changes update all kernel and userspace consumers and include runtime validation.
- Generated files are updated from their source process and are not edited as an undocumented shortcut.
- Documentation reflects the behavior that was actually verified.

## Module Lifecycle

Inside a disposable Guest, `insmod`, `rmmod nodrop_bpf`, and `modprobe -r nodrop_bpf` are allowed. They are forbidden on the physical host. Scripts that change Guest module state must:

- record the initial module and collector state;
- stop or replace only the state required by the test;
- clean up processes and artifacts created by the test;
- report the final module state;
- preserve logs when cleanup or restoration fails.

## Commit Scope

Keep unrelated formatting, generated output, benchmark artifacts, and local environment files out of commits. Do not commit credentials, private keys, tokens, `.buf` captures, VM images, or large benchmark outputs.
