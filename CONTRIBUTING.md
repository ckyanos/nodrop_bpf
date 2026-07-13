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

Read-only review does not require a development record. Before any tracked code, documentation, test, Skill, Hook, CI, or configuration change:

```bash
make dev-start TITLE="short task title" TYPE=<type> RISK=<risk>
```

Then follow this sequence:

1. Confirm the active record with `make dev-check`, then read the root and nearest subsystem `AGENTS.md` and the applicable Skill.
2. Record the current branch, base commit, kernel, toolchain, worktree, module, VM, and taint baseline.
3. Define success criteria, scope, invariants, selected tests, and expected evidence in the record.
4. Make the smallest subsystem-scoped change, updating the chronological log, decisions, failures, corrections, commands, and artifacts as work proceeds.
5. Run `make check` and the tests required by the affected `AGENTS.md`; perform kernel-facing tests only in a recoverable VM.
6. Update canonical documentation when commands, behavior, ABI, metrics, or validation requirements change.
7. Run `make workflow-heartbeat`, document skipped tests and residual risks, and finalize with `make dev-finalize RECORD=<record-id>`.
8. Commit with exactly one `Dev-Record: <record-id>` trailer. Tracked Hooks add and validate the trailer; CI requires all pull-request records to be `accepted` before merge.

One task or pull request uses one primary record across its related commits. Resume it with `make dev-resume RECORD=<record-id>`. See [Mandatory Development Record Workflow](docs/development-workflow.md) for lifecycle, Hook, CI, correction-promotion, and historical-cutover rules.

`make bootstrap` installs the repository-local Hooks when no conflicting `core.hooksPath` exists. If a different path is configured, bootstrap stops and leaves it unchanged; only an intentional `make hooks-install FORCE=1` may replace it.

## Definition of Done

- The affected targets build from the intended build directory.
- `make check` and `make agent-check` pass on the host.
- Kernel-facing changes pass `make vm-build VM=kmod-noble-68` and `make smoke VM=kmod-noble-68`; never run their Guest-only internals on the physical host.
- Event schema changes include active/table validation and a payload-specific smoke.
- Kernel data-plane changes include strict runtime smoke and a clean dmesg interval.
- Shared ABI changes update all kernel and userspace consumers and include runtime validation.
- Generated files are updated from their source process and are not edited as an undocumented shortcut.
- Documentation reflects the behavior that was actually verified.
- The development record is complete, contains exact validation evidence and intentionally omitted tests, and is `accepted` before merge.
- Every new non-merge commit after the workflow cutover has exactly one valid `Dev-Record` trailer.

## Module Lifecycle

Inside a disposable Guest, `insmod`, `rmmod nodrop_bpf`, and `modprobe -r nodrop_bpf` are allowed. They are forbidden on the physical host. Scripts that change Guest module state must:

- record the initial module and collector state;
- stop or replace only the state required by the test;
- clean up processes and artifacts created by the test;
- report the final module state;
- preserve logs when cleanup or restoration fails.

## Commit Scope

Keep unrelated formatting, generated output, benchmark artifacts, and local environment files out of commits. Do not commit credentials, private keys, tokens, `.buf` captures, VM images, or large benchmark outputs.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](docs/development-records/DR-20260713-001-development-workflow-closure.md)
