# Changelog

All notable workflow and user-facing changes are recorded here.

## Unreleased

### Added

- Mandatory one-task/PR development records with a validated template, active-record lifecycle, correction promotion, historical inventory, and related-record links from canonical documentation.
- Repository-local Git Hooks and hosted CI enforcement for `Dev-Record` commit trailers and accepted pull-request records.
- Make entry points for `dev-start`, `dev-resume`, `dev-check`, `dev-finalize`, `workflow-heartbeat`, `hooks-install`, `hooks-test`, and `history-audit`.
- Eight historical milestone records plus exhaustive inventories for 182 commits, 54 archived VM-run metadata files, and canonical documentation, without rewriting Git history or copying large VM artifacts.
- Unified Make targets for bootstrap, build, deterministic checks, strict smoke, observability, benchmark, install, and Agent completion checks.
- Explicit CMake inputs for kernel release, Kbuild directory, and kernel BTF.
- Repository and subsystem `AGENTS.md` files.
- Canonical architecture, development, runbook, testing, benchmark, observability, roadmap, and ADR documentation.
- Repository Skills for build/smoke, event schema work, kernel debugging, and benchmark execution.
- Layered hosted, kernel-build, and self-hosted runtime CI workflows.
- VM-first runtime orchestration with clean-snapshot restore, Guest guards, host safety preflight, evidence collection, and final-state verification.
- Optional same-thread Lua 5.4 policy execution with `--lua`, event field access, lifecycle callbacks, and a VM-backed `make lua-smoke` acceptance test.
- Optional Falco source/extractor plugin and non-blocking JSONL FIFO bridge.
- VM-backed `falco-smoke` workflow that verifies the official Falco package key, installs pinned Falco userspace with `FALCO_DRIVER_CHOICE=none`, builds the plugin, and proves a rule trigger without leaving a Falco kernel driver active.
- Selectable `VM_SNAPSHOT` runner input and an idempotent Guest Falco provisioner, allowing the generic `clean` baseline and the preinstalled `falco-clean` baseline to coexist.

### Changed

- Fixed the musl bootstrap script to use Bash consistently and quote filesystem paths.
- Consolidated developer commands around Make and `scripts/dev/` entry points.
- Increased the monitor heap and preserved traced-thread FP/SSE state around Lua execution.

### Compatibility

- Existing Make targets remain available as aliases.
- Existing documentation paths point to the new canonical documents.
- The shared enable/status ioctl structures now include Lua policy metadata, and ioctl 12 exposes the current policy to the same-thread monitor. Kernel module, loader, control CLI, and monitor must be upgraded together.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](docs/development-records/DR-20260713-001-development-workflow-closure.md)
