# Changelog

All notable workflow and user-facing changes are recorded here.

## Unreleased

### Added

- Unified Make targets for bootstrap, build, deterministic checks, strict smoke, observability, benchmark, install, and Agent completion checks.
- Explicit CMake inputs for kernel release, Kbuild directory, and kernel BTF.
- Repository and subsystem `AGENTS.md` files.
- Canonical architecture, development, runbook, testing, benchmark, observability, roadmap, and ADR documentation.
- Repository Skills for build/smoke, event schema work, kernel debugging, and benchmark execution.
- Layered hosted, kernel-build, and self-hosted runtime CI workflows.
- VM-first runtime orchestration with clean-snapshot restore, Guest guards, host safety preflight, evidence collection, and final-state verification.

### Changed

- Fixed the musl bootstrap script to use Bash consistently and quote filesystem paths.
- Consolidated developer commands around Make and `scripts/dev/` entry points.

### Compatibility

- Existing Make targets remain available as aliases.
- Existing documentation paths point to the new canonical documents.
