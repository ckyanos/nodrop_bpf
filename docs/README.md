English | [简体中文](README.zh-CN.md)

# NoDrop BPF documentation

The documentation is organized by audience. Start with the user guide if you want to build, run, or integrate NoDrop BPF. Use the developer guide when changing the implementation or validating kernel-facing behavior.

## User guide

- [User documentation home](user/README.md)
- [Getting started](user/getting-started.md)
- [Using NoDrop BPF](user/usage.md)
- [Architecture](user/architecture.md)
- [Lua policies](user/lua-policies.md)
- [Falco integration](user/falco-integration.md)
- [Observability](user/observability.md)
- [Overhead](user/overhead.md)
- [Troubleshooting](user/troubleshooting.md)

## Developer guide

- [Developer documentation home](developer/README.md)
- [Build environment](developer/build.md)
- [Repository layout](developer/repository-layout.md)
- [Event development](developer/event-development.md)
- [Kernel and ABI changes](developer/kernel-and-abi.md)
- [Testing](developer/testing.md)
- [VM testing](developer/vm-testing.md)
- [Debugging](developer/debugging.md)
- [Benchmarking](developer/benchmarking.md)

## Architecture decisions

The [architecture decision index](decisions/README.md) records the constraints behind the typed-kfunc handoff, per-thread ownership, and same-thread monitor model. These documents explain decisions; they do not replace the current user or developer guides.

## Maintainer automation

Maintainers and coding agents should use the [Agent and workflow navigation](agent/README.md). It provides the internal workflow, record, correction, Hook, CI, and Skill entry points without placing those implementation details in the human documentation navigation.

Historical material is isolated under [archive/](archive/README.md). It may describe paths or architecture that are no longer current.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
