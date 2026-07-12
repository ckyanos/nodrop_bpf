# NoDrop BPF Roadmap

## Current Focus

- Maintain the typed kfunc and per-thread threadlet path.
- Expand event coverage with payload-specific tests.
- Improve cross-kernel compile and runtime evidence.
- Keep observability and benchmark outputs reproducible.
- Consolidate developer, Agent, and CI entry points.

## Near-Term Work

- Add fixed-kernel build coverage for supported distributions.
- Improve module teardown and context-restoration fault injection in disposable VMs.
- Standardize benchmark environment manifests and result summaries.
- Add documentation and generated-table drift checks as upstream generation tooling evolves.

## Out of Scope for the Current Workflow Update

- Lua runtime or policy execution.
- A new event transport or centralized buffer.
- A public compatibility promise beyond kernels verified by compile and runtime evidence.

Future programmable-consumer work requires a separate architecture decision and implementation project. It must not be documented as an existing capability until source, E2E tests, isolation behavior, and benchmark results are present.
