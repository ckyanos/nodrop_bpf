# NoDrop BPF Roadmap

## Current Focus

- Maintain the typed kfunc and per-thread threadlet path.
- Expand event coverage with payload-specific tests.
- Improve cross-kernel compile and runtime evidence.
- Keep observability and benchmark outputs reproducible.
- Enforce one canonical development record per task or pull request across Agent, Skill, Hook, and CI entry points.
- Harden and document the optional Lua/Falco policy path without changing the primary per-thread data plane.

## Near-Term Work

- Add fixed-kernel build coverage for supported distributions.
- Improve module teardown and context-restoration fault injection in disposable VMs.
- Standardize benchmark environment manifests and result summaries.
- Add documentation and generated-table drift checks as upstream generation tooling evolves.
- Review correction recurrence through `make workflow-heartbeat` and promote repeated lessons into tests, Agent rules, Skills, Hooks, or canonical documentation.

## Out of Scope for the Current Workflow Update

- A new event transport or centralized buffer.
- A public compatibility promise beyond kernels verified by compile and runtime evidence.

New programmable-consumer APIs beyond the current Lua callbacks require a separate architecture decision and end-to-end isolation evidence.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
