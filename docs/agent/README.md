# Agent and repository workflow navigation

This directory is the internal entry point for coding agents and repository maintainers. It is intentionally separate from the user and developer documentation navigation.

## Mandatory sequence

1. Read the root [`AGENTS.md`](../../AGENTS.md) and every applicable nested `AGENTS.md`.
2. Use the [`nodrop-development-workflow`](../../.agents/skills/nodrop-development-workflow/SKILL.md) Skill for every repository-changing task.
3. Create or resume exactly one active task record and pass `make dev-check` before the first change.
4. Load the applicable subsystem Skill before changing or validating that subsystem.
5. Keep commands, results, failures, corrections, artifacts, safety state, omitted tests, and remaining risks current in the active record.
6. Run the selected checks, `make workflow-heartbeat`, and `make dev-finalize` before acceptance.

## Stable workflow locations

These paths are part of the repository automation contract and are not moved by the audience-oriented documentation layout:

- [`docs/development-workflow.md`](../development-workflow.md)
- [`docs/development-record-template.md`](../development-record-template.md)
- [`docs/development-records/`](../development-records/README.md)

The local `.git/nodrop-active-record` file is only a pointer. Repository records are the source of truth.

## Enforcement and feedback

- [Repository Skills](../../.agents/skills/) define subsystem-specific procedures.
- [Tracked Git Hooks](../../.githooks/) enforce active records, commit trailers, staged checks, and push-range checks.
- [`scripts/dev/development_record.py`](../../scripts/dev/development_record.py) validates records, correction promotion, commit associations, and historical inventory.
- Hosted CI verifies the complete change range and requires accepted records before merge.
- Material user corrections receive stable IDs and one promotion disposition: `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason`.

Do not copy credentials, private keys, sensitive command arguments, raw captures, VM images, or large logs into a development record.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
