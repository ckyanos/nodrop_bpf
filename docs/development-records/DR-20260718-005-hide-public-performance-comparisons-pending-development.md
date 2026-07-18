---
record_id: DR-20260718-005-hide-public-performance-comparisons-pending-development
title: hide public performance comparisons pending development
status: accepted
type: docs
created_at: 2026-07-18T17:53:50Z
updated_at: 2026-07-18T18:18:30Z
branch: observability
base_commit: e7a44f4e6e0b0f762e4771ab77767d3e787affff
completion_commit: SELF
risk_level: low
runtime_validation: documentation-only
benchmark_phase: not-applicable
benchmark_failure_gate: clear
benchmark_blocker: none
benchmark_focused_evidence: pending
benchmark_focused_commit: pending
benchmark_complete_smoke_evidence: pending
benchmark_complete_smoke_commit: pending
benchmark_candidate_commit: pending
---

# Goal and success criteria

Remove measured NoDrop/Sysdig performance-comparison material from public-facing display pages until an explicitly authorized publication task restores it.

Success criteria:

- The root English and Simplified Chinese READMEs contain no visible performance-comparison section, table, result paragraph, or public placeholder.
- The bilingual `results/linux-6.8-x86_64/` landing pages contain no visible performance-result or development-placeholder text.
- The accepted-results marker pair remains only as invisible publisher infrastructure in each root README.
- Internal developer benchmark methodology, retained artifacts, publication code, and historical development records are unchanged.
- Bilingual documentation, Markdown links, and workflow checks pass.

# Scope and invariants

- In scope: the root bilingual READMEs, the bilingual public-result landing pages, the bilingual research indexes that link a legacy performance appendix, Self-Improving correction memory, and this development record.
- Explicitly excluded: developer benchmark methodology, benchmark runners and validators, `scripts/dev/public_results.py`, retained `/srv/kernel-module-lab` evidence, the legacy PDF itself, correction 109 work, kernel/eBPF/runtime files, and public-result generation behavior.
- Preserve the NoDrop architecture and ABI unchanged; do not edit generated files, benchmark evidence, or publication schemas.
- Preserve reciprocal language links and the exact single accepted-results marker pair required by the publisher; the markers must remain non-rendered.
- No Host or Guest module/BPF/collector state may be changed; this is documentation-only.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `e7a44f4e6e0b0f762e4771ab77767d3e787affff` |
| Initial worktree | Clean at the base commit; this active record was then created as the only new repository path. |
| Host environment | Linux 6.8.0-110-generic, x86_64. |
| Toolchain | Python 3.12.3; GNU Make 4.3. |
| Initial Host module/BPF/taint | `./scripts/lab/host-safety-check.sh` passed; no active NoDrop/Sysdig/scap runtime; taint `0`. |
| Initial collector/monitor | No active project collector or monitor on the physical Host. |
| Initial VM/Guest/taint | Not applicable; no VM or Guest runtime action is part of this change. |

# Plan and key decisions

1. Audit public display surfaces and distinguish visible result content from internal benchmark methodology.
2. Remove the root README performance block and clear public result/research landing-page performance links, while retaining only invisible publisher markers and reciprocal language links required by existing tooling.
3. Leave internal benchmark docs, artifacts, validators, publication code, and the legacy PDF itself untouched.
4. Run documentation/workflow checks only; do not build, boot a VM, load modules, or run benchmarks.
5. The user correction at 18:02 UTC supersedes the earlier placeholder plan: no visible “under development” text is permitted. Record the lesson in Self-Improving memory and this record.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-18 17:53 | `make dev-start TITLE="hide public performance comparisons pending development" TYPE=docs RISK=low` | Created and activated this record. |
| 2026-07-18 17:54 | `make dev-check` | Pass: active record validated. |
| 2026-07-18 17:56 | Read-only public-surface audit and `./scripts/lab/host-safety-check.sh` | Confirmed measured percentages are in the root bilingual READMEs; Host safety passed with taint `0`; no runtime state changed. |
| 2026-07-18 18:02 | User correction: “占位说明也不要，就是完全不展示” | Revised scope to remove visible performance sections and placeholders; internal evidence remains retained. |
| 2026-07-18 18:07 | Removed the complete visible performance sections from both root READMEs, cleared both public-result landing-page bodies, removed the maintained research-index link to the legacy performance appendix, and recorded the correction in `/root/self-improving/corrections.md`. | Only non-rendered accepted-results markers and reciprocal language links remain where mechanically required; no benchmark/runtime code or evidence changed. |
| 2026-07-18 18:09 | Ran focused Markdown, bilingual-structure, publisher-contract, whitespace, marker-count, forbidden-visible-text, and active-record checks. | All passed; `scripts.tests.test_public_results` passed 24/24. |
| 2026-07-18 18:15 | Ran `make check`, `make agent-check`, final Host safety, and `make workflow-heartbeat`. | All passed; heartbeat checked 340 correction IDs and recognized `public-performance-display-withdrawal-161` as promoted. |

# Change summary

The root bilingual READMEs no longer render a performance section, comparison table, benchmark command block, result link, or status placeholder. The public-result landing pages now retain only reciprocal language navigation, and the maintained research indexes no longer link the legacy comparison appendix. The exact hidden accepted-results marker pair remains in each root README for publisher compatibility. No interfaces, benchmark contracts, generated outputs, retained evidence, or runtime behavior changed. The user correction is cached in `/root/self-improving/corrections.md` while this repository record remains authoritative.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Active record validated before documentation edits. |
| `./scripts/lab/host-safety-check.sh` | pass | Physical Host has no active NoDrop/Sysdig/scap runtime; taint `0`. |
| `git diff --check` | pass | No whitespace errors in the documentation diff. |
| `python3 scripts/dev/check_documentation_structure.py` | pass | Bilingual documentation structure remains consistent. |
| `python3 scripts/dev/check_markdown_links.py` | pass | Markdown links pass after removing the result/appendix display links. |
| `python3 -m unittest -q scripts.tests.test_public_results` | pass | 24/24 publisher and marker-contract tests passed. |
| Focused forbidden-visible-text and marker-count audit | pass | Target display pages contain none of the removed comparison modes, placeholders, result headings, or appendix links; each root README retains exactly one hidden marker pair. |
| `make check` | pass | Full deterministic repository checks, bilingual structure, Markdown links, ABI layout, and test suites passed. |
| `make agent-check` | pass | 20 development records, history inventory, documentation structure, links, and Agent workflow checks passed. |
| `make workflow-heartbeat` | pass | 340 correction IDs checked; no due correction remains unpromoted. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| public-performance-display-withdrawal-161 | user_correction | The user rejected a visible “under development” placeholder and required the performance comparison to be completely absent from display pages. | The initial interpretation treated a status placeholder as acceptable public content, leaving a visible disclosure the user explicitly did not want. | Remove the entire visible performance block and public result-page prose, unlink the legacy appendix from the research index, retain only invisible publisher markers/language-link infrastructure, and write the lesson to Self-Improving memory. | User correction in this task; final Markdown diff and documentation checks will verify no visible comparison or placeholder remains. | docs; promote into this record and `/root/self-improving/corrections.md`. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

No runtime state has been changed. Final `./scripts/lab/host-safety-check.sh` passed with no active NoDrop/Sysdig/scap runtime and Host taint `0`; no Guest, VM, module, BPF, collector, or generated artifact lifecycle is involved. The initial state is restored exactly by non-intervention.

# Tests not run

- `make build`, `make vm-build`, `make smoke`, `make lua-smoke`, and all benchmark commands: not applicable to a Markdown-only display change.
- Runtime benchmark and VM acceptance remain intentionally unrun; this task changes only display text and hidden publisher markers.

# Risks and follow-up

- Public performance numbers remain hidden until a later explicitly authorized documentation/publication task restores an accepted result block.
- Internal benchmark methodology and evidence remain available to maintainers; this change does not invalidate or reinterpret them.
- The legacy appendix remains retained in repository history but is no longer linked from the maintained research index.
- The existing publisher may later replace the hidden marker block with accepted results; no publisher code is changed here.

# Completion

The requested public-display withdrawal is complete: measured performance comparisons, public-result prose, and the maintained legacy-appendix link were removed from the selected display pages; no visible placeholder was added. Internal benchmark methodology/evidence and publication tooling remain unchanged. Focused checks, `make check`, `make agent-check`, workflow heartbeat, and final safety checks are complete. The record was finalized as `accepted`; `completion_commit: SELF` refers to the commit containing this finalized record.
