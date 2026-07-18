---
record_id: DR-20260718-006-refresh-quick-start-and-project-narrative
title: refresh quick start and project narrative
status: accepted
type: docs
created_at: 2026-07-18T19:20:33Z
updated_at: 2026-07-18T19:43:38Z
branch: observability
base_commit: 8504aa881c96e6f7f25567c2ee27eadd5b7303eb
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

Refresh the existing bilingual Quick Start and public project entry so a resume reviewer can understand and inspect the functional path without provisioning the private libvirt/Guest lab.

Success criteria:

- The existing root Quick Start and `docs/user/getting-started*` point to a small, sanitized, downloadable functional evidence artifact.
- The evidence path explicitly covers event capture, Lua analysis, the zero-drop/invariant gate, and stop/cleanup recovery without raw identities, host paths, captures, performance data, or private lab details.
- The root bilingual README contains a concise four-part project narrative: super-producer problem, why ordinary ring-buffer/daemon ownership is insufficient, design trade-off, and syscall-audit validation boundary.
- Public pages describe `make demo-showcase` as the maintainer reproduction path and do not imply that an external reader must set up the private lab.
- English/Chinese wording and links remain reciprocal and aligned; no runtime or benchmark behavior changes.

# Scope and invariants

- In scope: `.gitignore`, `README.md`, `README.zh-CN.md`, `docs/user/getting-started.md`, `docs/user/getting-started.zh-CN.md`, `docs/user/README.md`, `docs/user/README.zh-CN.md`, `docs/user/observability.md`, `docs/user/observability.zh-CN.md`, the small sanitized evidence asset under `docs/assets/`, this record, and sanitized Self-Improving correction memory.
- Explicitly excluded: kernel/eBPF/userspace implementation, generated tables, `make demo-showcase` execution, VM/libvirt provisioning, benchmark/Sysdig material, correction-109 investigation, raw captures, private lab logs, and any new public performance claim.
- Preserve the `eBPF -> typed kfunc -> nodrop_bpf.ko per-thread buffer -> same-thread monitor` path, event ABI and parameter ordering, per-thread ownership, exit/stop flushing, and context restoration.
- Do not add a centralized event buffer, edit generated files, load a module or attach BPF on the physical Host, or copy raw Guest identities/paths into public evidence.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `8504aa881c96e6f7f25567c2ee27eadd5b7303eb` |
| Initial worktree | Clean except for this newly created active record. |
| Host environment | Linux 6.8.0-110-generic, x86_64 (physical Host). |
| Toolchain | Python 3.12.3; GNU Make 4.3; no build/runtime toolchain change. |
| Initial Host module/BPF/taint | `./scripts/lab/host-safety-check.sh` passed; no active NoDrop/Sysdig/scap runtime; taint `0`. |
| Initial collector/monitor | No active project collector or monitor on the physical Host. |
| Initial VM/Guest/taint | Not applicable; no VM or Guest runtime action is part of this documentation task. |

# Plan and key decisions

1. Record the existing Quick Start history and current private-lab boundary before editing; update existing pages rather than creating a duplicate `quick_start` page.
2. Add one concise bilingual project narrative to the root README, preserving technical detail below it and avoiding performance, Sysdig, correction-109, or negative maturity labels.
3. Add a compact sanitized transcript asset derived from an accepted functional showcase, then link it from the existing Quick Start, user guide, and observability entry points.
4. Label `make demo-showcase` as the maintainer/disposable-Guest reproduction path; do not run it for this docs-only change.
5. Run documentation, link, whitespace, workflow, and record checks only; record all VM, build, benchmark, and runtime gates as not run.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-18 19:20 | `make dev-start TITLE="refresh quick start and project narrative" TYPE=docs RISK=low`; `make dev-check`. | Created `DR-20260718-006-refresh-quick-start-and-project-narrative`; active record validation passed. |
| 2026-07-18 19:25 | Read current README/Getting Started/User Guide/Observability pages, ADR 0001–0003, architecture docs, and Quick Start history; ran `./scripts/lab/host-safety-check.sh`. | Confirmed an existing Quick Start is present; the low-friction gap is the missing sanitized evidence path, not a missing entry. Host safety passed; taint `0`; no runtime state changed. |
| 2026-07-18 19:27 | User correction was carried forward: update the existing Quick Start; keep the public story focused on the super-producer/audit problem and completed validation boundary; do not publish performance, Sysdig, correction-109, or negative maturity language. | Scope locked to bilingual docs plus a small sanitized evidence asset. |
| 2026-07-18 19:28 | First combined record patch failed exact-context verification; inspected the actual record and diff before retrying in small patches. | No partial hunk was present; record updates continued with exact, ownership-scoped patches. |
| 2026-07-18 19:31 | Added the first sanitized evidence asset patch. | The patch text missed one add-file prefix and was rejected before creating the file; the corrected exact patch then created the transcript. |
| 2026-07-18 19:32–19:37 | Added the bilingual four-sentence project story, lab-free evidence links, maintainer reproduction labels, and the sanitized functional transcript; updated the User Guide and Observability entry points. | Existing Quick Start pages were extended rather than duplicated. The transcript records accepted aggregate capture/Lua/conservation/cleanup fields and hashes only. |
| 2026-07-18 19:38 | Ran focused bilingual structure, Markdown link, whitespace, forbidden-public-copy, and evidence-provenance/sanitization checks. | All passed. Evidence fields and three source hashes match the accepted artifact; no private path, endpoint, VM name, identity value, comparison, crash, or correction token is present. |
| 2026-07-18 19:39 | Audited ignored untracked files before freezing the change. | The repository-wide `*.txt` rule hid the intended evidence asset; added a single exact `.gitignore` exception for this file, with no broader ignore change. |
| 2026-07-18 19:39–19:41 | Ran `make check` and `make agent-check`. | Both passed. Deterministic checks retained the known event-table AUDIT notices; Agent checks validated 21 records, 182 commits, 54 VM runs, 67 documents, bilingual structure, links, and workflow tests. |
| 2026-07-18 19:42–19:44 | Ran `make workflow-heartbeat`, final Host safety/taint/generated-file checks, and prepared the completion section. | Heartbeat passed across 345 correction IDs; Host safety passed with taint `0`; generated files are untouched. One local JavaScript wrapper parse failed because Markdown backticks were embedded in a template literal; no patch ran, and the retry used an ordinary quoted string. |

# Change summary

The existing bilingual Quick Start now offers a lab-free path through a tracked, downloadable, sanitized functional transcript. Root README copy adds the requested super-producer/ownership/design/validated-boundary narrative. User Guide and Observability pages distinguish the external review path from the libvirt-backed maintainer reproduction command. The evidence file contains only aggregate event, Lua, gate, settle, cleanup, source-commit, and hash fields. A narrow `.gitignore` exception tracks that one text asset. No executable interface, ABI, generated output, or runtime behavior changed.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Active record validated before edits. |
| `./scripts/lab/host-safety-check.sh` | pass | Physical Host has no active NoDrop/Sysdig/scap runtime; taint `0`. |
| `python3 scripts/dev/check_documentation_structure.py` | pass | English/Chinese documentation structure remains consistent. |
| `python3 scripts/dev/check_markdown_links.py` | pass | All links, including the new downloadable evidence asset, resolve. |
| `git diff --check` | pass | No whitespace errors. |
| Focused evidence provenance and sanitization script | pass | Aggregate fields and three SHA256 values match accepted source files; forbidden private tokens and identity values are absent. |
| Focused public-copy audit | pass | Modified public entry pages contain no Sysdig, correction-109, SIGSEGV, negative maturity label, or development placeholder. |
| `make check` | pass | Full deterministic repository gate passed; known table AUDIT notices are unchanged. |
| `make agent-check` | pass | 21 records, 182 commits, 54 VM runs, 67 documents, bilingual structure, links, and Agent/workflow tests passed. |
| `make workflow-heartbeat` | pass | PASS: workflow heartbeat checked 346 correction IDs; no due correction remains. |
| `make dev-finalize RECORD=DR-20260718-006-refresh-quick-start-and-project-narrative` | not applicable | Record-state transition command; its finalizer output is captured by the accepted record state. |
| VM/build/benchmark commands | not run | Explicitly excluded from this documentation-only task. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| existing-quick-start-not-missing-162 | user_correction | The user said the project already had Quick Start and required that entry to be updated. | The prior readiness audit conflated “no low-friction evidence artifact” with “no Quick Start entry.” | Update the existing root and `docs/user/getting-started*` pages; do not create or resurrect a duplicate `quick_start`/`docs/start.md` page. | Git history and current page audit recorded above; final link/structure checks will verify the retained entry. | docs; promote to this record and `/root/self-improving/corrections.md`. |
| public-narrative-separate-development-defects-163 | user_correction | The user required resume-facing text to describe the problem, design, and verified syscall-audit boundary without exposing ordinary development bugs or negative maturity labels. | Internal readiness risk notes were being treated as public project copy. | Keep public copy focused on super-producer instability, ownership/design trade-offs, and completed functional evidence; omit performance/Sysdig, correction-109, and defect-status labels. | Bilingual README diff and forbidden-term audit at finalization. | docs; promote to this record and `/root/self-improving/corrections.md`. |
| leading-dash-rg-pattern-164 | lesson | A read-only duplicate-ID audit initially failed because the search pattern began with `-` and was parsed as an option. | The command omitted `rg --` before a leading-dash pattern. | Use `rg -- PATTERN ...` for leading-dash literals; the corrected audit returned no existing 162/163 IDs. | Corrected command at 2026-07-18 19:25. | none-with-reason; transient command syntax lesson, no repository behavior impact. |
| development-record-context-retry-165 | failure | The first multi-section record patch failed exact-context verification. | The patch bundled several distant template replacements and one context block did not match exactly. | Inspected the live record and diff, confirmed no partial application, then split the update into small exact-context patches. | Chronological log above and final record diff. | none-with-reason; the existing root Agent rule already requires this inspection/retry pattern. |
| evidence-asset-add-patch-format-166 | failure | The first add-file patch for the sanitized transcript was rejected as an invalid hunk. | One content line lacked the required `+` prefix in the add-file patch. | Corrected the patch format, verified the file, then audited ignored untracked paths so the asset could be committed. | Tracked `docs/assets/nodrop-bpf-quick-start-evidence.txt`, focused provenance/sanitization PASS, and `.gitignore` exception. | none-with-reason; transient patch formatting error with no product behavior impact. |
| apply-patch-js-template-backtick-167 | failure | A record-update tool wrapper failed to parse before calling `apply_patch`. | Markdown backticks inside a JavaScript template literal terminated the wrapper string. | Retried with an ordinary double-quoted JavaScript string so Markdown backticks remained literal; no repository hunk had run before the retry. | Successful exact record patch and unchanged pre-retry diff. | none-with-reason; orchestration syntax error with no repository behavior impact. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

No runtime state has been changed. The final `./scripts/lab/host-safety-check.sh` passed with Host taint `0`; no Guest/VM/module/collector lifecycle was run. `kmodule/bpf/generated/` is unchanged and the initial Host state is restored exactly.

# Tests not run

- `make bootstrap`, `make build`, `make vm-build`, `make smoke`, `make lua-smoke`, `make demo-runtime`, and `make demo-showcase`: not run because this task changes only bilingual documentation and a static evidence transcript.
- Benchmark and Sysdig commands: not run and explicitly excluded; no performance material is added or restored.

# Risks and follow-up

- The downloadable artifact is a sanitized functional snapshot, not a live lab or a substitute for maintainer runtime reproduction.
- The accepted source evidence predates the current documentation-only commit; the artifact records its source commit and hashes so it is not presented as a fresh runtime claim.
- A future authorized task may add a short recording or refreshed evidence snapshot; that is outside this record.

# Completion

The requested documentation update is complete. The existing bilingual Quick Start now links to a tracked, downloadable sanitized functional transcript; the root README contains the four-part super-producer/ownership/design/validated-boundary narrative; and the User Guide/Observability pages distinguish the lab-free review path from the libvirt-backed maintainer reproduction path. Focused documentation/evidence checks, `make check`, `make agent-check`, the workflow heartbeat, and final Host safety all passed. No VM, module, collector, build, or benchmark command was run. Remaining follow-up is optional refresh of the static artifact or a short recording in a separately authorized task.
