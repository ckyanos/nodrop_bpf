---
record_id: DR-20260713-012-bilingual-documentation-structure-reorganization
title: Bilingual documentation structure reorganization
status: accepted
type: docs
created_at: 2026-07-13T17:58:52Z
updated_at: 2026-07-13T19:07:00Z
branch: observability
base_commit: 6b0c2b23b75b134a67fd48249eb01a6bb4fed327
completion_commit: SELF
risk_level: medium
runtime_validation: host_only_documentation_and_workflow_checks
---

# Goal and success criteria

Reorganize the project documentation around its human audiences while preserving the mandatory Agent development-record workflow. The public project and documentation entry points must support explicit English and Simplified Chinese switching; internal workflow material must remain discoverable without dominating the user-facing navigation.

Success criteria:

1. The root project entry and every canonical page under `docs/user/` and `docs/developer/` have paired English and Simplified Chinese versions with reciprocal language links.
2. `docs/README.md` and its Chinese counterpart clearly separate user, developer, architecture-decision, and Agent/workflow material.
3. `docs/development-workflow.md`, `docs/development-record-template.md`, and `docs/development-records/` retain their existing paths and behavior.
4. `CONTRIBUTING.md` and `CHANGELOG.md` are removed, no `CITATION.cff` is introduced, and their useful current content is retained in the appropriate developer or historical documentation where needed.
5. P0/P1/P2 milestone language is absent from the primary public presentation and remains only in development records or archived internal material.
6. All repository links, canonical-document inventory entries, Agent/Skill references, and workflow checks agree with the new structure.
7. Documentation/workflow validation passes with no host or Guest runtime state changes.
8. Public positioning states that NoDrop BPF is a lossless capture pipeline; any drop or invariant failure is presented as a violation of that contract rather than an acceptable steady-state outcome.

# Scope and invariants

- In scope: root README language entry points; the canonical documentation tree; documentation links in repository-local READMEs, Agent instructions, and Skills; canonical-document inventory and its deterministic checks; removal of the two unnecessary root documents.
- In scope: new bilingual user and developer navigation plus migration, consolidation, or archival of the current architecture, startup, runbook, testing, benchmark, observability, event-development, and roadmap material.
- Out of scope: source code, build behavior, ABI, event schema, generated BPF tables, runtime semantics, Grafana assets, benchmark execution, VM/kernel testing, release tagging, and Git history rewriting.
- Preserve the `eBPF -> typed kfunc -> per-thread buffer -> same-thread monitor` architecture and all existing runtime statements; documentation must not claim unverified support.
- Preserve the three fixed development-workflow paths and the one-task/PR record contract. Any check-script or Skill path update must be covered by host-only deterministic tests.
- Do not add credentials, raw captures, VM images, large logs, or generated runtime artifacts. No experimental module or project BPF program may be loaded on the physical host.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `6b0c2b23b75b134a67fd48249eb01a6bb4fed327` |
| Initial worktree | Clean; only this record was created after the baseline check. |
| Host environment | Ubuntu 24.04.4 LTS, Linux `6.8.0-110-generic`, x86-64 |
| Toolchain | GCC 13.3.0; CMake 3.28.3; Python 3.12.3; Git 2.43.0; GNU Make 4.3 |
| Initial Host module/BPF/taint | Host taint `0`; `nodrop_bpf` not loaded; no project BPF program reported by `bpftool prog show`. |
| Initial collector/monitor | No NoDrop collector or monitor process running; the inspection command matched only its own shell. |
| Initial VM/Guest/taint | `kmod-noble-68` shut off; Guest kernel and taint not queried because this documentation-only task does not start the VM. |

# Plan and key decisions

1. Inventory current documents, hard-coded references, canonical inventory entries, and audience overlap before moving content.
2. Keep English as the default `*.md` canonical page and add paired `*.zh-CN.md` pages; every human-facing pair receives reciprocal language links.
3. Keep `docs/development-workflow.md`, `docs/development-record-template.md`, and `docs/development-records/` at their current physical paths. Add `docs/agent/README.md` as navigation rather than relocating the workflow implementation.
4. Make the root README a concise project presentation and route detailed material through `docs/user/` and `docs/developer/`; development records remain outside the primary user navigation.
5. Remove `CONTRIBUTING.md` and `CHANGELOG.md` in the same change that updates required-file checks, canonical inventory, and inbound links. Do not add `CITATION.cff`.
6. Move milestone-oriented roadmap and acceptance material out of the public navigation; preserve historical truth in accepted development records or an explicitly archived page.
7. Run host-only documentation, Agent, workflow, Hook, history-inventory, and whitespace checks. Do not run build or VM runtime tests because no executable behavior is in scope.
8. Use lossless capture as the public product contract. Keep drop/invariant counters visible as evidence of a contract violation, while distinguishing intentional filtering or skipping decisions from loss.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-13 17:58 | Ran `make dev-check` before repository changes. | Failed as designed because no active record existed; no repository content was modified by the check. |
| 2026-07-13 17:58 | Ran `make dev-start TITLE="Bilingual documentation structure reorganization" TYPE=docs RISK=medium`. | Created this record and `.git/nodrop-active-record`. |
| 2026-07-13 17:59 | Ran `make dev-check`. | PASS: active record is this `in_progress` record. |
| 2026-07-13 18:00 | Captured branch, commit, worktree, host/toolchain, module/BPF/collector/taint, and VM power-state baseline. | Clean base at `6b0c2b2`; host taint `0`; module/BPF/collector absent; VM shut off. |
| 2026-07-13 18:01 | Inventoried root/docs files and searched current canonical-path references. | Confirmed workflow path constants and checks require the three fixed workflow locations; identified synchronized removals required for `CONTRIBUTING.md` and `CHANGELOG.md`. |
| 2026-07-13 18:05 | Locked the audience and language layout. | English remains the default `*.md`; Simplified Chinese uses paired `*.zh-CN.md`; Agent/workflow material is separated from the public project entry. |
| 2026-07-13 18:08 | Replaced the root project presentation, added bilingual documentation portals, added Agent/ADR/archive/research navigation, and moved `Appendix.pdf` under `docs/research/`. | Root presentation no longer exposes record/Hook internals or milestone stages; the legacy appendix no longer occupies the repository root. |
| 2026-07-13 18:12 | Added the paired `docs/user/` guide and removed superseded root/docs wrappers and duplicate canonical pages. | User documentation now covers getting started, usage, architecture, Lua, Falco, observability, and troubleshooting in both languages. |
| 2026-07-13 18:17 | Added `scripts/dev/check_documentation_structure.py` and connected it to `make check` and `make agent-check`; updated Agent rules, workflow guidance, canonical discovery, component links, and affected Skill references. | The workflow now enforces page pairing, reciprocal top links, stable workflow paths, and the absence of internal P0/P1/P2 labels from public pages. |
| 2026-07-13 18:21 | Completed the paired `docs/developer/` guide and synchronized the canonical inventory to 62 unique documents. | Developer documentation now covers build, layout, event work, kernel/ABI changes, testing, VM safety, debugging, and benchmarking in both languages. |
| 2026-07-13 18:24 | Attempted to apply a prepared multi-file inventory patch after the shared inventory had changed. | The patch reported stale context. Because earlier hunks of a failed multi-file patch may already be present, the actual diff and JSON were reread before reconciliation; the inventory contained 62 valid unique mappings. |
| 2026-07-13 18:27 | Ran `python3 scripts/dev/check_documentation_structure.py`, `python3 scripts/dev/check_markdown_links.py`, and `python3 scripts/dev/development_record.py history-audit --lab-root /nonexistent --allow-missing-lab`. | Structure PASS; history audit PASS with 182 commits, 54 VM runs, and 62 documents; Markdown link checking failed with `FileNotFoundError` because deleted tracked Markdown remained in the Git index. |
| 2026-07-13 18:29 | Updated the Markdown link checker and added `scripts/tests/test_markdown_links.py`. | Deleted tracked paths are skipped while existing documents still report missing link targets; the focused and full validation results are recorded below. |
| 2026-07-13 18:29 | Ran `make check`, then `make agent-check`. | `make check` passed. `make agent-check` failed in its mode loop because cached path enumeration returned deleted `docs/BENCHMARK_FLOW.md`, which was passed directly to `stat`. |
| 2026-07-13 18:35 | Added an existence guard to the Agent file-mode scan and a static assertion preserving that guard. | Ready for the full `make agent-check` rerun against the live documentation-deletion worktree. |
| 2026-07-13 18:35 | Ran focused link tests, link/structure checks, history audit, and Skill validation. | All focused checks passed; all three updated repository Skills passed `quick_validate.py`. |
| 2026-07-13 18:35 | Ran `make dev-check`, `make workflow-heartbeat`, `make hooks-test`, `make history-audit LAB_ROOT=/srv/kernel-module-lab`, and `git diff --check`. | All passed; heartbeat checked 39 correction IDs, Hooks ran 13 tests, and the full lab audit verified 182 commits, 54 VM runs, and 62 documents. |
| 2026-07-13 18:36 | Reran `make check` and `make agent-check` after all checker and workflow changes. | Both passed; the Agent check validated the live tracked-deletion case, records, inventory, bilingual structure, links, Skills, Hooks, CI, and Guest safety guard. |
| 2026-07-13 18:36 | Captured final host and VM safety state. | Host taint `0`; module/BPF/collector/monitor absent; `kmod-noble-68` shut off; generated BPF snapshot unchanged. |
| 2026-07-13 18:39 | Requested an independent read-only review of the bilingual public documentation. | The review found an over-broad host-safety guarantee, direct workflow-record links in the main portal, a missing driverless Falco flag, an incomplete x86-64/bootstrap prerequisite contract, and misleading durability wording for `/tmp` output. |
| 2026-07-13 18:40 | Corrected all independent-review findings and extended the structure check. | Root safety scope now distinguishes VM-backed tests from installed commands acting on the current system; the portal exposes only Agent navigation; Falco uses `--disable-source syscall`; user prerequisites match bootstrap; `.buf` is described as file-backed. Focused structure, link, and whitespace checks passed. |
| 2026-07-13 18:40 | A parallel workflow path finalized the record and created interim commit `ed63dbd` before the coordinating process incorporated the review findings into this record and reran the final gate. | Restored this task record to `in_progress`; the interim local commit will be amended only after the serialized final review, validation, record update, and finalize sequence completes. |
| 2026-07-13 18:44 | Reran the serialized final host-only gate after all independent-review corrections. | `make check`, `make agent-check`, three Skill validations, `make hooks-test`, full history audit, workflow heartbeat, `make dev-check`, and `git diff --check` all passed. Agent check validated 13 records; heartbeat checked 44 correction IDs. |
| 2026-07-13 18:45 | Recaptured final safety and worktree state. | Host taint `0`; module/BPF/collector/monitor absent; `kmod-noble-68` shut off; generated BPF snapshot unchanged. An untracked DR-013 appeared after the interim commit and required follow-up reconciliation. |
| 2026-07-13 18:46 | The user corrected the public lossless positioning: NoDrop is lossless rather than merely exposing possible loss. | Locked the product contract as lossless capture; drop or invariant evidence represents a contract violation, while intentional filtering/skipping remains explicit policy behavior. |
| 2026-07-13 18:47 | Found DR-012 already reopened by the independent review while a redundant follow-up DR-013 had just been created. | Resumed DR-012 as the sole active record, removed the uncommitted DR-013, and folded the directly related lossless wording correction into this documentation task. |
| 2026-07-13 18:48 | Updated the bilingual root entry, user guide, architecture contract, and status-counter interpretation. | English and Chinese now consistently state lossless capture; nonzero drops are documented as violations requiring investigation. |
| 2026-07-13 18:52 | Reran the complete host-only gate after adding the lossless positioning rule and deterministic check. | Focused structure/link/diff checks, `make check`, `make agent-check`, `make dev-check`, heartbeat, 13 Hook tests, and the full 182-commit/54-run/62-document history audit all passed; heartbeat checked 45 correction IDs. |
| 2026-07-13 18:50 | Promoted the lossless positioning into repository guidance and deterministic documentation checks. | Root `AGENTS.md` now preserves the product contract and `check_documentation_structure.py` requires the bilingual lossless statements while rejecting the previous hedge. |
| 2026-07-13 18:55 | Attempted to amend interim commit `ed63dbd` after all content checks passed. | The pre-commit gates passed, but `prepare-commit-msg` rejected Git's amend arguments `commit HEAD`; the commit was not rewritten and the staged closing changes remained intact. |
| 2026-07-13 18:56 | Extended the record parser and Hook tests for Git amend semantics. | `prepare-commit-msg` now accepts the optional commit object passed after source `commit`; a temporary-repository regression test covers the exact three-positional-argument invocation. |
| 2026-07-13 18:57 | Reran Hook, deterministic, Agent, and whitespace checks after the amend-Hook fix. | All passed; Hook and Agent suites now execute 14 workflow tests, including the exact amend argument shape. |
| 2026-07-13 18:58 | Recaptured final safety state after the amend-Hook fix. | Host taint `0`; module/BPF/collector/monitor absent; `kmod-noble-68` shut off; generated BPF snapshot unchanged. All remaining staged paths belong to DR-012. |
| 2026-07-13 19:00 | Retried the amend after the argument fix. | Pre-commit stopped immediately because the accepted record's active pointer had been cleared while the worktree still contained amendment changes. |
| 2026-07-13 19:01 | Hardened `post-commit` pointer cleanup and added a regression test. | The Hook now clears an accepted pointer only when the worktree record text exactly matches the record committed at HEAD; modified accepted records retain their pointer for an amendment. |
| 2026-07-13 19:05 | Reran Hook, deterministic, Agent, and whitespace checks after pointer-cleanup hardening. | All passed; Hook and Agent suites now execute 15 workflow tests, including amend arguments and modified-accepted-record pointer preservation. |
| 2026-07-13 19:06 | Reran active-record validation and heartbeat, then recaptured final safety state. | All passed; heartbeat checked 47 correction IDs. Host taint remained `0`, `nodrop_bpf` remained unloaded, and `kmod-noble-68` remained shut off. |

# Change summary

- Replaced the root project presentation with an English default README and a Simplified Chinese counterpart, each focused on current capabilities, build/run entry points, safety boundaries, and human documentation.
- Added bilingual documentation portals plus 16 user pages and 18 developer pages under `docs/user/` and `docs/developer/`. Each pair has reciprocal language links, aligned heading structure, and identical command/API code blocks.
- Added separate Agent workflow, architecture-decision, archive, and research navigation. Moved the legacy `Appendix.pdf` into `docs/research/`.
- Removed `CHANGELOG.md`, `CONTRIBUTING.md`, the public roadmap, the obsolete Lua acceptance redirect, and four other thin compatibility wrappers. Historical facts remain in Git, accepted development records, and `docs/archive/`.
- Kept `docs/development-workflow.md`, `docs/development-record-template.md`, and `docs/development-records/` at their stable paths; synchronized root Agent rules, workflow documentation, component README links, and three subsystem Skill references.
- Added deterministic bilingual/document-structure validation, fixed Markdown and Agent mode checks for tracked paths deleted from the worktree, fixed amend-time `prepare-commit-msg` argument handling, added regression tests, and expanded canonical discovery/inventory from 34 to 62 documents.
- Standardized the public product contract as lossless capture across the root README and maintained user documentation; drop and invariant counters are positioned as explicit violation evidence, not normal acceptable loss.
- No runtime interface, ABI, event table, generated BPF snapshot, kernel module, monitor, exporter metric, dashboard, or build behavior was changed.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `python3 scripts/dev/check_documentation_structure.py` | pass | `PASS: bilingual documentation structure is consistent`; implementation: `scripts/dev/check_documentation_structure.py`. |
| `python3 -m unittest discover -s scripts/tests -p 'test_markdown_links.py'` | pass | 2 tests passed, covering deleted tracked Markdown and an existing missing link; test: `scripts/tests/test_markdown_links.py`. |
| `python3 scripts/dev/check_markdown_links.py` | pass | `Markdown link check passed` after the deleted-worktree fix. |
| `python3 /root/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/nodrop-event-schema` | pass | `Skill is valid!`. |
| `python3 /root/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/nodrop-kernel-debug` | pass | `Skill is valid!`. |
| `python3 /root/.codex/skills/.system/skill-creator/scripts/quick_validate.py .agents/skills/nodrop-benchmark` | pass | `Skill is valid!`. |
| `make check` | pass | Final run passed active/table checks, exporter tests, bilingual structure, two documentation regression tests, ABI layout, syntax, links, and whitespace. |
| `make agent-check` | pass | Final run validated 12 records and 62 document mappings, including the lossless-positioning gate, bilingual structure, links, 15 workflow tests, modes, Skills, Hooks, CI, and Guest guard. |
| `make dev-check` | pass | Active record validated as `in_progress` before finalization. |
| `make workflow-heartbeat` | pass | Checked 47 correction IDs; all corrections requiring promotion have a disposition. |
| `make hooks-test` | pass | 15 temporary-repository workflow/Hook tests passed, including amend-style arguments and modified accepted-record pointer preservation. |
| `make history-audit LAB_ROOT=/srv/kernel-module-lab` | pass | Inventory verified 182 historical commits, 54 archived VM metadata records, and 62 canonical documents. |
| `git diff --check` | pass | No whitespace errors. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| docs-workflow-path-sync | user_correction | The user asked whether the proposed documentation reorganization had accounted for synchronizing the mandatory workflow. | The earlier conceptual tree did not clearly distinguish audience-level navigation from a physical move of workflow files whose paths are enforced by scripts, tests, Hooks, Skills, and inventory. | Keep the three workflow paths fixed, add only an Agent navigation entry, and audit every required-file/inventory/reference change made by the reorganization. | This record's success criteria and key decisions; repository reference search covering `scripts/dev/`, `scripts/tests/`, `AGENTS.md`, `.agents/skills/`, and `archive-inventory.json`. | docs; encode the fixed-path rule and audience separation in the new documentation portal and Agent navigation. |
| markdown-link-deleted-worktree | failure | `python3 scripts/dev/check_markdown_links.py` raised `FileNotFoundError` for deleted `CHANGELOG.md` before it could validate links. | The checker intentionally enumerates cached and untracked Markdown, but assumed every index entry still exists in the worktree; an unstaged deletion remains in `git ls-files --cached`. | Skip non-file paths after enumeration and add a temporary-Git-repository regression test for a tracked Markdown file deleted from the worktree. | `scripts/tests/test_markdown_links.py` passed both deleted-path and missing-target cases; `make check` passed with the live deletions. | test; added `scripts/tests/test_markdown_links.py` and run it from deterministic/Agent checks. |
| agent-check-deleted-worktree | failure | `make agent-check` failed with `stat: cannot statx 'docs/BENCHMARK_FLOW.md'` while the migration intentionally deleted tracked documentation. | The Agent file-mode loop used the same cached-plus-untracked enumeration and assumed every returned path still existed in the worktree. | Skip absent paths before `stat` and statically require that guard in `agent-check.sh`. | Initial failure is recorded above; the corrected full Agent check result is recorded below. | test; exercise the corrected loop through full `make agent-check` while the live deletion set remains present. |
| parallel-inventory-context-race | failure | A shared inventory patch encountered stale context while delegated documentation work was completing. | Shared workflow files did not have explicit coordinator-only ownership, so concurrent work and patch retries could overlap. | Re-read the actual state, reconcile the valid 62-entry inventory, and reserve shared record/inventory/index ownership to the coordinator unless explicitly delegated. | JSON inspection reports 62 entries and 62 unique paths; final history audit is recorded below. | agents; added the parallel path-ownership and shared-state rule to root `AGENTS.md`. |
| apply-patch-partial-hunks | lesson | A failed multi-file patch was initially described as atomic, but inspection showed that earlier hunks can already be present before a later hunk fails verification. | The patch failure report was treated as an all-or-nothing rollback without checking the resulting worktree. | Inspect `git diff` and target files immediately after any failed patch, and use smaller ownership-scoped patches for shared workflow state. | Reconciliation of `archive-inventory.json`, `agent-check.sh`, and this record after failed composite patches. | agents; added the failed-patch inspection rule to root `AGENTS.md`; a sanitized copy is logged in local Self-Improving corrections. |
| workflow-premature-finalization | failure | The record was finalized and interim commit `ed63dbd` was created before the independent-review findings were incorporated into the record and the final gate was rerun. | Final review, record acceptance, and commit ownership were not fully serialized under the coordinating agent even though shared-state ownership had been documented. | Return DR-012 to `in_progress`, record the review corrections, rerun every final host-only gate, finalize once, and amend the unpushed interim commit. | The serialized final gate is recorded above; `completion_commit: SELF` identifies the closing amendment and the post-commit Hook clears the active pointer. | agents; enforce the existing coordinator-only shared-record/final-evidence rule in root `AGENTS.md` and serialize review -> validation -> finalize -> commit. |
| public-runtime-host-boundary | lesson | Independent review found that the root README said project automation never loads the module or attaches BPF on the physical host, while installed `nodrop_bpf load/start` act on whichever system invokes them. | A safety rule for VM-backed development/test targets was generalized to all installed runtime commands. | Scope the guarantee to VM-backed targets and state explicitly that installed load/start commands act on the current system and require an operator decision. | `README.md`, `README.zh-CN.md`, and implementation behavior in `scripts/nodrop_bpf`. | docs; corrected the bilingual root safety boundary. |
| primary-navigation-internal-links | lesson | The main `docs/README*` portal directly linked the workflow, template, and record archive despite the audience-separation rule. | The portal tried to be exhaustive instead of routing internal automation through the single Agent navigation entry. | Remove the direct links and add a deterministic boundary check for root/docs landing pages. | `docs/README.md`, `docs/README.zh-CN.md`, and `scripts/dev/check_documentation_structure.py`; focused structure check passed. | test; primary navigation now fails validation if it directly links fixed workflow/record paths. |
| falco-driverless-user-command | lesson | The Falco user command omitted `--disable-source syscall`, unlike the accepted plugin-only E2E command. | The manual example was copied from a generic plugin invocation rather than the tested driverless NoDrop path. | Add the flag to both user languages and the component README. | `docs/user/falco-integration*.md`, `falco_plugin/README.md`, and `scripts/dev/falco-smoke.sh`. | docs; aligned all maintained examples with the tested driverless invocation. |
| user-platform-bootstrap-contract | lesson | The user quick start said only Linux and omitted tools that `scripts/dev/bootstrap.sh` requires. | The user prerequisites were shortened without reconciling them against the x86-64 monitor build and bootstrap preflight. | State the x86-64 baseline, list required host tools and objcopy fallback, and clarify that bootstrap validates rather than installs system packages. | Root README pair, `docs/user/getting-started*.md`, `scripts/dev/bootstrap.sh`, and `monitor/CMakeLists.txt`. | docs; synchronized the bilingual user entry with the actual build contract. |
| tmp-file-durability-language | lesson | User pages called `/tmp/nodrop/*.buf` durable or persistent, which could imply survival across reboot or `/tmp` cleanup. | File-backed output was contrasted with a live FIFO using an overly strong persistence term. | Describe `.buf` as the default per-thread/file-backed output and reserve durability language for explicitly retained artifact locations. | `docs/user/README*.md` and `docs/user/falco-integration*.md`. | docs; corrected the bilingual output-lifetime wording. |
| lossless-positioning-hedge | user_correction | The user rejected the statement that NoDrop BPF does not claim lossless operation and clarified that NoDrop is a lossless capture system. | The public copy used a defensive observability-oriented hedge that weakened the project's defining product contract. | State lossless capture directly in English and Chinese; describe any nonzero drop or invariant failure as a contract violation, while keeping intentional filtering/skipping explicit. | `README.md`, `README.zh-CN.md`, `docs/user/README*.md`, `docs/user/architecture*.md`, `docs/user/usage*.md`, and `scripts/dev/check_documentation_structure.py`. | test; the documentation structure gate now requires the lossless contract and rejects the previous hedged wording. |
| prepare-commit-msg-amend-args | failure | `git commit --amend --no-edit` passed all pre-commit checks but failed when `prepare-commit-msg` received `message-file commit HEAD`. | The parser modeled only the message file and optional source, while Git supplies a third commit-object argument for amend/reuse-message flows. | Accept an optional `commit_object` positional argument and add a regression test invoking the exact amend argument shape. | `scripts/dev/development_record.py`, `scripts/tests/test_development_workflow.py`, and the initial amend failure recorded above. | test; the temporary-repository Hook suite now covers `prepare-commit-msg <file> commit HEAD`. |
| post-commit-dirty-record-pointer | failure | A second amend attempt was blocked because the active pointer disappeared even though the accepted record had uncommitted amendment changes. | `post-commit` cleared a matching accepted pointer based only on the record committed at HEAD and did not verify that the worktree record still matched that committed text. | Preserve the pointer whenever the active record differs from `HEAD:<record-path>` and clear it only after the committed and worktree records match exactly. | `scripts/dev/development_record.py`, the second amend failure above, and a temporary-repository test with a modified accepted record. | test; Hook tests now cover pointer preservation for accepted records with pending amendment changes. |

# Safety and final state

- Physical host: Ubuntu 24.04.4 LTS, Linux `6.8.0-110-generic`, taint `0`; `nodrop_bpf` is not loaded, no project BPF program is attached, and no NoDrop collector or monitor process is running.
- Guest: `kmod-noble-68` remains shut off. It was never started or restored during this task, so Guest kernel, module, collector, BPF, taint, and dmesg state were not changed.
- Runtime: no module load/unload, BPF attach, collector start, capture, monitor execution, Falco runtime, observability runtime, benchmark, or kernel-log mutation was performed.
- Generated files: no path under `kmodule/bpf/generated/` changed. The only binary movement was the tracked rename from root `Appendix.pdf` to `docs/research/Appendix.pdf`.
- Cleanup/restoration: the initial host module/BPF/collector/taint state and VM power state were preserved; there are no task-owned runtime processes or temporary runtime artifacts to remove.
- Worktree ownership: the redundant uncommitted DR-013 was removed after confirming DR-012 had already been reopened. DR-012 is the sole active record and owns the directly related lossless-positioning changes in the root and user documentation pairs.

# Tests not run

- `make bootstrap`: not run because dependencies and workflow tooling were already present; no dependency preparation was required.
- `make build`: not run because no build input, source, ABI, generated table, module, monitor, loader, exporter implementation, or runtime configuration changed.
- `make vm-build`, `make smoke`, `make lua-smoke`, and `make falco-smoke`: not run because this documentation/workflow-only task did not change kernel-facing or Lua/Falco runtime behavior.
- `make -C falco_plugin test`, `make falco-plugin`, `make demo-check`, `make demo-runtime`, `make bench-smoke`, and `make bench`: not run because component code, metric semantics, dashboards, and benchmark methods were unchanged.
- Host/Guest dmesg acceptance was not run because no runtime path executed; host taint/module/BPF/process and VM power state were checked directly instead.

# Risks and follow-up

- External links to deleted legacy documentation paths will no longer resolve. This is an intentional cleanup; maintained in-repository links were migrated and pass the Markdown link checker, while historical references remain descriptive evidence in accepted records.
- Automated parity checks prove file pairing, reciprocal links, heading shape, and machine-readable command/API blocks. Natural-language translation equivalence still depends on human review; both language sets were reviewed for matching scope and commands in this task.
- `docs/research/Appendix.pdf` is retained as legacy material with limited provenance; the research index explicitly excludes it from the current build/runtime contract.
- Screenshots or additional portfolio assets may be added later under a dedicated documentation-assets task; they are not required for this structural migration.

# Completion

All success criteria are satisfied. The project now has concise bilingual root and documentation entry points, 16 paired user pages, 18 paired developer pages, separate Agent/decision/archive/research navigation, stable mandatory workflow paths, and a 62-document canonical inventory. Obsolete root and compatibility documents were removed, while the legacy PDF was moved under research material.

The serialized final host-only gate passed after independent review: `make check`, `make agent-check`, `make hooks-test`, `make workflow-heartbeat`, the full lab-backed history audit, three Skill validations, focused documentation checks, and `git diff --check`. Review findings covering host safety scope, main-navigation isolation, Falco driverless operation, x86-64/bootstrap prerequisites, `/tmp` output wording, and lossless product positioning were corrected. No kernel/runtime validation was required or performed, and the host/VM safety state remained unchanged.

Deleted-worktree failures were promoted to regression coverage; workflow-path synchronization, parallel ownership, failed-patch inspection, premature-finalization sequencing, and lossless positioning were promoted to tests, documentation, or Agent rules. Known residuals are intentional external-link compatibility loss for deleted legacy pages and the limited provenance of `docs/research/Appendix.pdf`. The closing amendment uses `completion_commit: SELF`.
