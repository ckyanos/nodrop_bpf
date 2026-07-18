---
record_id: DR-20260718-002-link-libbpf-bootstrap-from-build-documentation
title: Link libbpf-bootstrap from build documentation
status: accepted
type: docs
created_at: 2026-07-18T10:37:04Z
updated_at: 2026-07-18T10:44:58Z
branch: observability
base_commit: 46a8f94a276d08063474078b42b1a29227a03b19
completion_commit: SELF
risk_level: low
runtime_validation: host_only_documentation_and_workflow_checks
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

Add a concise `libbpf-bootstrap` reference to the root build instructions without changing NoDrop's dependency or build contract.

Success criteria:

1. `README.md` and `README.zh-CN.md` link to `https://github.com/libbpf/libbpf-bootstrap` from their aligned quick-start/build text.
2. Both pages describe `libbpf-bootstrap` as a reference for the libbpf/CO-RE generated-skeleton project layout, not as an additional NoDrop dependency.
3. Documentation, Agent-workflow, link, and whitespace checks pass without a build, VM boot, module load, BPF attach, collector start, or benchmark run.

# Scope and invariants

- In scope: the quick-start/build paragraphs in `README.md` and `README.zh-CN.md`, plus this development record.
- Out of scope: dependency manifests, submodules, CMake/Make/Kbuild behavior, source code, ABI, event schema, generated BPF files, runtime behavior, VM tests, and benchmark evidence.
- Keep the English and Simplified Chinese README statements technically aligned and retain their existing commands unchanged.
- The external link is explanatory background only; it must not imply that cloning or installing `libbpf-bootstrap` is required to build NoDrop.
- No physical-Host module load, project BPF attachment, runtime capture, or Guest lifecycle action is permitted or needed for this documentation-only task.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `46a8f94a276d08063474078b42b1a29227a03b19` |
| Initial worktree | Clean before `make dev-start`; afterward only this new development record was present. |
| Host environment | Ubuntu 24.04.4 LTS, Linux `6.8.0-110-generic`, x86-64 |
| Toolchain | GCC 13.3.0; Clang 18.1.3; CMake 3.28.3; Python 3.12.3; Git 2.43.0; GNU Make 4.3 |
| Initial Host module/BPF/taint | Taint `0`; no `nodrop_bpf`, `nodrop_hybrid`, `notamper`, or `scap` module was listed. No project runtime action was performed. |
| Initial collector/monitor | No NoDrop, Sysdig, scap, or Falco process was found; the pattern inspection matched only its own shell command. |
| Initial VM/Guest/taint | `kmod-noble-68` shut off; Guest kernel and taint were not queried because no VM runtime is in scope. |

# Plan and key decisions

1. Inspect both root README quick-start sections and confirm whether a `libbpf-bootstrap` reference already exists.
2. Add one concise, aligned sentence to each README immediately after the build requirements, preserving every existing command.
3. Identify the link as a libbpf/CO-RE generated-skeleton layout reference and explicitly state that it is not an additional NoDrop dependency.
4. Run focused documentation/link/whitespace checks followed by the documentation-task finalization gates required by the root instructions; do not run builds, VMs, runtime smoke, or benchmarks.
5. Update and finalize this record, then commit the paired README change and record with the required `Dev-Record` trailer.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-18 10:37 | Inspected the branch/worktree and ran `make dev-check` before repository changes. | Worktree was clean at `46a8f94`; the check failed as designed because no active development record existed. |
| 2026-07-18 10:37 | Ran `make dev-start TITLE="Link libbpf-bootstrap from build documentation" TYPE=docs RISK=low`, followed by `make dev-check`. | Created this record; the active-record check passed with status `in_progress`. |
| 2026-07-18 10:38 | Read the applicable root instructions and development/build Skills, inspected the bilingual quick-start text, and captured the Host/toolchain/runtime baseline. | Both README pages contain aligned build commands and no existing `libbpf-bootstrap` reference; Host taint is `0`, the project modules/processes are absent, and `kmod-noble-68` is shut off. |
| 2026-07-18 10:39 | Added an aligned `libbpf-bootstrap` sentence after the build requirements in `README.md` and `README.zh-CN.md`. | Both pages link the same upstream project, identify its libbpf/CO-RE generated-skeleton layout as reference material, and explicitly avoid declaring a new NoDrop dependency; all existing commands are unchanged. |
| 2026-07-18 10:39 | Ran `python3 scripts/dev/check_documentation_structure.py`, `python3 scripts/dev/check_markdown_links.py`, and `git diff --check`. | Bilingual structure passed, all Markdown links resolved, and the patch has no whitespace errors. |
| 2026-07-18 10:41 | Ran `make check && make agent-check`. | Both required documentation-task gates passed; deterministic checks, bilingual/link checks, workflow records, Skills, Hooks, and Agent tests completed successfully. Benchmark-named output came only from temporary-directory unit-test fixtures, not a real benchmark execution. |
| 2026-07-18 10:42 | Recaptured the final Host and VM safety state. | Host taint remains `0`; no project module or collector process is active; `kmod-noble-68` remains shut off; no generated BPF path changed and no runtime action occurred. |
| 2026-07-18 10:44 | Ran `make dev-check && make workflow-heartbeat`. | The active record passed validation and the heartbeat passed after checking 329 correction IDs; no correction from this task requires promotion. |
| 2026-07-18 10:47 | Finalized this record, staged the paired README change and record, then reran `make dev-check`, `git diff --cached --check`, `make check`, and `make agent-check`. | The accepted record and staged patch passed all post-finalization gates; deterministic and Agent workflow checks passed again without starting a VM or project runtime. |

# Change summary

- Added a direct `libbpf-bootstrap` link to the build requirements area of both root README files.
- Described the linked project as a compact reference for the common libbpf/CO-RE generated-skeleton layout and explicitly stated that it is not an additional NoDrop dependency.
- No command, dependency manifest, submodule, build behavior, runtime interface, ABI, generated file, or benchmark result changed.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make dev-check` | pass | Active record validated before implementation. |
| `python3 scripts/dev/check_documentation_structure.py` | pass | Bilingual documentation structure is consistent. |
| `python3 scripts/dev/check_markdown_links.py` | pass | Markdown link check passed, including the new external target syntax. |
| `make check` | pass | Deterministic checks completed successfully before and after finalization, including bilingual structure and Markdown links. |
| `make agent-check` | pass | Passed before and after finalization; validated 17 development records, 182 historical commits, 54 VM-run inventory entries, 67 canonical documents, Skills, Hooks, and Agent workflow tests. |
| `make workflow-heartbeat` | pass | Checked 329 correction IDs; no due promotion blocked finalization. |
| `git diff --check` and `git diff --cached --check` | pass | No whitespace errors before or after finalization/staging. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| none | lesson | No material failure or correction recorded yet. | N/A | N/A | N/A | none-with-reason; replace this row when a material correction occurs. |

For a material entry, replace the `none` row with a stable lowercase correction ID, use kind `failure`, `user_correction`, or `lesson`, and end the final cell with one of `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason` plus the promoted path or reason.

# Safety and final state

- Host taint remained `0`; no `nodrop_bpf`, `nodrop_hybrid`, `notamper`, or `scap` module was active at the final check.
- No project BPF attach/detach, module lifecycle, collector/monitor start, capture, or kernel-log action was performed; runtime state was never intentionally changed.
- `kmod-noble-68` remained shut off throughout, so Guest kernel/module/collector/taint state was not entered or changed.
- No file under `kmodule/bpf/generated/` changed. No cleanup was required, and the initial Host/VM state was preserved.

# Tests not run

- `make bootstrap`, `make build`, VM build/smoke, Lua/Falco smoke, observability runtime checks, and benchmark targets are intentionally not planned because only explanatory README prose changes.
- No kernel dmesg interval or Guest taint will be collected because no kernel or Guest action is in scope.

# Risks and follow-up

The wording explicitly distinguishes reference material from a build dependency. No remaining product, compatibility, safety, or documentation risk was identified, and no follow-up is required.

# Completion

The two root README quick-start sections now link directly to `libbpf-bootstrap` with aligned English and Simplified Chinese wording. The text identifies the upstream project as a compact libbpf/CO-RE generated-skeleton layout reference and explicitly states that it is not an additional NoDrop dependency. Focused structure, Markdown-link, whitespace, deterministic repository, Agent-workflow, and heartbeat checks all passed. No source, build command, dependency, ABI, generated file, runtime, VM, or benchmark state changed; Host taint remained `0` and `kmod-noble-68` remained shut off. No material failure, correction promotion, remaining risk, or follow-up exists for this scoped documentation change.
