# Mandatory Development Record Workflow

Every repository mutation must be associated with one development record. A record follows one task or pull request across all of its commits and is the canonical account of intent, decisions, failures, validation evidence, and final risk. Read-only investigation does not require a record.

The repository record is the formal source of truth. A local Self-Improving store may cache a sanitized summary, but neither Hooks nor CI read local memory.

## Start or Resume Work

Start a new task before editing tracked files:

```bash
make dev-start TITLE="short task title" TYPE=<type> RISK=<risk>
```

The command creates `docs/development-records/DR-YYYYMMDD-NNN-<slug>.md` and stores its ID in `.git/nodrop-active-record`. The pointer is local Git state and is never committed. One task or pull request has one primary record; use the same record across its related commits.

Resume an existing task with:

```bash
make dev-resume RECORD=DR-YYYYMMDD-NNN-<slug>
```

After the record is active:

1. Read the root and nearest subsystem `AGENTS.md` files and load the applicable repository Skill.
2. Record branch, base commit, host and Guest environment, worktree state, and initial module, VM, and taint state.
3. Define success criteria, scope, invariants, test selection, and expected runtime evidence before implementation.
4. Append important actions, decisions, failures, user corrections, commands, results, and artifact paths while work is in progress.
5. Keep secrets, credentials, private keys, raw captures, VM images, and large logs out of Git. Link external evidence by path and record a digest when required.

Validate the active record and its Git association at any point with:

```bash
make dev-check
```

## Make Interface

| Command | Contract |
| --- | --- |
| `make dev-start TITLE="..." TYPE=... RISK=...` | Create the next dated record and make it the sole active record. |
| `make dev-resume RECORD=DR-YYYYMMDD-NNN-<slug>` | Select an existing non-terminal record as the active task record. |
| `make dev-check` | Validate the active pointer, record schema and state, staged record content when applicable, and Git association. |
| `make dev-finalize RECORD=DR-YYYYMMDD-NNN-<slug>` | Require complete acceptance evidence, set the record to `accepted`, and use `completion_commit: SELF` for the closing commit. |
| `make workflow-heartbeat` | Check unresolved corrections and require a promotion decision after the same correction recurs in three task records. |
| `make hooks-install` | Install `.githooks` without silently replacing another `core.hooksPath`; `FORCE=1` authorizes replacement. |
| `make hooks-test` | Exercise record and Hook behavior in temporary Git repositories. |
| `make history-audit LAB_ROOT=/srv/kernel-module-lab` | Verify complete, unique historical commit, VM-run, and document mappings without copying archived logs. |

## Record Contract and Lifecycle

Use [the development record template](development-record-template.md). Record IDs and filenames must match `DR-YYYYMMDD-NNN-<slug>`. Supported states are:

- `in_progress`: implementation or validation is active;
- `blocked`: completion depends on information or state that is not currently available;
- `accepted`: success criteria and required validation are complete;
- `abandoned`: work intentionally stopped without delivery;
- `superseded`: another named record replaces this record.

Before acceptance, every required section must contain concrete information. Commands not run must be listed with the reason; a blank validation row is not evidence. `completion_commit: SELF` means the commit containing the finalized record, which avoids a self-referential commit hash.

Finalize with:

```bash
make dev-finalize RECORD=DR-YYYYMMDD-NNN-<slug>
```

Finalization checks required fields and changes the record to `accepted`; it does not replace subsystem tests. Commit the final record with the implementation or in a dedicated closing commit. Every related non-merge commit after the historical cutover must contain exactly one trailer:

```text
Dev-Record: DR-YYYYMMDD-NNN-<slug>
```

## Corrections and Rule Promotion

Material command failures, user corrections, invalid assumptions, and repeatable project lessons belong in the development record. Give each material correction a stable `correction_id` and record:

- the observed signal;
- the root cause;
- the applied fix;
- evidence that proves the fix;
- one disposition: `test`, `agents`, `skill`, `hook`, `docs`, or `none-with-reason`.

Repository records are the source of truth. A local Self-Improving store may retain a sanitized cache, but builds and CI must not depend on it.

Run the promotion audit with:

```bash
make workflow-heartbeat
```

When the same correction ID appears in three distinct task records, `make workflow-heartbeat` fails until at least one occurrence promotes the lesson to a test, Agent rule, Skill, Hook, or canonical document. Promote executable prevention to a test or Hook, invariant and scope rules to `AGENTS.md`, repeatable procedures to a Skill, and explanatory guidance to canonical documentation. A justified `none-with-reason` is valid for an isolated correction, but it is not sufficient after the third recurrence.

## Git Hooks

Install the tracked Hooks with:

```bash
make hooks-install
```

`make bootstrap` also installs them when no conflicting Git Hook configuration exists. If `core.hooksPath` already points elsewhere, bootstrap stops without overwriting it; an explicit `make hooks-install FORCE=1` is required to replace that configuration.

The repository Hooks enforce these boundaries:

- `pre-commit` requires a valid active record, checks the staged record, runs `git diff --cached --check`, `make check`, and `make agent-check`;
- `prepare-commit-msg` appends the active `Dev-Record` trailer without copying record contents or command arguments;
- `commit-msg` validates the trailer, record ID, and referenced file;
- `pre-push` checks every new non-merge commit in the pushed range; feature branches may push `in_progress` records;
- `post-commit` clears the active pointer after the commit containing an accepted record.

The Codex kernel-safety Hook remains independent and continues to block physical-host module and BPF runtime operations. Hook tests run in temporary Git repositories so they do not mutate the developer's current Git configuration.

The same registered Codex command guard enforces benchmark phase transitions from machine-readable active-record fields. A native crash or unexplained correctness failure keeps `benchmark_failure_gate: open` and blocks unscoped complete or formal benchmark targets while still permitting deterministic work, exactly scoped one-mode/one-workload comparison smoke, and normal disposable-Guest debugging. Unscoped comparison smoke requires the `complete-smoke` phase, an existing focused artifact bound to a source-equivalent commit, a clean gate-opening commit, and `benchmark_candidate_commit: SELF`. After that one-shot authorization is consumed and the smoke is audited, a record-only transition names the actual candidate hash and complete-smoke evidence. Formal Lua or Sysdig execution requires that source-equivalent candidate, a clean worktree, and a newly opened formal phase; each suite authorization is consumed once per HEAD under local Git state. These checks do not infer state from crash/security keywords.

## CI and Merge Acceptance

Hosted CI fetches complete Git history and validates every non-merge commit in the base-to-head range. Pre-cutover commits and merge commits are explicitly exempt; new commits are not. A pull request cannot merge until all referenced records are `accepted`. Branch pushes may contain `in_progress` records so incomplete work can be backed up and reviewed.

`make agent-check` covers every layered `AGENTS.md` file and its `0644` mode, Skill names/frontmatter/`openai.yaml`, relative references, Hook configuration, the record template, and historical indexes. The complete workflow and repository metadata are checked with:

```bash
make check
make agent-check
make dev-check
make workflow-heartbeat
make hooks-test
make history-audit LAB_ROOT=/srv/kernel-module-lab
git diff --check
```

Run only the subsystem build and runtime targets required by the changed code, and record both the executed and intentionally omitted targets. Physical-host module loading and BPF attachment remain forbidden.

## Documentation Changes

Human-facing documentation is split by audience:

- `docs/user/` contains installation, operation, architecture, integration, and troubleshooting material;
- `docs/developer/` contains build, source-layout, event, ABI, test, VM, debugging, and benchmark procedures;
- `docs/agent/` is an internal navigation layer for Agent rules and repository automation.

English `*.md` pages under `docs/user/` and `docs/developer/` require matching `*.zh-CN.md` pages. Each pair must link to the other language near the top, preserve the same command and interface semantics, and avoid translating code identifiers, paths, ABI names, or command-line flags. Root and documentation landing pages follow the same English-default pairing.

The audience layout does not move `docs/development-workflow.md`, `docs/development-record-template.md`, or `docs/development-records/`. These paths are part of the automation contract. Public project pages should describe current capabilities and boundaries without exposing internal P0/P1/P2 milestone labels, correction logs, Hook details, or development-record history as project features.

`make check` validates bilingual pairs, language links, matching heading structure and command/API blocks, public milestone-label boundaries, Markdown links, and whitespace. `make agent-check` also validates required workflow paths, file modes, canonical document inventory, and Agent/Skill references. Any documentation add, move, or removal must update `docs/development-records/archive-inventory.json` in the same task.

## Historical Evidence

Commit `2f4c9ab` is the workflow cutover and remains in the historical inventory with all of its ancestors. Every one of those 182 commits maps to exactly one of eight milestone records without rewriting commits or tags; every later non-merge commit requires a `Dev-Record` trailer. All 54 archived VM metadata files map exactly once and retain their original `/srv/kernel-module-lab/logs/` locations. The inventory stores run ID, action, base commit, dirty state, result, log directory, and metadata SHA256 without copying `.buf` files, VM images, or large artifacts. Missing or ambiguous evidence is `unknown`, and a failed run remains `failed`; neither is inferred as passing from a later result.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
- [DR-20260713-012-bilingual-documentation-structure-reorganization](development-records/DR-20260713-012-bilingual-documentation-structure-reorganization.md)
