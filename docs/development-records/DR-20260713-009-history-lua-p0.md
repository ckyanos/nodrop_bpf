---
record_id: DR-20260713-009-history-lua-p0
title: Historical milestone - Lua P0 completion and acceptance
status: accepted
type: historical
created_at: 2026-07-13T15:07:00Z
updated_at: 2026-07-13T15:30:00Z
branch: observability
base_commit: 25b6596d7538f3a439b31fe42a8a718b7ff75833
completion_commit: SELF
risk_level: high
runtime_validation: vm-build-smoke-lua-falco-observability
---

# Goal and success criteria

Complete and accept Lua P0 while preserving the NoDrop primary data path. This record is the canonical replacement for the former `docs/lua-p0-acceptance.md` report.

Success criteria are: `--script PATH` plus the `--lua PATH` alias; a constrained Lua runtime with FP/SSE context protection; controlled `output.emit(type, fields)` JSONL results; three P0 policies; ioctl 13/version 1 Lua status; capture-generation health aggregation; Lua failure isolation; Falco 0.44.1 rule firing; observability acceptance; strict cleanup; and complete, honest indexing of all 31 dirty `25b6596`-based runs.

# Scope and invariants

- Covers `2f4c9abbd92b588ad15b97a637628c05a1b29eae` and the migrated P0 acceptance report.
- Covers Lua health/output modules, status ABI, three policies, error/sandbox/result tests, Falco integration hardening, observability Lua metrics, Guest provisioning, and strict payload/runtime tests.
- Maps 31 runs based on `25b6596` with `dirty=true` because the tested P0 worktree was committed as `2f4c9ab`.
- Excludes Lua hot reload, instruction/time/memory limits, circuit breaking, P0 benchmark modes, dedicated Grafana Lua panels, persistent per-thread diagnosis, and cross-thread/process aggregation.
- Preserves `eBPF -> typed kfunc -> nodrop_bpf.ko per-thread buffer -> same-thread monitor`.
- Adds no centralized event buffer and does not edit `kmodule/bpf/generated/`.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `25b6596d7538f3a439b31fe42a8a718b7ff75833` |
| Initial worktree | Dirty for all 31 archived runs; the complete worktree was later committed as `2f4c9ab` |
| Host environment | Ubuntu, Linux `6.8.0-110-generic`, x86_64 |
| Toolchain | Host Clang 18.1.3, GCC 13.3.0, CMake 3.28.3, Go 1.22.2 |
| Initial Host module/BPF/taint | Host taint 0; no NoDrop project module or BPF runtime |
| Initial collector/monitor | No Host collector; Guest state captured around each run |
| Initial VM/Guest/taint | `kmod-noble-68`, clean snapshot when present; Ubuntu 24.04.4, Linux `6.8.0-124-generic`, Clang 18.1.3, GCC 13.3.0, CMake 3.28.3, bpftool 7.4.0/libbpf 1.4 |

# Plan and key decisions

1. Split Lua field access, health accounting, output validation, and runtime lifecycle into explicit monitor components.
2. Expose versioned ioctl status while retaining compatibility with existing ioctl 9-12 behavior.
3. Aggregate active and exited thread health by capture generation so short-lived same-thread monitors remain observable.
4. Validate sandbox failures, result constraints, write errors, policy behavior, thread isolation, Falco, and Prometheus in the disposable Guest.
5. Classify every run by its own runner terminal marker; never use a later PASS to overwrite a failure or incomplete run.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-13 09:09 to 09:29 | Ran Guest build, strict smoke, and four Lua smoke iterations. | Build and strict smoke passed; three Lua attempts failed before `20260713T092319Z-25b6596` passed. |
| 2026-07-13 09:32 to 09:39 | Ran three Falco smoke iterations. | Two failed/cleanup-failed attempts followed by `20260713T093933Z-25b6596` PASS. |
| 2026-07-13 09:41 to 12:18 | Ran 12 observability runtime attempts. | Ten failed, one had no terminal marker and is unknown, and `20260713T121841Z-25b6596` passed. |
| 2026-07-13 12:27 | Ran final strict smoke. | `20260713T122736Z-25b6596` passed with payload, context restoration, and unload evidence. |
| 2026-07-13 12:29 to 13:58 | Ran eight Lua smoke iterations and final Falco smoke. | Two write-accounting failures remained failed; six Lua runs and `20260713T133907Z-25b6596` Falco passed; final Lua run `135813` passed. |
| 2026-07-13 14:11 | Committed `2f4c9ab`. | Lua P0 implementation completed. |
| 2026-07-13 | Migrated the acceptance report into this record. | Old path retained as a compatibility stub; 31 runs indexed. |

# Change summary

Lua P0 delivers:

- `--script PATH` as the primary entry and `--lua PATH` compatibility alias.
- A reduced Lua environment with FP/SSE context protection.
- Controlled `output.emit(type, fields)`, fixed per-thread JSONL output, and a fixed result envelope.
- `syscall_count.lua`, `error_rate.lua`, and `high_rate_detector.lua`.
- Ioctl 13, version 1 Lua status ABI, with live/exited threads aggregated by capture generation.
- CLI JSON and Prometheus Lua health metrics.
- Isolation for syntax/runtime/unknown-field/invalid/oversized/write-failure cases and multithread analysis.
- Falco 0.44.1 FIFO/plugin rule integration.

ABI layout validation fixes `policy=272`, `enable=560`, `status=440`, and `lua_status=80`; ioctl numbers remain 9-13.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| `make bootstrap` | pass | Original P0 acceptance record; repository bootstrap completed. |
| `make build` | pass | Host build and `20260713T090923Z-25b6596` Guest build evidence. |
| `make check` | pass | Original P0 acceptance record. |
| `make agent-check` | pass | Original P0 acceptance record. |
| `make vm-build VM=kmod-noble-68` | pass | `/srv/kernel-module-lab/logs/nodrop_bpf/kmod-noble-68/20260713T090923Z-25b6596`. |
| `make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1` | pass | `20260713T122736Z-25b6596`. |
| `make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1` | pass | `20260713T135813Z-25b6596`; case evidence is under `guest-results/nodrop-lua-smoke-cases/`, JSONL under `guest-results/analysis/`, with 11 files and 31 valid lines in the migrated acceptance evidence. |
| `make -C falco_plugin test` | pass | Original P0 acceptance record. |
| `make falco-plugin` | pass | Original P0 acceptance record. |
| `make falco-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1` | pass | `20260713T133907Z-25b6596`; Falco 0.44.1 rule fired twice. |
| `make demo-check` | pass | Original P0 acceptance record. |
| `make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1` | pass | `20260713T121841Z-25b6596`; Prometheus sample `seen=1 emitted=1 dropped=0`. |
| `git diff --check` | pass | Original P0 acceptance record. |
| Archived run inventory | pass | 31 entries: 13 pass, 17 failed, 1 unknown. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| lua-p0-live-status-generation | failure | Early smokes saw `lua_state=pending` or only two processed events after short-lived target threads exited. | Health was observed from transient live thread state rather than a stable capture-generation aggregate. | Added versioned Lua health aggregation across live and exited thread states. | Failures `20260713T091132Z-25b6596` and `091409`; later Lua PASS runs including `135813`. | test; `lua-smoke` asserts ready/degraded state, counters, policies, and thread isolation. |
| lua-p0-guest-bpf-restoration | failure | `091640` and `093540` completed inner Lua/Falco assertions but the runner reported Guest BPF program state was not restored and exited 71. | Lifecycle cleanup evidence did not satisfy the runner's pre/post Guest-state contract. | Hardened cleanup/state classification and reran until runner-level completion passed. | Failed runner logs and later `092319`/`093933` PASS runs. | hook; VM runner safety checks retain cleanup as a terminal acceptance condition. |
| lua-p0-observability-provisioning | failure | Demo runs failed on missing Docker/module/BTF, registry/package network timeouts, container readiness, Prometheus growth, and strict-smoke timeout. | Guest provisioning and runtime acceptance had multiple unproven external and sequencing boundaries. | Added observability provisioning, pinned setup, readiness checks, and strict runtime sequencing. | Ten failed demo-run directories and PASS at `20260713T121841Z-25b6596`. | test; `demo-runtime` remains the executable end-to-end observability gate. |
| lua-p0-result-write-accounting | failure | Two Lua smokes saw degraded state but `lua_result_errors=0` for the write-failure case. | The failure fixture/accounting boundary did not force and expose the intended result-write error. | Corrected write-failure handling and status accounting. | `20260713T124154Z-25b6596` and `124535` failed; `125106` and final `135813` passed. | test; the Lua smoke retains the write-failure assertion. |
| lua-p0-proxy-port-verification | user_correction | The user corrected an assumed proxy listener of `127.0.0.1:7899`; the configured and listening endpoint was `127.0.0.1:7897`. | The proxy port was assumed without checking the repository user's shell configuration and live listener state. | Verified the sanitized proxy setting in `.bashrc` and the listener with `ss`, used port 7897 for the Guest/network path, and did not modify `.bashrc`. | Sanitized evidence: configured endpoint and listening socket both resolved to `127.0.0.1:7897`; failed package fetch logs also reference port 7897. | docs; network troubleshooting must verify configured and listening endpoints before changing proxy settings. |

# Safety and final state

- All module loads, BPF attaches, monitor execution, and Falco/runtime actions occurred in the disposable Guest.
- Host taint remained 0 and the Host ended with no NoDrop project module or attached project runtime.
- Final VM state was `shut off`; final Guest project module list was empty.
- Guest taint was 12288, the expected unsigned/out-of-tree module bits.
- Final strict, Lua, and Falco accepted runs reported no project-sensitive BPF program/link/map residue.
- The accepted dmesg intervals contained no project panic, oops, warning, or cleanup failure.
- `kmodule/bpf/generated/` was not modified.

# Tests not run

- No Raw/Lua-count/Lua-filter benchmark or high-frequency P99 isolation experiment was run; these are P1.
- No hot reload, instruction/time/memory limit, or repeated-error circuit-breaker test was run because those features are out of P0.
- No persistent per-thread diagnosis or cross-thread/process aggregation test was run.
- The 2026-07-13 historical backfill did not rerun the VM; it preserves the original acceptance evidence and hashes.

# Risks and follow-up

- High-rate detection uses event-time-aligned fixed one-second windows, not sliding windows; boundary bursts can split.
- Ioctl Lua status is a capture-generation aggregate snapshot, not a persistent final report; `on_capture_end` output and queries can differ in observation timing.
- Health is internally per-thread but the current CLI/ioctl exposes aggregate status only.
- Result lines are sorted, but object-key byte order is not guaranteed.
- `output.emit()` opens/appends/closes per result and is not optimized for high result frequency.
- Module, monitor, and control tool are deployed as one build; compatibility is limited to old ioctl 9-12 behavior and new-tool queries against old modules.
- P1 owns hot reload, resource limits, circuit breaking, benchmarks, dedicated Grafana panels, persistent diagnosis, and cross-thread/process aggregation.

# Completion

Accepted as the canonical Lua P0 development and acceptance record. Commit `2f4c9ab`, environment, ABI sizes, commands, results, artifacts, corrections, safety state, limitations, and P1 boundary are captured. The VM evidence consists of 31 runs: 13 pass, 17 failed, and 1 unknown; no failed or incomplete run was upgraded from later success. Final accepted runs restored the VM to shut off, left Host taint 0, and left no project module on the Host or Guest.
