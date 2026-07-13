---
record_id: DR-20260713-008-history-lua-falco-integration
title: Historical milestone - initial Lua and Falco integration
status: accepted
type: historical
created_at: 2026-07-13T15:06:00Z
updated_at: 2026-07-13T15:30:00Z
branch: observability
base_commit: 2ef063af5c13360b657dbac3e37d667d7edb6672
completion_commit: SELF
risk_level: high
runtime_validation: archived-vm-evidence
---

# Goal and success criteria

Backfill commit `25b6596d7538f3a439b31fe42a8a718b7ff75833`, the initial Lua monitor and Falco plugin integration.

Success requires the commit to map once, the 12 dirty `2ef063a`-based VM runs to map once, all 7 passes and 5 failures to remain visible, and the initial feature boundary to remain distinct from the later P0 completion.

# Scope and invariants

- Covers only `25b6596d7538f3a439b31fe42a8a718b7ff75833`.
- Covers embedded Lua parsing/runtime scaffolding, monitor callbacks, the initial status ABI, Lua scripts, Falco plugin/rules, provisioning, and Lua/Falco VM smoke targets.
- Maps 12 runs based on `2ef063a` with `dirty=true` because the tested worktree became `25b6596`.
- Excludes the P0 health aggregation, result API hardening, policies, expanded error isolation, and observability acceptance added by `2f4c9ab`.
- Preserves the same-thread monitor and per-thread kernel buffer path; Lua/Falco are consumers, not alternate transports.

# Baseline and environment

| Item | Value |
| --- | --- |
| Branch | `observability` |
| Base commit | `2ef063af5c13360b657dbac3e37d667d7edb6672` |
| Initial worktree | Dirty in all 12 metadata files |
| Host environment | Linux `6.8.0-110-generic` x86_64 |
| Toolchain | Guest Ubuntu 24.04, GCC 13, Clang 18, CMake 3.28, bpftool/libbpf versions captured per run |
| Initial Host module/BPF/taint | Host safety passed; Host taint 0 |
| Initial collector/monitor | Guest-only runtime, captured per run |
| Initial VM/Guest/taint | `kmod-noble-68`; snapshot field is absent in early metadata; final state shut off |

# Plan and key decisions

1. Map the single commit and the 12 dirty-base runs.
2. Separate build, Lua, strict smoke, and Falco evidence.
3. Keep failed build/provisioning/smoke attempts as failed.
4. Treat `25b6596` as the initial integration, not the completed P0 contract.

# Chronological development log

| Time (UTC) | Action | Result |
| --- | --- | --- |
| 2026-07-12 23:12 to 23:35 | Ran four builds, three Lua smokes, one strict smoke, and one additional Lua smoke. | Initial build and output-contract failures were corrected; later build/smoke/Lua runs passed. |
| 2026-07-13 05:45 to 06:05 | Ran three Falco smokes. | One failed provisioning attempt followed by two passes. |
| 2026-07-13 06:15 | Committed `25b6596`. | Initial Lua and Falco integration entered history. |
| 2026-07-13 | Backfilled commit/run mappings. | 12 runs indexed: 7 pass, 5 failed. |

# Change summary

This milestone embeds the first Lua runtime in the same-thread monitor, adds event field parsing and scripts, exposes initial Lua control/status data, and adds a Falco source plugin plus VM provisioning and smoke validation. The later P0 milestone changes and hardens these interfaces substantially.

# Validation matrix

| Command | Result | Evidence and artifact path |
| --- | --- | --- |
| Archived `build` runs | fail | 2/4 passed; `20260712T231200Z-2ef063a` and `20260712T231337Z-2ef063a` failed, while `231542` and `233556` passed. |
| Archived `smoke` run | pass | `20260712T233234Z-2ef063a` passed strict payload validation. |
| Archived `lua-smoke` runs | fail | 2/4 passed; `231815` and `231932` failed, `232109` and `233324` passed. |
| Archived `falco-smoke` runs | fail | 2/3 passed; `20260713T054508Z-2ef063a` failed, `054958` and `060536` passed. |
| `jq 'reduce .vm_runs[] as $item (0; . + (if $item.record_id == "DR-20260713-008-history-lua-falco-integration" then 1 else 0 end))' docs/development-records/archive-inventory.json` | pass | Machine inventory reports exactly 12 run mappings. |

# Failures and corrections

| correction_id | Kind | Signal or user correction | Root cause | Fix | Evidence | Disposition and promotion action |
| --- | --- | --- | --- | --- | --- | --- |
| lua-initial-build-contract | failure | Early builds failed on undefined `CONFIG_STORE_PATH` and an SSE-register return while SSE was disabled. | Lua sources and monitor build flags were not yet compatible with the protected monitor build. | Corrected the store-path/build integration and Lua compilation boundary. | `20260712T231200Z-2ef063a` and `231337` failures; `231542` PASS. | test; VM build remains mandatory for monitor/Lua changes. |
| lua-initial-output-contract | failure | Two Lua smokes reported that the policy did not create the expected result. | Initial callback/output behavior did not meet the smoke's completion contract. | Corrected Lua execution/output handling before later passes. | `231815` and `231932` failures; `232109` and `233324` PASS. | test; `lua-smoke` verifies the policy output and malformed-policy isolation. |
| falco-initial-provisioning | failure | The first Falco smoke failed during Guest provisioning. | Falco package/key/dependency setup was not yet reproducible in the selected Guest. | Updated provisioning and reran on the Guest. | `20260713T054508Z-2ef063a` failed; `054958` and `060536` passed. | skill; build/smoke guidance records pinned Falco provisioning and artifact evidence. |

# Safety and final state

Archived runner logs report final VM `shut off` and Host taint 0. Module/BPF/Falco operations stayed inside the disposable Guest. Failed runs remain visible. The backfill did not start a VM or change runtime state.

# Tests not run

- No new VM replay was run during backfill.
- The initial milestone did not include the complete P0 sandbox/result/health policy matrix.
- Observability runtime acceptance and P0 write-failure accounting belong to the next milestone.

# Risks and follow-up

- Initial Lua ABI and callbacks were transitional and must not be treated as the final P0 contract.
- Dirty worktree patches remain external under each run directory.
- Falco provisioning depends on external package/network availability; later pinned passing evidence is retained but does not erase the first failure.

# Completion

Accepted with one commit and 12 archived runs: 7 pass and 5 failed. The initial Lua/Falco scope is distinct from P0 completion, all evidence paths and hashes are indexed, Host taint remained 0, and VMs ended shut off.
