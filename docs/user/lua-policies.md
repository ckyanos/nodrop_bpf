# Lua Policies

English | [简体中文](lua-policies.zh-CN.md)

Lua policies add per-thread analysis without changing the default `.buf` capture output.

## Start a Policy

Use the documented `--script` option with an absolute, readable file:

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`--lua` is retained as a compatibility alias. Each traced thread owns a separate Lua VM, policy state, result file, and health counters. The policy remains per-thread even when the optional downstream sidecar derives process and global views.

## Bundled Policies

| Policy | Behavior | Result types |
| --- | --- | --- |
| `syscall_count.lua` | Counts total and distinct syscalls, then emits a deterministic Top 10; equal counts are ordered by syscall name | `syscall_summary`, `syscall_count` |
| `error_rate.lua` | Calculates global and per-syscall error rates using `res < 0`; rates range from 0 to 1 | `error_rate_summary`, `error_rate` |
| `high_rate_detector.lua` | Detects each syscall at 1000 or more events per second in fixed one-second event-time windows | `high_rate_alert` |
| `showcase.lua` | Emits complete per-thread, per-syscall one-second facts for exact downstream Top N, error-rate, and high-rate aggregation | `syscall_window` |

Because state is per thread, a Top 10 or rate alert from the first three policies describes one traced thread. `showcase.lua` does not share state; it emits sufficient facts for the read-only userspace aggregator to combine later.

## Policy Lifecycle and API

A policy may define:

```lua
function on_init()
end

function on_event()
end

function on_capture_end()
end
```

Use `chisel.request_field(name)` during initialization to obtain a field handle, then read the current event with `evt.field(handle)`. Emit a structured result with:

```lua
local ok, err = output.emit("result_type", {
    count = 42,
    healthy = true,
    syscall = "write",
})
```

`output.emit()` returns `true` on success or `false, error` on failure. A policy may use `assert(...)` when an emit failure should become a policy runtime error.

## JSONL Result Contract

Results are written to:

```text
/tmp/nodrop/<tid>-<start_us>.analysis.jsonl
```

New results use the `nodrop.lua.result/v2` envelope:

```json
{"schema":"nodrop.lua.result/v2","policy":"showcase.lua","type":"syscall_window","timestamp_ns":"1234567890","capture_generation":"42","tgid":1200,"process_start_ticks":"987654","tid":1234,"thread_start_us":"1234567","fields":{"window_start_ns":"1000000000","window_end_ns":"2000000000","syscall":"write","events":600,"result_events":600,"errors":2}}
```

The envelope adds capture generation, process identity, and thread-instance identity to the existing schema, policy, type, timestamp, TID, and fields. `process_start_ticks="0"` means that process identity could not be read; capture continues, while exact process aggregation is marked degraded. Version 1 records remain readable by the validator and sidecar, but cannot provide reliable process or generation grouping.

The result contract still allows at most 32 flat fields. Values must be finite numbers, booleans, or strings; nested tables are rejected. Result types and keys are limited to 64 bytes, strings to 512 bytes, and the complete line to 4096 bytes. The output path cannot be selected by a policy.

## Downstream Aggregation

The optional analysis sidecar reads JSONL without modifying the files or capture state. It exposes an atomic thread/process/global snapshot and bounded Prometheus metrics. `showcase.lua` uses fixed one-second event-time windows; Top N is ordered by event count and syscall name, error rate uses only events with a result, and the default high-rate threshold is 1000 events per second.

Full thread detail is available through the JSON snapshot. Prometheus intentionally limits process series and does not export TID labels.

## Sandbox

Policies receive a reduced base environment plus `table`, `string`, `math`, and `utf8`. File, process, dynamic-loading, package, and debug interfaces are unavailable, including `io`, `os`, `package`, `debug`, `require`, `load`, `loadfile`, and `dofile`.

`evt.emit_json()` is the only raw-event output helper. It is reserved for the fixed non-blocking Falco FIFO and does not accept a path.

## Health

```bash
sudo nodrop_bpf status --json
```

Lua health moves through `disabled`, `pending`, `ready`, `degraded`, or `failed`. `pending` is expected before the first same-thread monitor invocation. Status includes load, initialization, runtime, unknown-field, processed-event, emitted-result, and result-error counters. `lua_status_available=0` indicates that the control tool is connected to an older module without the Lua status extension.

A Lua failure changes Lua health only. Core capture, `.buf` output, and host context restoration continue through their normal paths.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
