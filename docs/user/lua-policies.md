# Lua Policies

English | [简体中文](lua-policies.zh-CN.md)

Lua policies add per-thread analysis without changing the default `.buf` capture output.

## Start a Policy

Use the documented `--script` option with an absolute, readable file:

```bash
sudo nodrop_bpf start --mode global \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`--lua` is retained as a compatibility alias. Each traced thread owns a separate Lua VM, policy state, result file, and health counters; results are not aggregated across threads.

## Bundled Policies

| Policy | Behavior | Result types |
| --- | --- | --- |
| `syscall_count.lua` | Counts total and distinct syscalls, then emits a deterministic Top 10; equal counts are ordered by syscall name | `syscall_summary`, `syscall_count` |
| `error_rate.lua` | Calculates global and per-syscall error rates using `res < 0`; rates range from 0 to 1 | `error_rate_summary`, `error_rate` |
| `high_rate_detector.lua` | Detects each syscall at 1000 or more events per second in fixed one-second event-time windows | `high_rate_alert` |

Because state is per thread, a Top 10 or rate alert describes one traced thread. Cross-thread aggregation belongs in the consumer or visualization layer.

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

Each line uses the `nodrop.lua.result/v1` envelope:

```json
{"schema":"nodrop.lua.result/v1","policy":"syscall_count.lua","type":"syscall_summary","timestamp_ns":"1234567890","tid":1234,"fields":{"total":120,"distinct":8,"top_n":10}}
```

The envelope contains `schema`, policy basename, result `type`, decimal-string `timestamp_ns`, numeric `tid`, and `fields`. The result contract allows at most 32 flat fields. Values must be finite numbers, booleans, or strings; nested tables are rejected. Result types and keys are limited to 64 bytes, strings to 512 bytes, and the complete line to 4096 bytes. The output path cannot be selected by a policy.

## Sandbox

Policies receive a reduced base environment plus `table`, `string`, `math`, and `utf8`. File, process, dynamic-loading, package, and debug interfaces are unavailable, including `io`, `os`, `package`, `debug`, `require`, `load`, `loadfile`, and `dofile`.

`evt.emit_json()` is the only raw-event output helper. It is reserved for the fixed non-blocking Falco FIFO and does not accept a path.

## Health

```bash
nodrop_bpf status --json
```

Lua health moves through `disabled`, `pending`, `ready`, `degraded`, or `failed`. `pending` is expected before the first same-thread monitor invocation. Status includes load, initialization, runtime, unknown-field, processed-event, emitted-result, and result-error counters. `lua_status_available=0` indicates that the control tool is connected to an older module without the Lua status extension.

A Lua failure changes Lua health only. Core capture, `.buf` output, and host context restoration continue through their normal paths.

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
