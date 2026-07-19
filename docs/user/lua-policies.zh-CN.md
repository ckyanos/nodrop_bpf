# Lua 策略

[English](lua-policies.md) | 简体中文

Lua 策略可增加每线程分析能力，同时不改变默认的 `.buf` 采集输出。

## 启动策略

使用文档主入口 `--script`，并传入绝对且可读的文件：

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`--lua` 保留为兼容别名。每个被跟踪线程都拥有独立的 Lua VM、策略状态、结果文件和健康计数器。即使可选的下游 sidecar 派生了 process 和 global 视图，策略本身仍保持每线程状态。

## 内置策略

| 策略 | 行为 | 结果类型 |
| --- | --- | --- |
| `syscall_count.lua` | 统计 syscall 总数和不同 syscall 数，并生成确定性的 Top 10；count 相同时按 syscall 名称排序 | `syscall_summary`、`syscall_count` |
| `error_rate.lua` | 使用 `res < 0` 计算全局和每 syscall 错误率；rate 范围为 0 到 1 | `error_rate_summary`、`error_rate` |
| `high_rate_detector.lua` | 在固定的一秒事件时间窗口中，检测每秒达到或超过 1000 次的 syscall | `high_rate_alert` |
| `showcase.lua` | 生成完整的每线程、每 syscall 一秒事实，用于精确的下游 Top N、错误率和高频聚合 | `syscall_window` |

由于状态是每线程的，前三个策略生成的 Top 10 或速率告警只描述一个被跟踪线程。`showcase.lua` 不共享状态；它生成足够的事实，供只读用户态聚合器之后合并。

## 策略生命周期与 API

策略可以定义：

```lua
function on_init()
end

function on_event()
end

function on_capture_end()
end
```

在初始化阶段使用 `chisel.request_field(name)` 获取字段 handle，然后通过 `evt.field(handle)` 读取当前事件。使用以下接口输出结构化结果：

```lua
local ok, err = output.emit("result_type", {
    count = 42,
    healthy = true,
    syscall = "write",
})
```

`output.emit()` 成功时返回 `true`，失败时返回 `false, error`。如果输出失败应转化为策略运行时错误，可以使用 `assert(...)`。

## JSONL 结果契约

结果写入：

```text
/tmp/nodrop/<tid>-<start_us>.analysis.jsonl
```

新结果使用 `nodrop.lua.result/v2` envelope：

```json
{"schema":"nodrop.lua.result/v2","policy":"showcase.lua","type":"syscall_window","timestamp_ns":"1234567890","capture_generation":"42","tgid":1200,"process_start_ticks":"987654","tid":1234,"thread_start_us":"1234567","fields":{"window_start_ns":"1000000000","window_end_ns":"2000000000","syscall":"write","events":600,"result_events":600,"errors":2}}
```

Envelope 在已有 schema、policy、type、timestamp、TID 和 fields 基础上，增加 capture generation、进程身份和线程实例身份。`process_start_ticks="0"` 表示无法读取进程身份；采集继续，但精确进程聚合会标记为 degraded。Validator 和 sidecar 仍可读取版本 1 记录，但无法为其提供可靠的进程或 generation 分组。

结果最多仍允许 32 个扁平字段。值只能是有限数值、布尔或字符串；不接受嵌套 table。结果类型和 key 最多 64 bytes，字符串最多 512 bytes，完整单行最多 4096 bytes。策略不能选择输出路径。

## 下游聚合

可选 analysis sidecar 读取 JSONL，但不会修改文件或采集状态。它提供原子 thread/process/global snapshot 和有界的 Prometheus metrics。`showcase.lua` 使用固定的一秒事件时间窗口；Top N 按事件数和 syscall 名称排序，错误率只使用具有结果的事件，默认高频阈值为每秒 1000 个事件。

完整 thread 明细可通过 JSON snapshot 获取。Prometheus 会有意限制 process series，并且不导出 TID 标签。

## 沙箱

策略可使用精简的 base 环境以及 `table`、`string`、`math` 和 `utf8`。文件、进程、动态加载、package 和 debug 接口均不可用，包括 `io`、`os`、`package`、`debug`、`require`、`load`、`loadfile` 和 `dofile`。

`evt.emit_json()` 是唯一的原始事件输出 helper。它专用于固定的非阻塞 Falco FIFO，并且不接受路径参数。

## 健康状态

```bash
sudo nodrop_bpf status --json
```

Lua 健康状态包括 `disabled`、`pending`、`ready`、`degraded` 或 `failed`。首次 same-thread monitor 调用前出现 `pending` 属于预期行为。状态包含加载、初始化、运行时、未知字段、已处理事件、已输出结果和结果错误计数器。`lua_status_available=0` 表示控制工具连接的是不支持 Lua 状态扩展的旧模块。

Lua 失败只会改变 Lua 健康状态。核心采集、`.buf` 输出和宿主上下文恢复仍沿正常链路继续。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
