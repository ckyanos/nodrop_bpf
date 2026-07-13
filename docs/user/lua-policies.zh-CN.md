# Lua 策略

[English](lua-policies.md) | 简体中文

Lua 策略可增加每线程分析能力，同时不改变默认的 `.buf` 采集输出。

## 启动策略

使用文档主入口 `--script`，并传入绝对且可读的文件：

```bash
sudo nodrop_bpf start --mode global \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`--lua` 保留为兼容别名。每个被跟踪线程都拥有独立的 Lua VM、策略状态、结果文件和健康计数器；结果不会跨线程聚合。

## 内置策略

| 策略 | 行为 | 结果类型 |
| --- | --- | --- |
| `syscall_count.lua` | 统计 syscall 总数和不同 syscall 数，并生成确定性的 Top 10；count 相同时按 syscall 名称排序 | `syscall_summary`、`syscall_count` |
| `error_rate.lua` | 使用 `res < 0` 计算全局和每 syscall 错误率；rate 范围为 0 到 1 | `error_rate_summary`、`error_rate` |
| `high_rate_detector.lua` | 在固定的一秒事件时间窗口中，检测每秒达到或超过 1000 次的 syscall | `high_rate_alert` |

由于状态是每线程的，一个 Top 10 或速率告警只描述一个被跟踪线程。跨线程聚合应在消费或可视化层完成。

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

每行使用 `nodrop.lua.result/v1` envelope：

```json
{"schema":"nodrop.lua.result/v1","policy":"syscall_count.lua","type":"syscall_summary","timestamp_ns":"1234567890","tid":1234,"fields":{"total":120,"distinct":8,"top_n":10}}
```

Envelope 包含 `schema`、策略 basename、结果 `type`、十进制字符串 `timestamp_ns`、数值 `tid` 和 `fields`。结果最多允许 32 个扁平字段。值只能是有限数值、布尔或字符串；不接受嵌套 table。结果类型和 key 最多 64 bytes，字符串最多 512 bytes，完整单行最多 4096 bytes。策略不能选择输出路径。

## 沙箱

策略可使用精简的 base 环境以及 `table`、`string`、`math` 和 `utf8`。文件、进程、动态加载、package 和 debug 接口均不可用，包括 `io`、`os`、`package`、`debug`、`require`、`load`、`loadfile` 和 `dofile`。

`evt.emit_json()` 是唯一的原始事件输出 helper。它专用于固定的非阻塞 Falco FIFO，并且不接受路径参数。

## 健康状态

```bash
nodrop_bpf status --json
```

Lua 健康状态包括 `disabled`、`pending`、`ready`、`degraded` 或 `failed`。首次 same-thread monitor 调用前出现 `pending` 属于预期行为。状态包含加载、初始化、运行时、未知字段、已处理事件、已输出结果和结果错误计数器。`lua_status_available=0` 表示控制工具连接的是不支持 Lua 状态扩展的旧模块。

Lua 失败只会改变 Lua 健康状态。核心采集、`.buf` 输出和宿主上下文恢复仍沿正常链路继续。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
