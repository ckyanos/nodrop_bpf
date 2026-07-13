# NoDrop BPF 用户指南

[English](README.md) | 简体中文

NoDrop BPF 通过 eBPF 到内核模块的链路实现 Linux 系统事件无丢失采集，并写入每线程文件输出。可选的 Lua 层可生成结构化分析结果，Falco 和 Prometheus 集成则可将采集链路连接到检测规则与可视化面板。

## 从这里开始

- [快速开始](getting-started.zh-CN.md)：构建、安装并完成首次采集。
- [使用方法](usage.zh-CN.md)：选择采集目标、查看状态并定位运行时输出。
- [架构](architecture.zh-CN.md)：了解数据链路和所有权模型。
- [Lua 策略](lua-policies.zh-CN.md)：运行内置策略并消费分析 JSONL。
- [Falco 集成](falco-integration.zh-CN.md)：通过固定 FIFO 桥接将原始事件发送给 Falco。
- [可观测性](observability.zh-CN.md)：通过 Prometheus 和 Grafana 暴露指标。
- [故障排查](troubleshooting.zh-CN.md)：诊断常见的加载、采集、Lua 和集成问题。

## 项目概览

```text
syscall tracepoints
  -> eBPF schema and fillers
  -> typed kfunc handoff
  -> nodrop_bpf.ko per-thread buffer
  -> same-thread monitor
  -> /tmp/nodrop/*.buf
       + optional Lua analysis JSONL
       + optional non-blocking Falco FIFO
```

主链路不使用集中式事件缓冲区。事件语义和参数顺序保留在 eBPF 层；内核模块负责每线程状态、刷新、monitor 执行和生命周期清理。

## 运行时输出

| 输出 | 用途 |
| --- | --- |
| `/tmp/nodrop/*.buf` | 默认格式化采集输出 |
| `/tmp/nodrop/*.analysis.jsonl` | 每线程 Lua 分析结果 |
| `/tmp/nodrop.fifo` | Falco 使用的固定非阻塞原始事件桥接 |
| `nodrop_bpf status --json` | 采集和 Lua 健康状态 |
| `http://localhost:9108/metrics` | 可选 Prometheus exporter 端点 |

如需了解源码构建、测试和子系统修改，请参阅[开发者指南](../developer/README.zh-CN.md)。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
