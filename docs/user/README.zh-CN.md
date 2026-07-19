# NoDrop BPF 用户指南

[English](README.md) | 简体中文

NoDrop BPF 通过 eBPF 到内核模块的链路实现 Linux 系统事件无丢失采集，并写入每线程文件输出。可选的 Lua 层可生成结构化分析结果，Falco、聚合、Prometheus 和 Grafana 集成则可将采集链路连接到检测规则与可视化面板。

## 从这里开始

- [快速开始](getting-started.zh-CN.md)：构建、安装、完成首次采集并打开本地网页面板。
- [使用方法](usage.zh-CN.md)：选择采集目标、查看状态并定位运行时输出。
- [架构](architecture.zh-CN.md)：了解数据链路和所有权模型。
- [Lua 策略](lua-policies.zh-CN.md)：运行内置策略并消费分析 JSONL。
- [Falco 集成](falco-integration.zh-CN.md)：通过固定 FIFO 桥接将原始事件发送给 Falco。
- [可观测性](observability.zh-CN.md)：通过 Prometheus 和 Grafana 展示采集健康与聚合后的 Lua 分析。
- [Overhead](overhead.zh-CN.md)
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
         -> optional read-only thread/process/global aggregation
       + optional non-blocking Falco FIFO
```

主链路不使用集中式事件缓冲区。事件语义和参数顺序保留在 eBPF 层；内核模块负责每线程状态、刷新、monitor 执行和生命周期清理。

## 运行时输出

| 输出 | 用途 |
| --- | --- |
| `/tmp/nodrop/*.buf` | 默认格式化采集输出 |
| `/tmp/nodrop/*.analysis.jsonl` | 每线程 Lua 分析结果 |
| `/tmp/nodrop_bpf/analysis.snapshot.json` | 可选的原子 thread/process/global 分析 snapshot |
| `/tmp/nodrop.fifo` | Falco 使用的固定非阻塞原始事件桥接 |
| `sudo nodrop_bpf status --json` | 采集和 Lua 健康状态 |
| `http://localhost:9108/metrics` | 可选 Prometheus exporter 端点 |
| `http://localhost:9109/api/v1/snapshot` | 可选 analysis sidecar API |
| `http://localhost:3000` | 可选 Grafana 网页入口 |

如需不搭建实验室即可查看，可打开或下载[脱敏功能 smoke 证据](../assets/nodrop-bpf-quick-start-evidence.txt)。它只保留聚合字段，展示采集流动、Lua 分析、精确的零丢弃/invariant 守恒以及停止和清理恢复。

维护者可以用 `make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 ALLOW_MODULE_RELOAD=1` 复现完整 dashboard 流程。该命令需要配置好的 libvirt 一次性 Guest；通过条件包括分析结果可见、Lua 与 sidecar 健康、丢弃为零、架构不变量异常为零以及运行时状态恢复。

如需了解源码构建、测试和子系统修改，请参阅[开发者指南](../developer/README.zh-CN.md)。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260718-006-refresh-quick-start-and-project-narrative -->
