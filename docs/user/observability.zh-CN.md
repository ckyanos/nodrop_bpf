# 可观测性

[English](observability.md) | 简体中文

可选的可观测性栈将 NoDrop 运行时状态转换为 Prometheus 指标，并预置 alert rules 和 Grafana dashboards。它只观察活动链路，不会改变内核数据面。

## 数据流

```text
nodrop_bpf status --json + runtime stats file
  -> Python Prometheus exporter
  -> Prometheus
  -> Grafana dashboards and alert rules
```

## 启动服务栈

先安装并启动 NoDrop BPF，然后运行：

```bash
make demo-up
make demo-check
```

访问：

| 服务 | URL |
| --- | --- |
| Exporter | `http://localhost:9108/metrics` |
| Prometheus | `http://localhost:9090` |
| Grafana | `http://localhost:3000` |

内置本地 demo 为 Grafana 配置了 `admin` / `admin`。在本地测试环境之外暴露服务前，请修改这些凭据。

## 指标分组

- 健康与 readiness：`nodrop_bpf_up`、enabled state、gate、collector liveness、kfunc/threadlet readiness 和 invariant state。
- 采集结果：seen、emitted、dropped、skipped 和 filtered totals。
- Attach 与刷新行为：attach outcomes、活动线程，以及 event-exit、process-exit、stop 和 watermark flush totals。
- Lua 健康：status availability、ready state、loads、processed events、callback 或 field errors 和 emitted analysis results。

当状态命令失败时，exporter 仍会继续提供服务。此时 `nodrop_bpf_up` 为 `0`，`nodrop_bpf_status_error` 用于标识 scrape 失败。

## 告警与面板

Prometheus 预置了 detected drops、gate-down state、collector failure、invariant violations 和采集运行但无事件等告警。Grafana 提供中英文 overview dashboards，用于展示 capture rate、emit rate、drop rate、active threadlets、flush reasons 和 gate health。

健康的 dashboard 应显示在线的 exporter target、已知工作负载产生的采集活动，并且 drop counters 没有异常增长。

## 单独运行 Exporter

```bash
python3 observability/exporter/nodrop_bpf_exporter.py --once
python3 observability/exporter/nodrop_bpf_exporter.py --addr 0.0.0.0 --port 9108
curl http://localhost:9108/metrics
```

Exporter 默认使用 `nodrop_bpf status --json`、`/tmp/nodrop_bpf/nodrop_bpf_stats.env` 和 `0.0.0.0:9108`。

## 停止服务栈

```bash
make demo-down
```

停止可观测性 containers 不会改变 NoDrop 的内核数据链路。不再需要采集时，使用 `sudo nodrop_bpf stop` 单独停止 NoDrop。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
