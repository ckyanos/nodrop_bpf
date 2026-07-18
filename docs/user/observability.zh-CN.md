# 可观测性

[English](observability.md) | 简体中文

可选的可观测性栈在不改变 NoDrop 内核数据面的前提下，展示采集健康和聚合后的 Lua 分析。Exporter 读取结构化运行时状态；analysis sidecar 只读取已经完成的每线程 JSONL 行，不会确认、删除结果，也不会把数据反馈到采集 gate。

## 数据流

```text
nodrop_bpf status --json + runtime stats file
  -> Prometheus exporter :9108
  -> Prometheus
  -> Overview dashboards and capture alerts

/tmp/nodrop/*.analysis.jsonl
  -> read-only analysis sidecar :9109
  -> /tmp/nodrop_bpf/analysis.snapshot.json
  -> Prometheus
  -> Analysis dashboards and analysis alerts
```

聚合位于无丢失采集链路之外。Sidecar 停止或报告输入降级时，核心 `.buf` 采集继续运行，同时该情况会作为分析健康证据显式可见。

## 启动服务栈

先在目标 Linux 系统或一次性 Guest 中安装并启动 NoDrop BPF，然后运行：

```bash
make demo-up
make demo-check
```

`make demo-check` 验证 exporter 与 sidecar 测试、Prometheus 配置、alert rules 以及中英文 Grafana dashboards。该命令本身不会生成采集流量。

## 生成聚合分析

需要 thread、process 和 global 视图时，使用内置 showcase 策略：

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua
```

`showcase.lua` 在每个线程、syscall 和一秒事件时间窗口内生成一条非空记录。Sidecar 据此派生 Top syscall 计数、基于返回结果的错误率，以及 thread、process 和 global 三层高频状态。不需要下游聚合时，现有每线程策略仍可独立使用。

如需不搭建实验室即可查看同一验收顺序，可打开或下载[脱敏功能 smoke 证据](../assets/nodrop-bpf-quick-start-evidence.txt)。它依次展示事件采集、Lua 分析、零丢弃/invariant gate 和清理恢复，不暴露原始捕获或实验室身份信息。

维护者如需在配置好的一次性 Guest 中复现，运行：

```bash
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

该目标运行确定性的多进程、多线程 workload，打印 Grafana 访问或 tunnel 信息，在指定时长内保持展示，然后恢复 containers、模块/BPF 状态、taint 预期和 VM 状态。Ctrl-C 也会进入相同的清理路径。

![NoDrop BPF 实时分析面板](../assets/nodrop-bpf-analysis.zh-CN.png)

这张真实 dashboard 截取自一次性 `kmod-noble-68` 的 `SHOWCASE READY` 阶段，用于展示实时聚合以及显式的无丢失/分析健康 gate。

## 服务与面板

| 服务或视图 | URL 或路径 |
| --- | --- |
| 采集 exporter | `http://localhost:9108/metrics` |
| 分析健康 | `http://localhost:9109/healthz` |
| 分析 snapshot API | `http://localhost:9109/api/v1/snapshot` |
| 分析指标 | `http://localhost:9109/metrics` |
| 原子 snapshot 文件 | `/tmp/nodrop_bpf/analysis.snapshot.json` |
| Prometheus | `http://localhost:9090` |
| Grafana | `http://localhost:3000` |

内置本地服务栈为 Grafana 配置了 `admin` / `admin`；在本地测试环境之外暴露服务前必须修改这些凭据。

中英文 Overview dashboards 展示 capture rate、emit rate、丢弃证据、gate 健康、活动 threadlets 和 flush 原因。Analysis dashboards 进一步展示 Lua readiness 与错误、sidecar 健康、Global Top 10 syscalls、总体及每 syscall 错误率、thread/process/global 高频状态和进程选择器。

## 指标与基数

采集 exporter 包含健康、enabled/gate 状态、collector 与 kfunc/threadlet readiness、invariant 状态、采集结果、attach 结果、flush 行为和 Lua 状态/计数器。状态命令失败时它仍继续提供服务；此时 `nodrop_bpf_up` 为 `0`，`nodrop_bpf_status_error` 标识 scrape 失败。

Sidecar snapshot 默认保留当前 capture generation 中完整且有界的 thread、process 和 global 视图，以及最多 300 个一秒窗口。Prometheus 只导出 global series 和最多 20 个活跃进程视图；有意不把线程身份作为指标标签。默认上限为 1,024 个线程、256 个进程、512 个 syscalls 和 50,000 条保留窗口事实。

默认情况下，来源文件连续五秒没有变化后，live window metrics 会过期。Dashboard 没有当前速率 series 时，应检查 `nodrop_analysis_latest_window_fresh` 和 `nodrop_analysis_latest_window_age_seconds`。历史窗口仍保留在有界 JSON snapshot 中，但旧值不会继续作为当前 Prometheus 告警。

`nodrop_analysis_scope_window_high_rate` 只描述最新事件时间 bucket。线程在退出时 flush 的文件可能一次发布多个固定一秒 bucket，而最后一个 bucket 可能只是合法的部分尾窗。因此 dashboard 和 alert 使用 `nodrop_analysis_scope_recent_high_rate`：来源仍新鲜时，只要最近 `ceil(active_window_grace_sec)` 个事件时间 bucket 中任一 scope window 达到未改变的 1,000 events/s 阈值，该值就是 `1`。这个有界 recent signal 与同一 freshness gate 一起过期，不会把保留历史变成永久告警。

Version 1 结果行、格式错误或超长行、不可用的进程身份、读取/snapshot 错误和显式上限违规都会使分析状态变为 `degraded`。有效行仍保持可用，但身份缺失时绝不会把结果表述为精确进程聚合。

## 无丢失验收

成功的运行时展示必须同时证明：

- 已知 workload 使 `seen` 和 `emitted` 增长，并生成 `showcase.lua` 结果；
- 所有丢弃类别保持为零，且 `nodrop_bpf_invariant_violation` 保持为零；
- Lua 已 ready、事件得到处理，Lua/runtime/result 错误计数器不增长；
- sidecar 可用且未降级，并提供 thread、process 和 global 视图；
- Grafana 加载两种语言的 dashboards，Prometheus 将两个 scrape targets 都报告为 up；
- dmesg 中没有新增 warning、BUG、panic 或 verifier failure，且清理恢复声明的模块和 VM 状态。

任何非零丢弃或架构不变量异常都违背 NoDrop 的无丢失契约，并使验收失败。只有健康面板而没有 workload 变化和零丢弃证据，不能视为充分验收。

## 单独运行组件

```bash
python3 observability/exporter/nodrop_bpf_exporter.py --once
python3 observability/exporter/nodrop_bpf_exporter.py \
  --addr 0.0.0.0 --port 9108
curl http://localhost:9108/metrics
```

```bash
python3 observability/aggregator/nodrop_bpf_analysis.py --once
python3 observability/aggregator/nodrop_bpf_analysis.py \
  --addr 0.0.0.0 --port 9109
curl http://localhost:9109/api/v1/snapshot
```

Sidecar 默认读取 `/tmp/nodrop`，写入 `/tmp/nodrop_bpf/analysis.snapshot.json`，高频阈值为 1,000 events/s，live-window 新鲜期为五秒，并使用 `NODROP_ANALYSIS_` 环境变量前缀。

## 停止服务栈

```bash
make demo-down
```

停止可观测性 containers 不会改变 NoDrop 的内核数据链路。不再需要采集时，使用 `sudo nodrop_bpf stop` 单独停止 NoDrop。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence, DR-20260718-006-refresh-quick-start-and-project-narrative -->
