[English](analysis-aggregation.md) | 简体中文

# 分析聚合

分析聚合器在同线程 monitor 完成每次写入后，从 Lua JSONL 派生有界的跨线程视图。它是无丢失采集链路之外的只读消费者。

## 数据流

```text
per-thread Lua JSONL
  -> read-only analysis sidecar
  -> atomic JSON snapshot and bounded Prometheus metrics
  -> Grafana analysis dashboard
```

Sidecar 不会把状态反馈给 `nodrop_bpf_gate`，不会确认或删除结果文件，也不会替代 `.buf` 输出。

## 结果身份

精确聚合使用 `nodrop.lua.result/v2` envelope。记录身份由 capture generation、进程启动身份、TGID、线程启动身份、TID、策略、事件时间窗口和 syscall 共同确定。模块重新加载后 generation 计数会重新开始，因此当前 generation 按最新线程实例选择，而不是简单取最大数字，避免旧文件和复用的 PID/TID 被静默合并到当前采集。

版本 1 的记录仍可解析以保持兼容，但其身份信息不足以可靠进行进程或 capture-generation 聚合。它们会被报告为旧版输入，不会提升为精确进程结果。

## 聚合语义

`showcase.lua` 在固定的一秒事件时间窗口内，为每个非空的每线程 syscall bucket 生成一条 `syscall_window` 记录：

```json
{"type":"syscall_window","fields":{"window_start_ns":"1000000000","window_end_ns":"2000000000","syscall":"write","events":600,"result_events":600,"errors":2}}
```

- Top N 先按 `events` 降序，再按 syscall 名称升序排列。
- 错误率为 `errors / result_events`；分母为零表示不可用，而不是零。
- 高频检测在 thread、process 和 global 三个层级分别比较聚合后的 `events` 与配置的每秒阈值。
- 对每个保留的窗口和 syscall，thread 总和必须等于 process 总和，process 总和必须等于 global 总和。

## 消费与恢复

Sidecar 为每个输入文件跟踪 inode、offset 和未完成的末尾行。只有完整且有效的行会被纳入一次。文件被替换、截断或 sidecar 重启时，会从当前 capture generation 重建，避免重复计数。

格式错误或超长记录会增加显式错误计数，并把分析状态置为 `degraded`；有效记录仍然可用。默认限制为保留 300 个窗口、1024 个线程实例、256 个进程实例、512 个 syscall 名称和 50,000 条窗口事实。达到限制会产生可见的 degraded 状态，而不是静默截断。压缩在每次轮询扫描完成后只执行一次，container 还设置了 256 MiB 内存上限，分析资源耗尽不会静默扩散到采集链路。

Monitor 分析文件继续保持 `0600`。Container 保留只读 root filesystem、`no-new-privileges`、`cap_drop: ALL`、只读输入挂载，并且不使用 privileged 或 host-PID 模式。它只增加 `DAC_READ_SEARCH`，使 sidecar 可以跨被采集任务的 UID 读取每线程文件；有意不授予 `DAC_OVERRIDE`，该 capability 也不允许写入输入挂载。

## 接口与基数

Sidecar 默认监听 9109 端口：

```text
GET /healthz
GET /api/v1/snapshot
GET /metrics
```

它还会原子写入 `/tmp/nodrop_bpf/analysis.snapshot.json`。Snapshot 包含 thread、process 和 global 视图。Prometheus 只包含 global series 和最多 20 个活跃进程视图；有意不导出 thread 标签。只有最新来源文件仍新鲜时才导出 live window series，默认新鲜期为五秒。`nodrop_analysis_latest_window_fresh` 和 `nodrop_analysis_latest_window_age_seconds` 会显式展示该边界，避免 workload 停止后高频告警永久悬挂；可通过 `NODROP_ANALYSIS_ACTIVE_WINDOW_GRACE_SEC` 配置。

现有 `nodrop_analysis_scope_window_high_rate` gauge 继续表示精确的最新 bucket。由于一次 exit flush 可能同时暴露多个事件时间 bucket，并以部分尾窗结束，alert 改用新增的 `nodrop_analysis_scope_recent_high_rate` gauge。它按固定 bucket 时间戳而不是列表位置计算：新鲜期为 `G` 时，cutoff 为 `latest_start - (ceil(G) - 1) * 1s`；任何不早于 cutoff 的高频 scope window 都会把该 gauge 置为 `1`。来源失去 freshness 后不再导出该 gauge。运行时验收还要求命中的窗口晚于 display 前基线，因此 validation 历史不能满足 display readiness。

## 验证

使用 `make demo-check` 执行静态检查和单元测试。完整的采集到 dashboard oracle 只能在 disposable Guest 中通过 `make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1` 执行。验收要求分析结果有效、Lua 与 sidecar 状态健康、丢弃为零、无 invariant violation、dmesg 干净，并恢复 module/BPF/VM 状态。

<!-- Development record: DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
