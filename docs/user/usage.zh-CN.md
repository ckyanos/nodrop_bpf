# 使用方法

[English](usage.md) | 简体中文

安装后的 `nodrop_bpf` 命令负责协调内核模块、控制工具和 collector。

## 采集生命周期

```bash
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
sudo nodrop_bpf stop
```

当已安装模块与已加载模块版本一致时，`load` 可重复执行。`start` 会创建运行时目录、启动 collector、配置采集 gate，并将采集选项传递给控制面。

## 采集模式

采集 loader 过滤条件允许的全部事件：

```bash
sudo nodrop_bpf start --mode global
```

采集一个数值 PID：

```bash
sudo nodrop_bpf start --mode targeted --pid 1234
```

采集 `task->comm` 与指定进程名匹配的任务：

```bash
sudo nodrop_bpf start --mode targeted --name helloworld
```

进程名目标会持续匹配符合条件的任务，而不是将名称一次性解析为某个 PID。

## 运行 Lua 策略

通过 `--script` 传入绝对且可读的策略路径：

```bash
sudo nodrop_bpf start --mode global \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua

sudo nodrop_bpf start --mode global \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua
```

`--lua` 保留为兼容别名。Lua 是可选能力，Lua 失败不会禁用核心采集 gate。`showcase.lua` 生成完整的每线程、每 syscall 一秒事实，供可选 thread/process/global analysis sidecar 使用；它不会集中化或减少原始采集。

## 查看状态

```bash
nodrop_bpf status --json
nodrop_bpf doctor
```

状态包含 enabled 和 runtime state、目标、collector 状态、gate readiness、活动线程、采集结果、attach 结果、刷新原因、invariant 状态、最近错误和可选的 Lua 健康信息。重要计数器包括 `seen`、`emitted`、`dropped`、`skipped` 和 `filtered`。任何非零 `dropped` 都表示无丢失契约被违背，必须排查，不能视为可接受的稳定运行结果。

## 读取聚合分析

在 `showcase.lua` 采集运行后启动可选可观测性栈：

```bash
make demo-up
curl http://localhost:9109/healthz
curl http://localhost:9109/api/v1/snapshot
curl http://localhost:9109/metrics
```

只读 sidecar 扫描已经完成的 JSONL 行，并原子更新 `/tmp/nodrop_bpf/analysis.snapshot.json`。Snapshot 包含有界的 thread、process 和 global 视图；Prometheus 接收 global 数据和最多 20 个活跃进程，不包含 TID 标签。Sidecar 失败不能关闭采集 gate，也不能停止 `.buf` 输出。

## 运行时路径

| 路径 | 内容 |
| --- | --- |
| `/tmp/nodrop/*.buf` | 默认事件输出 |
| `/tmp/nodrop/*.analysis.jsonl` | Lua 分析输出，每个被跟踪线程一个文件 |
| `/tmp/nodrop_bpf/analysis.snapshot.json` | 可选的原子 thread/process/global 分析 snapshot |
| `/tmp/nodrop.fifo` | 由集成配置创建的 Falco 桥接 |
| `/tmp/nodrop_bpf/nodrop_bpf_ctl.state` | 控制面状态 |
| `/tmp/nodrop_bpf/nodrop_bpf_stats.env` | 最新 collector 统计 |
| `/tmp/nodrop_bpf/nodrop_bpf_collector.log` | Collector 日志 |
| `/tmp/nodrop_bpf/collector-<run_id>.completion.env` | 单次采集运行经过验证的 collector completion receipt |

## 验证无丢失采集

每次验收都要把 workload 活动与结果证据配对。目标范围内的 `seen` 和 `emitted` 必须增长；所有丢弃类别和架构不变量异常必须保持为零。启用 Lua 分析时，还要确认 Lua ready、processed-event 持续增长、Lua/result 错误不增加且 analysis JSONL 合法。Analysis-sidecar 健康只是附加证据，不能代替核心零丢弃检查。

## 停止与维护

替换已安装运行时组件或卸载模块前，先停止采集：

```bash
sudo nodrop_bpf stop
```

Stop 会先关闭新 syscall admission，排空正在执行的 entry 区段，等待所有已经 armed 的 syscall 完成，detach exit handling，验证最终无丢失计数，禁用 runtime，并发布 completion receipt。退出状态 `75` 表示安全 drain 仍在进行。应保留 state file 和 collector，释放被阻塞的 syscall 后重试 stop；drain 期间不要杀死 collector、删除 state 或卸载模块。

替换模块会改变活动内核链路，应作为维护操作处理。诊断失败时，应保留 `status --json`、collector 日志和相关的 kernel log 时间区间。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
