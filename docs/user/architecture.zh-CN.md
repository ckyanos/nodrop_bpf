# 架构

[English](architecture.md) | 简体中文

NoDrop BPF 将事件语义、每线程传输和可选分析分离，使每一层具有清晰的职责边界。

![NoDrop BPF 架构](../assets/nodrop-bpf-architecture.svg)

## 数据链路

```text
tracepoint workload
  -> eBPF syscall dispatch and event fillers
  -> typed kfunc begin / append / commit
  -> nodrop_bpf.ko per-thread state and buffer
  -> same-thread monitor invocation
       +-> /tmp/nodrop/*.buf
       +-> optional Lua callbacks and analysis JSONL
       +-> optional non-blocking Falco FIFO emission
  -> host thread context restoration

per-thread analysis JSONL
  -> read-only userspace aggregator :9109
  -> atomic snapshot + bounded analysis metrics

capture status and counters
  -> read-only capture exporter :9108

capture exporter + analysis sidecar
  -> Prometheus
  -> Grafana analysis dashboard
```

## 职责划分

| 层 | 职责 |
| --- | --- |
| eBPF | 选择事件、定义事件类型和参数顺序，并采集 payload |
| Typed kfunc interface | 在 `current` 仍是生产线程时同步传递结构化事件 |
| `nodrop_bpf.ko` | 持有每线程状态、缓冲事件、调度 threadlet flush、恢复上下文并管理生命周期 |
| Same-thread monitor | 解析记录、写入 `.buf` 输出，并可选执行 Lua callbacks |
| Userspace control plane | 加载并 attach 程序、配置目标、启动或停止采集并报告状态 |
| Analysis sidecar | 读取已经完成的 Lua 结果行，并派生有界的 thread、process 和 global 视图 |
| Capture exporter | 只读查询核心状态和计数器，不修改 capture gate |

内核模块不重新解释 syscall 语义。这样从 schema 生成到 monitor 解析，事件 ABI 始终在同一个位置定义。

对于被当前采集策略接纳的事件，无丢失是数据链路契约。过滤属于明确的策略行为；任何非零丢弃或架构不变量异常都表示契约被违背。

## 现代内核演进

仓库最初从基于 kprobe 的原型起步。其成熟的 Ubuntu 18.04 / Linux 4.15.0-171 基线使用 `sys_exit` 观测普通系统调用，并通过 `sys_call_table` interposition 处理 `exit`、`exit_group` 和 monitor 内存保护路径。后续兼容分支覆盖了 Linux 4.17 syscall wrapper 签名、Linux 5.3+ CR0.WP 写入路径和 Linux 5.7+ 符号查找。

当前 Linux 6.8 基线将普通事件选择和构造迁移到 `tp_btf/sys_enter` 与 `tp_btf/sys_exit`。Typed kfunc 提供同步交接，但寄存器、FS/GS、安全状态和 monitor 上下文恢复仍由内核模块负责。`exit/exit_group` 控制流适配使用 ftrace/IPMODIFY，另一个 `do_exit` recovery hook 保护 monitor 异常退出时的清理。这段历史描述的是架构迁移，不表示 Linux 4.15 到 6.8 之间的每个内核都受支持。

## 每线程所有权

每个被跟踪线程都拥有独立的运行时状态和事件缓冲区。主链路不会把事件聚合到共享的中心 ring，因此互不相关的线程不会竞争同一个消费位置。

Monitor 也在被跟踪线程的上下文中运行。执行完成后，内核恢复原线程上下文。待处理记录会在常规事件处理、进程退出、运行时停止或 buffer watermark 刷新时处理。

外层汇编边界会在进入 C 之前保存已启用的 XCR0 用户态状态，并在 context-return ioctl 前立即恢复。该范围包括已启用的浮点/向量组件和 PKRU，但不包括 supervisor `CET_USER`；使用 CET shadow stack 的目标不属于当前已验证的上下文恢复集合。

每线程所有权不会创建独立地址空间。Monitor image、分离 stack 和 XSTATE mappings 仍位于被跟踪进程共享的 `mm` 中，因此项目不声称能够在进程内部隔离恶意或主动 remap 的兄弟线程。当前已验证 workload 集合还要求 monitor 入口处 CPUID 保持启用、默认 protection key 0 可访问。在这一已验证目标集合内，策略接纳的每个事件仍必须满足无丢失契约。

## 可信输出交接

模块初始化时，内核模块会在控制 namespace 中打开固定、root 所有的
`/tmp/nodrop` 目录。每次 monitor 执行时，模块使用已捕获的 root credential 创建
原始文件，并将精确的文件引用安装到被跟踪线程的描述符表。Bootstrap 向 monitor
传递原始输出描述符和目录描述符；Lua 相对该目录打开有界 JSONL 结果。

这种方式保留同线程执行，同时不要求 monitor 在目标的 mount namespace 中解析路径。
退出和恢复路径只移除精确安装的文件对象，并释放自身持有的引用，包括文件描述符表
被共享的情况。因此，服务的 `PrivateTmp` 不会重定向采集输出，也不会让 procfs inode
引用跨过 namespace teardown。

## 无丢失停止协议

停止采集是 drain 协议，不是立即重置 gate：

```text
close new syscall admission
  -> drain per-CPU sys_enter critical sections
  -> detach sys_enter
  -> wait for every armed syscall to reach its exit
  -> detach sys_exit and pass the tracepoint grace barrier
  -> kernel STOP and final eBPF/threadlet evidence
  -> DISABLE
  -> completion receipt and owned-resource release
```

如果某个 armed syscall 仍被阻塞，控制 stop 会保持 pending，并保留重试所需的 collector、state、BPF links、maps 和 kernel control fd。只有 receipt 与 live kernel state 证明零丢失、一次 stop flush、runtime disabled、gate closed 且无活动线程后，才能报告成功。

## 可选 Lua 分析

指定 `--script` 后，每个被跟踪线程都会创建独立的 embedded Lua state。策略从共享事件 schema 读取字段，并将有界、扁平的 JSONL 记录写入该线程的分析文件。

Lua 策略错误会被计数，并与核心采集 gate 隔离。浮点状态和宿主线程上下文会通过正常的 monitor 返回链路恢复。

## 可选分析聚合

只读 analysis sidecar 在 monitor 写入后消费带版本的每线程 JSONL。它可以派生 thread、process 和 global 层级的 Top N、错误率和高频视图，而不共享 Lua 状态，也不把事件移动到中心采集缓冲区。

聚合器故障、旧输入或无效分析数据只会改变分析健康状态。它不能降低 capture gate、确认事件、删除结果文件或改变 `.buf` 输出。详细 thread 结果保留在 JSON snapshot 中；Prometheus 只导出有界的 global 和 process 维度。

## 可选 Falco 桥接

`evt.emit_json()` 使用非阻塞写入，将原始事件 JSONL 发送到固定路径 `/tmp/nodrop.fifo`。这是一个集成分支，不会替代 `.buf` 输出或每线程分析结果 API。

## 设计不变量

1. 从 eBPF schema 到 monitor 解析，事件 ABI 顺序保持一致。
2. 主链路不引入集中式事件缓冲区。
3. 被当前采集策略接纳的事件都必须 emitted；filtered 或 skipped 是明确的控制决策，任何 dropped 都表示无丢失契约被违背。
4. 线程和进程退出会在释放状态前处理待处理记录。
5. Monitor 执行通过预期的上下文恢复链路返回。
6. Stop 和 unload 会释放 task work、hooks、mappings、buffers 和 RCU-owned state。
7. 下游分析故障不会改变核心无丢失采集状态。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
