# 架构

[English](architecture.md) | 简体中文

NoDrop BPF 将事件语义、每线程传输和可选分析分离，使每一层具有清晰的职责边界。

## 数据链路

```text
tracepoint workload
  -> eBPF syscall dispatch and event fillers
  -> typed kfunc begin / append / commit
  -> nodrop_bpf.ko per-thread state and buffer
  -> same-thread monitor invocation
  -> /tmp/nodrop/*.buf
       + optional Lua callbacks and analysis JSONL
       + optional non-blocking Falco FIFO emission
  -> host thread context restoration
```

## 职责划分

| 层 | 职责 |
| --- | --- |
| eBPF | 选择事件、定义事件类型和参数顺序，并采集 payload |
| Typed kfunc interface | 将完整事件传递到内核模块数据面 |
| `nodrop_bpf.ko` | 应用运行时过滤、持有每线程状态、缓冲事件、调度刷新并管理生命周期 |
| Same-thread monitor | 解析记录、写入 `.buf` 输出，并可选执行 Lua callbacks |
| Userspace control plane | 加载并 attach 程序、配置目标、启动或停止采集并报告状态 |

内核模块不重新解释 syscall 语义。这样从 schema 生成到 monitor 解析，事件 ABI 始终在同一个位置定义。

对于被当前采集策略接纳的事件，无丢失是数据链路契约。过滤属于明确的策略行为；任何非零丢弃或架构不变量异常都表示契约被违背。

## 每线程所有权

每个被跟踪线程都拥有独立的运行时状态和事件缓冲区。主链路不会把事件聚合到共享的中心 ring，因此互不相关的线程不会竞争同一个消费位置。

Monitor 也在被跟踪线程的上下文中运行。执行完成后，内核恢复原线程上下文。待处理记录会在常规事件处理、进程退出、运行时停止或 buffer watermark 刷新时处理。

## 可选 Lua 分析

指定 `--script` 后，每个被跟踪线程都会创建独立的 embedded Lua state。策略从共享事件 schema 读取字段，并将有界、扁平的 JSONL 记录写入该线程的分析文件。

Lua 策略错误会被计数，并与核心采集 gate 隔离。浮点状态和宿主线程上下文会通过正常的 monitor 返回链路恢复。

## 可选 Falco 桥接

`evt.emit_json()` 使用非阻塞写入，将原始事件 JSONL 发送到固定路径 `/tmp/nodrop.fifo`。这是一个集成分支，不会替代 `.buf` 输出或每线程分析结果 API。

## 设计不变量

1. 从 eBPF schema 到 monitor 解析，事件 ABI 顺序保持一致。
2. 主链路不引入集中式事件缓冲区。
3. 被当前采集策略接纳的事件都必须 emitted；filtered 或 skipped 是明确的控制决策，任何 dropped 都表示无丢失契约被违背。
4. 线程和进程退出会在释放状态前处理待处理记录。
5. Monitor 执行通过预期的上下文恢复链路返回。
6. Stop 和 unload 会释放 task work、hooks、mappings、buffers 和 RCU-owned state。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
