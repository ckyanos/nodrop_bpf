[English](README.md) | 简体中文

# 开发者指南

本节面向构建、修改、测试或排查 NoDrop BPF 的开发者，说明当前仓库结构及其工程约束。发布阶段和内部优先级标签不作为对外文档结构。

## 从这里开始

| 主题 | 适用场景 |
| --- | --- |
| [构建](build.zh-CN.md) | 准备依赖、选择内核头文件/BTF 或生成构建产物 |
| [仓库结构](repository-layout.zh-CN.md) | 定位组件归属或判断修改应放在哪个目录 |
| [事件开发](event-development.zh-CN.md) | 新增或修改系统调用事件、字段、filler 或映射 |
| [内核与 ABI](kernel-and-abi.zh-CN.md) | 修改 kfunc、ioctl、共享结构、生命周期或卸载流程 |
| [测试](testing.zh-CN.md) | 选择足够且不过度的验证矩阵 |
| [VM 测试](vm-testing.zh-CN.md) | 运行模块、BPF、monitor、卸载或运行时验收 |
| [调试](debugging.zh-CN.md) | 定位首个失败边界并保留有效证据 |
| [性能测试](benchmarking.zh-CN.md) | 执行可复现的短测或完整采集对比 |
| [分析聚合](analysis-aggregation.zh-CN.md) | 维护跨线程 Lua 结果聚合、snapshot、metrics 或基数边界 |

## 系统边界

主数据链路为：

```text
eBPF 事件构建器
  -> typed kfunc
  -> nodrop_bpf.ko 每线程缓冲区
  -> 同线程 monitor
  -> .buf 输出及可选分析输出
```

开发必须保持以下性质：

- 事件语义和参数顺序属于 schema/eBPF 层；
- 内核模块负责每线程缓冲区，不得成为第二套系统调用解析器；
- 不得用集中式用户态事件缓冲区替换主链路；
- 线程/进程退出刷新和同线程 monitor 执行必须保持明确；
- monitor 失败不得破坏内核运行状态或上下文恢复；
- `kmodule/bpf/generated/` 是经过校验的快照，不能脱离生成源直接修补。

## 常规开发循环

首次修改受 Git 跟踪的内容前，为当前任务或 PR 创建或恢复唯一一份开发记录：

```bash
make dev-start TITLE="short task title" TYPE=docs RISK=low
# or
make dev-resume RECORD=DR-YYYYMMDD-NNN-short-task-title
make dev-check
```

随后：

1. 阅读根目录及适用子目录的 `AGENTS.md`。
2. 记录基线、范围、成功标准、架构不变量和选定测试。
3. 在子系统范围内修改，并在过程中持续补充证据。
4. 按[测试](testing.zh-CN.md)选择检查；任何内核相关运行行为只能通过 [VM 测试](vm-testing.zh-CN.md)执行。
5. 记录未运行测试和剩余风险，执行 `make workflow-heartbeat`，并在合并前完成记录。

仓库内开发记录是命令、失败、纠错、产物和最终安全状态的事实来源。不得写入凭据、私钥、原始捕获、VM 镜像或大型日志。

仓库工具使用的强制规则见[开发记录工作流](../development-workflow.md)。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
