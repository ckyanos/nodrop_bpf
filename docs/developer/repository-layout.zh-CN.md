[English](repository-layout.md) | 简体中文

# 仓库结构

## 项目自有组件

| 路径 | 职责 |
| --- | --- |
| `tables/` | 事件、动态参数和 flag 的源表 |
| `kmodule/bpf/` | eBPF 入口、系统调用映射、active filler 清单、tail-call 程序和生成表快照 |
| `include/nodrop_bpf/` | 内核/用户态共享的 ioctl、Lua 状态、公共定义和 threadlet ABI |
| `kmodule/nodrop_bpf/` | 内核模块、typed kfunc provider、每线程数据面、monitor 调度和卸载 |
| `user/` | libbpf loader、运行时过滤、attach 生命周期和统计 |
| `scripts/ctrl/` | 控制/状态 CLI 实现 |
| `monitor/` | 静态 PIE 同线程事件消费者、解析器、输出和 Lua runtime 集成 |
| `scripts/lua/` | 安装示例、每线程策略、`showcase.lua`、smoke 策略和负向测试策略 |
| `scripts/tests/` | 确定性检查、workload target、专项事件 smoke、运行时验收、latency-isolation workload 和 benchmark driver |
| `scripts/dev/` | Make 目标调用的开发入口脚本 |
| `scripts/lab/` | 宿主机/Guest 编排及 Guest 安全守卫 |
| `falco_plugin/` | 可选 Falco source/extractor plugin 和规则 |
| `observability/` | 采集 exporter、只读 analysis sidecar、Prometheus 规则/配置、中英文 Grafana provisioning 和运行时验收 |
| `benchmark/` | 性能实验使用的历史 workload 资源和准备脚本 |
| `docs/` | 用户、开发者、Agent/工作流、决策、研究和归档文档 |

## 内置依赖

`libbpf/`、`bpftool/`、`blazesym/`、`musl/`、`lua/` 和 `vmlinux.h/` 是内置依赖树或源码快照。不要在无关功能修改中混入大范围依赖格式化或升级。依赖发生变化时，应保持子模块来源，并同步更新 lockfile 或元数据。

`build/` 及其他 `BUILD_DIR` 路径是生成产物，不是事实来源。

## 修改应放在哪里

| 修改类型 | 主要位置 | 必须联动的位置 |
| --- | --- | --- |
| 事件名称、字段或参数顺序 | `tables/`、`kmodule/bpf/` | 生成快照、monitor schema 消费者、payload 测试 |
| 系统调用映射或 filler 实现 | `kmodule/bpf/syscall_table.h`、active 清单、`tailcalls/` | loader 安装和专项测试 |
| ioctl 或共享状态字段 | `include/nodrop_bpf/` | 内核模块、loader/ctl、exporter、ABI 检查、运行时测试 |
| typed kfunc 或缓冲区生命周期 | `kmodule/nodrop_bpf/` | eBPF 调用端、共享 ABI、VM 卸载测试 |
| 过滤或 attach 行为 | `user/` | CLI/状态、严格运行时 smoke |
| 事件解析或输出 | `monitor/` | schema 头文件、`.buf`/分析测试、上下文恢复检查 |
| Lua 策略行为 | `scripts/lua/`，API 变化时还包括 `monitor/` | Lua VM smoke 和状态计数器 |
| 分析聚合、指标或 dashboards | `observability/` | Lua 结果 contract、状态 JSON contract、基数测试和 demo 验收 |
| Lua benchmark 方法 | `scripts/tests/`、`scripts/dev/` | workload 资源、结果 schema、VM runner 和 benchmark 文档 |

## 架构职责

schema/eBPF 层决定事件含义及参数编码顺序。typed kfunc 和内核模块负责校验并将事件写入调用线程的缓冲区。同线程 monitor 负责解析和输出。把解析搬入内核模块，或在主链路加入集中式 relay，都会破坏这一职责划分。

可选 analysis sidecar 属于 `observability/aggregator/`。它在 monitor 完成输出后消费每线程 JSONL，派生有界的 thread/process/global 视图，写入原子 snapshot，并导出低基数指标。它必须保持只读且位于采集 gate 之外；不能成为原始内核事件的目标。

`kmodule/bpf/generated/` 是从源表派生并经过审计的内置快照。应通过仓库的生成流程更新，并同时验证 table audit 和 active filler 清单。只修改生成产物让它与代码表面一致，并不构成完整的 schema 修改。

## 生成产物与证据保存

Git 中保存源码、小型 fixture、元数据和报告。除非任务明确要求经过脱敏的小型 fixture，否则以下内容应留在 Git 之外：

- `.buf`、`.scap` 和原始事件捕获；
- VM 磁盘、快照和 crash dump；
- 完整 benchmark 输出和大型服务日志；
- 凭据、SSH key、token 或主机专用秘密。

开发记录应链接持久化产物路径和哈希，而不是把大型证据复制进仓库。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
