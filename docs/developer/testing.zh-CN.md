[English](testing.md) | 简体中文

# 测试

## 按修改行为选择测试

每个修改任务都要记录实际运行的命令、精确结果、证据路径、主动跳过的检查和最终安全状态。后续成功不能抹去先前失败；应保留首个失败边界及解决它的证据。

| 修改范围 | 最低验证要求 |
| --- | --- |
| 文档或工作流 | `make check`、`make agent-check` |
| Build/CMake/Kbuild | `make check`、`make build`；目标行为变化时增加 VM 构建/运行测试 |
| 事件表或 filler | active check、table check、build、严格 smoke、专项 payload smoke |
| Loader、控制或状态 | build、确定性检查、命令/状态测试；运行时变化时增加严格 smoke |
| kfunc、threadlet、exit hook、RCU、monitor | 在临时 Guest 中执行 VM build 和严格 smoke |
| Lua 或 Falco monitor 路径 | VM build、严格 smoke、Lua smoke 及适用的 Falco 检查 |
| 可观测性 | exporter/config 测试、`make demo-check`；语义变化时增加运行时验收 |
| Benchmark 方法 | 完整 benchmark 前先运行 `make bench-smoke` |

## 确定性检查

```bash
make check
make agent-check
```

这些检查覆盖源码/schema 一致性、active filler、ABI 布局和 ioctl 编号、exporter 单元测试、Python/shell 语法、Markdown 链接、开发工作流元数据、Agent/Skill 结构及空白错误。它们不会加载模块，也不能证明 verifier、attach、workload 或输出行为。

事件 schema 修改还应直接运行以下检查，便于定位失败：

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

## 构建验证

```bash
make build
```

确认预期的 loader、控制工具、内核模块、monitor 和 BPF 产物已经生成。仅编译 CI 的结果只是针对所选头文件的兼容性证据，不是运行时验收。

## 严格运行时 Smoke

以下内核运行命令在物理宿主机输入，但实际在临时 Guest 内执行：

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
```

严格 smoke 应证明模块可用、`/proc/nodrop_bpf` 控制路径、BPF load/attach、kfunc 和 gate 就绪、workload 执行、新 `.buf` 中的预期输出、最终统计、干净 dmesg 及状态恢复。

只有测试明确需要替换 Guest 中已有模块，并记录初末状态时，才使用 `ALLOW_MODULE_RELOAD=1`。

## 专项事件测试

严格 hello-world target 有意保持窄范围。文件系统、进程、网络、IPC、内存、身份、向量 I/O 和其他事件组应使用或新增 `scripts/tests/` 下的脚本。专项测试应让 payload 可确定，并断言字段语义，而不是只统计任意事件数量。

## Lua 与 Falco

monitor/Lua 行为使用：

```bash
make lua-smoke VM=kmod-noble-68
```

Lua smoke 覆盖策略传递、严格沙箱行为、生命周期和失败隔离、有界 analysis JSONL、健康计数器、安装策略、多线程状态隔离、FP/SSE 恢复边界，以及默认 `.buf` 输出保持可用。

可选 Falco 集成使用：

```bash
make -C falco_plugin test
make falco-plugin
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
```

plugin 单元/构建检查不会加载内核模块。`falco-smoke` 在禁用 Falco 自身内核驱动的情况下执行完整 Guest 链路。

## 可观测性验收

```bash
make demo-check
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

`make demo-check` 无需内核运行环境即可验证 exporter 测试和 Prometheus/Grafana 配置。指标或状态语义变化时必须增加运行时验收。

## Benchmark 验证

```bash
make bench-smoke VM=kmod-noble-68
make bench VM=performance-vm
```

短测用于功能/性能回归门禁；对外结论或对比应使用受控的专用 VM。详见[性能测试](benchmarking.zh-CN.md)。

## 必需证据

运行时测试应保存或记录：

- commit 与 dirty 状态、Guest 内核/config 和工具链；
- VM 与快照、精确命令和环境覆盖项；
- 初末模块、collector、BPF、taint 和 VM 状态；
- 状态 JSON、相关 verifier 输出、dmesg delta 和输出样本；
- 持久化日志/产物目录及结果；
- 每个跳过的测试及原因。

证据不完整时应标记为 `failed` 或 `unknown`。不得依据其他模式或后续一次成功运行推断本次通过。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
