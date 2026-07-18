[English](README.md) | 简体中文

# NoDrop BPF

NoDrop BPF 是一条面向系统调用观测和在线分析的无丢失的 Linux 系统事件采集链路。eBPF 负责选择事件并构造带类型的 payload。同步 typed-kfunc 在 `current` 仍是事件生产线程时进入内核模块，模块随后使用 NoDrop 的每线程 threadlet 数据面，在同一线程中运行 monitor，并在处理完成后恢复应用上下文。

它与常见的 `eBPF -> ring buffer -> userspace daemon` 采集器在所有权上不同。每个被跟踪线程拥有自己的采集状态和 backlog。当缓冲达到水位、线程即将退出或采集停止时，该线程会先运行自己的 monitor，再恢复或离开系统调用路径。任何非零 drop 或 invariant failure 都是对无丢失契约的违背，不是正常运行状态。

## 四句话理解项目

**解决什么问题。** 在系统调用审计中，超级生产者可以比 daemon 更快地填满共享异步缓冲，使采集不稳定并影响无关 workload。

**为什么普通采集器不够。** 传统的 `eBPF -> ring buffer -> userspace daemon` 没有保留进程或线程级 backlog 所有权；独立 daemon 也无法让制造积压的生产线程排空自己的 backlog，再从保存的上下文继续执行。

**关键设计取舍。** eBPF 负责 syscall 选择、参数提取和 schema；同步 typed-kfunc 保留生产者的 `current` 身份，由 `nodrop_bpf.ko` 维护每线程 buffer/threadlet 状态，在生命周期 flush 时让同一线程运行 monitor 并恢复上下文。这样主链路不需要中心事件 ring，模块也不重复解析 syscall，代价是每线程内存以及更严格的生命周期和上下文恢复工作。

**已验证边界。** 公开功能证据覆盖 Linux 6.8 x86-64 的系统调用审计链路：带类型事件构造、原始 `.buf` 输出、可选 Lua 分析、策略接纳事件的精确守恒、零 drop/invariant gate，以及一次性 Guest 中的 stop/unload 恢复。

## 为什么需要 NoDrop BPF

仓库最初从基于 kprobe 的原型起步。其成熟的 Ubuntu 18.04 / Linux 4.15.0-171 基线主要通过 `sys_exit` tracepoint 采集普通系统调用事件，`sys_call_table` interposition 则处理 `exit`、`exit_group` 和 monitor 内存保护相关路径。Legacy 实现后来加入了 Linux 4.17 syscall wrapper、Linux 5.3+ CR0.WP 写入路径和 Linux 5.7+ 符号查找的兼容代码。

当前 Linux 6.8 基线将事件采集和 threadlet 数据面分离。`tp_btf/sys_enter` 与 `tp_btf/sys_exit` 程序负责事件选择、参数读取、过滤和 payload 构造。内核模块保留普通 eBPF map 和异步 consumer 无法提供的有状态部分：生产线程身份、每线程缓冲、monitor 注入、退出排空和已验收的上下文恢复。特殊的 `exit/exit_group` 控制流使用 ftrace/IPMODIFY。

## 架构

![NoDrop BPF 架构](docs/assets/nodrop-bpf-architecture.svg)

主链路没有中心化事件 ring。Lua、聚合、Prometheus、Grafana 和 Falco 都是可选输出，任何一个都不会把状态反馈到 capture gate。

## 关键设计取舍

### 为什么不使用普通 eBPF ring buffer？

eBPF ring buffer 是高效的异步传输机制，但缓冲区满时可以拒绝提交。独立 daemon 也以自己的 task 身份运行，无法让原生产线程处理自己的 backlog，更无法从保存的 monitor 上下文恢复该线程。NoDrop 因此把缓冲和消费责任留在生产线程本地。

### 为什么使用 typed kfunc？

kfunc 在被跟踪的系统调用路径中同步执行。模块收到 `begin`、`append` 和 `commit` 时，`current` 仍是生产线程，因此可以找到该线程自己的状态和缓冲。kfunc 本身不保存寄存器，也不负责恢复应用；这些工作由内核模块完成。

### 为什么保留内核模块？

保留模块是为了 threadlet 数据面，而不是重复解析系统调用。它负责每线程状态、水位和退出 flush、monitor ELF 与栈、寄存器和 FS/GS 处理、stop/drain、上下文恢复以及 teardown。事件 schema 和参数顺序仍由 eBPF 层管理。

<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->
<!-- END ACCEPTED PERFORMANCE RESULTS -->

## Demo

可选分析路径复用同一条无丢失采集流：

```text
same-thread monitor
  +-> raw .buf output
  +-> Lua JSONL facts -> read-only aggregation sidecar (:9109)
  +-> fixed Falco FIFO

capture status/counters -> capture exporter (:9108)
exporter + sidecar -> Prometheus -> Grafana
```

如果不搭建内核实验室，可先打开或下载[脱敏功能 smoke 证据](docs/assets/nodrop-bpf-quick-start-evidence.txt)，用两到五分钟查看事件采集、Lua 分析、零丢弃/invariant gate 以及停止和清理恢复四个阶段。

下面的命令是维护者复现路径；`make demo-showcase` 需要配置好的、由 libvirt 管理的一次性 Guest。

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

Sidecar 只读取 analysis JSONL。即使 sidecar 停止，采集和原始 `.buf` 输出也会继续运行。

![一次性 Guest 中的 NoDrop BPF 分析面板](docs/assets/nodrop-bpf-analysis.zh-CN.png)

_截图来自一次性 `kmod-noble-68` 中的 `SHOWCASE READY` 阶段。红色高频面板是分析策略告警；无丢失 gate、Lua 就绪、新鲜度、降级、非法行和 Lua 错误均保持显式可见。_

## 快速开始

### 不搭建实验室查看

打开[脱敏功能 smoke 证据](docs/assets/nodrop-bpf-quick-start-evidence.txt)。这是一个只保留聚合字段的可下载短 transcript，面试官无需安装内核模块或重建私有 Guest 环境，即可依次查看采集、Lua、守恒和恢复。

### 构建与运行

构建环境需要 x86-64 Linux、与目标内核匹配的 headers、kernel BTF、Clang/LLVM、CMake、bpftool 和递归 Git submodule。

如需查看常见 libbpf/CO-RE generated skeleton 项目结构的精简示例，可参考 [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap)。它仅作为参考，不是 NoDrop 的额外构建依赖。

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build
```

维护者涉及内核的验证路径使用可恢复的 libvirt Guest：

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

在目标系统或一次性 Guest 中完成安装后：

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
nodrop_bpf status --json
sudo nodrop_bpf stop
```

模块会在采集开始前打开这个 root 所有的输出目录，并向每个同线程 monitor
传递可信文件描述符。因此，原始输出和 Lua 输出不依赖被跟踪服务的 mount
namespace 或 `PrivateTmp`。

依赖和安装说明见[快速入门](docs/user/getting-started.zh-CN.md)，运行生命周期见[使用 NoDrop BPF](docs/user/usage.zh-CN.md)。

## 运行模式

- 系统级全局采集：`nodrop_bpf start --mode global --uid all`。
- UID 范围采集：`nodrop_bpf start --mode global --uid N`。
- PID 采集：`nodrop_bpf start --mode targeted --pid N --uid N`。
- 进程名采集：`nodrop_bpf start --name COMM --uid all`。

为保持兼容，省略 `--uid` 时保留原有选择器语义：global/PID 捕获默认 UID 1000，而未显式指定 UID 的进程名选择器不做 UID 过滤。如果 "global" 必须包含所有 UID，应显式传入 `--uid all`。

## Lua 分析与 Falco

每个线程的 monitor 拥有独立 Lua 实例。沙箱只提供受控事件字段和 `output.emit(type, fields)`，不开放通用文件、进程、package 或网络 API。内置策略覆盖 syscall 计数、错误率、高频检测，以及供 showcase 聚合器使用的一秒窗口事实。

Falco 使用独立的固定 FIFO bridge。它是可选能力，不替代原始输出或 Lua 健康计数。

- [Lua 策略](docs/user/lua-policies.zh-CN.md)
- [Falco 集成](docs/user/falco-integration.zh-CN.md)

## 可观测性

`nodrop_bpf status --json` 暴露采集、flush、invariant 和 Lua 健康状态。可选 exporter 和聚合 sidecar 提供 Prometheus 指标、原子 snapshot 以及中英文 Grafana dashboard，但不会修改内核采集状态。

指标语义和标签基数限制见[可观测性](docs/user/observability.zh-CN.md)。

## 验证

常规发布路径先执行确定性检查和一次性 VM smoke：

```bash
make check
make agent-check
make build
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make xstate-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

正式验证还会固定 VM topology、CPU pinning、performance governor，并加入 cgroup accounting、文件系统 settle、平衡随机顺序、clean-snapshot 恢复和 Host attestation。

## 限制

- 当前公开运行基线是 x86-64 Linux 6.8。内核模块、ftrace hook 和 kfunc 注册按具体内核构建验证，不假设稳定的跨内核 ABI。
- 仓库记录了从 Linux 4.15 原型到 Linux 6.8 基线的架构演进，但不表示所有中间内核版本均受支持。
- Monitor 外层边界保存并恢复已启用的 XCR0 用户态状态，包括当前启用的浮点/向量组件和 PKRU。Supervisor `CET_USER` 不在该边界内；CET shadow-stack 目标尚未通过上下文恢复验收，因此不属于当前已验证目标集合。
- Monitor image、stack 和 XSTATE mappings 位于被跟踪进程的 `mm` 中。每线程所有权描述的是数据链路属性，不表示能够在进程内部隔离恶意或主动 remap 的兄弟线程。
- 当前已验证 workloads 保持 CPUID 可用，并在 monitor 入口保持 protection key 0 可访问。禁用 CPUID 或限制默认 key 的目标必须单独通过上下文恢复验收后，才能视为受支持。
- 同线程 Lua 分析按设计占用生产线程执行时间。
- 当前项目不提供分布式 tracing、跨主机聚合、长期事件存储或自动修复。

## 文档

- [文档首页](docs/README.zh-CN.md)
- [用户指南](docs/user/README.zh-CN.md)
- [开发者指南](docs/developer/README.zh-CN.md)
- [架构](docs/user/architecture.zh-CN.md)
- [性能测试](docs/developer/benchmarking.zh-CN.md)
- [VM 测试](docs/developer/vm-testing.zh-CN.md)
- [故障排查](docs/user/troubleshooting.zh-CN.md)
- [架构决策](docs/decisions/README.md)

## 仓库结构

| 路径 | 职责 |
| --- | --- |
| `kmodule/bpf/` | eBPF 程序、syscall 分派、事件 filler 和生成的 schema 表 |
| `kmodule/nodrop_bpf/` | typed-kfunc provider、每线程 threadlet 数据面、退出处理和控制 ABI |
| `user/` | eBPF loader、过滤、控制进程和最终统计 |
| `monitor/` | 同线程 monitor、原始格式化、Lua runtime 和上下文返回 |
| `observability/` | 只读聚合、Prometheus 导出、告警和 Grafana provisioning |
| `falco_plugin/` | 可选 Falco source 与 field-extractor plugin |
| `scripts/` | 确定性检查、VM 生命周期、Demo 和 benchmark 自动化 |
| `results/` | 脱敏的 accepted 摘要、对比、provenance 和图表 |

## 许可证

见 [LICENSE](LICENSE)。
