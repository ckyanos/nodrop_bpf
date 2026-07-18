[English](README.md) | 简体中文

# NoDrop BPF

NoDrop BPF 是一条面向系统调用观测和在线分析的无丢失的 Linux 系统事件采集链路。eBPF 负责选择事件并构造带类型的 payload。同步 typed-kfunc 在 `current` 仍是事件生产线程时进入内核模块，模块随后使用 NoDrop 的每线程 threadlet 数据面，在同一线程中运行 monitor，并在处理完成后恢复应用上下文。

它与常见的 `eBPF -> ring buffer -> userspace daemon` 采集器在所有权上不同。每个被跟踪线程拥有自己的采集状态和 backlog。当缓冲达到水位、线程即将退出或采集停止时，该线程会先运行自己的 monitor，再恢复或离开系统调用路径。任何非零 drop 或 invariant failure 都是对无丢失契约的违背，不是正常运行状态。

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

## 性能

NoDrop BPF 将三条性能证据轨道分开：NoDrop 内部开销、面向发布的系统级全局 Sysdig 对比，以及受控的 workload-filtered 压力对比。受控轨道用于隔离指定 workload 与无关输出，不替代全局轨道。

<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->
当前提交还没有发布 clean、accepted 的正式 series。Smoke 结果和较早的 dirty development snapshot 不会替代正式发布数据。
<!-- END ACCEPTED PERFORMANCE RESULTS -->

### 受控 workload-filtered 压力对比

下表是 Ubuntu 24.04.4、Linux 6.8.0-124、4 vCPU、8 GiB RAM 环境中的诊断性证据。每个模式进行十次平衡顺序测量；每个 measured case 运行双线程 `common_event_oracle`，产生 40,000 个 `pwrite64` marker。由于饱和生产者下的波动本身也是结果，这里报告算术平均值并保留 CV，而不是用 CV 隐藏整批数据。

| 模式 | workload 平均吞吐 | 相对 baseline | 吞吐 CV | workload + collector 平均 CPU | Oracle 完整性 | 平均原生 capture |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline` | 1,353,064 events/s | 基准 | 8.56% | 84.3 ms | N/A | 0 |
| `nodrop-targeted` | 496,682 events/s | -63.3% | 1.31% | 477.2 ms | 100% | 6.52 MB |
| `sysdig-kmod-filtered` | 1,153,911 events/s | -14.7% | 13.14% | 154.7 ms | 93.51% | 10.69 MB |
| `sysdig-modern-bpf-filtered` | 1,132,553 events/s | -16.3% | 6.39% | 673.7 ms | 100% | 10.64 MB |

NoDrop 十次均满足 completion receipt、threadlet 和 raw-line 精确守恒，drop、skip、filter、attach 与 invariant 计数全部为零；每轮平均 emitted target events 为 62,248。Sysdig kmod 和 modern-BPF 每轮平均写入 127,098 和 123,072 个事件，其全局 ingest driver 平均观察到 141,971 和 134,090 个事件，driver drops 均为零；但 kmod 在十轮共 400,000 个 oracle marker 中仍缺少 25,979 个。

NoDrop 在 capture path 中按目标 `comm` admission。原生 Sysdig 0.41.4 在 userspace 使用 `proc.name=nodrop_common_e` 过滤输出，但 driver 仍进行全局 ingest。因此该表是受控 workload-output 对比，不表示两者具有相同的内核侧 selector。`.buf` 与 `.scap` 大小只表示各自原生 I/O 成本，不能据此比较编码效率。这些数据不是 accepted release series、系统级全局结果，也不表示 correction 109 已关闭。

### 不使用超级生产者时的 NoDrop 开销

另一套仅针对 NoDrop 的实验衡量普通负载开销，而不是饱和吞吐。每个 case 持续 20 秒，包含 20,000 次按绝对时间每毫秒唤醒一次的测量。`producer disabled` 不执行主动 producer write；`rate-limited producer` 每毫秒向 `/dev/null` 执行一次 1-byte write，约 1,000 writes/s，不形成文件 I/O 压力。每个模式均重复十次。额外 CPU 定义为 `(workload CPU + collector CPU) - baseline workload CPU`；最后一列将该成本换算为 20 秒内占用单个 CPU 的百分点。

| Workload | 模式 | 平均 P50 | 平均 P99 | P99 CV | P99 相对 baseline | 每 20 秒额外总 CPU | 额外单核占用 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| producer disabled | `baseline` | 83.67 us | 95.20 us | 9.05% | 基准 | 0 | 0 |
| producer disabled | `raw` | 83.57 us | 97.42 us | 8.19% | +2.33% | 211.9 ms | +1.06 pp |
| producer disabled | `lua-count` | 83.02 us | 94.30 us | 1.50% | -0.94% | 210.3 ms | +1.05 pp |
| producer disabled | `lua-selective` | 78.95 us | 92.30 us | 5.56% | -3.05% | 176.0 ms | +0.88 pp |
| rate-limited producer | `baseline` | 85.22 us | 95.26 us | 6.25% | 基准 | 0 | 0 |
| rate-limited producer | `raw` | 81.97 us | 93.47 us | 6.89% | -1.88% | 220.0 ms | +1.10 pp |
| rate-limited producer | `lua-count` | 80.40 us | 92.90 us | 8.02% | -2.48% | 238.2 ms | +1.19 pp |
| rate-limited producer | `lua-selective` | 77.73 us | 93.73 us | 6.21% | -1.61% | 291.3 ms | +1.46 pp |

所有模式的固定唤醒节拍均保持在约 1,000/s。P99 变化范围为 -3.05% 到 +2.33%，没有表现出可重复的 latency regression；负值不解释为性能提升。观测到的平均资源成本约为单核占用增加 0.88–1.46 个百分点。CPU 波动仍作为诊断不确定性保留，因此这些数值不是精确的 regression 阈值。八个 latency block 均 10/10 完成并通过各自 block gate，但其所在 formal batch 因另一个超级生产者 baseline 的吞吐 CV 为 5.90% 而未被 accepted。`raw` 写入无丢失 `.buf` 流；两种 Lua 模式保留该 raw 流并额外执行分析。

压力表与普通负载表是互补证据，不是同一张联合排名：它们使用不同 workload、专用 VM、source evidence commit 和模式集合。

面向发布的 Sysdig 主对比仍坚持 global-to-global：

- `baseline`：只运行 workload；
- `nodrop-global`：NoDrop 使用 `--uid all` 和 snaplen 80；
- `sysdig-kmod`：Sysdig 内核模块 driver；
- `sysdig-modern-bpf`：Sysdig `--modern-bpf` driver。

NoDrop `.buf` 是格式化文本，Sysdig `.scap` 是二进制。文件大小和文件系统写入量只表示 I/O 成本，不能据此声称某种编码更高效。两个工具的内部事件计数也不会直接横比；端到端完整性由共同的 `pwrite64` marker workload 衡量。

CPU 解读必须同时看 workload 与 collector 总量。NoDrop 的同线程 monitor 成本计入 workload cgroup，而 Sysdig daemon 成本计入 collector cgroup；只比较 collector CPU 会产生误导。

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-targeted-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...
make results-check
```

面向发布的正式数字仍只来自 clean 源码提交、完整且结论明确的实验矩阵，以及 accepted Host/Guest attestation。上面的受限诊断表不进入 `results-publish`。详见[性能测试](docs/developer/benchmarking.zh-CN.md)和[公开结果](results/linux-6.8-x86_64/README.zh-CN.md)。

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

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

Sidecar 只读取 analysis JSONL。即使 sidecar 停止，采集和原始 `.buf` 输出也会继续运行。

![一次性 Guest 中的 NoDrop BPF 分析面板](docs/assets/nodrop-bpf-analysis.zh-CN.png)

_截图来自一次性 `kmod-noble-68` 中的 `SHOWCASE READY` 阶段。红色高频面板是分析策略告警；无丢失 gate、Lua 就绪、新鲜度、降级、非法行和 Lua 错误均保持显式可见。这是功能 Demo 证据，不是性能结果。_

## 快速开始

构建环境需要 x86-64 Linux、与目标内核匹配的 headers、kernel BTF、Clang/LLVM、CMake、bpftool 和递归 Git submodule。

如需查看常见 libbpf/CO-RE generated skeleton 项目结构的精简示例，可参考 [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap)。它仅作为参考，不是 NoDrop 的额外构建依赖。

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build
```

涉及内核的验证应放在可恢复 VM 中：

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

正式性能实验还会固定 VM topology、CPU pinning、performance governor，并加入 cgroup accounting、文件系统 settle、平衡随机顺序、clean-snapshot 恢复和 Host attestation。

## 限制

- 当前公开运行和性能基线是 x86-64 Linux 6.8。内核模块、ftrace hook 和 kfunc 注册按具体内核构建验证，不假设稳定的跨内核 ABI。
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
