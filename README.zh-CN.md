[English](README.md) | 简体中文

# NoDrop BPF

NoDrop BPF 面向系统调用审计和在线分析，是一条无丢失的 Linux 系统事件采集链路。

常见的异步 eBPF 采集器让许多应用线程把事件写入共享缓冲，再由独立 daemon 消费。如果某个线程成为超级生产者，它就可能比 daemon 更快地填满队列，使无关线程的提交也失败。

NoDrop 改变了积压事件的所有权。每个被采集线程都有自己的每线程缓冲；需要 flush 时，同一个 TID 运行 monitor 排空它，然后继续执行或完成 `exit`/`exit_group`。任何非零 drop 或 invariant failure 都是对无丢失契约的违背。

## Threadlet 是什么？

Threadlet 不是额外创建的 Linux 线程，也不是后台 daemon。它是 NoDrop 暂时借用事件生产线程本身运行用户态 monitor 的机制。

当该线程的事件需要排空时，NoDrop 会保存应用接下来应从哪里继续，并把同一个 TID 重定向到使用独立栈的 monitor。Monitor 只消费这个线程自己的缓冲。普通 flush 完成后，NoDrop 恢复应用上下文，线程从之前停下的位置继续执行；在 `exit` 或 `exit_group` 路径中，monitor 排空缓冲后再继续原来的退出流程。

生产者同时拥有 backlog 和排空工作。主链路不需要中心事件 ring。

## 一个事件如何流动

```text
一个执行系统调用的线程（TID 42）
  -> eBPF 选择事件并构造带类型的 payload
  -> typed kfunc 把事件追加到 TID 42 的每线程缓冲
  -> [缓冲达到水位 / exit 或 exit_group / 停止采集]
  -> TID 42 临时在独立栈上运行用户态 monitor
  -> monitor 写出 .buf，并可选执行 Lua 分析
  -> NoDrop 恢复应用上下文，或继续原来的退出流程
```

typed kfunc 负责同步交付事件；threadlet 在该 TID 的缓冲需要排空时运行。

![NoDrop BPF 架构](docs/assets/nodrop-bpf-architecture.svg)

## 为什么同时使用 eBPF 和内核模块？

| 部分 | 职责 |
| --- | --- |
| eBPF | 选择 syscall、提取参数，并按事件 schema 构造 payload |
| typed kfunc | 在生产者仍处于系统调用路径时，同步把事件交给模块 |
| `nodrop_bpf.ko` | 提供 threadlet 机制和每线程事件缓冲 |
| monitor | 排空该线程的事件，写入原始 `.buf` 和可选分析输出 |

schema/eBPF 层定义事件和参数顺序；eBPF 按该 schema 构造 payload。内核模块让 threadlet 成为可能，不是第二套 syscall parser。

## 已验证内容

在 Linux 6.8 x86-64 上，功能 smoke 已确认策略接纳的 syscall 事件能够到达原始 `.buf` 和可选 Lua 输出，事件守恒精确，drop 和 invariant failure 均为零；capture 也能正常 stop 和 unload。

- [两到五分钟功能 smoke 证据](docs/assets/nodrop-bpf-quick-start-evidence.txt)
- [单核 Overhead](docs/user/overhead.zh-CN.md)

<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->
<!-- END ACCEPTED PERFORMANCE RESULTS -->

## 查看运行效果

可选分析路径复用同一条无丢失采集流：

```text
same-thread monitor
  +-> raw .buf output
  +-> Lua JSONL facts -> read-only aggregation sidecar (:9109)
  +-> fixed Falco FIFO

capture status/counters -> capture exporter (:9108)
exporter + sidecar -> Prometheus -> Grafana
```

下面的命令是维护者复现路径；`make demo-showcase` 需要配置好的、由 libvirt 管理的一次性 Guest。

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

Sidecar 只读取 analysis JSONL。即使 sidecar 停止，采集和原始 `.buf` 输出也会继续运行。

![一次性 Guest 中的 NoDrop BPF 分析面板](docs/assets/nodrop-bpf-analysis.zh-CN.png)

_Dashboard 截图来自一次性 Guest；红色面板是高频策略告警。_

## 快速开始

在 Ubuntu 24.04 上，先安装构建和运行所需工具。eBPF 构建需要 Clang/LLVM 18 或更高版本：

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake pkg-config clang llvm cargo git python3 \
  wget tar kmod linux-headers-"$(uname -r)" \
  libelf-dev libdw-dev zlib1g-dev libzstd-dev \
  flex bison bc dwarves
```

构建使用仓库内置的 `bpftool`；系统 `bpftool` 是可选的。

克隆仓库，按安装后的 monitor 路径构建并安装运行时：

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

如需查看常见 libbpf/CO-RE generated skeleton 项目结构的精简示例，可参考 [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap)。它仅作为参考，不是 NoDrop 的额外构建依赖。

安装目标会把 `nodrop_bpf`、`nodrop_bpf_ctl` 和 `nodrop_bpf_collector` 放入 `/usr/bin`，并把 monitor、模块和 Lua 策略安装到 `/usr/lib/nodrop_bpf`。

加载模块并完成首次采集：

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
sudo nodrop_bpf status --json
sudo nodrop_bpf stop
```

需要时，`start` 也会自动加载模块。`stop` 成功后，可用 `sudo rmmod nodrop_bpf` 卸载模块。[快速入门](docs/user/getting-started.zh-CN.md)包含环境检查、准确的 `/usr/bin` 手动复制命令和常用命令列表；完整生命周期见[使用 NoDrop BPF](docs/user/usage.zh-CN.md)。

可选的本地网页面板需要 Docker Compose v2：使用内置分析策略启动采集，再启动 Grafana、Prometheus 和两个只读服务：

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua
make demo-up
make demo-check
```

打开 [Grafana 总览](http://localhost:3000/d/nodrop-bpf-overview) 或 [Grafana 分析](http://localhost:3000/d/nodrop-bpf-analysis)；本地账号为 `admin` / `admin`。使用 `make demo-down` 停止网页服务，再单独使用 `sudo nodrop_bpf stop` 停止采集。

维护者可以在可恢复的 libvirt Guest 中验证内核路径：

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

## 运行模式

- 系统级全局采集：`sudo nodrop_bpf start --mode global --uid all`。
- UID 范围采集：`sudo nodrop_bpf start --mode global --uid N`。
- PID 采集：`sudo nodrop_bpf start --mode targeted --pid N --uid N`。
- 进程名采集：`sudo nodrop_bpf start --mode targeted --name COMM --uid all`。

为保持兼容，省略 `--uid` 时保留原有选择器语义：global/PID 捕获默认 UID 1000，而未显式指定 UID 的进程名选择器不做 UID 过滤。如果 "global" 必须包含所有 UID，应显式传入 `--uid all`。

## Lua 分析与 Falco

每个线程的 monitor 拥有独立 Lua 实例。沙箱只提供受控事件字段和 `output.emit(type, fields)`，不开放通用文件、进程、package 或网络 API。内置策略覆盖 syscall 计数、错误率、高频检测，以及供 showcase 聚合器使用的一秒窗口事实。

Falco 使用独立的固定 FIFO bridge。它是可选能力，不替代原始输出或 Lua 健康计数。

- [Lua 策略](docs/user/lua-policies.zh-CN.md)
- [Falco 集成](docs/user/falco-integration.zh-CN.md)

## 可观测性

`sudo nodrop_bpf status --json` 暴露采集、flush、invariant 和 Lua 健康状态。可选 exporter 和聚合 sidecar 提供 Prometheus 指标、原子 snapshot 以及中英文 Grafana dashboard，但不会修改内核采集状态。

指标语义和标签基数限制见[可观测性](docs/user/observability.zh-CN.md)。

## 验证

维护者的基本路径会先执行确定性检查和构建，再在一次性 VM 中验证运行时：

```bash
make check
make build
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

完整验证矩阵见[测试](docs/developer/testing.zh-CN.md)和[虚拟机测试](docs/developer/vm-testing.zh-CN.md)。

## 当前范围

- 当前公开运行基线是 x86-64 Linux 6.8。内核模块、ftrace hook 和 kfunc 注册按具体内核构建验证，不假设稳定的跨内核 ABI。
- 同线程 monitor 和可选 Lua 分析按设计占用生产线程的执行时间。
- 当前项目不提供分布式 tracing、跨主机聚合、长期事件存储或自动修复。

详细上下文边界和执行前提见[架构](docs/user/architecture.zh-CN.md)。

## 文档

- [文档首页](docs/README.zh-CN.md)
- [用户指南](docs/user/README.zh-CN.md)
- [开发者指南](docs/developer/README.zh-CN.md)
- [架构](docs/user/architecture.zh-CN.md)
- [Overhead](docs/user/overhead.zh-CN.md)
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
