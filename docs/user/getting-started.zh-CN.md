# 快速开始

[English](getting-started.md) | 简体中文

本指南先提供无需实验室的功能证据入口，再说明如何从源码构建 NoDrop BPF、安装运行时组件并启动一次全局采集。

## 不搭建实验室查看功能 smoke

打开或下载[脱敏功能 smoke 证据](../assets/nodrop-bpf-quick-start-evidence.txt)。它适合用两到五分钟查看四个阶段：

1. 事件如何经过 runtime、eBPF、threadlet 并进入原始 `.buf` 输出；
2. Lua 就绪、Lua 事件精确处理以及 thread/process/global 分析视图；
3. 四层事件精确守恒，且所有 drop 与 invariant gate 为零；
4. exit/stop settle，以及 collector、模块、服务、Guest 和 Host 的清理恢复。

文件只保留聚合字段和来源哈希，不包含原始事件、PID/TID、Host 路径、网络地址或私有实验室细节。完整的 `make demo-showcase` 仍是维护者复现路径，需要配置好的 libvirt 一次性 Guest。

## 环境要求

- x86-64 Linux，以及与当前内核匹配的 kernel headers 和可读 kernel BTF。
- Git、CMake、Make、Python 3、C compiler、Clang/LLVM、Cargo、pkg-config、bpftool、wget、tar 和 `sha256sum`。
- `llvm-objcopy` 或兼容的 `objcopy` fallback；bootstrap 会初始化递归 submodules。
- 安装、加载模块和启动采集所需的 root 权限。

NoDrop BPF 包含内核模块和 eBPF 程序。在重要系统上使用新构建前，应先在可恢复的测试环境中进行验证。

## 克隆与构建

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

`make bootstrap` 会检查宿主工具和内核输入、初始化 submodules，并准备项目内置的 musl 与 Lua 源码；它不会自动安装缺失的系统软件包。日常重新构建只需运行 `make build`。

## 安装

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

默认安装包含：

```text
/usr/bin/nodrop_bpf
/usr/bin/nodrop_bpf_ctl
/usr/bin/nodrop_bpf_collector
/usr/lib/nodrop_bpf/monitor
/usr/lib/nodrop_bpf/nodrop_bpf.ko
/usr/lib/nodrop_bpf/lua/*.lua
```

## 完成首次采集

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
nodrop_bpf status --json
```

`/tmp/nodrop` 必须是 root 所有的目录。`1777` 模式允许普通用户和可选的只读
分析 sidecar 访问自己的产物，同时 sticky bit 防止跨用户删除。模块会在采集前
打开该目录，并向每个同线程 monitor 注入可信的原始输出和目录文件描述符，
因此服务的 mount namespace 或 `PrivateTmp` 不会重定向采集输出。

在另一个终端中运行一个小型工作负载，然后查看输出：

```bash
ls -lh /tmp/nodrop/
```

默认采集契约为 `/tmp/nodrop/*.buf`。不指定 Lua 策略时不会生成分析 JSONL，也不会改变 `.buf` 输出契约。

## 停止采集

```bash
sudo nodrop_bpf stop
```

当加载、collector 或状态链路异常时，使用 `nodrop_bpf doctor` 进行检查。

## 后续步骤

- 在[使用方法](usage.zh-CN.md)中选择 PID 或进程名。
- 使用 [Lua 策略](lua-policies.zh-CN.md)增加结构化分析。
- 将采集链路连接到 [Falco](falco-integration.zh-CN.md) 或[可观测性栈](observability.zh-CN.md)。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260715-001-sysdig-comparison-and-public-project-evidence, DR-20260718-006-refresh-quick-start-and-project-narrative -->
