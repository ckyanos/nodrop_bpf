[English](README.md) | 简体中文

# NoDrop BPF

NoDrop BPF 是一条无丢失的 Linux 系统事件采集链路，由 eBPF 构造事件，通过 typed kfunc 交给内核模块的每线程缓冲区，再由同一被跟踪线程执行 monitor。

```text
syscall tracepoints
  -> eBPF schema 与 event fillers
  -> typed kfunc begin / append / commit
  -> nodrop_bpf.ko 每线程缓冲区
  -> 同线程 monitor
  -> /tmp/nodrop/*.buf
       + 可选 Lua 分析 JSONL
         -> 可选只读聚合 sidecar
         -> snapshot、Prometheus 指标与 Grafana Analysis dashboard
       + 可选 Falco FIFO bridge
```

## 项目特点

- syscall 选择、参数顺序和 payload 构造保留在 eBPF 层。
- 每个被跟踪线程独立拥有采集状态和缓冲区，主链路不使用中心化事件 ring。
- monitor 在被跟踪线程上下文中执行，并通过明确的上下文恢复路径返回。
- 采集、过滤、丢弃、flush、架构不变量异常和 Lua 健康状态均可通过结构化状态查询。
- Lua 策略、Falco、Prometheus 和 Grafana 都建立在同一条核心采集链路之上。

无丢失采集是 NoDrop BPF 的核心契约：事件不会被静默丢弃。每个事件都有可追踪的最终结果；任何丢弃或架构不变量异常都会被显式暴露，并视为对无丢失契约的违背。

## 构建

在具备匹配内核头文件和 BTF 的 x86-64 Linux 系统中递归克隆仓库：

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build
```

构建会生成 eBPF loader、控制工具、内核模块和静态 monitor。部署前应先在可恢复 VM 中完成内核路径验证：

```bash
make vm-build VM=my-disposable-vm
make smoke VM=my-disposable-vm
```

依赖和安装方法见[快速开始](docs/user/getting-started.zh-CN.md)，项目 VM 测试边界见[虚拟机测试](docs/developer/vm-testing.zh-CN.md)。

## 运行

在目标 Linux 系统或一次性 Guest 中完成构建和安装后：

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
sudo nodrop_bpf stop
```

采集也可以按 PID 或进程名限定目标。输出写入 `/tmp/nodrop/`，具体路径和生命周期见[使用 NoDrop BPF](docs/user/usage.zh-CN.md)。

## Lua 分析与 Falco

可以使用随项目安装的每线程 Lua 策略启动采集：

```bash
sudo nodrop_bpf start \
  --mode global \
  --script /usr/lib/nodrop_bpf/lua/syscall_count.lua
```

`output.emit(type, fields)` 生成有边界的 JSONL 分析结果，不允许调用者自定义输出路径。内置策略覆盖 syscall 计数、错误率、高频检测，以及 `showcase.lua`；后者生成每线程、每 syscall 的一秒事实，供下游按线程、进程和全局聚合。独立的固定 FIFO bridge 可以把原始事件 JSONL 交给可选 Falco 插件。

- [Lua 策略](docs/user/lua-policies.zh-CN.md)
- [Falco 集成](docs/user/falco-integration.zh-CN.md)

## 可观测性

可选的可观测性栈将 `nodrop_bpf status --json` 和运行时统计转换为 Prometheus 指标。只读 sidecar 还会把 `showcase.lua` 结果转换为原子 snapshot、有界 Prometheus 指标以及中英文 Analysis dashboards：

```bash
make demo-up
make demo-check
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

Sidecar 监听 `http://localhost:9109`，并把 snapshot 写入 `/tmp/nodrop_bpf/analysis.snapshot.json`。指标、面板和无丢失运行时验收方法见[可观测性](docs/user/observability.zh-CN.md)。

## 性能证据

短时功能回归使用一次性 debug Guest；正式测量使用独立、受控的性能 Guest：

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

正式套件在不减少原始采集流的前提下，对比仅运行 workload、原始采集、Lua 计数和分析选择四种模式。`kmod-noble-68` 的结果只能作为回归证据；性能结论必须来自固定 4-vCPU/8-GiB 的 `nodrop-perf-68` 环境。详见[性能测试](docs/developer/benchmarking.zh-CN.md)。

## 文档

- [文档首页](docs/README.zh-CN.md)
- [用户指南](docs/user/README.zh-CN.md)
- [开发者指南](docs/developer/README.zh-CN.md)
- [架构](docs/user/architecture.zh-CN.md)
- [故障排查](docs/user/troubleshooting.zh-CN.md)
- [架构决策](docs/decisions/README.md)

## 仓库结构

| 路径 | 职责 |
| --- | --- |
| `kmodule/bpf/` | eBPF 程序、syscall 分派、fillers 和生成表 |
| `kmodule/nodrop_bpf/` | typed-kfunc provider、每线程数据面、退出处理和控制接口 |
| `include/nodrop_bpf/` | 内核与用户态共享 ABI |
| `user/` | loader、控制 CLI、过滤和统计 |
| `monitor/` | 同线程 monitor、事件格式化和 Lua runtime |
| `falco_plugin/` | 可选 Falco source/field-extractor plugin |
| `observability/` | Prometheus exporter、只读分析 sidecar、告警和 Grafana provisioning |
| `scripts/` | 开发、VM、smoke、demo 和 benchmark 自动化 |

## 安全与支持边界

NoDrop BPF 当前的构建和运行基线是 x86-64 Linux，并依赖与目标内核匹配的头文件、BTF、模块接口和 eBPF 能力。涉及 kfunc 注册、ftrace 退出处理、上下文恢复、RCU 所有权或模块卸载的首次执行必须放在一次性 VM 中。VM-backed 开发和测试目标会把模块加载及 BPF 附加限制在配置的 Guest 内；安装后的 `nodrop_bpf load` 与 `nodrop_bpf start` 会直接作用于当前系统，因此必须由操作者明确决定是否执行。

## 许可证

见 [LICENSE](LICENSE)。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
