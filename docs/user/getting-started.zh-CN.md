# 快速开始

[English](getting-started.md) | 简体中文

本快速开始面向当前公开基线：Ubuntu 24.04、x86-64，以及启用了 kernel BTF 的 Linux 6.8。eBPF 构建需要 Clang/LLVM 18 或更高版本。

## 1. 准备环境

安装构建和运行所需工具：

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential cmake pkg-config clang llvm cargo git python3 \
  wget tar kmod linux-headers-"$(uname -r)" \
  libelf-dev libdw-dev zlib1g-dev libzstd-dev \
  flex bison bc dwarves
```

确认当前内核具备匹配的 headers 和可读 BTF：

```bash
test -f /lib/modules/"$(uname -r)"/build/Makefile
test -r /sys/kernel/btf/vmlinux
command -v clang
command -v insmod
command -v modinfo
```

构建使用仓库内置的 `bpftool`；系统 `bpftool` 是可选的，只在需要额外检查内核对象时使用。

## 2. 克隆与构建

```bash
git clone --recursive https://github.com/ckyanos/nodrop_bpf.git
cd nodrop_bpf

make bootstrap
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

`make bootstrap` 会检查所需工具、初始化递归 submodule，并准备项目内置的 musl 与 Lua 源码；它不会自动安装缺失的系统软件包。日常重新构建只需再次执行上面的 `make build`。

如需查看常见 libbpf/CO-RE generated skeleton 布局的精简示例，可参考 [libbpf-bootstrap](https://github.com/libbpf/libbpf-bootstrap)。它只是参考，不是 NoDrop 的额外依赖。

## 3. 安装运行时

推荐使用：

```bash
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

它会安装：

| 构建或源文件 | 安装路径 |
| --- | --- |
| `scripts/nodrop_bpf` | `/usr/bin/nodrop_bpf` |
| `build/nodrop_bpf_ctl` | `/usr/bin/nodrop_bpf_ctl` |
| `build/nodrop` | `/usr/bin/nodrop_bpf_collector` |
| `build/monitor/monitor` | `/usr/lib/nodrop_bpf/monitor` |
| `build/lkm_kmodule/src/nodrop_bpf.ko` | `/usr/lib/nodrop_bpf/nodrop_bpf.ko` |
| 八个运行时 Lua 策略（`example`、`save`、`calc`、`syscall_count`、`error_rate`、`high_rate_detector`、`showcase`、`falco`） | `/usr/lib/nodrop_bpf/lua/*.lua` |

用户入口是 `/usr/bin/nodrop_bpf`。`nodrop_bpf_ctl` 和 `nodrop_bpf_collector` 是由该 wrapper 调用的控制面和数据面辅助程序，通常不需要用户直接启动。

如需手动打包，等价的复制命令为：

```bash
sudo install -D -m 0755 scripts/nodrop_bpf /usr/bin/nodrop_bpf
sudo install -D -m 0755 build/nodrop_bpf_ctl /usr/bin/nodrop_bpf_ctl
sudo install -D -m 0755 build/nodrop /usr/bin/nodrop_bpf_collector
sudo install -D -m 0755 build/monitor/monitor /usr/lib/nodrop_bpf/monitor
sudo install -D -m 0644 build/lkm_kmodule/src/nodrop_bpf.ko \
  /usr/lib/nodrop_bpf/nodrop_bpf.ko
sudo install -d -m 0755 /usr/lib/nodrop_bpf/lua
for policy in example.lua save.lua calc.lua syscall_count.lua error_rate.lua \
  high_rate_detector.lua showcase.lua falco.lua; do
  sudo install -m 0644 "scripts/lua/${policy}" /usr/lib/nodrop_bpf/lua/
done
```

monitor 路径会编译进内核模块，因此构建和安装必须使用相同的 `MONITOR_PATH`。

## 4. 加载模块并开始采集

准备输出目录、加载已安装的模块，并启动系统级全局采集：

```bash
sudo install -d -o root -g root -m 1777 /tmp/nodrop
sudo nodrop_bpf load
sudo nodrop_bpf start --mode global --uid all
sudo nodrop_bpf status --json
```

在另一个终端运行一个小型工作负载，然后查看每线程输出文件：

```bash
sudo ls -lh /tmp/nodrop/
```

原始事件写入 `/tmp/nodrop/*.buf`。不指定 Lua 策略时不会生成 analysis JSONL。

## 5. 常用命令

| 操作 | 命令 |
| --- | --- |
| 加载已安装模块 | `sudo nodrop_bpf load` |
| 采集所有 UID | `sudo nodrop_bpf start --mode global --uid all` |
| 采集一个 UID | `sudo nodrop_bpf start --mode global --uid 1000` |
| 采集一个 PID | `sudo nodrop_bpf start --mode targeted --pid 1234 --uid 1000` |
| 按进程名采集 | `sudo nodrop_bpf start --mode targeted --name nginx --uid all` |
| 运行 Lua 策略 | `sudo nodrop_bpf start --mode global --uid all --script /usr/lib/nodrop_bpf/lua/syscall_count.lua` |
| 查看运行状态 | `sudo nodrop_bpf status --json` |
| 检查安装和运行路径 | `sudo nodrop_bpf doctor` |
| 停止并排空采集 | `sudo nodrop_bpf stop` |

需要时，`start` 会自动加载模块。`stop` 只停止并排空采集，不会卸载模块。如果 `stop` 返回状态 `75`，说明 drain 仍在等待；不要卸载模块，应先释放阻塞的 workload，再重试 `stop`。`stop` 成功后，如需卸载模块，再执行：

```bash
sudo rmmod nodrop_bpf
```

`nodrop_bpf` wrapper 没有单独的 `unload` 子命令。
`make uninstall` 只删除已安装文件，不会停止采集或卸载活动模块；应先 stop 并卸载模块。

## 6. 打开网页面板

NoDrop 的网页端是可选的本地 Grafana/Prometheus 服务栈，不需要另行搭建托管前端。在 Ubuntu 上安装 Docker Engine 和 Compose v2：

```bash
sudo apt-get install -y docker.io docker-compose-v2
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```

修改用户组后退出并重新登录一次，然后确认当前用户可以执行：

```bash
docker compose version
```

Analysis 面板需要 Lua 窗口数据。如果首次采集仍在运行，先停止，再使用内置 showcase 策略重新启动采集并启动网页服务：

```bash
sudo nodrop_bpf stop
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/showcase.lua

make demo-up
make demo-check
```

运行一段 workload，然后访问：

| 页面 | 地址 |
| --- | --- |
| Overview | `http://localhost:3000/d/nodrop-bpf-overview` |
| Analysis | `http://localhost:3000/d/nodrop-bpf-analysis` |
| 中文总览 | `http://localhost:3000/d/nodrop-bpf-overview-zh` |
| 中文分析 | `http://localhost:3000/d/nodrop-bpf-analysis-zh` |
| Prometheus | `http://localhost:9090` |
| Analysis API | `http://localhost:9109/api/v1/snapshot` |

本地 Grafana 账号为 `admin` / `admin`。如果要把 `3000` 端口暴露到本地测试系统以外，应先修改凭据。采集和网页服务需要分别停止：

```bash
sudo nodrop_bpf stop
make demo-down
sudo rmmod nodrop_bpf
```

只有 `stop` 成功后才能执行 `rmmod`。Exporter 地址、面板内容和组件单独运行方式见[可观测性](observability.zh-CN.md)。

## 不安装直接查看

[脱敏功能 smoke 证据](../assets/nodrop-bpf-quick-start-evidence.txt)可在两到五分钟内展示事件采集、Lua 分析、零丢弃守恒以及正常停止和恢复，无需搭建内核实验室。

## 后续步骤

- 在[使用方法](usage.zh-CN.md)中查看完整生命周期和运行时路径。
- 使用 [Lua 策略](lua-policies.zh-CN.md)增加结构化输出。
- 将 NoDrop 连接到 [Falco](falco-integration.zh-CN.md) 或[可观测性栈](observability.zh-CN.md)。
- 构建、加载或启动采集失败时，查看[故障排查](troubleshooting.zh-CN.md)。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260715-001-sysdig-comparison-and-public-project-evidence, DR-20260718-006-refresh-quick-start-and-project-narrative, DR-20260718-007-controlled-normal-load-nodrop-sysdig-overhead-comparison -->
