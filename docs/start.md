# NoDrop BPF 部署与启动

本文档面向只想从 fresh clone 构建、安装并启动 NoDrop BPF 的用户。默认源码路径是 `/root/nodrop_bpf`。

## 1. 架构和入口

NoDrop BPF 的运行链路是:

```text
eBPF 采集与事件封装 -> kfunc -> nodrop_bpf.ko 数据面 -> monitor -> /tmp/nodrop/*.buf
```

安装后的用户入口只有一个:

```bash
/usr/bin/nodrop_bpf
```

常用命令:

```bash
nodrop_bpf load
nodrop_bpf start --mode global
nodrop_bpf start --mode targeted --name helloworld
nodrop_bpf status --json
nodrop_bpf stop
nodrop_bpf doctor
```

## 2. Fresh Clone

这个仓库依赖 git submodule 提供 `libbpf`、`bpftool`、`blazesym` 和 `vmlinux.h`。fresh clone 必须递归拉取子模块，不需要从 `/root/test/NoDrop` 或 `/root/libbpf-bootstrap` 复制任何文件。

```bash
git clone --recursive <repo-url> /root/nodrop_bpf
cd /root/nodrop_bpf
git submodule update --init --recursive
git submodule status --recursive
```

如果 clone 时没有加 `--recursive`，进入仓库后补执行后两行即可。

## 3. 构建并安装

安装模式建议把 `MONITOR_PATH` 固定为安装路径。`nodrop_bpf.ko` 加载时会按编译进模块的 `MONITOR_PATH` 查找 monitor；如果 monitor 不存在，第一次 `insmod` 会失败，`dmesg` 通常能看到 loader init failed `-2`。

```bash
cd /root/nodrop_bpf

cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DMONITOR_PATH=/usr/lib/nodrop_bpf/monitor

cmake --build build --target bpf -j"$(nproc)"
sudo cmake --build build --target install_nodrop_bpf -j"$(nproc)"
```

安装后应存在:

```bash
ls -l \
  /usr/bin/nodrop_bpf \
  /usr/bin/nodrop_bpf_ctl \
  /usr/bin/nodrop_bpf_collector \
  /usr/lib/nodrop_bpf/monitor \
  /usr/lib/nodrop_bpf/nodrop_bpf.ko
```

开发模式不安装也可以，但要保持默认 `MONITOR_PATH=${build}/monitor/monitor` 可用:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bpf -j"$(nproc)"
sudo ./start.sh
```

## 4. 加载模块

```bash
sudo nodrop_bpf load
```

检查:

```bash
nodrop_bpf doctor
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
```

如果 `doctor` 显示 loaded/installed `srcversion` 不一致，说明内核里加载的是旧模块，需要在维护窗口重载 `nodrop_bpf.ko` 后再启动采集。

## 5. 全局采集

默认采集 UID 1000 下的所有进程。

```bash
sudo nodrop_bpf start --mode global
nodrop_bpf status --json
setpriv --reuid 1000 --regid 1000 --init-groups /bin/echo helloworld
sudo nodrop_bpf stop
```

查看输出文件:

```bash
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -printf '%T@ %s %p\n' \
  | sort -n \
  | tail -5
```

查看最近一个输出:

```bash
latest_buf="$(find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -printf '%T@ %p\n' \
  | sort -n \
  | tail -1 \
  | awk '{print $2}')"

[ -n "${latest_buf}" ] && tail -100 "${latest_buf}"
```

## 6. 按进程名采集

按进程名采集使用 `--name`。这不是把进程名解析成某一个 PID，而是按 `task->comm` 过滤；之后启动的同名进程也会被采集。

```bash
sudo nodrop_bpf start --mode targeted --name helloworld
```

运行目标程序:

```bash
cat >/tmp/helloworld.c <<'EOF'
#include <stdio.h>

int main(void)
{
    printf("helloworld\n");
    return 0;
}
EOF

cc -O2 -Wall -Wextra /tmp/helloworld.c -o /tmp/helloworld
/tmp/helloworld
```

停止并查看输出:

```bash
sudo nodrop_bpf stop
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -printf '%T@ %s %p\n' \
  | sort -n \
  | tail -5
```

也兼容这种写法，但推荐使用 `--name`:

```bash
sudo nodrop_bpf start --mode targeted --pid helloworld
```

## 7. Payload Smoke

构建后先跑短 smoke，再跑长 benchmark。这个 smoke 会构建 monitor 和 bpf 目标，加载模块，运行 helloworld payload，并确认 `/tmp/nodrop/*.buf` 中能看到目标事件。

```bash
cd /root/nodrop_bpf

BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  sudo -E scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

如果需要确认更宽的 BPF/kfunc 直传路径:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
  sudo -E scripts/tests/nodrop_bpf_helloworld_buf_smoke.sh
```

## 8. 日志和状态文件

默认路径:

```text
/tmp/nodrop/*.buf
/tmp/nodrop_bpf/nodrop_bpf_ctl.state
/tmp/nodrop_bpf/nodrop_bpf_stats.env
/tmp/nodrop_bpf/nodrop_bpf_collector.log
```

查看:

```bash
nodrop_bpf status --json
cat /tmp/nodrop_bpf/nodrop_bpf_stats.env 2>/dev/null || true
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

## 9. 停止

正常停止:

```bash
sudo nodrop_bpf stop
```

如果 collector 进程异常残留:

```bash
pkill -INT -f '/usr/bin/nodrop_bpf_collector --live' || true
sudo nodrop_bpf stop || true
```

默认不要卸载模块。模块卸载只在维护窗口执行。

## 10. 常见问题

### 第一次 `nodrop_bpf load` 或 `insmod` 失败

先看 `dmesg`:

```bash
dmesg --ctime | tail -120
```

如果看到 loader init failed `-2`，通常是模块编译时的 `MONITOR_PATH` 指向的 monitor 不存在。安装模式重新按本文档第 3 节使用 `-DMONITOR_PATH=/usr/lib/nodrop_bpf/monitor` 配置并安装；开发模式执行:

```bash
cmake --build /root/nodrop_bpf/build --target bpf -j"$(nproc)"
ls -l /root/nodrop_bpf/build/monitor/monitor
```

不要在 monitor 路径未修复时反复 `insmod`。

### `legacy module nodrop_hybrid is loaded`

说明旧模块还在内核里。`nodrop_bpf` 不会自动卸载它。先停止 workload 和 collector，再在维护窗口切换模块。

### `loaded nodrop_bpf module does not match installed`

说明 `/usr/bin/nodrop_bpf_ctl` 和当前已加载的 `nodrop_bpf.ko` ABI 不一致。执行:

```bash
nodrop_bpf doctor
```

确认 loaded/installed `srcversion`。需要在维护窗口重载模块。

### `collector exited too early`

查看 collector 日志:

```bash
tail -200 /tmp/nodrop_bpf/nodrop_bpf_collector.log
dmesg --ctime | tail -120
```

### 没有 `.buf`

检查:

```bash
nodrop_bpf status --json
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -10 -ls
dmesg --ctime | tail -120
```

重点看 `collector_alive`、`kfunc_ready`、`nodrop_bpf_gate`、`seen`、`emitted`。

### `insmod` 报 `Cannot allocate memory`

如果 `dmesg` 里有 `Could not allocate ... percpu data`，通常是模块切换或 percpu 资源问题。不要反复重试加载；先检查是否仍有旧模块或 ABI 不一致。
