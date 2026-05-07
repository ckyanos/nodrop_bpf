# NoDrop BPF 部署与启动

本文档面向只想部署和使用 NoDrop BPF 的用户。默认项目源码在 `/root/nodrop_bpf`。

## 1. 架构和入口

NoDrop BPF 的运行链路是:

```text
eBPF 采集与事件封装 -> kfunc -> nodrop_bpf.ko 数据面 -> monitor -> /tmp/nodrop/*.buf
```

部署后只需要使用一个入口:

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

## 2. 构建并安装

```bash
cd /root/nodrop_bpf

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target install_nodrop_bpf -j"$(nproc)"
```

安装后应存在:

```bash
ls -l \
  /usr/bin/nodrop_bpf \
  /usr/bin/nodrop_bpf_ctl \
  /usr/bin/nodrop_bpf_collector \
  /usr/lib/nodrop_bpf/nodrop_bpf.ko
```

## 3. 加载模块

```bash
nodrop_bpf load
```

检查:

```bash
nodrop_bpf doctor
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
```

如果 `doctor` 显示 loaded/installed `srcversion` 不一致，说明内核里加载的是旧模块，需要在维护窗口重载 `nodrop_bpf.ko` 后再启动采集。

## 4. 全局采集

默认采集 UID 1000 下的所有进程。

启动全局采集:

```bash
nodrop_bpf start --mode global
```

查看状态:

```bash
nodrop_bpf status --json
```

运行一个简单命令产生事件:

```bash
setpriv --reuid 1000 --regid 1000 --init-groups /bin/echo helloworld
```

停止采集:

```bash
nodrop_bpf stop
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

## 5. 按进程名采集

按进程名采集使用 `--name`。这不是把进程名解析成某一个 PID，而是按 `task->comm` 过滤；之后启动的同名进程也会被采集。

启动只采集进程名为 `helloworld` 的进程:

```bash
nodrop_bpf start --mode targeted --name helloworld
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

停止采集:

```bash
nodrop_bpf stop
```

查看输出:

```bash
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -printf '%T@ %s %p\n' \
  | sort -n \
  | tail -5
```

也兼容这种写法，但推荐使用 `--name`:

```bash
nodrop_bpf start --mode targeted --pid helloworld
```

## 6. 日志和状态文件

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

## 7. 停止

正常停止:

```bash
nodrop_bpf stop
```

如果 collector 进程异常残留:

```bash
pkill -INT -f '/usr/bin/nodrop_bpf_collector --live' || true
nodrop_bpf stop || true
```

默认不要卸载模块。模块卸载只在维护窗口执行。

## 8. 常见问题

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
