# NoDrop BPF Start Guide

本文档用于在当前机器 `/root/nodrop_bpf` 启动 NoDrop BPF。命令按顺序复制执行即可。

当前主路径是:

```text
eBPF 采集和事件封装 -> kfunc -> nodrop_hybrid kmod/threadlet 数据面 -> monitor 用户态 -> /tmp/nodrop/*.buf
```

## 1. 进入项目目录

```bash
cd /root/nodrop_bpf
```

## 2. 构建

```bash
cmake --build build --target monitor -j"$(nproc)"
cmake --build build --target bpf -j"$(nproc)"
cmake --build build --target nodrop_hybrid_kmodule -j"$(nproc)"
cmake --build build --target nodrop_hybrid_ctl -j"$(nproc)"
```

确认产物存在:

```bash
ls -l \
  build/bpf_framework/nodrop \
  build/bpf_framework/nodrop_hybrid_ctl \
  build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko \
  build/monitor/monitor
```

## 3. 加载 nodrop_hybrid

日常启动不要反复卸载模块。只在模块未加载时插入:

```bash
lsmod | awk '{print $1}' | grep -qx nodrop_hybrid || \
  insmod build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko
```

确认模块和 ioctl 入口:

```bash
lsmod | rg '^nodrop_hybrid|^Module'
ls -l /proc/nodrop_hybrid
ls -l /sys/kernel/btf/nodrop_hybrid
```

如果你明确需要停止当前采集，不要先卸载模块，先停采集:

```bash
build/bpf_framework/nodrop_hybrid_ctl stop || true
pkill -INT -f '/root/nodrop_bpf/build/bpf_framework/nodrop --live' || true
```

## 4. 最小自检

先跑 kfunc 路径自检:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
  scripts/tests/hybrid_kfunc_selfcheck.sh
```

再跑严格 helloworld。这个测试使用 `DURATION_SEC=1`，目标进程会先 `SIGSTOP`，等 NoDrop ready 后再继续执行；不要把窗口改成 3s 来掩盖 ready 问题。

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  scripts/tests/hybrid_strict_helloworld_buf_smoke.sh
```

通过时会打印类似:

```text
PASS: strict hybrid helloworld .buf smoke verified
event_logs=/tmp/nodrop/<pid>-<timestamp>.buf
nodrop_log=/tmp/nodrop-strict-helloworld-smoke.<id>.log
```

查看本次 `.buf`:

```bash
cat /tmp/nodrop/<pid>-<timestamp>.buf
```

预期严格 helloworld 只包含目标事件，例如:

```text
write(fd=1, size=11, res=11, data=helloworld\n)
exit_group(code=0)
```

检查内核日志:

```bash
dmesg --ctime | tail -120
```

## 5. 直接启动全局采集

默认监控 UID 1000，和 NoDrop kmod 的默认测试约束一致。输出落到 `/tmp/nodrop/*.buf`。

```bash
mkdir -p /tmp/nodrop

build/bpf_framework/nodrop \
  --live \
  --uid 1000 \
  --hybrid-threadlet-full-enable 1 \
  --thread-ring-size-mb 8 \
  --stats-interval-sec 1
```

另开一个 shell 查看状态:

```bash
cd /root/nodrop_bpf
build/bpf_framework/nodrop_hybrid_ctl status --json
```

停止前台采集:

```bash
Ctrl+C
```

如果是后台启动的，停止命令:

```bash
pkill -INT -f '/root/nodrop_bpf/build/bpf_framework/nodrop --live' || true
build/bpf_framework/nodrop_hybrid_ctl stop || true
```

## 6. 直接启动目标 PID 采集

示例: 启动一个暂停的 helloworld 目标，然后只采这个 PID。

```bash
cd /root/nodrop_bpf

cc -O2 -Wall -Wextra -static \
  scripts/tests/hybrid_strict_helloworld_target.c \
  -o /tmp/nodrop-helloworld-target 2>/dev/null || \
cc -O2 -Wall -Wextra \
  scripts/tests/hybrid_strict_helloworld_target.c \
  -o /tmp/nodrop-helloworld-target

setpriv --reuid 1000 --regid 1000 --init-groups \
  /tmp/nodrop-helloworld-target >/tmp/nodrop-helloworld.out 2>&1 &
TARGET_PID=$!

for i in $(seq 1 50); do
  awk '/^State:/ {print $2}' "/proc/${TARGET_PID}/status"
  awk '/^State:/ {print $2}' "/proc/${TARGET_PID}/status" | grep -qx T && break
  sleep 0.02
done

build/bpf_framework/nodrop \
  --live \
  --pid "${TARGET_PID}" \
  --uid 1000 \
  --duration-sec 1 \
  --hybrid-threadlet-full-enable 1 \
  --stats-interval-sec 0 \
  >/tmp/nodrop-target.log 2>&1 &
NODROP_PID=$!

for i in $(seq 1 50); do
  build/bpf_framework/nodrop_hybrid_ctl status --json
  build/bpf_framework/nodrop_hybrid_ctl status --json | \
    grep -q '"enabled":1.*"kfunc_ready":1.*"hybrid_full_gate":1' && break
  sleep 0.1
done

kill -CONT "${TARGET_PID}"
wait "${NODROP_PID}"
wait "${TARGET_PID}"

cat /tmp/nodrop-helloworld.out
cat /tmp/nodrop-target.log
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -ls
```

## 7. 用 nodrop_hybrid_ctl 管理后台采集

`nodrop_hybrid_ctl start` 会启动一个后台 collector，并写 state 文件。适合持续观察状态。

```bash
cd /root/nodrop_bpf
mkdir -p /tmp/nodrop /tmp/nodrop_bpf

build/bpf_framework/nodrop_hybrid_ctl start \
  --mode global \
  --hybrid-threadlet-full 1 \
  --nodrop-bin /root/nodrop_bpf/build/bpf_framework/nodrop \
  --stats-file /tmp/nodrop_bpf/hybrid_stats.env \
  --log-file /tmp/nodrop_bpf/hybrid_collector.log \
  --output-dir /tmp/nodrop
```

查看状态:

```bash
build/bpf_framework/nodrop_hybrid_ctl status --json
cat /tmp/nodrop_bpf/hybrid_stats.env 2>/dev/null || true
tail -100 /tmp/nodrop_bpf/hybrid_collector.log 2>/dev/null || true
```

停止:

```bash
build/bpf_framework/nodrop_hybrid_ctl stop
```

## 8. 查看输出和错误

查看最近的 NoDrop 输出:

```bash
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -printf '%T@ %s %p\n' | sort -n | tail -20
tail -n +1 /tmp/nodrop/*.buf 2>/dev/null | tail -200
```

查看 dmesg 错误:

```bash
dmesg --ctime | rg -i 'nodrop|bpf|kfunc|BUG|WARNING|Oops|panic|verifier|invalid access' | tail -200
```

清理本轮临时输出前先确认路径:

```bash
du -sh /tmp/nodrop /tmp/nodrop_bpf 2>/dev/null || true
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin +60 -ls
```

只删除明确属于本轮或旧的临时文件:

```bash
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin +60 -delete
```
