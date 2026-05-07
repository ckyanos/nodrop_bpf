# NoDrop BPF Start Guide

适用路径: `/root/nodrop_bpf`

当前主链路:

```text
eBPF event builder -> kfunc -> nodrop_bpf kmod/threadlet -> monitor -> /tmp/nodrop/*.buf
```

顶层 `kmodule/` 只作为参考源码，不构建、不加载、不参与 nodrop_bpf 启动。

## 1. 构建

```bash
cd /root/nodrop_bpf

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bpf -j"$(nproc)"
```

确认 active target:

```bash
cmake --build build --target help | rg '^\\.\\.\\. (kmodule|nodrop_bpf_kmodule|bpf|nodrop_bpf_ctl)'
```

预期有:

```text
... bpf
... nodrop_bpf_kmodule
... nodrop_bpf_ctl
```

预期没有:

```text
... kmodule
```

确认产物:

```bash
ls -l \
  build/bpf_framework/nodrop \
  build/bpf_framework/nodrop_bpf_ctl \
  build/bpf_framework/lkm_kmodule/src/nodrop_bpf.ko \
  build/monitor/monitor
```

## 2. 加载模块

日常测试不要反复卸载模块。只在未加载时插入:

```bash
cd /root/nodrop_bpf

lsmod | awk '{print $1}' | grep -qx nodrop_bpf || \
  insmod build/bpf_framework/lkm_kmodule/src/nodrop_bpf.ko
```

检查:

```bash
lsmod | rg '^Module|^nodrop_bpf'
ls -l /proc/nodrop_bpf
ls -l /sys/kernel/btf/nodrop_bpf
```

停止采集优先用 userspace stop，不要先卸载模块:

```bash
build/bpf_framework/nodrop_bpf_ctl stop || true
pkill -INT -f '/root/nodrop_bpf/build/bpf_framework/nodrop --live' || true
```

## 3. 最小 smoke

严格 helloworld:

```bash
cd /root/nodrop_bpf

BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

预期:

```text
PASS: strict nodrop_bpf helloworld .buf smoke verified
```

检查 `.buf`:

```bash
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -printf '%T@ %p\n' \
  | sort -n \
  | tail -5
```

严格 helloworld 预期只有目标进程相关的最小事件，例如 `write` 和 `exit_group`。

检查内核日志:

```bash
dmesg --ctime | tail -120
```

## 4. 全局采集 UID 1000

NoDrop BPF 默认目标 UID 是 1000，和 NoDrop kmod 的默认测试约束一致。

```bash
cd /root/nodrop_bpf
mkdir -p /tmp/nodrop

build/bpf_framework/nodrop \
  --live \
  --uid 1000 \
  --nodrop-bpf-threadlet-enable 1 \
  --thread-ring-size-mb 8 \
  --duration-sec 0 \
  --stats-interval-sec 1
```

另开 shell 查看状态:

```bash
cd /root/nodrop_bpf
build/bpf_framework/nodrop_bpf_ctl status --json
```

停止:

```bash
pkill -INT -f '/root/nodrop_bpf/build/bpf_framework/nodrop --live' || true
build/bpf_framework/nodrop_bpf_ctl stop || true
```

## 5. 目标 PID 采集

目标进程先停在 `SIGSTOP`，等 NoDrop ready 后再放行。这个流程用于避免“目标还没进入 ready 就退出”的假通过。

```bash
cd /root/nodrop_bpf

cc -O2 -Wall -Wextra \
  scripts/tests/nodrop_bpf_strict_helloworld_target.c \
  -o /tmp/nodrop-bpf-helloworld-target

setpriv --reuid 1000 --regid 1000 --init-groups \
  /tmp/nodrop-bpf-helloworld-target >/tmp/nodrop-bpf-helloworld.out 2>&1 &
TARGET_PID=$!

for i in $(seq 1 100); do
  state="$(awk '/^State:/ {print $2}' "/proc/${TARGET_PID}/status" 2>/dev/null || true)"
  [ "${state}" = "T" ] && break
  sleep 0.02
done

build/bpf_framework/nodrop \
  --live \
  --pid "${TARGET_PID}" \
  --uid 1000 \
  --duration-sec 0 \
  --nodrop-bpf-threadlet-enable 1 \
  --stats-interval-sec 0 \
  >/tmp/nodrop-bpf-target.log 2>&1 &
NODROP_PID=$!

for i in $(seq 1 100); do
  status="$(build/bpf_framework/nodrop_bpf_ctl status --json || true)"
  printf '%s\n' "${status}"
  printf '%s\n' "${status}" | grep -q '"enabled":1.*"kfunc_ready":1.*"nodrop_bpf_gate":1' && break
  sleep 0.1
done

kill -CONT "${TARGET_PID}"
wait "${TARGET_PID}" || true
pkill -INT -P "${NODROP_PID}" 2>/dev/null || true
wait "${NODROP_PID}" || true

cat /tmp/nodrop-bpf-helloworld.out
cat /tmp/nodrop-bpf-target.log
```

## 6. 后台控制工具

启动后台 collector:

```bash
cd /root/nodrop_bpf
mkdir -p /tmp/nodrop /tmp/nodrop_bpf

build/bpf_framework/nodrop_bpf_ctl start \
  --mode global \
  --nodrop-bpf-threadlet 1 \
  --nodrop-bin /root/nodrop_bpf/build/bpf_framework/nodrop \
  --stats-file /tmp/nodrop_bpf/nodrop_bpf_stats.env \
  --log-file /tmp/nodrop_bpf/nodrop_bpf_collector.log \
  --output-dir /tmp/nodrop
```

查看:

```bash
build/bpf_framework/nodrop_bpf_ctl status --json
cat /tmp/nodrop_bpf/nodrop_bpf_stats.env 2>/dev/null || true
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
```

停止:

```bash
build/bpf_framework/nodrop_bpf_ctl stop
```

## 7. 故障检查

```bash
lsmod | rg 'nodrop|scap|sysdig' || true
build/bpf_framework/nodrop_bpf_ctl status --json || true
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -10 -ls
dmesg --ctime | tail -200
```

常见判断:

- 没有 `.buf`: 先看 `nodrop_bpf_gate`、`kfunc_ready`、目标 UID/PID 是否匹配。
- `.buf` 有不可读字符: 先确认 monitor 是否按 NoDrop 原始格式解析，不能在 BPF 侧裁剪乱码冒充修复。
- `dmesg` 有 oops/warn/verifier: 停止继续压力测试，先做根因分析。
