# NoDrop BPF Benchmark Guide

本文档给出可直接复制的 benchmark 命令。默认只跑 I/O 和 Redis 两类 workload，并比较四种模式:

```text
nodrop-ebpf-hybrid
sysdig-kmod
sysdig-bpf
sysdig-modern-bpf
```

默认原则:

- 每一轮都做落盘验证。
- 每个小阶段结束后检查磁盘并删除大事件文件。
- 不把 `nodrop_hybrid` 当作 benchmark cleanup 反复卸载；只在未加载时插入。
- Sysdig 的 `scap` 模块属于 sysdig 自己的 collector，可按 sysdig 流程插入/卸载。
- 每轮结束都检查 `dmesg`。

## 1. 环境变量

```bash
cd /root/nodrop_bpf

export REPO=/root/nodrop_bpf
export BUILD=/root/nodrop_bpf/build
export SYS=/root/sysdig
export SYSBUILD=/root/sysdig/build-nodrop-bench
export SCAP_OPEN=/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open
export SINSP=/root/sysdig/build-nodrop-bench/libsinsp/examples/sinsp-example
export SCAP_KO=/root/sysdig/build-nodrop-bench/driver/scap.ko
export BPF_PROBE=/root/sysdig/build-nodrop-bench/driver/bpf/probe.o
export NODROP=/root/nodrop_bpf/build/bpf_framework/nodrop
export NODROP_CTL=/root/nodrop_bpf/build/bpf_framework/nodrop_hybrid_ctl
export NODROP_KO=/root/nodrop_bpf/build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko
export REDIS_SERVER=/root/nodrop_bpf/benchmark/redis/redis_/src/redis-server
export REDIS_BENCH=/root/nodrop_bpf/benchmark/redis/redis_/src/redis-benchmark
export BENCH_ROOT=/root/nodrop_bpf/bench/manual_$(date +%Y%m%d_%H%M%S)

mkdir -p "${BENCH_ROOT}"
```

## 2. 构建 NoDrop

```bash
cd "${REPO}"

cmake --build build --target monitor -j"$(nproc)"
cmake --build build --target bpf -j"$(nproc)"
cmake --build build --target nodrop_hybrid_kmodule -j"$(nproc)"
cmake --build build --target nodrop_hybrid_ctl -j"$(nproc)"
```

加载 NoDrop hybrid 模块。只在未加载时插入:

```bash
lsmod | awk '{print $1}' | grep -qx nodrop_hybrid || insmod "${NODROP_KO}"
lsmod | rg '^nodrop_hybrid|^Module'
```

## 3. 构建 Sysdig

如果 `/root/sysdig/build-nodrop-bench` 已经构建好，可以直接跳到“检查产物”。否则执行:

```bash
cd /root/sysdig

cmake -S /root/sysdig -B /root/sysdig/build-nodrop-bench \
  -DUSE_BUNDLED_DEPS=ON \
  -DBUILD_LIBSCAP_GVISOR=OFF \
  -DCREATE_TEST_TARGETS=OFF \
  -DBUILD_DRIVER=ON \
  -DBUILD_BPF=ON \
  -DBUILD_LIBSCAP_MODERN_BPF=ON \
  -DBUILD_WARNINGS_AS_ERRORS=OFF \
  -DMODERN_CLANG_EXE=/usr/bin/clang-18 \
  -DMODERN_BPFTOOL_EXE=/usr/sbin/bpftool \
  -DCMAKE_BUILD_TYPE=Release

cmake --build /root/sysdig/build-nodrop-bench \
  --target scap-open sinsp-example driver ProbeSkeleton -j"$(nproc)"

CLANG=clang-18 LLC=llc-18 DEBUG= \
  cmake --build /root/sysdig/build-nodrop-bench --target bpf -j"$(nproc)"
```

检查产物:

```bash
ls -l \
  "${SCAP_OPEN}" \
  "${SINSP}" \
  "${SCAP_KO}" \
  "${BPF_PROBE}" \
  "${SYSBUILD}/skel_dir/bpf_probe.skel.h"
```

## 4. 构建 Redis workload

如果 Redis 未构建，执行:

```bash
cd /root/nodrop_bpf/benchmark/redis
./redis_install.sh
```

检查 Redis:

```bash
ls -l "${REDIS_SERVER}" "${REDIS_BENCH}"
```

## 5. Benchmark 前检查

```bash
cd "${REPO}"

df -h /root /tmp
du -sh /tmp/nodrop /tmp/nodrop_bpf 2>/dev/null || true
lsmod | rg 'nodrop|scap|sysdig' || true
dmesg --ctime | tail -120
```

跑 NoDrop 最小 smoke:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  scripts/tests/hybrid_strict_helloworld_buf_smoke.sh
```

## 6. Workload 命令

I/O workload:

```bash
"${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1
```

Redis workload:

```bash
pkill -x redis-server 2>/dev/null || true

"${REDIS_SERVER}" \
  --port 6379 \
  --save "" \
  --appendonly no \
  --daemonize yes

"${REDIS_BENCH}" \
  -h 127.0.0.1 \
  -p 6379 \
  -q \
  -n 300000 \
  -c 100 \
  -t get,set

pkill -x redis-server 2>/dev/null || true
```

## 7. NoDrop I/O 落盘测试

```bash
export STAGE=io
export MODE=nodrop-ebpf-hybrid
export OUT="${BENCH_ROOT}/${STAGE}/${MODE}"
mkdir -p "${OUT}" /tmp/nodrop

export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"
touch "${OUT}/marker"

"${NODROP}" \
  --live \
  --uid 1000 \
  --duration-sec 8 \
  --hybrid-threadlet-full-enable 1 \
  --thread-ring-size-mb 8 \
  --stats-interval-sec 0 \
  >"${OUT}/collector.stdout.log" 2>"${OUT}/collector.stderr.log" &
COLLECTOR_PID=$!

sleep 1
"${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1 \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
wait "${COLLECTOR_PID}" || true

find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -newer "${OUT}/marker" -printf '%s %p\n' \
  | sort -n >"${OUT}/buf.files"
cat "${OUT}/buf.files"

awk '{print $2}' "${OUT}/buf.files" | xargs -r cat >"${OUT}/events.log"
head -200 "${OUT}/events.log" >"${OUT}/sample.events.log"
du -sh "${OUT}" /tmp/nodrop >"${OUT}/du.after.log" 2>&1 || true
dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
rg -n 'BUG|WARNING|Oops|panic|verifier|invalid access|nodrop.*error' "${OUT}/dmesg.delta.log" || true

awk '{print $2}' "${OUT}/buf.files" | xargs -r rm -f
rm -f "${OUT}/events.log"
df -h /root /tmp >"${OUT}/df.after_cleanup.log"
```

## 8. NoDrop Redis 落盘测试

```bash
export STAGE=redis
export MODE=nodrop-ebpf-hybrid
export OUT="${BENCH_ROOT}/${STAGE}/${MODE}"
mkdir -p "${OUT}" /tmp/nodrop

export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"
touch "${OUT}/marker"
pkill -x redis-server 2>/dev/null || true

"${NODROP}" \
  --live \
  --uid 1000 \
  --duration-sec 12 \
  --hybrid-threadlet-full-enable 1 \
  --thread-ring-size-mb 8 \
  --stats-interval-sec 0 \
  >"${OUT}/collector.stdout.log" 2>"${OUT}/collector.stderr.log" &
COLLECTOR_PID=$!

sleep 1
"${REDIS_SERVER}" --port 6379 --save "" --appendonly no --daemonize yes
"${REDIS_BENCH}" -h 127.0.0.1 -p 6379 -q -n 300000 -c 100 -t get,set \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
pkill -x redis-server 2>/dev/null || true
wait "${COLLECTOR_PID}" || true

find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -newer "${OUT}/marker" -printf '%s %p\n' \
  | sort -n >"${OUT}/buf.files"
cat "${OUT}/buf.files"

awk '{print $2}' "${OUT}/buf.files" | xargs -r cat >"${OUT}/events.log"
head -200 "${OUT}/events.log" >"${OUT}/sample.events.log"
du -sh "${OUT}" /tmp/nodrop >"${OUT}/du.after.log" 2>&1 || true
dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
rg -n 'BUG|WARNING|Oops|panic|verifier|invalid access|nodrop.*error' "${OUT}/dmesg.delta.log" || true

awk '{print $2}' "${OUT}/buf.files" | xargs -r rm -f
rm -f "${OUT}/events.log"
df -h /root /tmp >"${OUT}/df.after_cleanup.log"
```

## 9. Sysdig collector 统计测试

下面三种模式用同一份 `/root/sysdig` 构建产物。每次运行后都会保存 stdout/stderr，里面包含 `n_evts`、`n_drops` 等统计。

### sysdig-kmod + I/O

```bash
export STAGE=io
export MODE=sysdig-kmod
export OUT="${BENCH_ROOT}/${STAGE}/${MODE}"
mkdir -p "${OUT}"
export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"

rmmod scap 2>/dev/null || true
insmod "${SCAP_KO}"
"${SCAP_OPEN}" --kmod >"${OUT}/collector.stdout.log" 2>"${OUT}/collector.stderr.log" &
COLLECTOR_PID=$!

sleep 1
"${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1 \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
kill -INT "${COLLECTOR_PID}" 2>/dev/null || true
wait "${COLLECTOR_PID}" || true
rmmod scap 2>/dev/null || true

dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
df -h /root /tmp >"${OUT}/df.after.log"
```

### sysdig-bpf + I/O

```bash
export STAGE=io
export MODE=sysdig-bpf
export OUT="${BENCH_ROOT}/${STAGE}/${MODE}"
mkdir -p "${OUT}"
export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"

"${SCAP_OPEN}" --bpf "${BPF_PROBE}" >"${OUT}/collector.stdout.log" 2>"${OUT}/collector.stderr.log" &
COLLECTOR_PID=$!

sleep 1
"${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1 \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
kill -INT "${COLLECTOR_PID}" 2>/dev/null || true
wait "${COLLECTOR_PID}" || true

dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
df -h /root /tmp >"${OUT}/df.after.log"
```

### sysdig-modern-bpf + I/O

```bash
export STAGE=io
export MODE=sysdig-modern-bpf
export OUT="${BENCH_ROOT}/${STAGE}/${MODE}"
mkdir -p "${OUT}"
export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"

"${SCAP_OPEN}" --modern_bpf >"${OUT}/collector.stdout.log" 2>"${OUT}/collector.stderr.log" &
COLLECTOR_PID=$!

sleep 1
"${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1 \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
kill -INT "${COLLECTOR_PID}" 2>/dev/null || true
wait "${COLLECTOR_PID}" || true

dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
df -h /root /tmp >"${OUT}/df.after.log"
```

Redis 下把 workload 三行替换为:

```bash
pkill -x redis-server 2>/dev/null || true
"${REDIS_SERVER}" --port 6379 --save "" --appendonly no --daemonize yes
"${REDIS_BENCH}" -h 127.0.0.1 -p 6379 -q -n 300000 -c 100 -t get,set \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
pkill -x redis-server 2>/dev/null || true
```

## 10. Sysdig 文本落盘验证

`scap-open` 用于 collector 统计；文本事件落盘使用 `sinsp-example`。下面用 helloworld 验证三种 engine 都能落盘目标事件。

```bash
export LANDING="${BENCH_ROOT}/sysdig_landing_helloworld"
mkdir -p "${LANDING}"/{sysdig-kmod,sysdig-bpf,sysdig-modern-bpf}
export FILTER='proc.name=echo and evt.type=write'
export FIELDS='*%evt.num %evt.time %evt.type %proc.name %evt.args'
```

sysdig-kmod:

```bash
(sleep 1; /bin/echo helloworld >/tmp/sysdig-landing.out) &
env KERNEL_MODULE="${SCAP_KO}" "${SINSP}" \
  -k -f "${FILTER}" -n 1 -o "${FIELDS}" \
  >"${LANDING}/sysdig-kmod/events.log" 2>"${LANDING}/sysdig-kmod/stderr.log"
cat "${LANDING}/sysdig-kmod/events.log"
```

sysdig-bpf:

```bash
(sleep 1; /bin/echo helloworld >/tmp/sysdig-landing.out) &
"${SINSP}" \
  -b "${BPF_PROBE}" -f "${FILTER}" -n 1 -o "${FIELDS}" \
  >"${LANDING}/sysdig-bpf/events.log" 2>"${LANDING}/sysdig-bpf/stderr.log"
cat "${LANDING}/sysdig-bpf/events.log"
```

sysdig-modern-bpf:

```bash
(sleep 1; /bin/echo helloworld >/tmp/sysdig-landing.out) &
"${SINSP}" \
  -m -f "${FILTER}" -n 1 -o "${FIELDS}" \
  >"${LANDING}/sysdig-modern-bpf/events.log" 2>"${LANDING}/sysdig-modern-bpf/stderr.log"
cat "${LANDING}/sysdig-modern-bpf/events.log"
```

## 11. 结果汇总命令

查看 collector 统计:

```bash
rg -n 'Seen by driver|SCAP_SUCCESS|n_drops|n_drops_buffer_total|Driver Events|Captured Events|Driver Drops|OK! .*loaded' "${BENCH_ROOT}"
```

查看 NoDrop final stats:

```bash
rg -n 'nodrop-final stats|drop_build_fail|drop_submit|drop_output_full|skipped=' "${BENCH_ROOT}"
```

查看吞吐:

```bash
rg -n 'producer_loops|requests per second' "${BENCH_ROOT}"
```

查看 dmesg 问题:

```bash
rg -n 'BUG|WARNING|Oops|panic|verifier|invalid access|nodrop.*error|scheduling while atomic' "${BENCH_ROOT}" || true
```

查看磁盘:

```bash
df -h /root /tmp
du -sh "${BENCH_ROOT}" /tmp/nodrop /tmp/nodrop_bpf 2>/dev/null || true
```

## 12. 清理

只清理本轮 benchmark 产生的大文件:

```bash
find "${BENCH_ROOT}" -type f -name 'events.log' -size +1M -delete
find "${BENCH_ROOT}" -type f -name '*.scap*' -delete
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin +60 -delete
pkill -x redis-server 2>/dev/null || true
rmmod scap 2>/dev/null || true
rmmod sysdig_probe 2>/dev/null || true
df -h /root /tmp
```

不要在默认 benchmark cleanup 中卸载 `nodrop_hybrid`。只有明确进入维护窗口并确认不在采集时，才考虑卸载 NoDrop hybrid 模块。
