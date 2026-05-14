# NoDrop BPF Benchmark Commands

适用路径: `/root/nodrop_bpf`

目标: 一轮 I/O 和一轮 Redis 落盘测试，对比:

- `nodrop_bpf`
- `sysdig-kmod`
- `sysdig-bpf`
- `sysdig-modern-bpf`

## 1. 环境变量

```bash
cd /root/nodrop_bpf

export REPO=/root/nodrop_bpf
export BUILD=/root/nodrop_bpf/build
export SYS=/root/sysdig
export SYSBUILD=/root/sysdig/build-nodrop-bench

export NODROP=/root/nodrop_bpf/build/nodrop
export NODROP_CTL=/root/nodrop_bpf/build/nodrop_bpf_ctl
export NODROP_KO=/root/nodrop_bpf/build/nodrop_bpf.ko

export SINSP=/root/sysdig/build-nodrop-bench/libsinsp/examples/sinsp-example
export SCAP_OPEN=/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open
export SCAP_KO=/root/sysdig/build-nodrop-bench/driver/scap.ko
export BPF_PROBE=/root/sysdig/build-nodrop-bench/driver/bpf/probe.o

export REDIS_SERVER=/root/nodrop_bpf/benchmark/redis/redis_/src/redis-server
export REDIS_BENCH=/root/nodrop_bpf/benchmark/redis/redis_/src/redis-benchmark

export BENCH_ROOT=/root/nodrop_bpf/bench/manual_$(date +%Y%m%d_%H%M%S)
mkdir -p "${BENCH_ROOT}"
```

## 2. 构建

NoDrop BPF:

```bash
cd "${REPO}"
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bpf -j"$(nproc)"
```

`bpf` 目标会同时构建 monitor。开发构建下 `nodrop_bpf.ko` 默认查找 `${BUILD}/monitor/monitor`；如果只单独构建 ko 而没有 monitor，第一次 `insmod` 会失败。

Sysdig:

```bash
cd "${SYS}"

cmake -S "${SYS}" -B "${SYSBUILD}" \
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

cmake --build "${SYSBUILD}" \
  --target scap-open sinsp-example driver ProbeSkeleton -j"$(nproc)"

CLANG=clang-18 LLC=llc-18 DEBUG= \
  cmake --build "${SYSBUILD}" --target bpf -j"$(nproc)"
```

Redis:

```bash
cd "${REPO}/benchmark/redis"
[ -x "${REDIS_SERVER}" ] && [ -x "${REDIS_BENCH}" ] || ./redis_install.sh
```

检查产物:

```bash
ls -l \
  "${NODROP}" \
  "${NODROP_CTL}" \
  "${NODROP_KO}" \
  "${BUILD}/monitor/monitor" \
  "${SINSP}" \
  "${SCAP_OPEN}" \
  "${SCAP_KO}" \
  "${BPF_PROBE}" \
  "${REDIS_SERVER}" \
  "${REDIS_BENCH}"
```

## 3. 预检查

```bash
cd "${REPO}"

df -h /root /tmp
lsmod | rg 'nodrop|scap|sysdig' || true
dmesg --ctime | tail -120

cmake --build build --target help | rg '^\\.\\.\\. (kmodule|nodrop_bpf_kmodule|bpf|nodrop_bpf_ctl)'
```

加载 NoDrop BPF。只在未加载时插入:

```bash
lsmod | awk '{print $1}' | grep -qx nodrop_bpf || insmod "${NODROP_KO}"
```

严格 smoke:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

## 4. 通用清理函数

复制到 shell 中:

```bash
bench_cleanup_large_files()
{
  local out="$1"
  if [ "${KEEP_EVENT_LOGS:-0}" != "1" ]; then
    [ -f "${out}/buf.files" ] && awk '{print $2}' "${out}/buf.files" | xargs -r rm -f
    rm -f "${out}/events.log" "${out}"/*.scap
  fi
  df -h /root /tmp >"${out}/df.after_cleanup.log"
}
```

## 5. NoDrop BPF I/O

```bash
export OUT="${BENCH_ROOT}/io/nodrop_bpf"
mkdir -p "${OUT}" /tmp/nodrop
export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"
touch "${OUT}/marker"

"${NODROP}" \
  --live \
  --uid 1000 \
  --duration-sec 8 \
  --thread-ring-size-mb 8 \
  --stats-interval-sec 0 \
  >"${OUT}/collector.stdout.log" 2>"${OUT}/collector.stderr.log" &
COLLECTOR_PID=$!

sleep 1
"${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1 \
  >"${OUT}/workload.stdout.log" 2>"${OUT}/workload.stderr.log"
wait "${COLLECTOR_PID}" || true

"${NODROP_CTL}" status --json >"${OUT}/status.json" 2>"${OUT}/status.stderr.log" || true
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -newer "${OUT}/marker" -printf '%s %p\n' \
  | sort -n >"${OUT}/buf.files"
awk '{print $2}' "${OUT}/buf.files" | xargs -r cat >"${OUT}/events.log"
head -200 "${OUT}/events.log" >"${OUT}/sample.events.log"
dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
du -sh "${OUT}" /tmp/nodrop >"${OUT}/du.after.log" 2>&1 || true
bench_cleanup_large_files "${OUT}"
```

## 6. NoDrop BPF Redis

```bash
export OUT="${BENCH_ROOT}/redis/nodrop_bpf"
mkdir -p "${OUT}" /tmp/nodrop
export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"
touch "${OUT}/marker"
pkill -x redis-server 2>/dev/null || true

"${NODROP}" \
  --live \
  --uid 1000 \
  --duration-sec 12 \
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

"${NODROP_CTL}" status --json >"${OUT}/status.json" 2>"${OUT}/status.stderr.log" || true
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -newer "${OUT}/marker" -printf '%s %p\n' \
  | sort -n >"${OUT}/buf.files"
awk '{print $2}' "${OUT}/buf.files" | xargs -r cat >"${OUT}/events.log"
head -200 "${OUT}/events.log" >"${OUT}/sample.events.log"
dmesg --since "${START_TS}" >"${OUT}/dmesg.delta.log" || true
du -sh "${OUT}" /tmp/nodrop >"${OUT}/du.after.log" 2>&1 || true
bench_cleanup_large_files "${OUT}"
```

## 7. Sysdig 文本落盘函数

复制到 shell 中:

```bash
run_sysdig_text_case()
{
  local workload="$1"
  local mode="$2"
  local out="${BENCH_ROOT}/${workload}/${mode}"
  mkdir -p "${out}"
  export START_TS="$(date '+%Y-%m-%d %H:%M:%S')"

  local filter='evt.type exists'
  local fields='*%evt.num %evt.time %evt.type %proc.name %evt.args'
  local cmd=()

  case "${mode}" in
    sysdig-kmod)
      cmd=(env KERNEL_MODULE="${SCAP_KO}" "${SINSP}" -k -f "${filter}" -n 200000 -o "${fields}")
      ;;
    sysdig-bpf)
      cmd=("${SINSP}" -b "${BPF_PROBE}" -f "${filter}" -n 200000 -o "${fields}")
      ;;
    sysdig-modern-bpf)
      cmd=("${SINSP}" -m -f "${filter}" -n 200000 -o "${fields}")
      ;;
    *)
      echo "unknown mode: ${mode}" >&2
      return 2
      ;;
  esac

  "${cmd[@]}" >"${out}/events.log" 2>"${out}/collector.stderr.log" &
  local collector_pid=$!

  sleep 1
  if [ "${workload}" = "io" ]; then
    "${REPO}/scripts/tests/bpf_super_producer.sh" 6 4 4096 1 \
      >"${out}/workload.stdout.log" 2>"${out}/workload.stderr.log"
  elif [ "${workload}" = "redis" ]; then
    pkill -x redis-server 2>/dev/null || true
    "${REDIS_SERVER}" --port 6379 --save "" --appendonly no --daemonize yes
    "${REDIS_BENCH}" -h 127.0.0.1 -p 6379 -q -n 300000 -c 100 -t get,set \
      >"${out}/workload.stdout.log" 2>"${out}/workload.stderr.log"
    pkill -x redis-server 2>/dev/null || true
  else
    echo "unknown workload: ${workload}" >&2
    kill -INT "${collector_pid}" 2>/dev/null || true
    wait "${collector_pid}" || true
    return 2
  fi

  kill -INT "${collector_pid}" 2>/dev/null || true
  wait "${collector_pid}" || true

  head -200 "${out}/events.log" >"${out}/sample.events.log"
  wc -l "${out}/events.log" >"${out}/events.count"
  dmesg --since "${START_TS}" >"${out}/dmesg.delta.log" || true
  du -sh "${out}" >"${out}/du.after.log" 2>&1 || true
  bench_cleanup_large_files "${out}"
}
```

## 8. Sysdig I/O

```bash
run_sysdig_text_case io sysdig-kmod
run_sysdig_text_case io sysdig-bpf
run_sysdig_text_case io sysdig-modern-bpf
```

## 9. Sysdig Redis

```bash
run_sysdig_text_case redis sysdig-kmod
run_sysdig_text_case redis sysdig-bpf
run_sysdig_text_case redis sysdig-modern-bpf
```

## 10. 汇总

```bash
cd "${BENCH_ROOT}"

find . -maxdepth 3 -type f \( \
  -name status.json -o \
  -name events.count -o \
  -name workload.stdout.log -o \
  -name collector.stderr.log -o \
  -name dmesg.delta.log -o \
  -name sample.events.log \
\) | sort > MANIFEST.txt

{
  echo "bench_root=${BENCH_ROOT}"
  echo "date=$(date -Is)"
  echo "disk=$(df -h /root /tmp | tr '\n' ';')"
  echo "nodrop_status="
  "${NODROP_CTL}" status --json || true
} > SUMMARY.txt

rg -n 'BUG|WARNING|Oops|panic|verifier|invalid access|nodrop.*error|kfunc.*error' \
  . > DMESG_BAD.txt || true

cat SUMMARY.txt
cat DMESG_BAD.txt
```

如果 `DMESG_BAD.txt` 非空，停止加压，先查根因。
