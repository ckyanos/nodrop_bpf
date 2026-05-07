# Benchmark Flow

更新时间: 2026-05-06
项目路径: `/root/nodrop_bpf`
Sysdig 源码路径: `/root/sysdig`

## 1. 范围

本文档固定当前 benchmark 对比流程，比较对象为:

- `sysdig-kmod`: `/root/sysdig` libscap kmod engine，使用 `scap.ko`。
- `sysdig-bpf`: `/root/sysdig` libscap legacy BPF engine，使用 `driver/bpf/probe.o`。
- `sysdig-modern-bpf`: `/root/sysdig` libscap modern BPF engine，使用 `scap-open --modern_bpf`。
- `nodrop-ebpf-hybrid`: NoDrop BPF 采集和事件封装，kfunc 直传，`nodrop_hybrid` kmod/threadlet 数据面，上级 `monitor/` 用户态消费。

本轮 benchmark 必须是落盘测试。每个 collector 至少要证明:

- 能启动采集。
- 能运行同一个小 workload。
- 能把采集到的目标事件写到磁盘文件。
- 能解析落盘文件中目标事件。
- 每个小阶段结束后删除大日志/大事件文件，只保留摘要和必要小样本。

当前 NoDrop 架构边界是:

```text
eBPF 采集和事件封装
  -> kfunc 直传
  -> nodrop_hybrid kmod/threadlet 数据面
  -> 上级 monitor/ 用户态 monitor
  -> /tmp/nodrop/*.buf
```

旧 `bpf/user/monitor_compat` 兼容解析和自测辅助已移除；生产 consumer 只看上级 `monitor/`。

## 2. 安全约束

默认 benchmark 流程不得卸载 `nodrop_hybrid`。之前出现过断连/kdump，模块卸载属于维护窗口动作，不是 benchmark cleanup 动作。

默认允许:

- 构建 `/root/sysdig` 和 `/root/nodrop_bpf`。
- 运行短采集和短落盘检查。
- 启停用户态 benchmark workload。
- 查看 `/tmp/nodrop`、`lsmod`、进程状态和 `dmesg`。
- 删除本轮 benchmark 自己创建的 per-run 大文件。

默认禁止:

- `rmmod nodrop_hybrid`
- benchmark cleanup 中重载 NoDrop hybrid module
- 删除无关的 `/tmp/nodrop/*.buf`
- 删除非本轮 benchmark 目录下的文件
- 短烟测通过前运行长压力测试

`sysdig-kmod` 可能需要插入 sysdig 的 `scap.ko`，这和 NoDrop 模块是两件事，必须记录到运行日志。任何 live driver/BPF 运行后都必须检查 `dmesg`。

磁盘保护规则:

- 每个 mode 使用独立目录: `bench/<run>/logs/<stage>/<mode>/`。
- 每个 mode 结束后立即运行 `du -sh` 记录目录大小。
- 默认只保留:
  - `summary.env`
  - `stdout.head.log`
  - `stderr.tail.log`
  - `sample.events.log`
  - `dmesg.delta.log`
- 默认删除:
  - 大 `.scap`
  - 大 `.buf`
  - 完整大 `events.log`
  - workload 产生的临时大文件
- 如果需要保留完整事件文件，必须显式设置 `KEEP_EVENT_LOGS=1`，并先确认 `df -h /root /tmp`。
- 每个小阶段完成后必须记录一次 `df -h /root /tmp`。

## 3. 构建输入

从 `/root/sysdig` 源码构建:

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

必须存在的 sysdig 产物:

```bash
/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open
/root/sysdig/build-nodrop-bench/libsinsp/examples/sinsp-example
/root/sysdig/build-nodrop-bench/driver/scap.ko
/root/sysdig/build-nodrop-bench/driver/bpf/probe.o
/root/sysdig/build-nodrop-bench/skel_dir/bpf_probe.skel.h
```

构建 NoDrop BPF:

```bash
cd /root/nodrop_bpf
cmake --build build --target bpf -j"$(nproc)"
```

NoDrop benchmark 前置检查:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
lsmod | rg 'nodrop|scap|sysdig' || true
dmesg --ctime | tail -200
```

## 4. Sysdig 三种采集源和落盘方式

三种 sysdig 模式统一使用 `/root/sysdig` 构建产物，确保 userspace 解析和统计输出来自同一份源码。

启动可用性检查使用 `scap-open`:

```bash
# sysdig-kmod
insmod /root/sysdig/build-nodrop-bench/driver/scap.ko
/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open --kmod

# sysdig-bpf
/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open \
  --bpf /root/sysdig/build-nodrop-bench/driver/bpf/probe.o

# sysdig-modern-bpf
/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open --modern_bpf
```

`scap-open --modern_bpf` 不需要 probe path；modern BPF engine 使用同一 build 生成的 skeleton。

落盘测试使用 `sinsp-example`，把目标事件写入 per-mode `events.log`:

```bash
FILTER='proc.name=echo and evt.type=write'
FIELDS='*%evt.num %evt.time %evt.type %proc.name %evt.args'
SINSP=/root/sysdig/build-nodrop-bench/libsinsp/examples/sinsp-example
PROBE=/root/sysdig/build-nodrop-bench/driver/bpf/probe.o
SCAP_KO=/root/sysdig/build-nodrop-bench/driver/scap.ko

# sysdig-kmod 文本落盘
env KERNEL_MODULE="${SCAP_KO}" "${SINSP}" \
  -k -f "${FILTER}" -n 1 -o "${FIELDS}" \
  > logs/sysdig-kmod/events.log 2> logs/sysdig-kmod/stderr.log

# sysdig-bpf 文本落盘
"${SINSP}" \
  -b "${PROBE}" -f "${FILTER}" -n 1 -o "${FIELDS}" \
  > logs/sysdig-bpf/events.log 2> logs/sysdig-bpf/stderr.log

# sysdig-modern-bpf 文本落盘
"${SINSP}" \
  -m -f "${FILTER}" -n 1 -o "${FIELDS}" \
  > logs/sysdig-modern-bpf/events.log 2> logs/sysdig-modern-bpf/stderr.log
```

注意:

- 当前 `/root/sysdig` 这份源码树没有构建出 `sysdig` CLI，`scap-open` 也没有 `-w file.scap` 写文件选项。
- 因此当前 sysdig 三模式落盘测试以 `sinsp-example` 文本事件落盘为准。
- 如果后续补齐 `sysdig` CLI，`.scap` 落盘可作为增强测试，但必须仍遵守每阶段删除大文件的规则。
- `sinsp-example -k` 可通过 `KERNEL_MODULE=/root/sysdig/.../scap.ko` 插入并退出时卸载 sysdig `scap` 模块；这不涉及 `nodrop_hybrid`。

短自动检查流程:

1. 启动一种 `scap-open` 模式。
2. 等到启动成功输出。
3. 运行一个小 workload。
4. 向 `scap-open` 发送 `SIGINT`。
5. 解析启动状态、`n_evts`、`n_drops` 和 `n_drops_buffer_total`。
6. 使用同一种 engine 的 `sinsp-example` 做文本事件落盘。
7. 确认 `events.log` 非空且包含目标事件。
8. 提取 `sample.events.log` 后删除完整 `events.log`，除非 `KEEP_EVENT_LOGS=1`。

## 5. NoDrop Hybrid 模式

NoDrop under test 不是集中式 userspace audit 路径，而是分布式上下文:

- eBPF 负责事件选择、参数采集和 NoDrop 事件封装。
- kfunc 将封装后的事件片段直传给 `nodrop_hybrid`。
- kmod/threadlet 负责数据面和 buffer。
- 上级 `monitor/` 消费 buffer 并写 `/tmp/nodrop/*.buf`。

正式 benchmark 前先跑短 smoke:

```bash
scripts/tests/hybrid_strict_helloworld_buf_smoke.sh
scripts/tests/hybrid_open_read_write_smoke.sh
```

这些 smoke 要求 `nodrop_hybrid` 已经加载；脚本自身不得插入或卸载模块。

NoDrop 落盘测试以 `/tmp/nodrop/*.buf` 为准。每个 NoDrop 小阶段必须:

1. 在启动采集前创建 marker 文件。
2. 只统计 marker 之后生成的 `.buf`。
3. 验证新 `.buf` 非空。
4. 验证目标 workload 事件存在。
5. 复制最多一个小样本到 `sample.events.log` 或 `sample.buf.txt`。
6. 记录新 `.buf` 的文件名、大小和总大小。
7. 默认删除本轮新生成的 `.buf`；如需保留，必须设置 `KEEP_EVENT_LOGS=1` 并确认磁盘空间。

## 6. 指标口径

Sysdig 行:

- `driver_seen`: `scap-open` 的 `n_evts`。
- `userspace_success`: `scap-next`/统计输出中的成功事件数。
- `dropped_total`: `scap-open` 的 `n_drops`。
- `success_gap`: `driver_seen - userspace_success`。
- `gap_rate`: `success_gap / driver_seen`。

NoDrop 行:

- `ebpf_seen`: final eBPF `seen`。
- `driver_seen`: compact 对比中使用 final eBPF `seen`。
- `userspace_success`: final eBPF `emitted`。
- `dropped_total`: final `dropped`。
- `success_gap`: `seen - emitted`。
- `gap_rate`: `success_gap / seen`。
- `drop_build_fail`、`drop_submit_enospc`、`drop_submit_not_ready`、`drop_output_full`: NoDrop 专有归因字段。

`fallback_exit_regs` 是历史兼容统计字段，不是当前 NoDrop BPF 路径里的有效补救机制，当前预期为 `0`。

任何名为 `relay_seen` 的字段都只是历史列名，不代表当前架构存在 relay。

## 7. 四路落盘 benchmark 顺序

阶段 0: 构建和环境检查。

```bash
df -h /root /tmp
lsmod | rg 'nodrop|scap|sysdig' || true
dmesg --ctime | tail -200
```

阶段 0.5: 最小启动 smoke，不作为正式落盘 benchmark 统计项。

```bash
/bin/echo helloworld
```

该阶段只用于确认四种 collector 能在最小事件下启动、采集、落盘、清理。正式落盘 benchmark 分为 I/O 和 Redis 两类。

顺序固定为:

1. `nodrop-ebpf-hybrid`
2. `sysdig-kmod`
3. `sysdig-bpf`
4. `sysdig-modern-bpf`

每个 mode 完成后立刻执行:

```bash
du -sh logs/<stage>/<mode>
df -h /root /tmp
dmesg --since "${stage_start_time}" > logs/<stage>/<mode>/dmesg.delta.log
```

然后清理该 mode 的大文件，只保留摘要和小样本。

阶段 1: I/O 落盘 benchmark，四种模式逐个落盘。

```bash
/root/nodrop_bpf/scripts/tests/bpf_super_producer.sh 1 1 4096 1
```

I/O 阶段验收重点:

- 落盘文件中能看到文件 I/O 相关事件。
- `read/write/open/openat/close` 等常见事件至少有一类被目标 workload 命中。
- 每个 mode 完成后立即裁剪样本并删除完整大事件文件。
- 记录事件文件大小、样本行数和 cleanup 后磁盘空间。

阶段 2: Redis 落盘 benchmark，四种模式逐个落盘。

Redis 使用本仓库 benchmark 目录下的 Redis:

```bash
/root/nodrop_bpf/benchmark/redis/redis_/src/redis-server
/root/nodrop_bpf/benchmark/redis/redis_/src/redis-benchmark
```

建议先用小请求量:

```bash
redis-benchmark -q -n 10000 -c 10 -t get,set
```

Redis 阶段验收重点:

- Redis server 和 redis-benchmark 都能正常退出。
- 落盘文件中能看到 Redis 进程相关事件。
- 至少覆盖网络/进程/文件 I/O 中的一类 Redis 相关事件；不要把 sysdig 和 NoDrop 的事件集合差异误判为 drop。
- 每个 mode 完成后立即裁剪样本并删除完整大事件文件。
- 记录 Redis 吞吐、事件文件大小、样本行数和 cleanup 后磁盘空间。

只有 I/O 和 Redis 两类四路落盘都通过后，才运行更大规模 Redis 或其他业务 benchmark。

阶段 3: 扩展 benchmark。该阶段本轮不默认执行，只有 I/O 和 Redis 两类落盘测试全部通过后再开启。

## 8. 验收项

每次运行必须记录:

- 精确命令
- start/stop 时间
- mode
- workload
- stdout/stderr log
- 落盘文件路径和大小
- 解析后的 metrics
- `lsmod | rg 'nodrop|scap|sysdig' || true`
- 本次运行后的 `dmesg` delta
- NoDrop 运行时的 `/tmp/nodrop` 文件列表
- cleanup 后的 `df -h /root /tmp`

有效的 sysdig 短对比必须满足:

- `sysdig-kmod` 启动并打印 kernel module success。
- `sysdig-bpf` 启动并打印 legacy BPF verifier/load success。
- `sysdig-modern-bpf` 启动并打印 modern BPF verifier/load success。
- 三种模式在同一个短 workload 下都产生非零 `n_evts`。
- 三种模式的 `sinsp-example` 文本落盘文件非空。
- 三种模式的文本落盘文件包含目标 workload 事件。
- `dmesg` 没有新增 oops、verifier failure、BPF load failure 或 NoDrop error。

有效的 NoDrop 短运行必须满足:

- strict helloworld smoke 的 workload 输出只有目标 `helloworld`。
- 预期 monitor 消费事件时，`/tmp/nodrop/*.buf` 能生成。
- 本轮新生成的 `.buf` 非空，且包含目标 workload 事件。
- 事件序列化不引入 unknown-symbol corruption。
- `dmesg` 没有新增 oops、kfunc error、monitor loader error 或 NoDrop dataplane error。

清理验收:

- 每个 mode 结束后大事件文件已经删除，除非 `KEEP_EVENT_LOGS=1`。
- cleanup 后 `df -h /root /tmp` 没有明显异常增长。
- 不存在残留 `scap`/`sysdig_probe` 模块。
- `nodrop_hybrid` 状态保持不被 benchmark 改动。

## 9. 历史结果

旧 benchmark 记录和旧 fallback 实验已经归档:

```bash
docs/archive/BENCHMARK_FLOW_2026-05-06_pre_rewrite.md
```

不要把归档 fallback 结果作为当前 baseline。它描述的是旧实现路线。

## 10. 当前 sysdig smoke 和落盘结果

验证时间: 2026-05-06
Kernel: `6.8.0-111-generic`

构建产物:

```bash
/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open
/root/sysdig/build-nodrop-bench/driver/scap.ko
/root/sysdig/build-nodrop-bench/driver/bpf/probe.o
/root/sysdig/build-nodrop-bench/skel_dir/bpf_probe.skel.h
```

运行目录:

```bash
/root/nodrop_bpf/bench/sysdig_three_modes_smoke_20260506_084919/
```

workload:

```bash
/bin/echo helloworld
```

结果:

| mode | 启动确认 | n_evts | n_drops |
| --- | --- | ---: | ---: |
| `sysdig-kmod` | `OK! Kernel module correctly loaded.` | 73098 | 0 |
| `sysdig-bpf` | `OK! BPF probe correctly loaded: NO VERIFIER ISSUES :)` | 9897 | 0 |
| `sysdig-modern-bpf` | `OK! modern BPF probe correctly loaded: NO VERIFIER ISSUES :)` | 7771 | 0 |

本次 `dmesg` delta 只有正常的 `scap` load、consumer allocation、buffer initialization、consumer deallocation 和 unload 日志。未观察到新的 verifier error、oops、panic、BUG 或 NoDrop error。

文本落盘验证:

```bash
/root/nodrop_bpf/bench/sysdig_three_modes_disk_smoke_20260506_085644/
```

| mode | 落盘文件 | 目标事件 | rc |
| --- | --- | --- | ---: |
| `sysdig-kmod` | `sysdig-kmod.events.log` | `write echo ... data=helloworld` | 0 |
| `sysdig-bpf` | `sysdig-bpf.events.log` | `write echo ... data=helloworld` | 0 |
| `sysdig-modern-bpf` | `sysdig-modern-bpf.events.log` | `write echo ... data=helloworld` | 0 |

这次验证只证明 sysdig 三种 engine 可以把目标事件文本落盘；它不是 `.scap` 文件落盘。当前 `/root/sysdig` 构建产物没有 `sysdig` CLI writer，因此 `.scap` 落盘不作为当前必选项。
