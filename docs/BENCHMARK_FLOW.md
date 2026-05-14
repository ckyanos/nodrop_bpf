# Benchmark Flow

更新时间: 2026-05-07

## 1. 对比对象

本项目当前 benchmark 只比较 active NoDrop BPF 和 Sysdig 三种采集模式:

- `nodrop_bpf`: `/root/nodrop_bpf`，eBPF 采集和事件封装，kfunc 直传，`nodrop_bpf.ko` 数据面，`monitor/` 落盘。
- `sysdig-kmod`: `/root/sysdig` 构建的 libscap kmod engine，使用 `scap.ko`。
- `sysdig-bpf`: `/root/sysdig` 构建的 libscap legacy BPF engine，使用 `driver/bpf/probe.o`。
- `sysdig-modern-bpf`: `/root/sysdig` 构建的 modern BPF engine，使用 generated skeleton。

不再包含:

- 顶层 `kmodule/` 构建目标。
- `nodrop_kmodule` benchmark 模式。
- 旧 `nodrop_hybrid` 模块名或控制工具。

## 2. NoDrop BPF 架构边界

```text
eBPF event builder
  -> typed kfunc begin/append/commit
  -> nodrop_bpf kmod threadlet/data path
  -> monitor
  -> /tmp/nodrop/*.buf
```

约束:

- eBPF 做事件识别、参数采集、NoDrop event ABI 封装。
- kmod 只做数据面，不补 syscall parser，不决定参数语义。
- monitor 是模块初始化时必须能打开的可执行文件。开发构建默认路径是 `build/monitor/monitor`；安装构建应使用 `/usr/lib/nodrop_bpf/monitor`。
- BPF 侧不使用 ringbuf/relay，不保留大 raw-event buffer。

## 3. workload

正式落盘 benchmark 只分两类:

- I/O: `scripts/tests/bpf_super_producer.sh`
- Redis: `benchmark/redis/redis_/src/redis-server` + `redis-benchmark`

helloworld 只做启动 smoke，不作为性能 benchmark。

## 4. 公平性口径

目标是比较 collector 在相同 workload 下的采集和落盘能力。当前 Sysdig 无法天然按 NoDrop 的 per-threadlet 数据面隔离方式工作，因此统计口径必须明确:

- `nodrop_bpf` 以 `nodrop_bpf_ctl status --json` 和 `/tmp/nodrop/*.buf` 为准。
- Sysdig 三模式以同一份 `/root/sysdig` 构建产物输出为准。
- 每个模式都必须产生磁盘文件并保留小样本。
- 每个模式都记录 driver seen/drop、userspace success、workload throughput、dmesg delta。

如果 Sysdig 输出仍包含全局事件，文档和结果必须标注为 global collector 口径，不能和 NoDrop targeted 口径混在同一列里伪装公平。

## 5. 落盘规则

每个小阶段必须:

1. 创建独立输出目录。
2. 记录 `START_TS`。
3. 启动 collector。
4. 运行 workload。
5. 停 collector。
6. 保存 stdout/stderr/status/dmesg。
7. 生成 `sample.events.log`。
8. 删除大 `.buf`、`.scap`、完整 `events.log`。
9. 记录 `df -h /root /tmp`。

默认不保留大事件文件。需要保留时必须显式设置:

```bash
export KEEP_EVENT_LOGS=1
df -h /root /tmp
```

## 6. 安全规则

默认禁止:

- `rmmod nodrop_bpf`
- benchmark cleanup 中重载 NoDrop 模块
- 删除非本轮生成的 `/tmp/nodrop/*.buf`
- 短 smoke 未通过前跑长压力

允许:

- 插入未加载的 `nodrop_bpf.ko`
- 启停 `nodrop` 用户态 collector
- 启停 Redis/I/O workload
- 插入/卸载 Sysdig 自己的 `scap.ko`
- 删除本轮 marker 之后生成且已记录路径的输出文件

## 7. 必须记录的指标

公共字段:

- `tool`
- `mode`
- `workload`
- `driver_seen`
- `userspace_success`
- `dropped_total`
- `dropped_ring_full`
- `dropped_not_ready`
- `skipped`
- `isolated`
- `bytes`
- `throughput_metric`
- `throughput_value`
- `dmesg_bad`

NoDrop BPF:

- `enabled`
- `kfunc_ready`
- `nodrop_bpf_gate`
- `threadlet_seen`
- `emitted`
- `attach_ok`
- `attach_fail`

Sysdig:

- `Driver Events`
- `Driver Drops`
- `Captured Events`
- stderr/stdout 中的 drop 统计原文

## 8. 验收条件

一次 benchmark run 至少满足:

- `cmake --build build --target bpf -j2` 通过。
- `build/monitor/monitor` 存在，或安装构建使用 `-DMONITOR_PATH=/usr/lib/nodrop_bpf/monitor` 且已安装 `/usr/lib/nodrop_bpf/monitor`。
- `nodrop_bpf_strict_helloworld_buf_smoke.sh` 通过。
- I/O 和 Redis 两类 workload 都至少跑完一轮。
- 四种模式都写出落盘文件或明确记录失败原因。
- 每个阶段有 `dmesg.delta.log`。
- `dmesg.delta.log` 没有 oops、panic、BUG、verifier invalid access、NoDrop kfunc error。
- 输出目录内没有遗留大 `.buf`/`.scap`/完整 `events.log`，除非 `KEEP_EVENT_LOGS=1`。

## 9. 文档分工

- `docs/start.md`: 启动和 smoke。
- `docs/benchmark.md`: 可复制 benchmark 命令。
- `docs/BENCHMARK_FLOW.md`: benchmark 设计、口径和安全规则。
- `NODROP_EBPF_STATUS.md`: 当前实现状态、active 文件和约束。
