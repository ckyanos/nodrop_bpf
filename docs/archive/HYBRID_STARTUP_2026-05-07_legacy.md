# NoDrop Hybrid V1 启停（eBPF + kmodule + threadlet）

本教程只覆盖 Hybrid 线路，不改原 `nodrop_kmod_ctl` 用法。

> 测试流程说明：请先阅读 [TEST_FLOW.md](/root/bpf2/nodrop_bpf/docs/TEST_FLOW.md)。  
> 当前策略是“先完成功能门禁，再跑 benchmark”；未通过门禁前，不做全量压测。

## 1. 在 `build` 目录构建

```bash
cd /root/bpf2/nodrop_bpf/build
cmake ..
make bpf
make nodrop_hybrid_kmodule
make nodrop_hybrid_ctl
```

产物位置：
- eBPF 采集器：`/root/bpf2/nodrop_bpf/build/bpf_framework/nodrop`
- Hybrid 控制器：`/root/bpf2/nodrop_bpf/build/bpf_framework/nodrop_hybrid_ctl`
- Hybrid 内核模块：`/root/bpf2/nodrop_bpf/build/nodrop_hybrid.ko`

## 2. 加载内核模块

```bash
cd /root/bpf2/nodrop_bpf/build
sudo insmod ./nodrop_hybrid.ko
```

确认：

```bash
ls /proc/nodrop_hybrid
```

## 3. 启动 Hybrid（默认 targeted + threadlet-full）

```bash
cd /root/bpf2/nodrop_bpf/build
sudo ./bpf_framework/nodrop_hybrid_ctl start --mode targeted --pid <TARGET_PID>
```

全局模式：

```bash
sudo ./bpf_framework/nodrop_hybrid_ctl start --mode global
```

常用可选参数：
- `--ring-size-mb N`（默认 1）
- `--max-channels N`（默认 1）
- `--hybrid-threadlet-full 0|1`（默认 1，建议保持开启）
- `--bpffs-dir PATH`（默认 `/sys/fs/bpf/nodrop_hybrid`）
- `--stats-file PATH`（默认 `/tmp/nodrop_bpf/hybrid_stats.env`）
- `--log-file PATH`（默认 `/tmp/nodrop_bpf/hybrid_collector.log`）

## 4. 查看状态

```bash
cd /root/bpf2/nodrop_bpf/build
sudo ./bpf_framework/nodrop_hybrid_ctl status
```

JSON 状态（脚本门禁使用）：

```bash
sudo ./bpf_framework/nodrop_hybrid_ctl status --json
```

输出字段：
- `seen/emitted/dropped/skipped/isolated`
- `dropped_ring_full/dropped_not_ready`
- `attach_ok/attach_fail/active_threads`
- `kfunc_ready/relay_ready/collector_alive/threadlet_active_threads/dual_write_detected/hybrid_full_gate`

说明：
- 在 `threadlet-full=1` 时，collector 仅承担 lifecycle/gate 进程存活职责；
- 真实数据面由独立 `nodrop_hybrid.ko` 内部完成。

## 5. 停止 Hybrid

```bash
cd /root/bpf2/nodrop_bpf/build
sudo ./bpf_framework/nodrop_hybrid_ctl stop
```

## 6. 可选：安装到 `/usr/bin`

```bash
cd /root/bpf2/nodrop_bpf/build
sudo make install_nodrop_hybrid_ctl
```

之后可以直接：

```bash
sudo nodrop_hybrid_ctl start --mode targeted --pid <TARGET_PID>
sudo nodrop_hybrid_ctl status
sudo nodrop_hybrid_ctl stop
```

## 7. 常见问题

- `collector exited too early`：
  - 先看 `--log-file` 对应日志（默认 `/tmp/nodrop_bpf/hybrid_collector.log`）。
  - 若日志包含 `RLIMIT_MEMLOCK -EPERM`，需为运行环境放开 memlock（例如 systemd limit / 容器能力设置），否则 `start` 会 fail-fast 回滚。

## Related Development Record

- [DR-20260713-005-history-event-coverage-restructure](../development-records/DR-20260713-005-history-event-coverage-restructure.md)
