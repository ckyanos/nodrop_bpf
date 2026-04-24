# NODROP eBPF 状态（精简版）

更新时间: 2026-04-24  
项目路径: `/root/bpf2/nodrop_bpf`

## 归档说明
- 历史完整版本已归档:
  - `/root/bpf2/nodrop_bpf/docs/archive/NODROP_EBPF_STATUS_2026-04-24.md`
- 本文件只保留当前研发和运行必需信息。

## 1. 当前主链路（现状）
- 默认 `--live` 走 `hybrid_global`（`--hybrid-threadlet-full-enable=1`）。
- 当前 Hybrid 路径为:
  - `eBPF 采集 -> hybrid relay -> kmodule threadlet 风格消费/flush`
- 运行依赖:
  - `/proc/nodrop_hybrid`（需要加载 `nodrop_hybrid.ko`）

关键文件:
- 用户态主程序: `/root/bpf2/nodrop_bpf/bpf/user/nodrop.c`
- Hybrid 控制: `/root/bpf2/nodrop_bpf/bpf/lkm/nodrop_hybrid_ctl.c`
- Hybrid kmodule: `/root/bpf2/nodrop_bpf/bpf/lkm/`
- monitor 兼容输出: `/root/bpf2/nodrop_bpf/bpf/user/monitor_compat.c`

## 2. 启动与模式
- 快速启动脚本:
  - `/root/bpf2/nodrop_bpf/start.sh`
- 默认模式:
  - `sudo ./start.sh` -> Hybrid（全局）
- 经典用户态输出模式:
  - `sudo ./start.sh --classic`（等价追加 `--hybrid-threadlet-full-enable 0`）

文档:
- `/root/bpf2/nodrop_bpf/docs/STARTUP.md`
- `/root/bpf2/nodrop_bpf/docs/HYBRID_STARTUP.md`

## 3. 事件与输出状态（摘要）
- 事件覆盖: 已完成主要文件/I-O/进程/网络主链路（含历史持续补充）。
- 输出格式:
  - `text-plain`（默认，尽量可读，二进制 data 不直接展示乱码）
  - `raw`（原始数据模式）
- 日志命名与目录:
  - 经典用户态路径在 `/tmp/nodrop_bpf` 下按规范命名。
- 观测字段:
  - Hybrid 状态已支持区分 `ebpf_seen` 与 `relay_seen`（通过 `status --json`）。

## 4. threadlet 对齐状态（务实口径）
- 已有:
  - threadlet 风格触发与消费/flush 机制（含退出链路触发）。
  - Hybrid 控制面与 gate 字段（`kfunc_ready/relay_ready/hybrid_full_gate` 等）。
- 未完全同构于论文/kmodule 原版注入语义的点:
  - 仍存在实现路径与原始注入式 threadlet 的机制差异。
  - 一些“论文级”强约束与完整恢复细节仍在后续里程碑。

## 5. benchmark 与结果使用约定
- 当前约定:
  - 先保证功能和口径，再做公平对比 benchmark。
  - 瓶颈 workload 可跳过，不重复重跑整轮。
- 最近一次可用对比产物（精简）:
  - `/root/bpf2/bench/retest_seen_split_skip_bottleneck_v2_20260413_000525/compact_seen_compare.csv`
- 注意:
  - `sysdig` 行的 `ebpf_seen/relay_seen` 为空属正常（口径不适用）。

## 6. monitor 与 mmheap 说明
- `monitor/mmheap/*` 存在于独立 monitor 工程。
- `bpf/user/monitor_compat.*` 这条 monitor 兼容线未直接接入该 mmheap。

## 7. 当前高优先级待办（只列必要）
1. 持续对齐 threadlet full-path 机制细节，减少与论文/kmodule 的语义差距。
2. 统一并固化统计口径（`seen/emitted/dropped/...`）与校验规则。
3. 事件覆盖补齐按“kmodule 对齐优先”继续推进，避免新增无关扩展。
4. 保持启动/停止与日志产物稳定，避免环境差异导致观测偏差。

## 8. 快速自检命令
```bash
cd /root/bpf2/nodrop_bpf/build
make bpf
ls -l /proc/nodrop_hybrid
./bpf_framework/nodrop_hybrid_ctl status --json
```

