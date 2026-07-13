# NoDrop Hybrid 测试流程（强门禁版）

> 目的：避免在功能未完成阶段反复压测，浪费机器与时间资源。  
> 结论先行：**未完成 threadlet(kmod + eBPF) 全链路前，禁止执行 benchmark。**

## 1. 总原则

- 优先级固定：**功能完整性 > 统计口径 > benchmark**。
- benchmark 只在“功能门禁全部通过”后执行。
- 未通过门禁时，只允许做小规模功能自检（smoke），不跑全矩阵压测。

## 2. 功能门禁（全部通过才可进 benchmark）

以下 6 项必须全部满足：

1. threadlet 全链路可运行（机制级）
- kmodule 注入/切换/恢复链路可用；
- eBPF 采集链路与 threadlet 消费链路打通；
- 目标线程能够在自身上下文完成消费（不是仅控制面可用）。

2. global/targeted 都有有效采集
- `hybrid_global` 在 `io/nginx/redis` 下 `seen > 0` 且 `emitted > 0`；
- `hybrid_targeted` 在 `io/nginx/redis` 下 `seen > 0` 且 `emitted > 0`。

3. strict 不是“伪成功”
- strict/targeted 不能再出现 `ratio=1` 但 `seen` 极小（例如几十条）的情况；
- 必须体现真实覆盖，而不是仅命中极少事件。

4. kmodule 统计链路有效
- `nodrop_kmodule` 在统一脚本下 `driver_seen > 0`（三类 workload 均成立）。

5. 口径守门通过
- `userspace_success <= driver_seen`
- `dropped_total <= driver_seen`
- `capture_success_ratio ∈ [0,1]`
- `invariant_violations.tsv` 为 0 行

6. Hybrid Full Gate 通过
- `nodrop_hybrid_ctl status --json` 中：
- `hybrid_full_gate=1`
- `dual_write_detected=0`
- `kfunc_ready=1` 且 `relay_ready=1`
- `collector_alive=1`

## 3. 未通过门禁时允许的测试

只允许以下“低成本自检”：

- 启停自检：`start/stop/status` 幂等性；
- 单 workload 短时 smoke（1 次、短时长）；
- 日志格式/统计字段正确性检查；
- map/ioctl/attach 状态检查。
- `status --json` 的 full-gate 字段检查。

禁止：
- 全量四采集器横向对比；
- 多轮迭代（iter0/1/2/final）；
- 重复压测（repeats > 1）。

## 4. 通过门禁后的 benchmark 流程

仅在门禁全部通过后执行：

1. Iter-0 baseline  
2. Iter-1 stability  
3. Iter-2 tuned  
4. Final locked  

并输出：
- `raw_runs.tsv`
- `summary_primary.tsv`
- `summary_extended.tsv`
- `iteration_delta.tsv`
- `unified_merged.csv`
- `invariant_violations.tsv`

## 5. 资源约束（必须执行）

- 每轮前后清理：
  - `benchmark/nginx/nginx_/logs/*`
  - `/tmp/nodrop_bpf/*`
  - 结果目录中的 `*.buf/*.scap`
- 磁盘余量不足直接 fail-fast，不继续测试。

## 6. 当前项目状态说明

当前仓库处于 Hybrid V1 到 V2 过渡阶段。  
在 threadlet 全链路未完全打通前，本流程要求默认停用全量 benchmark，只做功能收敛。

## Related Development Record

- [DR-20260713-005-history-event-coverage-restructure](../development-records/DR-20260713-005-history-event-coverage-restructure.md)
