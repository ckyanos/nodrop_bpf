# eBPF Resource-Aware Threadlet Research

更新时间: 2026-05-13

## 1. 目标和边界

这份文档只做调研和设计落盘，不改变当前 active path。

当前 nodrop_bpf 架构保持不变:

```text
eBPF event semantic builder
  -> typed kfunc begin/append/commit
  -> nodrop_bpf.ko threadlet/data path
  -> monitor
  -> /tmp/nodrop/*.buf
```

职责边界:

- eBPF: 事件识别、参数采集、NoDrop event ABI 封装、轻量级资源信号计算。
- kfunc: typed event 和控制 hint 直传，不承载 ringbuf/relay/raw big buffer。
- kmod: threadlet、buffer、monitor 装载、flush/drop/backpressure 策略执行。
- monitor: 输出和统计展示，不参与事件语义解析。

禁止作为创新点的路径:

- 解开 verifier 或依赖非标准内核安全绕过。
- 用 eBPF 替代 ftrace `IPMODIFY` 做通用执行流改写。
- 引入 eBPF ringbuf/perfbuf/relay 作为事件数据面。
- 让 kmod 重新解析 syscall 参数或补全事件语义。
- 在没有 NoDrop/sysdig/eBPF 官方机制依据时生造 active path 结构。

## 2. 当前环境结论

本机内核:

```text
Linux 6.8.0-111-generic x86_64
```

已确认可用配置:

```text
CONFIG_BPF=y
CONFIG_BPF_SYSCALL=y
CONFIG_DEBUG_INFO_BTF=y
CONFIG_BPF_KPROBE_OVERRIDE=y
CONFIG_FTRACE=y
CONFIG_DYNAMIC_FTRACE_WITH_REGS=y
```

未确认可用:

```text
CONFIG_SCHED_CLASS_EXT
```

因此 sched_ext 只能作为远期对照方向，不作为当前论文主实现路径。

当前代码基础:

- `kmodule/bpf/maps.h` 已有 per-CPU stats、inflight syscall maps、thread/bucket budget maps。
- `kmodule/bpf/nodrop.bpf.c` 已在 `tp_btf/sys_enter` 和 `tp_btf/sys_exit` 做 syscall 参数采集和 tail call dispatch。
- `kmodule/nodrop_bpf/kfunc.c` 已注册 typed kfunc，并把 begin/append/commit/abort 转给 threadlet。
- `kmodule/nodrop_bpf/threadlet.c` 已有 per-CPU event builder、buffer watermark flush、exit flush、monitor task work。
- `include/nodrop_bpf/nodrop_bpf_abi.h` 的 status 目前有 seen/emitted/drop/skipped/flush/active_threads，但没有资源 hint 或 policy 字段。

## 3. Capability Matrix

| 能力 | 采集机制 | 当前内核可行性 | 开销 | verifier 风险 | 是否适合 active path | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| event/syscall rate | `tp_btf/sys_enter/sys_exit` + per-thread map/window | 高 | 低 | 低 | 是 | 第一优先级 |
| event bytes rate | eBPF builder 统计参数长度和事件长度 | 高 | 低 | 低 | 是 | 第一优先级 |
| syscall latency | enter 存 `bpf_ktime_get_ns()`，exit 做 delta | 高 | 中低 | 低 | 是 | 第一优先级 |
| CPU locality | `bpf_get_smp_processor_id()` 或 ctx CPU 信息 | 高 | 低 | 低 | 是 | 第一优先级 |
| migration count | per-TID 上次 CPU 与当前 CPU 比较 | 高 | 低 | 低 | 是 | 第二优先级 |
| on-CPU time | `sched_switch` 记录 prev/next 时间 delta | 高 | 中 | 中 | 是，先实验 | 第二优先级 |
| runqueue latency | `sched_wakeup` 到 `sched_switch` delta | 高 | 中 | 中 | 是，先实验 | 第二优先级 |
| cgroup id | `bpf_get_current_cgroup_id()` 或 task/cgroup BTF 读取 | 高 | 低 | 中 | 是 | 第二优先级 |
| task-local state | `BPF_MAP_TYPE_TASK_STORAGE` / `bpf_task_storage_get` | 取决于 prog type 和 verifier | 中 | 中高 | 谨慎 | 实验后决定 |
| task struct 深字段读取 | `bpf_get_current_task_btf()` + CO-RE | 高 | 中 | 中高 | 谨慎 | 只读稳定字段 |
| sched_ext | BPF scheduler class | 当前环境未确认 | 高 | 高 | 否 | 远期对照 |

依据:

- BPF verifier 是加载安全边界，不能作为绕过对象。
- per-CPU array 适合低同步开销统计。
- kfunc 适合 eBPF 到内核模块的 typed 控制面。
- sched_ext 需要 `CONFIG_SCHED_CLASS_EXT`，且语义是调度器类，不是当前 threadlet 数据面的最小增量。

## 4. 资源信号设计

第一轮最小信号集:

| 信号 | 来源 | key | 窗口 | 是否进事件 ABI | 用途 |
| --- | --- | --- | --- | --- | --- |
| `event_rate` | 每次成功 begin/commit 计数 | tid/tgid | 100ms/1s | 否 | threadlet budget 和热点识别 |
| `event_bytes_rate` | builder 累加参数长度 | tid/tgid | 100ms/1s | 否 | flush watermark 和带宽估计 |
| `syscall_latency_ns` | enter/exit 时间戳差 | tid + syscall id | p50/p95/p99 或 bucket | 否 | 识别重 syscall 与采集扰动 |
| `event_cost_class` | event type + nargs + arg bytes | event/tid | 即时 | 否 | 优先级与高成本事件控制 |
| `cpu_id` | 当前 CPU | tid | 即时 | 可选 | CPU locality 和 per-CPU 热点 |
| `migration_count` | 上次 CPU 对比当前 CPU | tid | 1s | 否 | 判断 threadlet 绑定和缓存局部性 |
| `oncpu_ns` | `sched_switch` delta | tid/tgid | 1s | 否 | CPU 使用率估计 |
| `runqueue_latency_ns` | `sched_wakeup` 到 `sched_switch` | tid/tgid | 1s | 否 | 识别调度等待压力 |
| `cgroup_id` | 当前 cgroup id | tid/tgid/cgroup | 1s | 可选 | 容器/租户公平性 |

默认不改变 NoDrop event ABI。资源信号优先作为控制 hint 和 status/debug 统计存在，避免影响 monitor 兼容性。

## 5. eBPF 到 threadlet 的传递方式

推荐两条路径并行评估:

### 5.1 Map 聚合，用户态/控制面读取

用途:

- 调研阶段。
- benchmark 输出。
- 低频策略参数计算。

实现形态:

- BPF map 维护 per-TID/per-TGID/per-cgroup 资源窗口。
- collector 或 ctl 周期读取 map，写 stats 文件。
- 不影响 kmod ABI，风险最低。

限制:

- kmod threadlet 不能同步感知最新 hint。
- 控制闭环慢，适合先验证信号有效性。

### 5.2 typed kfunc 控制 hint

用途:

- active threadlet policy。
- 低延迟闭环控制。

建议新增 kfunc 形态:

```c
nod_bpf_resource_hint(tid, tgid, cgroup_id, flags,
		      event_rate, event_bytes_rate,
		      syscall_latency_ns, oncpu_ns,
		      runqueue_latency_ns, cost_class)
```

约束:

- 只传固定长度 scalar，不传大 buffer。
- kmod 只消费资源 hint，不反向解析 syscall 语义。
- hint 更新做节流，例如每 TID 每 100ms 或状态跨阈值才提交。
- kfunc 失败不能影响 event commit 的 correctness，只计入 hint_drop 统计。

## 6. Threadlet Policy 设计

输入:

- eBPF resource hint: rate、bytes、latency、CPU locality、cgroup。
- kmod runtime counters: seen/emitted/drop/skipped/flush_watermark/flush_exit。
- threadlet local state: buffer tail、nevents、overflow、monitor_work_queued。

输出:

- 自适应 flush watermark。
- per-thread budget。
- per-cgroup fairness budget。
- backpressure state。
- critical-event priority。

第一轮策略:

- `never_drop` 事件: exec、exit、clone、security-critical、process metadata，不受降级策略影响。
- 高 event rate + 高 bytes rate: 提前 flush，降低单线程 buffer 占用峰值。
- 高 syscall latency: 不增加额外 kfunc hint 频率，避免采集扰动放大。
- 高 migration count: 记录为 locality loss，不立即改变语义，先用于实验解释。
- 高 runqueue latency: 降低非关键 hint 上报频率，避免调度压力下放大开销。
- 单 cgroup 过热: 限制该 cgroup 的非关键事件 hint 频率，事件本身仍按 NoDrop 语义处理。

第二轮策略:

- 根据 `event_cost_class` 做 semantic-cost-aware flush。
- 对高成本低价值事件做统计聚合 hint，但不改变原始事件保留策略，除非明确进入实验分支。
- 对多租户 benchmark 加入 per-cgroup fairness 指标。

## 7. 能否使用 threadlet 机制

结论: 可以，而且应该使用现有 threadlet 机制；但使用方式不是让 eBPF 直接调度线程、替代 ftrace 或直接运行 monitor，而是让 eBPF 产生资源 hint，由 kmod 在 threadlet 的真实控制点上执行策略。

当前 nodrop_bpf 的 threadlet 机制已经具备以下可用控制点:

| threadlet 控制点 | 当前实现位置 | 可接入资源信号 | 可做策略 | 风险 |
| --- | --- | --- | --- | --- |
| per-thread `nod_proc_info` | `threadlet.c` 的 proc table | tid/tgid/cgroup、rate、latency | 每线程状态和 budget | 需要避免锁竞争 |
| event builder commit | `threadlet_event_commit()` -> `threadlet_submit_raw()` | event cost、event bytes、critical flag | 提前 flush、记账、backpressure | 不能阻塞 syscall path |
| buffer watermark | `NOD_BPF_FLUSH_WATERMARK_BYTES` 和 `bpf_flush_flags` | bytes rate、event rate、cost class | 动态 watermark | 不能破坏 overflow 语义 |
| overflow page | `buffer->overflow.filled` | burst rate、event size | burst 检测和强制 flush | 必须保持单事件兜底 |
| monitor 注入 | `threadlet_flush_current()` / `nod_bpf_monitor_task_work()` | flush reason、latency pressure | 延迟/立即 flush 决策 | monitor re-entry 必须保持安全 |
| exit flush | `threadlet_force_exit_flush_current()` + ftrace exit hook | critical event、exit state | never-drop exit/exec 类事件 | 不允许弱化 exit flush |
| runtime status | `runtime_query()` | hint counters、policy state | 对外可观测和 benchmark | ABI 需要版本化 |

### 7.1 可直接使用的 threadlet 机制

这些可以作为第一轮 active implementation 的基础:

1. **动态 flush watermark**

   当前逻辑是固定阈值:

   ```text
   info->tail >= NOD_BPF_FLUSH_WATERMARK_BYTES
     -> p->bpf_flush_flags |= NOD_BPF_FLUSH_F_WATERMARK
   ```

   可以改成 per-thread policy:

   ```text
   threshold = policy_watermark(p)
   if info->tail >= threshold:
       set flush flag
   ```

   `policy_watermark(p)` 由 eBPF hint 更新，但执行仍在 kmod threadlet。这样不改变事件 ABI，也不让 eBPF 直接控制 monitor。

2. **per-thread budget**

   `nod_proc_info` 是每个 traced thread 的天然状态容器。可以扩展出:

   ```text
   resource.event_rate
   resource.bytes_rate
   resource.cost_score
   policy.watermark_bytes
   policy.backpressure_level
   ```

   eBPF 只提交 hint，kmod 在 `threadlet_submit_raw()` 里按当前 `p` 的 policy 执行。

3. **flush reason 扩展**

   当前 runtime 已有:

   ```text
   flush_event_exit
   flush_process_exit
   flush_stop
   flush_watermark
   ```

   可以增加:

   ```text
   flush_resource_pressure
   flush_cost_pressure
   flush_cgroup_fairness
   ```

   这可以证明 threadlet policy 生效，也方便 benchmark。

4. **critical-event priority**

   eBPF 知道 event type，能把 exec/exit/clone/security-critical 事件标为 critical。kmod 只消费 flag:

   ```text
   if critical:
       bypass non-critical budget limit
       optionally force flush after commit
   ```

   这符合 NoDrop 语义: 策略不能牺牲关键事件。

### 7.2 谨慎使用的 threadlet 机制

这些可做实验，但不能第一轮直接作为主路径:

1. **monitor task_work 调度**

   `nod_bpf_monitor_task_work()` 可以异步触发 monitor，但 monitor re-entry 和 `NOD_IN` 状态很敏感。资源策略只能决定是否设置 flush flag，不能绕开当前 `nod_bpf_task_can_run_monitor()`、`NOD_IN`、restore path。

2. **overflow 行为**

   overflow page 是 NoDrop 的兜底机制。资源策略可以记录 overflow pressure 或提前 flush，但不能改变“当前事件先暂存 overflow、下一次 flush/搬运”的基本语义。

3. **sched tracepoint 信号**

   `sched_switch`/`sched_wakeup` 可以计算 on-CPU time 和 runqueue latency，但这是全局调度热路径。必须默认关闭，只在 `--resource-aware` 或 benchmark 模式开启，并且必须有 dmesg/verifier/overhead 检查。

4. **task storage**

   `BPF_MAP_TYPE_TASK_STORAGE` 适合 task-local 状态，但 verifier 和 prog type 约束更强。当前第一轮应优先用 LRU hash keyed by tid，task storage 只做对照实验。

### 7.3 不应该使用 threadlet 做的事

- 不用 threadlet 重新解析 syscall 参数。
- 不用 threadlet 补 fake filler 或 fake event table。
- 不让 eBPF 直接触发 monitor 装载。
- 不让资源策略跳过 exit flush。
- 不通过 drop/skip 隐藏性能问题。
- 不把 sched_ext 混入 threadlet 机制。sched_ext 是调度器类，threadlet 是 NoDrop 数据面机制，二者不能混为一个贡献。

### 7.4 深入可行性结论

资源感知能力可以使用 threadlet 机制，而且这是比新增独立数据面更正确的方向:

```text
eBPF computes:
  event cost, event bytes, syscall latency, CPU/runqueue/cgroup signals

kfunc submits:
  normal event builder calls
  optional scalar resource hints

kmod threadlet applies:
  per-thread policy
  dynamic watermark
  critical-event priority
  resource-pressure flush
  observable policy counters
```

这个方向的创新点不是“eBPF 能测 CPU 使用率”，而是:

```text
verifier-bounded eBPF semantic/resource control plane
  + NoDrop threadlet data plane
  + closed-loop adaptive audit logging
```

这比单独使用 eBPF ringbuf 或单独复刻 NoDrop-kmod 更有区分度。

## 8. 推荐实现路径

### 8.1 第一阶段: 只观测，不影响 threadlet 决策

目标: 证明资源信号有效，避免先把 policy 引入热路径。

实现:

- BPF 增加 resource stats maps:
  - per-TID event count。
  - per-TID event bytes。
  - per-syscall latency bucket。
  - per-TID last CPU 和 migration count。
- 可选 attach:
  - `tp_btf/sched_switch` 计算 on-CPU time。
  - `tp_btf/sched_wakeup` 记录 wake timestamp。
- collector 导出 JSON/CSV resource stats。
- kmod 不改变 threadlet 行为。

验收:

- strict helloworld 不引入额外事件乱码。
- I/O/Redis 能输出资源 stats。
- dmesg 无 verifier/kfunc/threadlet error。
- resource stats 与 workload 类型匹配，例如 CPU-bound oncpu 高、I/O workload event bytes 高。

### 8.2 第二阶段: 资源 hint 进入 threadlet status，但不调策略

目标: 验证 eBPF -> kfunc -> kmod hint 通道。

实现:

- 增加固定 scalar kfunc:

  ```c
  nod_bpf_resource_hint(tid, tgid, cgroup_id, flags,
                        event_rate, event_bytes_rate,
                        syscall_latency_ns,
                        oncpu_ns, runqueue_latency_ns,
                        cost_class)
  ```

- kmod runtime 增加只读 counters:
  - hint_seen。
  - hint_dropped_not_ready。
  - hint_rate_limited。
  - max_event_rate。
  - max_bytes_rate。
  - max_runqueue_latency。
- status/benchmark 输出这些字段。
- threadlet policy 仍不改变。

验收:

- hint counters 与 BPF map stats 一致。
- hint kfunc 失败不影响 event commit。
- benchmark 比 baseline 的 overhead 可解释。

### 8.3 第三阶段: 使用 threadlet 机制做动态 flush

目标: 第一个真正使用 threadlet 机制的闭环。

实现:

- `nod_proc_info` 增加 resource/policy 子结构。
- kfunc hint 更新 `p->resource`。
- `threadlet_submit_raw()` 根据 `p->policy.watermark_bytes` 设置 flush flag。
- 增加 flush reason:

  ```text
  NOD_THREADLET_FLUSH_RESOURCE_PRESSURE
  NOD_THREADLET_FLUSH_COST_PRESSURE
  ```

- 默认 policy 与 baseline 等价，只有显式开启 resource-aware 才调整 watermark。

验收:

- resource-aware 模式 flush reason 中出现 resource/cost pressure。
- drop 不增加或下降。
- p99 syscall latency 不显著劣化。
- event throughput 与 bytes throughput 有解释性提升。

### 8.4 第四阶段: per-thread/per-cgroup fairness

目标: 证明 threadlet 不是单线程 buffer 优化，而是分布式上下文数据面的控制点。

实现:

- eBPF 统计 per-cgroup event pressure。
- kmod runtime 维护 per-cgroup budget summary。
- threadlet 对非关键事件使用公平 budget，对 critical event 旁路。

验收:

- noisy-neighbor 场景中目标进程/cgroup 的 drop/share 更稳定。
- critical event 不受 fairness 限制。
- monitor 输出兼容。

## 9. 论文创新点排序

### 主创新点: Resource-aware NoDrop-BPF threadlet

把 eBPF 从单纯 parser 提升为资源感知控制面:

```text
eBPF computes resource/semantic signals
  -> kfunc sends typed events and hints
  -> kmod threadlet adapts data-plane policy
```

价值:

- 相比 NoDrop-kmod: syscall/event 语义和资源信号从 kmod 移到 verifier 约束下的 eBPF。
- 相比 sysdig BPF: 不走 ringbuf/perfbuf 中心化输出，而是保留 NoDrop threadlet/data path。
- 相比普通 eBPF monitor: 不只是观测，而是把观测信号闭环用于内核数据面控制。

### 次创新点: Semantic-cost-aware event handling

eBPF 在事件封装时天然知道 event type、参数数量、参数长度和 filler 路径，因此可以估计事件处理成本。这个信号对 kmod 不透明，属于 eBPF 事件语义层的独有优势。

### 次创新点: Per-cgroup fairness for audit data plane

把 threadlet 从 per-thread buffer 扩展成 per-cgroup/tenant fairness 的数据面控制。适合容器和云场景。

### 远期方向: sched_ext 对照

sched_ext 不是当前主路径。可以作为论文 related work 或未来扩展: BPF 能做调度器，但 nodrop_bpf 的目标是资源感知 audit data plane，不是替换 Linux 调度器。

## 10. 实验设计

workload:

- strict helloworld: 验证功能和 dmesg 清洁。
- I/O 落盘: 大量 open/read/write/close。
- Redis: 实际服务负载。
- CPU-bound syscall loop: 高 syscall rate 低 I/O。
- mixed noisy-neighbor: 一个目标服务加一个高频噪声进程。
- container/cgroup mix: 多 cgroup 负载对比公平性。

对比对象:

- nodrop_bpf baseline。
- nodrop_bpf resource-aware。
- sysdig-kmod。
- sysdig-bpf。
- sysdig-modern-bpf。

指标:

- throughput: seen/emitted/event_bytes。
- loss: dropped/skipped/drop reason。
- cost: CPU overhead、collector CPU、kmod CPU。
- tail: p99 syscall latency、p99 event commit latency。
- threadlet: flush count、flush reason、buffer occupancy、active thread count。
- fairness: per-thread/per-cgroup emitted share、drop share、latency share。
- safety: dmesg 无 Oops/BUG/WARNING/verifier invalid access/kfunc error。

磁盘约束:

- 每个小阶段结束后删除本阶段 `/tmp/nodrop/*.buf*` 和 sysdig 输出。
- benchmark 汇总只保留 JSON/CSV/日志摘要。
- 大规模测试前记录 `df -h`，结束后再次记录。

## 11. 第一轮落地任务

只做调研验证，不改变 active event ABI:

1. 新增 BPF resource stats map，记录 per-TID event count、bytes、syscall latency histogram。
2. 增加可选 sched tracepoint 程序，记录 on-CPU time、runqueue latency、migration count。
3. collector 增加只读导出，写入 stats 文件。
4. benchmark 增加 resource-aware baseline 输出，但默认不启用 threadlet policy。
5. dmesg 和 verifier log 作为必过条件。

第二轮再进入闭环:

1. 新增固定 scalar 的 resource hint kfunc。
2. kmod runtime 增加 hint counters 和 status 字段。
3. threadlet 使用 hint 调整 flush watermark 和 per-thread budget。
4. 重新跑 I/O、Redis、CPU-bound、mixed noisy-neighbor 对比。

## 12. 风险和不做项

风险:

- `sched_switch`/`sched_wakeup` 会增加全局调度路径开销，必须默认关闭，只在 resource-aware benchmark 打开。
- task/cgroup BTF 深字段读取容易受内核版本影响，优先使用 helper 和稳定字段。
- task storage verifier 约束比普通 hash map 更严格，先实验，不直接进 active path。
- hint kfunc 频率过高会影响 syscall path，必须节流。

不做项:

- 不把资源信号写进每条 NoDrop event。
- 不在 eBPF 侧维护大 buffer。
- 不让 kmod 解析 event semantic。
- 不把 sched_ext 作为当前主实现。
- 不为提升 benchmark 数字隐藏 drop/skip。

## 13. 官方参考

- eBPF verifier: https://docs.kernel.org/bpf/verifier.html
- BPF maps: https://www.kernel.org/doc/html/latest/bpf/maps.html
- BPF per-CPU array: https://docs.kernel.org/bpf/map_array.html
- BPF kfuncs: https://www.kernel.org/doc/html/latest/bpf/kfuncs.html
- `bpf_ktime_get_ns`: https://docs.ebpf.io/linux/helper-function/bpf_ktime_get_ns/
- `bpf_get_current_task_btf`: https://docs.ebpf.io/linux/helper-function/bpf_get_current_task_btf/
- `bpf_get_current_comm`: https://docs.ebpf.io/linux/helper-function/bpf_get_current_comm/
- `BPF_MAP_TYPE_TASK_STORAGE`: https://docs.ebpf.io/linux/map-type/BPF_MAP_TYPE_TASK_STORAGE/
- tracepoint program type: https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_TRACEPOINT/
- raw tracepoint program type: https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_RAW_TRACEPOINT/
- kernel trace events: https://www.kernel.org/doc/html/v6.6/trace/events.html
- sched_ext: https://docs.kernel.org/scheduler/sched-ext.html
