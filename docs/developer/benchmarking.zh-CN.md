[English](benchmarking.md) | 简体中文

# 性能测试

## 目的与边界

Benchmark 套件衡量选定 NoDrop 和对比模式下的采集行为及 workload 影响，目标是以明确的采集/丢弃语义生成可复现的回归证据。默认 2-vCPU/4-GiB 调试 Guest 的结果适合发现功能和性能回归，不适合作为论文或正式发布级性能结论。

被测 NoDrop 链路为：

```text
eBPF 事件构建器
  -> typed kfunc
  -> nodrop_bpf.ko 每线程数据面
  -> monitor
  -> 磁盘输出
```

## 运行入口

在调试 Guest 中运行内部开销 smoke：

```bash
make lua-bench-smoke VM=kmod-noble-68
```

使用记录的 seed 和至少十次重复运行正式套件：

```bash
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

先准备一次对比工具链，再运行短 Sysdig smoke 和正式套件：

```bash
make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

完成 provision 后，通过专用入口运行独立的 paced normal-load 对比：

```bash
make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-targeted-normal-5k-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-5k-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

Lua 和 system-global Sysdig 两套 series 都 accepted 后，发布并复查脱敏结果包：

```bash
make results-publish INTERNAL_SERIES=... SYSDIG_SERIES=...
make results-check
```

`make bench-smoke` 和 `make bench` 只保留一个版本作为兼容别名。新的自动化和文档必须使用套件专用入口。VM runner 的常规日志目录仍是持久编排证据；非正式调试可用 `BENCH_OUT` 选择唯一 Guest 结果目录。

## Lua Overhead 模式

Lua 主表使用四个模式，它们具有相同的 workload 预算和调度。三个 NoDrop 模式还使用相同的采集范围和 raw 输出位置：

| 模式 | 含义 |
| --- | --- |
| `baseline` | 只运行 workload；不加载项目模块，也不 attach BPF |
| `raw` | NoDrop 采集和 `.buf` 输出，不加载 Lua |
| `lua-count` | 相同采集链路，并加载内置 `syscall_count.lua` 策略 |
| `lua-selective` | 相同采集链路，并加载只统计一个指定 syscall 的分析层策略 |

`lua-selective` 不会过滤原始采集、减少 `.buf` 输出或改变采集策略的 `filtered` 计数器。它衡量字段读取和选择性 Lua 分析，而不是更小的事件流。Sysdig 对比仍属于独立的 extended suite。

正式 runner 会为每个 workload/mode 组合执行一次 warm-up，然后在每次重复中使用带 seed 的平衡模式顺序。Warm-up 和失败尝试都会作为带完整安全证据的数据行保留；后续成功不得替换它们。

### 定向 Workload 采集范围

Lua 套件中的每个 NoDrop 模式都使用相同的 workload 专用选择器：

```text
nodrop_bpf_ctl start --mode targeted --name <workload-comm> ...
```

`<workload-comm>` 由 workload 可执行文件名生成，并限制为 Linux task `comm` 宽度。因此，`raw`、`lua-count` 和 `lua-selective` case 采集相同的匹配 workload 线程。Collector、状态查询、benchmark 编排进程和无关 Guest 进程被明确排除在该范围之外。`baseline` case 执行相同的 workload 预算，但不加载模块，也不 attach BPF。

Raw rows、summaries、comparisons 和结论都将该范围标记为 `targeted-workload`。不得把它描述为全局采集，Lua case 也不得通过改变目标选择器获得表面上的性能优势。选择性 Lua 策略只缩小分析范围，不缩小采集范围。

### 固定工作预算

正式 I/O workload 默认使用四个 worker。每个 worker 必须恰好完成 400,000 次迭代，每次迭代执行一次 4-KiB `pwrite`，随后执行一次 4-KiB `pread`。六秒参数是完成 deadline，不代表可以比较不同工作量。任一 worker 超过 deadline 或完成的操作数不同，case 都会失败。Debug smoke 保持 10,000 次迭代预算，因此仍是短时功能检查。

每个正式隔离 case 执行一轮、恰好 20,000 个一毫秒 latency sample。两个固定 CPU 的 worker 必须都报告 ready，之后才统一释放。Producer-on case 使用固定的一毫秒 producer interval 和一字节 write；producer-off 必须报告零 producer syscall。由于固定 sample 预算期间实际完成多少 interval 由调度决定，套件会记录准确 producer count。Debug smoke 将 latency sample 预算降低为 1,000，不能作为正式性能证据。

正式执行会先完成隔离 workload 的 warm-up 和全部测量，再进入大体量 I/O 组；该序列内部的 producer-off/on 顺序和 mode 顺序仍按 seed 平衡。这样可以避免前一组保留的 raw 输出回写污染 latency 实验，但不会取消每个 case 的文件系统 quiet-state 门禁。

Manifest 会记录这些预算，并将其纳入环境指纹。由于 setup 和 teardown syscall 也在采集范围内，raw capture 事件数仍是观测结果；套件通过守恒检查验证它，而不会从 workload 预算推算。

### 严格 cgroup 与存储证据

正式 case 会在 mount、project 和 case 三层启用并复读 `cpu`、`memory`、`io` controller。Controller chain 写入 `manifest.json` 并参与环境指纹。Workload 和 collector scope 各自必须提供八个非负整数字段：CPU total/user/system 时间、`memory.peak`，以及读写字节数和操作数。`cpu.stat`、`memory.peak` 或 `io.stat` 缺失或畸形、probe/case 清理失败，或使用 `cgroup.kill`，都会使正式运行失败。Smoke 可以报告 cgroup accounting 不可用，但不能生成正式证据。

每个正式 case 开始前，Guest 会同步待处理文件系统写入，并等待 `Dirty` 加 `Writeback` 内存满足有界 quiet-state 契约。Case 会保留前后状态。Raw 和 analysis 产物在源与目标位于同一文件系统时直接移动到 case 证据目录，避免第二次完整数据写入；跨文件系统保留才回退为复制并验证删除。

Guest 还会根据完整的剩余 attempt 矩阵动态计算磁盘预算。估算输入包括配置的 mode/workload、warm-up、重复次数、重试、固定 operation/sample 数、每个捕获事件 160 bytes、每 case 256 个固定事件、10% 余量、最大剩余 case、0.5 GiB 辅助空间和 5 GiB reserve。默认正式矩阵初始要求 25,123,841,536 bytes（23.40 GiB）；只有计划 attempt 被消耗或未使用重试被释放后，门槛才会下降。`--min-free-gb` 只能提高该门槛，不能降低它。

Host 在启动 VM 前使用同一个 Guest 估算器。它按文件系统设备归并所有可写 qcow2 镜像、将来的结果副本和 pending baseline；当前单文件系统布局要求 44,946,082,816 bytes（41.86 GiB）。Rsync 前，runner 会用 Guest 的 `du -sb` 实际结果大小替换估算并再次检查。`guest-disk-plan.json`、`host-disk-budget.json` 以及 initial/pre-rsync/completion 日志会保留决策证据，同时 JSON 证据不记录敏感路径字符串。

## 受控 workload-filtered 对比

这是独立的、刻意受控的对比轨道。它把报告中的一个 workload 事件流与 Guest 中无关活动隔离开；缩小范围是实验控制手段，不是缺陷，也不是 system-global 套件失败后的回退。

第一条有限轨道使用 `common_event_oracle`，包含四种模式：

| 模式 | 含义 |
| --- | --- |
| `baseline` | 只运行 workload；不启用 NoDrop 或 Sysdig |
| `nodrop-targeted` | NoDrop 使用 `--mode targeted --name <comm>`，其中 `<comm>` 是 oracle 可执行文件的 15 字符 Linux task `comm` |
| `sysdig-kmod-filtered` | Sysdig 内核模块 driver、snaplen 80，以及位置参数 `proc.name=<comm>` 输出过滤器 |
| `sysdig-modern-bpf-filtered` | Sysdig modern-BPF driver，使用相同 snaplen 和输出过滤器 |

受控轨道只能使用专用入口：

```bash
make sysdig-targeted-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

NoDrop 只接纳声明的 workload `comm`。在 Sysdig 0.41.4 中，`proc.name=<comm>` 会在 userspace 中、写入 `.scap` 之前执行；driver 仍然接收全局事件。因此报告必须把 Sysdig driver 事件/drop 计数与过滤后的事件 oracle 分开，不能声称两边具有内核级 scope 等价性。

每种模式使用相同 VM、内核、workload 预算、warm-up、seed/顺序、snaplen、输出文件系统和十次测量重复。runner 会记录精确 selector/argv、workload 与 collector cgroup CPU/I/O、原生 capture 大小、oracle 完整性、Sysdig driver 事件/drop、NoDrop loss 计数以及清理/恢复证据。成功的受控 series 只作为内部 benchmark 证据，不进入 `results-publish`，不作为 README 性能结论来源，也不关闭 correction 109 或证明 system-global 行为。

### Paced normal-load profiles

`normal-1k` 与 `normal-5k` 是相互独立的 workload-scoped、paced、no-intentional-super-producer 轨道。它们只控制声明的 oracle workload，不声称 Guest 中所有进程都没有 producer：runner 记录 `noise_mutation=none`，不主动改变 ambient Guest activity。二者使用上表相同的四种模式，但不得与 burst-oriented `common_event_oracle` series 或彼此混用、聚合。只能通过各自专用入口运行：

```bash
make sysdig-targeted-normal-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-targeted-normal-5k-bench-smoke VM=nodrop-compare-68
make sysdig-targeted-normal-5k-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

`normal-1k` 使用一个 workload 线程，每 1,000 microseconds 调度一次带唯一 marker 的 `pwrite64`。runner 记录 `oracle_interval_us=1000` 和 `oracle_target_events_per_sec=1000.000000`。正式 case 精确执行 60,000 次调用；smoke 执行 100 次。

`normal-5k` 是独立标识的高信号重做 profile，不是对 `normal-1k` 的改名或覆盖。它使用一个 workload 线程，每 200 microseconds 调度一次带 marker 的调用，记录 `oracle_interval_us=200` 和 `oracle_target_events_per_sec=5000.000000`。正式 case 精确执行 300,000 次调用；smoke 执行 300 次。这个固定速率仍远低于无 pacing 的 burst，不属于饱和 workload。

两个 profile 都使用 `CLOCK_MONOTONIC` 绝对 deadline，错过 tick 后不追赶。正式 case 都形成约六十秒 steady window（首个调用同样先等待一个 interval）。每种模式先执行一次 warm-up，再按 seed-balanced 顺序执行恰好十次 measured run；paced-normal 正式合同拒绝任何其他 measured 重复次数。Smoke 只用于功能与 pacing 检查，不是正式性能证据。

Achieved-rate gate 是报告的 `oracle_events_per_sec` 除以对应 profile 的精确目标：正式 row 必须处于 `0.80–1.20`，smoke row 必须处于 `0.50–1.50`。超出对应门禁的 ratio 会使 pacing row 无效。吞吐只用于这个 pacing 门禁，不是排名指标或主要性能结论。

主要 CPU 指标是按 `run_idx` 配对的 steady-window CPU。分别保留 workload 和 collector CPU，并将每行两者之和定义为 `C = workload CPU + collector CPU`；`baseline` 中不存在的 collector 贡献按零计算。对于每个非 baseline 模式及其相同 `run_idx` 的 baseline 行，报告：

```text
相对 CPU 开销（%） = 100 * (C_mode - C_baseline) / C_baseline
额外单核占用（%） =
    100 * ((C_mode / T_mode) - (C_baseline / T_baseline))
```

`T_mode` 与 `T_baseline` 是对应的实测 steady-window wall time。第二个值表示一个 logical CPU 的额外占用百分点，而不是相对较小 baseline 的百分比变化。`paired_overhead.tsv` 同时记录 `mode_workload_elapsed_us` 与 `baseline_workload_elapsed_us`。这些配对行会聚合到 `overhead_summary.tsv`；不得用各模式独立聚合后的均值之差替代逐 `run_idx` 配对。

完整 workload 和 collector lifecycle CPU 作为独立次要证据保留，使 collector 启动、drain、停止与清理成本仍然可见。Lifecycle CPU 不得替代 steady-window 指标。带 marker 的调用数、elapsed time、实际事件速率和 pacing 有效性只作为证明每行都执行其声明 paced profile 的门禁。十次 measured row 完成后，只有某 mode 的 `extra_single_core_pct_cv > 0.20` 才会在 `overhead_summary.tsv` 中将其标记为 `inconclusive-cv`。`relative_overhead_pct` 及其 CV 只作为诊断，不参与稳定性门禁。保留全部 paired row，不选择性重跑或替换 row，也不发布 inconclusive block。任何复测都必须新开同一 profile 的完整批次，覆盖四种模式、各自 warm-up 和全部十次 measured repetition。

Oracle 完整性按 mode 判定。在任一 paced profile 中，NoDrop 要求 `oracle_success_ratio` 精确等于 `1.0`，并同时满足既有守恒与零 loss 门禁。Sysdig filtered-output row 只有在 `oracle_success_ratio >= 0.999`、`oracle_duplicates=0`、`oracle_unexpected=0` 且 `driver_drops=0` 时，才可满足 paced-normal oracle 门禁。必须保留并原样报告 Sysdig 的精确 ratio 和 `oracle_missing` 计数；不得把 ratio 四舍五入为 `1.0`，也不得隐藏 missing event。

NoDrop 保持使用 `--mode targeted --name <comm>`。Sysdig 的 `proc.name=<comm>` 仍是 userspace 输出过滤器，而 driver 会全局接收事件。因此 ambient Guest event 仍会出现在 Sysdig driver event/drop counters 中，必须单独报告；不得声称两边具有 kernel-admission 等价性。这些轨道记录 `noise_mutation=none`，使用 profile-scoped 的 `nodrop.benchmark.controlled-targeted/v4` manifest，并以 `oracle_profile` 作为 discriminant；burst、`normal-1k` 与 `normal-5k` 证据不得混合。它们不得调用 `nodrop-global`、`--uid all`、system-global runner 或 correction 109 的 stop-pending 解析流程；既不测试也不关闭 correction 109。证据只保存在开发记录和专用内部 artifact 中，不得进入 `results-publish` 或任何 README 性能章节。

## Sysdig 对比

主对比坚持系统级全局对系统级全局。全局路径失败时，不能改用 targeted NoDrop 代替。

### 模式与采集合约

| 模式 | 含义 |
| --- | --- |
| `baseline` | 只运行 workload；NoDrop 和 Sysdig 均未启用 |
| `nodrop-global` | NoDrop 使用 `--uid all`，不设置 PID/TID/comm selector，snaplen 80，并完整写入 `.buf` |
| `sysdig-kmod` | Sysdig 0.41.4 使用内核模块 driver、snaplen 80 和未压缩 `.scap` |
| `sysdig-modern-bpf` | 同一 Sysdig build 使用 `--modern-bpf`、snaplen 80 和未压缩 `.scap` |

Sysdig 固定到源码 commit `7f09646f010f257f3854bc7a6cfbf432c85897d3`。Provision 会记录源码、binary、kmod、已编译的 modern-BPF 能力、依赖版本、vermagic 和 SHA256 身份。同一个不可变 bundle 还包含 Nginx 1.21.1、wrk、Redis 6.0.9、`test.html`，并记录仓库归档和构建产物各自的 SHA256。正式运行离线执行，任何固定 artifact 变化都会使预检失败。

Provision contract v2 还携带构建 NoDrop monitor 所需的固定 musl 1.2.3 与 Lua 5.4.6 源码归档。Manifest 会绑定两份归档及受版本控制的准备配方。对比 smoke 与 formal 共用同一个安全 materializer；formal 会先启用 nft egress barrier，再只使用已传输归档完成构建，按实际仓库根目录生成 `monitor/musl.specs`，并记录 `build-dependency-materialization.json`。`clean` snapshot 不再被当作 ignored `musl/`、`lua/` 或 specs 文件的来源。

离线是强制执行的运行时属性，不是基于 artifact 已预下载的假设。源码和不可变 bundle 传输完成后，正式 Host runner 会在 Guest 中安装专用、fail-closed 的 `inet` nftables output chain。它只放行 loopback，以及到精确 SSH 管理 peer 的 established/related 流量；其余 IPv4 和 IPv6 数据包都会经过命名 counter 后被拒绝。安装必须通过基于 counter 增量的阻断 probe；live ruleset 会在 handoff 前以及最后一个 Guest 命令中再次验证，并一直保留到 Host 还原 `clean` snapshot。`guest-egress-isolation.json` 与 `guest-egress-isolation.pre-handoff.json` 会进入 Sysdig fingerprint 和 attestation；smoke 只记录 `not-required-smoke`，不能宣称具备正式隔离。

Ruleset digest 会绑定 table、chain、rule、comment、handle 和 counter 身份，但不包含命名 counter 的实时 packet/byte 数值。这些数值在出现被阻断流量时本就应增长，并会作为独立的单调证据校验，因此后台被拒绝的数据包不会被误判为 ruleset 结构变化。

NoDrop `.buf` 和 Sysdig `.scap` 保持各自原生格式。原始文件字节和 cgroup 文件系统 I/O 是有效成本指标，但不能证明编码效率。NoDrop 与 Sysdig 的内部事件定义也不同，因此各自报告，不能合并成跨工具 success ratio。

CPU 必须结合 workload 和 collector 总量解读。NoDrop monitor 在生产线程中执行，成本计入 workload cgroup；Sysdig 采集主要在 daemon 中执行，成本计入 collector cgroup。因此，只比较 collector CPU 不是公平的跨工具结论。

### Workload 与顺序

固定套件包含五个逻辑 workload row：

1. `io_pwrite_6s`：4 个 worker、4-KiB `pwrite64`、6 秒吞吐窗口。
2. `nginx_wrk_6s`：4 个 wrk thread、200 个 connection、6 秒，并启用 `--latency`。
3. `redis_get_300k`：100 clients、300,000 个 GET 请求。
4. `redis_set_300k`：100 clients、300,000 个 SET 请求。
5. `common_event_oracle`：4 线程各执行 10,000 次带 marker 的 `pwrite64`；smoke 使用2线程各100次。

每个 workload/mode pair 先执行一次 warm-up，再执行十次测量。Runner 根据 `BENCH_SEED` 生成平衡顺序，在执行前记录完整 schedule，并将正式 case retry 固定为零。失败 row 和证据会保留，不能用后续成功重试替换。

### Nginx 文档与 HTTP 有效性

每个 `nginx_wrk_6s` case 都从 `cases/<case>/nginx-prefix/html/test.html` 提供固定 `test.html` 的 case-owned 副本；Nginx 不得直接提供共享 provision bundle 中的文件。Case 目录和全部 Nginx runtime 目录必须是权限为 `0755` 的普通目录；runtime 目录和文档由经过认证的非 root Nginx worker 所有。文档和 `nginx.conf` 必须是权限为 `0644` 的普通文件。生成的配置只能有一个 `root` 指令，并且必须解析到该 case 自己的 `nginx-prefix/html` 目录。

Wrk 启动前，runner 会请求 `http://127.0.0.1:8089/test.html`，要求返回 HTTP 200，并要求响应 body 的字节数和 SHA256 同时精确匹配不可变 provision manifest 与 case-owned 文件。`nginx.document-root.json` 使用 schema `nodrop.benchmark.nginx-document-root/v1`，记录 source identity、worker identity、目录与文档 metadata 以及 HTTP proof。

固定 wrk 输出 parser 要求 non-2xx/3xx response 为零，并要求 connect、read、write、timeout socket error 全部为零；非零、重复或畸形的错误行都会使 row 失败。文档、配置、proof 与 wrk stdout/stderr 都会保留在 `artifact_manifest.json` 中。Accepted-series validator 会独立重验它们的路径、权限、身份、hash、精确 Nginx/wrk 命令、HTTP proof、解析后的 wrk 指标，以及与 `raw_runs.tsv` 的一致性。Nginx 证据缺失、过期或被修改都会使 series 无效。

早期所有请求都返回 HTTP 403 的 Nginx row 没有执行预期 workload，因此属于无效性能证据，即使旧 runner 曾把 row 标记为 `ok` 也不例外。这些 row 不得汇总、发布，也不能因为后续运行成功而被追溯认定为通过。

### Redis 生命周期与测量窗口

两个 Redis row 在所有模式中使用同一生命周期。Server 在 workload cgroup 中启动，并且必须在 collector 启动前达到经过认证的 ready 状态。`redis.service.ready.json` 会证明 leader 的 TGID 等于 PID，绑定其 executable 与启动身份、精确 workload cgroup，并证明唯一的 case-owned Unix listener 由 root 所有且权限精确为 `0700`。随后 runner 会执行独立的 Redis-ready 文件系统 quiet-state 门禁。正式 case 必须达到 `settled`；smoke 会有意把该门禁记录为 `skipped-smoke`。

门禁通过后才启动采集，所有 benchmark 业务请求都在采集区间内执行；采集仍处于活动状态时，runner 会重新认证并停止这一精确 Redis 实例。Redis leader 必须消失，case-owned socket 必须在停止 NoDrop 或 Sysdig 前移除。以下固定顺序属于对比合同：

```text
Redis ready and authenticated
  -> Redis-ready filesystem quiet state
  -> collector start
  -> benchmark business requests
  -> exact Redis stop and socket removal
  -> collector stop
```

对于正式 Redis row，workload CPU total/user/system time 以及读写 I/O bytes 和 operations 使用 `redis-benchmark` 业务命令前后的 cgroup 差值。因此 Redis 启动、readiness 和精确 shutdown 不计入这些 row 值，尽管 shutdown 仍位于采集区间内。由于 cgroup `memory.peak` 不是可相减计数器，row 记录业务命令结束后立即读取的绝对值。`redis.business-cgroup.json` 会保存前后 sample 及这些语义。

### NoDrop 全局停止活性合同

NoDrop 将 enter/exit 配对与 STOP ioctl 排队的同线程 task work 视为两个独立 drain 判定条件。Armed map 为空只证明已接纳的 enter marker 已到达配对的 exit 处理；它不能证明所有 queued same-thread callback 都已恢复并完成。因此最终完成必须由 collector receipt 和 disabled runtime state 证明，不能仅根据 armed map 推断。

当 armed snapshot 仍非空，且剩余 TID 多于一个，或 singleton 没有经过授权的 wake adapter 时，runner 首先只允许最长三秒、每 100 毫秒一次的只读采样。至少一个 poll sample 必须在这个绝对预算内完成；如果第一次 sample 完成时已经越过 deadline，本次 drain proof 会被拒绝，不能发布空 poll。Map/BTF/owner 身份必须保持稳定，TID 集合只能单调不增。集合自然清空会完成这一诊断阶段。只有 task 与 epoll resource 均能通过精确认证时，singleton 才进入 journald proof；否则，包含一个或多个 TID 的稳定剩余集合会记录为 `passive-pending`，不发送 wake，也不据此判定成功。Initial singleton 一旦 pre-authentication 失败，本次尝试中就必须永久保持零唤醒。其 `tid`、start ticks、comm、executable path 和 executable device/inode 必须在 initial、passive 与 terminal task candidate 之间完全一致，非空 `task_authentication_error` 也必须与初始认证失败相同。其确定性 `pending_reason` 为 `armed-map has <N> unresolved tasks; continuing authenticated natural drain without broad wake`，其中 `<N>` 必须等于最终未解决 TID 数量；其他 status 的证据不得携带该字段。Map/BTF/owner 漂移、task identity 漂移、集合增长，或已经建立的 journald 身份随后失效，都会 fail closed。绝不允许 broad wake，runner 也绝不会向未知 task 的 socket 写入数据。经过精确认证的 singleton journald adapter 仍限制为每个已证明阶段至多发送一个空 datagram，并在每次发送前立即重新认证 task 和 wait resource。

Phase-2 journald nudge 不能仅凭观察到 collector 位于 STOP ioctl，或匹配某个 wait-channel 名称来授权。Journald 在经过认证的 epoll resource 上 rearm 后，runner 会建立一份完整的 `collector.log` baseline；其中必须已经包含且只包含一个 `nodrop-bpf-drain=sys-exit-detached` marker，并且没有 `retry error=` 行。随后 runner 等待 baseline 之后新追加一行 `nodrop-bpf-drain=stop-pending`。这次追加证明某个 STOP epoch 已经经过 `__proc_queue_stop_flush`。保留的 `post_stop_queue_proof` 会记录 baseline，以及截至新 marker 的已认证 prefix 行数、字节数和 SHA256。日志被替换、截断、prefix 改写、marker 缺失或顺序错误，以及任意 retry-error 行都会 fail closed。

得到队列穿越证明后，runner 会重新认证同一 collector PID、start ticks、executable identity、control FD、request 和 control path 上的 STOP ioctl。采样到的 task state 和 `wchan` 只用于诊断；`wchan` 值不是授权条件，也不是 stable-identity 等值门禁。只有重新认证通过、再次证明同一 armed map 仍为空，并完成最终 journald identity/wait-resource 证明后，adapter 才能发送零字节 datagram。如果 collector 在任一检查点自然完成，runner 会记录该结果，不发送 phase-2 datagram。

Collector completion 使用 `nodrop.collector.drain-settle/v2`，包含两个相互独立且绑定身份的绝对预算，默认每个阶段 180 秒。`armed_pairing` 阶段等待同一个 case-owned `collector.log` 中精确且完整的 `nodrop-bpf-drain=sys-exit-detached` 行。观察到该 marker 后，只允许单向进入 `stop_and_receipt`，并启动一份全新的预算；阶段不得回退，也不得重置任一预算。随后 `stop_and_receipt` 要求原 collector 退出、匹配的 completion receipt 报告 disabled state，且 live kernel state 一致。每次 sample 都必须绑定原 collector PID/start ticks 和 run ID。身份变化、任一阶段到期、receipt 缺失或最终状态仍活动都会使 case 失败。阶段 deadline 之后的完成只保留为 late diagnostic evidence，不能追认该失败 case 为 accepted。

`collector.drain-settle.json` 会记录 `collector_log`、`phase_timeouts_sec`、`phase_elapsed_ms`、`sys_exit_detached_line`、`sys_exit_detached_prefix_bytes`、`sys_exit_detached_prefix_sha256`、`timeout_phase`、总 `elapsed_ms` 和本次尝试的 `drain_evidence` 路径。`collector_log` 必须指向最终经过 hash 绑定的 `collector.log`；accepted-series validator 会独立找到其中唯一且精确完整的 sys-exit-detached marker，并重新计算 marker 行号、截至该行换行符的 prefix 字节数及其 SHA256。每个 sample 记录 `phase`、总 elapsed 与阶段内 elapsed 毫秒数、collector state、receipt readiness，以及是否已观察到精确 marker。成功时两个阶段的 elapsed 值和三个 marker-binding 值都必须存在并与最终日志匹配；超时时由 `timeout_phase` 指明耗尽预算的阶段。该阶段拆分不改变 singleton phase-2 的 `post_stop_queue_proof`：其经过认证的 baseline、新追加的 `stop-pending` marker、prefix hash、STOP 重新认证和最终有界 journald nudge 仍是独立且保持不变的合同。

STOP ioctl 仍保留有界的五秒 queued-work wait。该 wait 到期表示进度尚未完成，而不是失败：它返回 `EINPROGRESS`，输出 `nodrop-bpf-drain=stop-pending`，并且不得修改 `last_error`。Inflight-builder timeout 或其他真实错误仍然失败。Collector 日志中出现任何 `retry error=` 行时，即使后续证据看似完整也必须拒绝 case。保留证据必须包含 pending duration 和 progress count、每次尝试的 drain proof、`collector.drain-settle.json`、`nodrop.stop-liveness.json`、匹配的 receipt 与 disabled state，以及精确 raw-line/`threadlet_emitted` 守恒。该合同不承诺固定停机延迟。

### 共同事件 oracle

Oracle 在对比捕获前写入 expected JSONL，其 canonical key 为：

```text
TID + syscall + fd + size + offset + marker
```

TGID 只作为审计元数据，因为当前 NoDrop `pwrite` 原始记录不包含 TGID。NoDrop parser 读取 `.buf`；Sysdig parser 使用同一个固定 `sysdig` binary 读取 `.scap`，并选择已经完成的 `pwrite` 事件方向。每个 row 报告 expected、observed、matched、duplicate、missing、unexpected、success ratio、self-reported drops，以及封存后的 capture/canonical hashes。

NoDrop 正式验收要求 oracle ratio 为 1.0，同时 raw line/threadlet 精确守恒，drop 和 invariant 类别全部为零。Sysdig missing event 或自报 drop 仍是有效对比结果，必须与性能同时展示；工具启动、解析、artifact 或清理失败仍会使 case 失败。

### 结果与原始 artifact 合约

system-global Sysdig 套件会生成 `manifest.json`、`raw_runs.tsv`、`summary.tsv`、`comparisons.tsv`、`invariant_violations.tsv`、`common_event_oracle.tsv`、`artifact_manifest.json` 和每 case 日志。`common_event_oracle.tsv` 与 `artifact_manifest.json` 只属于 system-global 套件，不是 controlled-targeted 输出。成功的 system-global 原生捕获会先对文件和父目录执行 fsync，完成两次 hash、两次完整 EOF 解析和 case invariant 检查，并且只有在 module/BPF/cgroup/dmesg 清理成功后才删除。`artifact_manifest.json` 保留原始身份和绑定 case verification 的删除回执。system-global 正式套件遇到第一个失败 case 时会保留该 raw capture 并立即停止。

profile-scoped v4 的 controlled-targeted runner 使用 `oracle_profile` 区分 burst、`normal-1k` 与 `normal-5k`。两个 paced 轨道都只生成 `manifest.json`、`raw_runs.tsv`、`summary.tsv`、`comparisons.tsv`、`invariant_violations.tsv`、`paired_overhead.tsv`、`overhead_summary.tsv` 和每 case 日志；这些只作为内部证据，不是发布输入。

每个保留的 `collector.command.txt` 都会按模式使用精确 argv grammar 验证。NoDrop 必须使用固定的 `build-vm/nodrop_bpf_ctl start --mode global --uid all --data-snaplen 80 --ring-size-mb 8` 顺序以及经过认证的 case/output/binary 路径。Sysdig 必须使用固定 bundle 中的 `sysdig-artifacts/sysdig`、精确的 kmod 或 `--modern-bpf` flag 顺序、`-s 80` 和 case-owned `.scap` 路径。缺失、重排、重复、legacy、压缩、selector 或尾随 filter token 都会使 series 无效。

正式对比容量按单个 case 上界而不是完整矩阵累计计算：当前固定为 8 GiB 活跃原生捕获、1 GiB case 证据和一个实际分配的 5 GiB cleanup reserve。因此 Guest 在分配 reserve 前要求 14 GiB，可用 reserve 激活期间要求 9 GiB。当前 Host 单文件系统布局为 qcow2 增长、一个失败结果副本、一个 accepted series 和 Host reserve 共预留 29 GiB。失败清理前会释放 reserve，accepted series 中不得残留该文件。

## Producer 隔离

隔离 workload 将高频 producer 线程和 latency 线程固定到不同 Guest vCPU。正式运行中，latency 线程使用一毫秒 absolute sleep，并恰好记录 20,000 个唤醒延迟样本。每个模式都运行 producer-off 和 producer-on 两种 case，并报告 P50、P95、P99、最大值和 producer throughput。

这是每线程所有权测试：两个线程都保留在选定采集范围内，因此结果衡量一个线程的事件速率和 monitor 工作是否干扰另一个被跟踪线程。

## 性能 Guest

内部开销结果使用 `nodrop-perf-68`，Sysdig 对比结果使用 `nodrop-compare-68`。两个正式 domain 都使用 Ubuntu 24.04.4、Linux 6.8.0-124、4 vCPU、8 GiB RAM、host-passthrough CPU、静态且互不重叠的 vCPU pin、独立 emulator pin 和内部 `clean` snapshot。2-vCPU/4-GiB 的 `kmod-noble-68` Guest 只用于功能 smoke。

克隆 Guest 时，应先提高 persistent maximum vCPU 数量，再设置 current vCPU 数量。首次网络 oracle 前还必须替换克隆的 netplan MAC match 并重置 machine identity。应把独立核验过的 Guest SSH host key 登记到 runner 的严格 `KNOWN_HOSTS` 文件中，不能为了新克隆关闭 host-key 检查。只有 hostname、DHCP、kernel、BTF、toolchain、taint、vCPU 数、内存、pinning 和严格 SSH 身份全部验证后，才能创建 clean snapshot。

正式运行前，Host runner 会拒绝并发 VM，记录 Host topology 和 libvirt pinning，把所有可用 CPU governor control 切换为 `performance`，并在任意退出路径恢复原来的精确值。持久化的 before、active 和 after governor 文件必须证明恢复状态与初始状态逐字节一致。

### 正式运行噪声控制

正式 runner 把后台工作视为实验合同的一部分。在专用 Guest 内，它会发现全部 system-manager timer，先对 timer/scheduler 触发源应用 runtime mask，暂停 timer unit 和活动 cron scheduler，并在触碰其 trigger service 前证明这些触发源已经 inactive。已经运行的 trigger service 会保持未 mask，让 package service、lock 和真实 apt/dpkg/unattended-upgrade worker 自然结束；连续两个 quiet sample 后，guard 才会 runtime-mask trigger service，并执行最终的全 unit 验证。发现过程会合并 concrete timer unit file 和全部 loaded concrete timer instance，包括已实例化 template 及 transient/generated unit。未实例化的 `name@.timer` 定义会进入证据和环境 fingerprint，但不会被当作可运行 unit 查询。`systemctl mask` 或 `systemctl stop` 返回成功只属于动作证据：全部 timer 和 takeover 时处于 active 的 scheduler 都必须在 30 秒内，以 250 毫秒间隔连续两个 sample 保持 `ActiveState=inactive`、runtime mask 生效且没有 pending job。每次状态读取都必须成功返回完整的 common 及 unit-type-specific property 集；partial 输出、已选 unit 缺失、命令 timeout，或在 absolute deadline 到达时及之后才返回的结果，都会 fail-closed。Runtime mask 可能使 takeover 时 active 的 timer 进入 systemd 锁存的 `failed` 状态。在同一个 30 秒预算内，guard 可以对每个此类 timer 或原本 active 的 scheduler 执行一次 `reset-failed`；这只是修复动作，不是验收成功，后续 sample 仍必须证明该 unit 真正进入 inactive。Takeover 前已经 failed 的 unit 和任何 trigger service 都不会被 reset。后续 180 秒 package-quiescence 预算覆盖 trigger 状态、锁持有者和进程身份查询的完整链路。只有截断 comm、精确脱敏 argv 角色和 `unattended-upgrades.service` cgroup 全部匹配时，常驻的 `unattended-upgrade-shutdown --wait-for-signal` 才会被视为 benign；任何近似项和真实 worker 即使 `write_bytes=0` 也仍然阻塞。完整 argv 永远不会写入证据。Runner 绝不会 stop、kill 或 reset trigger service，也不会使用 `cgroup.kill` 制造空闲状态。`guest-noise-control.json` 会记录发现的 unit、锁持有者、脱敏进程角色、执行动作、有序 `activation_sequence`、`inactive_settle` sample，以及成功或失败时的完整 `active_attempt`。

Sysdig 对比另外固定一个套件级静默边界：在第一个 workload 前，同时记录、runtime-mask 并停止 `rsyslog.service` 与 `systemd-timesyncd.service`；`syslog.socket` 保持不变。`baseline`、`nodrop-global`、`sysdig-kmod` 和 `sysdig-modern-bpf` 四种模式都在同一服务状态下运行，因此仍是 system-global 对比，而不是失败后的 targeted 降级。Smoke 会 live 恢复两个服务并证明 takeover projection 精确一致；正式运行保持 mask 封存，由 Host 负责恢复 `clean` snapshot。该边界是受控 benchmark 环境合同，用于排除已知会无限期阻塞 drain 的 `rsyslogd`；它不是对任意活跃 daemon 都能 bounded stop 的通用保证。

直接 Guest 执行和非正式 smoke 保留默认的 `live` 恢复路径。完整的原始 takeover projection 及其 SHA256 始终保留。恢复目标只允许在一种精确认证的情况下与原始 projection 不同：某个 present、loaded 且 active 的 `.timer` 在 takeover 时处于瞬态 `sub_state=running`，并且其列出的 trigger service 在同一份 takeover 状态中被独立认证为 present、loaded 且 `active` 或 `activating`，则在该 trigger 自然结束后，timer 的预期稳定状态是 `active/waiting`。`restore_target.normalizations` 及对应 restore 证据会记录 timer、原始与预期状态、已认证 trigger 状态、原因，以及原始/目标 projection hash。观测到的 restore sample 绝不会被规范化；重启后的 timer 必须真实报告 `active/waiting`。

其他所有 projected field 和 unit 状态仍必须与 takeover 状态精确一致，包括 runtime mask。Trigger service 必须 inactive，unit 级 `Job` 必须为空，daemon-reload 状态必须干净。该路径以 500 毫秒间隔轮询，共享一个绝对 180 秒 deadline，并要求连续两个精确匹配的 sample。`JobType` 继续只作为可选诊断证据，因为它属于 job object 而不是 unit object。在 deadline 到达时或之后才返回的结果，即使其他内容匹配也会被拒绝。若 `snapd.snap-repair.service` 查询恰好成为跨过 deadline 的那次查询，它只是普通的 late 诊断证据，不是 snapd 特例，不允许延长预算，也不授权规范化其他状态。`restore_settle` 会保存这次有界尝试。该 live 路径是直接 Guest 使用时的安全合同，不能生成正式性能证据。

只有正式 outer runner 可以请求 `host-clean-snapshot` 恢复。Guest 会保留全部 Runner 创建的 runtime mask，不会 unmask 或 restart maintenance unit，并封存 selected-unit inventory 和 quiet projection，最终进入 `handoff-ready`，restore 状态为 `awaiting-host-revert`。Guest manifest 会记录 `runtime_evidence_disposition=provisional-awaiting-host-revert`；它不能宣称已经恢复或验收。

Manifest 会根据实际 noise-control 证据派生 `runtime_evidence_disposition`，而不是根据请求的 restore 路径：精确的 live restore 为 `restored`，有效且已封存的 deferred handoff 为 `provisional-awaiting-host-revert`，任何失败、不完整或不匹配的 restore 都为 `not-accepted`。因此，仅选择非 deferred 路径绝不允许 manifest 自行宣称 `restored`。该 disposition 只是证据分类，不是 baseline eligibility。`accepted_baseline_eligible` 仍是一组独立且严格的合取条件，包括 suite 状态为 completed、完整 formal contract、cgroup 与 filesystem-settle 门禁，以及可接受的 runtime 证据；deferred candidate 在晋升前仍必须通过 outer Host verifier、clean-snapshot reversion 和 runner attestation。

收集 Guest 结果并记录 Host pre-restore 证据后，Host 会执行最后一次只读 SSH 验证。它重新计算已封存 projection，并证明全部 Runner 所属 mask 仍然有效、所有已选 timer/scheduler/trigger unit 都处于 inactive 且没有 job、daemon-reload 状态干净、package lock 和匹配的 maintenance process 为空，以及 live projection 与 Guest seal 一致。生成的 `guest-handoff.pre-revert.json` 状态为 `verified`。这是最后一个允许执行的 Guest 命令；之后禁止再次 SSH。随后 Host 使用有界 libvirt 操作，在需要时 destroy 正在运行的 domain，还原请求的 `clean` snapshot，验证 VM/snapshot 身份未变化且最终状态为 `shut off`，并写入状态为 `restored-by-clean-snapshot` 的 `guest-restoration.json`。Host 不会仅为再次检查 snapshot 而重新启动 Guest。

Guest 噪声防护生效后，套件会先执行一次最长 180 秒的文件系统 settle 门禁，要求 Dirty+Writeback 连续八个 250 毫秒 sample 不超过 1 MiB。现有 per-case 门禁仍保持 30 秒和两个 sample。`suite-filesystem-settle.json` 以及每个 case 的 `filesystem-settle.json` 都是正式证据；即使稍后重试会安静，timeout 仍属于失败的 case 或 suite。

在 Host 上，正式 VM 活动期间，`system.slice`、`user.slice` 和 `init.scope` 中的普通工作会被限制到已配置 QEMU vCPU pin 的逻辑 CPU 补集。`machine.slice` 的 CPU 控制状态只观察、绝不修改；VM 运行期间其 population 自然会变化。应用 shield 前，Runner 会记录完整的 cpuset-controller 拓扑，并在发现无关的非默认 cpuset mask、接口不完整或 machine slice 已有 population 时拒绝运行。VM 活动期间，唯一允许的动态 cpuset 例外是一个与 plan v2 `vm_name` 匹配的 libvirt scope；其 controller 层级、`emulator` 和全部 `vcpuN` 子项都必须完整，并与 domain pinning 精确一致。VM 名称错误、子项缺失或多余、mask 错误、出现 `iothread`、第二个 scope 或其他无关非默认 cpuset，都会使运行失败。

VM 仍活动时，Runner 会先记录稳定的 pre-restore 视图，完成最后一次 Guest verifier，随后 destroy 并还原 VM，再恢复 Host CPU 控制。Host 的每个 `systemctl show`、`set-property` 和 `daemon-reload` 都有硬 timeout，默认五秒，屏蔽 signal 的 cleanup 阶段也不例外。每个 libvirt 命令都经过 Runner 的有界 virsh wrapper，默认十秒，并采用 TERM 后 KILL 的升级；libvirt timeout 会被记录，cleanup 仍继续尝试恢复 governor 和 shield。由于 libvirt cgroup 删除可能晚于 domain shutdown，restore readiness 不使用单次 sample，而是最多轮询 10 秒、间隔 100 毫秒；每次查询只能使用剩余的 absolute budget，late success 会被拒绝。成功要求 `machine.slice` 不再 populated、Runner 所属 scope 已消失、machine/libvirt scope 合同成立，并且每个目标 unit 处于已验证的 active 状态、已恢复状态，或 Runner 所属的 sticky 中间状态：systemd 已清除继承的 `AllowedCPUs`，但 live cpuset 仍保留 shield mask。Cleanup 可以从该 Runner 所属的 partial state 重入，继续受保护的 controller/runtime-control 恢复，而不要求先回到全新起点。`host-cpu-shield.restore-ready.json` 及其 `.settle.json` sidecar 会保留最终状态、attempt history/status 和最后失败边界。Timeout 仍会使运行失败，但清理会继续使用 Runner 所属的恢复路径；用户不得手工删除 cgroup。

每份 snapshot 仍会记录完整的 cpuset node count 和 path digest。Cgroup v2 可能自然增加或删除 cpuset 状态仍为默认值的瞬态节点，因此只有 `cpuset_nodes_checked` 或 `cpuset_node_paths_sha256` 不同会作为证据保留，但本身不会使 restore readiness 或最终 after 状态失败。该例外范围严格受限：enabled-controller 拓扑、接口完整性、machine/libvirt scope inventory、非目标 non-default cpuset、目标 mask、systemd 与 runtime-control 表示，以及 effective-CPU 语义仍然是严格门禁。若保存状态使用继承空 cpuset，Linux 6.8 恢复会按“最深层先禁用、最浅层先启用”的顺序回收已记录的 cpuset-controller delegation，并恢复精确的 runtime-control 文件。任何与安全相关的拓扑漂移或语义恢复不一致都会使运行失败。

这只是 logical-vCPU shielding，不是完整的物理核隔离：SMT sibling、root cgroup 内核线程和 IRQ 处理仍可能引入噪声。严格 CV 门禁继续作为最终标准；完整 block 不可判定时应保留证据并排查，不能发布结果或删除异常点。

## 运行前准备

1. 对同一 commit 通过确定性检查、构建和严格运行时 smoke。
2. 使用稳定的 VM 定义、快照、vCPU/内存配置、存储、governor 和 workload 工具链。
3. 确认生成的 Guest/Host 磁盘计划通过，并检查对比工具产物；不得用固定可用空间猜测替代动态门禁。
4. 在查看结果前预先定义模式、workload、重复次数、warm-up、时长、过滤范围、snaplen、工具 artifact hashes 和验收阈值。
5. 记录每个模式是 `global` 还是 `targeted`，以及属于 primary 还是 extended 对比。
6. 使用唯一 marker 和输出目录，不得向旧运行追加含义不明的数据行。

## 可比性

不得把全局 Sysdig 采集和定向 NoDrop 采集表述为等价。正式对比使用带 `--uid all` 的 `nodrop-global`；global safety 失败会阻止套件，而不是改变 scope。原始数据、汇总、表格和结论都必须保留 comparability 标签。只有 workload、时长、CPU/内存、采集范围、snaplen、输出文件系统、warm-up 和运行次数一致时，才可直接比较 workload throughput。

过滤更少事件可以是合法产品模式，但不能在不说明的情况下被当作相对全局采集的性能优势。同样，事件成功提交和实际写入字节数是不同指标；条件允许时应同时报告。

## 必需测量项

每个 mode/workload/run 应保留：

- commit、dirty 状态、内核/config、CPU/内存、工具链和 run index；
- tool/mode、对比范围、filter、workload 命令和 throughput metric；
- driver/event seen、用户态 success、drop 及其分类；
- 适用时的 attach 成功/失败、skipped/filtered、timeout 和 active thread；
- NoDrop capture-success ratio、Sysdig 原生计数和输出字节数；
- workload 和 collector cgroup CPU、`memory.peak` 及 I/O 统计；正式 Redis row 使用业务命令 CPU/I/O 差值和业务结束后的绝对 `memory.peak`；
- 每 case 文件系统 writeback quiet-state 证据；
- Redis ready/stop 身份证明、独立 pre-capture quiet-state 证据和业务窗口 cgroup 证据；
- NoDrop armed-pairing/passive-drain 证明、pending duration 与 progress count、身份绑定的 `collector.drain-settle.json`、绑定 baseline/prefix 的 `post_stop_queue_proof` 和 `nodrop.stop-liveness.json`，其中 collector `retry error=` 行必须为零；
- Guest timer/service 噪声控制、封存 handoff、最终 Host verifier、clean-snapshot 恢复和 suite 级文件系统 settle 证据；
- Host logical-CPU shield 计划、全树 cpuset 门禁、before/active/pre-restore/after 证据、已记录的默认节点变化，以及严格的 controller/runtime-control 语义恢复；
- Guest 剩余矩阵磁盘检查，以及 Host initial/pre-rsync/completion 容量证据；
- 分别统计原始 `.buf` bytes 和 analysis JSONL bytes；
- 隔离 case 的 latency P50/P95/P99/max 和原始样本；
- stdout/stderr、状态、dmesg delta 和 invariant violation；
- 清理结果和最终模块状态。

Lua 套件会生成 `manifest.json`、`raw_runs.tsv`、`summary.tsv`、`comparisons.tsv`、`invariant_violations.tsv` 和每 case 日志。system-global Sysdig 套件增加 `common_event_oracle.tsv` 和 `artifact_manifest.json`。controlled-targeted 的 paced 套件使用 profile-scoped v4 manifest，只生成 `manifest.json`、`raw_runs.tsv`、`summary.tsv`、`comparisons.tsv`、`invariant_violations.tsv`、`paired_overhead.tsv`、`overhead_summary.tsv` 和每 case 日志。派生图表必须以 raw table 为事实来源。Lua v2 deferred Guest 仍保留 raw 文件，交由 Host 在 accepted 后清理。system-global Sysdig 套件则在每个成功 case 完整验证后于 Guest 内删除 capture，并记录 `removed-after-case-verification`；Host 收集后认证这些回执。失败的 system-global Sysdig case 最多保留首个失败 raw capture，且不得被认证或发布。

## Settled 采集证据

每个非 baseline 的 Lua benchmark case 都必须等 workload 完整退出后，才能接受采集证据。在 collector 仍运行时，套件持续轮询一组 status JSON 和 collector stats，直到规范化后连续两组完整数据逐字节等价。完整数据要求 active workload thread 为零、计数字段齐全，并且 eBPF status 与 collector statistics 一致。

只有第二组相同数据会写为 `status.settled.json` 和 `stats.settled.env`。随后停止 collector。Control stop 只有验证匹配的 completion receipt 和 live disabled kernel state 后才成功，其 `nodrop-final` statistics 还必须与 settled statistics 相同。所有新生成 raw `.buf` 文件中的换行分隔事件总数必须等于 `threadlet_emitted`；`artifacts.tsv` 保存每个文件的 byte count、line count 和 SHA256。计数未 settled、final stats 发生变化、receipt 或 raw 输出缺失、行数不匹配都会使 case 失败。

对于 Redis `nodrop-global` 对比 case，“workload 完成”是指业务命令已经返回，并且经过认证的 Redis leader 及其 Unix socket 已在采集保持活动时移除。随后 NoDrop stop 验收还要求身份绑定的 drain/settle 证据和 `nodrop.stop-liveness.json` 报告成功。最终 receipt 不能覆盖 collector `retry error=` 行、collector/run 身份变化、settle timeout 或 raw-line/threadlet 不匹配。

## 运行纪律

- 每个选定模式在记录重复前先 warm up。
- 使用并记录配置的 seed；观察结果后不得改变模式顺序。
- 每个 case 前后记录可用磁盘空间。
- 只停止 benchmark 自己拥有的进程和模块。
- 重试必须在数据中可见，不得静默替换失败运行。
- 保留小型日志和元数据；除非明确要求保留，否则删除大型 `.buf`、`.scap` 和完整事件流。
- 不得在物理宿主机执行模块生命周期操作。

## 验收与报告

失败 case 具有明确原因，可以使本次运行的证据完整，但不能使正式结果可接受。正式验收要求所有选定 case 成功、必需输出可解析、dmesg 不包含意外 oops/panic/BUG/verifier rejection、清理达到声明的最终状态，并且每个 summary block 都可判定。所有 NoDrop drop category、tail-call/filler skip category、attach failure 和 invariant violation 都必须为零；eBPF 与 threadlet 的 seen/emitted 必须精确守恒。Targeted filtering 只允许在运行前明确声明，并且在被比较模式之间必须保持相同。

应报告多次重复的 P50/P95/P99 和 CV，而不是挑选最好的一次。Throughput CV 超过 5%、producer throughput CV 超过 5%或 latency-P99 CV 超过 10%时，对应结果为 inconclusive，必须完整重跑，不能选择性替换。

只有来自 `nodrop-perf-68` 的完整正式运行才能提供内部开销数字，只有 `nodrop-compare-68` 能提供 NoDrop/Sysdig 对比数字。`kmod-noble-68`、smoke 模式、dirty source、不完整矩阵、少于十次重复或 inconclusive block 只能作为功能或诊断证据。

## Accepted Baseline 生命周期

首次稳定的正式运行会在 `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-perf-68/lua-overhead/series/<fingerprint>/` 下建立不可覆盖、与环境绑定的 accepted baseline。之后环境匹配的运行会自动选择该 series；如果 median throughput 下降超过 10%，或 isolation P99 超过 `max(1.25 × baseline, baseline + 50 microseconds)`，则默认 regression gate 失败。CPU、内存和输出大小变化只报告，不作为硬门禁。Kernel、toolchain、VM topology、governor、storage、workload、benchmark contract 或 capture scope 变化时，会建立新的 fingerprinted series，而不会覆盖旧 baseline。

每次 clean formal Lua 运行还会独立保存在 `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-perf-68/lua-overhead/accepted-runs/<full-source-commit>/<run-id>/`。这个 current-run bundle 可以直接传给 `results-publish`，但不参与 regression baseline 选择。`series/` 继续作为不可变的环境 baseline catalog；`accepted-runs/` 用于保留同一环境、同一 commit 的多次已验收运行，且不会替换旧 series。Dirty formal Lua source 会在访问 VM 前被拒绝，并在创建源码 snapshot 前再次检查。

Host runner 为正式运行创建唯一的源码 tar snapshot，并校验传输前、传输后以及 Guest 内的 SHA256 完全相同。Guest 生成的完整 baseline candidate 会先复制到目标文件系统中的隐藏 `.pending-<run-id>` 目录；此时它还不是 accepted baseline。

正式验收遵循固定状态链：Guest 噪声控制 active；Guest `handoff-ready` 且 `awaiting-host-revert`；Host pre-revert verifier 为 `verified`；`guest-restoration.json` 为 `restored-by-clean-snapshot`；最后 `runner-attestation.json` 为 `accepted`。Host 必须先验证 Guest BPF/module 清理、governor 与 logical-CPU shield 精确恢复、最终磁盘证据、VM 回到请求的 `clean` snapshot，以及 Host 安全状态未改变，之后才能生成 schema 为 `nodrop.benchmark.runner-attestation/v2` 的文件。

两类 Lua 目标都采用相同且精确的 16 文件普通文件合同：`manifest.json`、`summary.tsv`、`guest-noise-control.json`、`suite-filesystem-settle.json`、`host-disk-budget.json`、`source-snapshot.json`、`source-provenance.before.json`、`source-provenance.after.json`、`host-governors.before.tsv`、`host-governors.active.tsv`、`host-governors.pre-restore.tsv`、`host-governors.after.tsv`、`host-cpu-shield.pre-restore.json`、`host-cpu-shield.after.json`、`guest-restoration.json` 和 `runner-attestation.json`。Attestation 会哈希绑定其 schema 要求保留的每个文件，并绑定源码传输身份、Guest 封存 handoff、clean-snapshot 恢复、Host shield/governor 生命周期及清理结果。只有固定 bundle 验证通过后，才通过原子 no-replace rename 晋升每个 pending 目录。信号、运行、清理、handoff、snapshot 恢复、attestation 或晋升任一步在 acceptance committed 前失败时，都会删除 Runner 所属 pending 状态以及本次失败运行已经晋升的 current-run 路径。已有 accepted series 与 accepted-run 路径必须通过验证，并且永不覆盖。

Sysdig series 独立保存在 `/srv/kernel-module-lab/baselines/nodrop_bpf/nodrop-compare-68/sysdig-comparison/series/<fingerprint>/`。它使用 `nodrop.benchmark.sysdig-runner-attestation/v1`，哈希绑定 Guest 结果与 artifact inventory（包括离线依赖 materialization 证据），以及同一套 Host/source/governor/shield/restoration 证据。Lua v2 的 16 文件合同保持逐字节兼容，两个 series 都不能覆盖已有 accepted fingerprint。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
