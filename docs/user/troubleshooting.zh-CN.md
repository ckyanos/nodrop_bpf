# 故障排查

[English](troubleshooting.md) | 简体中文

先查看控制面状态，再依次检查 collector 和内核边界。

## 首轮检查

```bash
sudo nodrop_bpf doctor
sudo nodrop_bpf status --json
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

应保留第一个失败边界。后续步骤成功，并不能证明之前的 load、attach、gate 或 emit 步骤成功。

## 模块加载报告缺少 Monitor

Monitor 路径会编译进模块。构建和安装时应使用相同的安装路径：

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

加载新模块前，确认 `/usr/lib/nodrop_bpf/monitor` 存在。

## 已加载与已安装模块不一致

运行 `sudo nodrop_bpf doctor`，比较 loaded 和 installed `srcversion`。替换活动模块前先停止采集：

```bash
sudo nodrop_bpf stop
```

重新加载或替换模块属于维护操作。陌生的模块构建应先在可恢复环境中测试。

## 没有 `.buf` 输出

按顺序检查以下边界：

1. Collector 存活且 runtime 已启用。
2. 选择的 PID、UID、TID 或 `task->comm` filter 与工作负载匹配。
3. BPF 程序已 attach，kfunc/threadlet gates 已 ready。
4. `seen` 和 `emitted` 持续增加，`dropped`、`skipped` 和 `filtered` 能解释其他结果。
5. `/tmp/nodrop` 是 root 所有的目录，不是缺少 sticky bit 的不安全可写目录，
   并且 collector log 中没有 output-store 错误。

加载或重新加载模块前，检查并修复可信目录：

```bash
stat -c 'type=%F owner=%u:%g mode=%a path=%n' /tmp/nodrop
sudo install -d -o root -g root -m 1777 /tmp/nodrop
```

如果启用 `PrivateTmp` 的 systemd 服务没有生成输出，不要在服务 namespace 中再创建
第二个目录。模块必须在跟踪该服务前打开 host namespace 中的目录并注入其描述符。
应保留第一条 output-handoff 警告和对应 dmesg 区间；未被确认的 handoff 是采集失败，
不能当作成功的空文件。

## Lua 未 Ready 或没有结果

- 第一个事件到达 same-thread monitor 前，`pending` 属于正常状态。
- 确认 `--script` 路径是绝对路径、可读且指向已安装的普通文件。
- 检查 `lua_load_errors`、`lua_init_errors`、`lua_runtime_errors`、`lua_unknown_fields` 和 `lua_result_errors`。
- 确认策略调用 `output.emit()`，并检查 `/tmp/nodrop/*.analysis.jsonl`。
- 记住每个线程都有独立状态和单独的结果文件。
- `showcase.lua` 生成已经完成的一秒窗口，并在采集结束时 flush 当前窗口；判定结果缺失前，应等待事件时间前进或干净停止采集。

Lua 失败不代表核心采集失败。应分别检查 `.buf` 输出和核心计数器。

## Analysis Sidecar 不可用或降级

```bash
curl http://localhost:9109/healthz
curl http://localhost:9109/api/v1/snapshot
curl http://localhost:9109/metrics
ls -l /tmp/nodrop/*.analysis.jsonl
```

确认 `nodrop-bpf-analysis` container 正在运行、可以读取 `/tmp/nodrop` 并写入 `/tmp/nodrop_bpf`。只有 v1 输入、格式错误或超长行、缺少进程启动身份、文件 replacement/truncation、读取/snapshot 错误，或显式 thread/process/syscall/fact 上限违规，都会使 sidecar 报告 `degraded`，而不是隐藏证据。

如果 snapshot 健康但没有 live rate 或高频 series，应检查 `nodrop_analysis_latest_window_fresh` 和 `nodrop_analysis_latest_window_age_seconds`。来源停止变化后，live series 会有意过期；只有 workload 的正常结果间隔确实长于默认五秒时，才应增大 `NODROP_ANALYSIS_ACTIVE_WINDOW_GRACE_SEC`。

对于 exit-batched 结果，如果最新 bucket 只是部分尾窗，即使前一个完整 bucket 已越过阈值，`nodrop_analysis_scope_window_high_rate` 也可能为 `0`。Dashboard 使用的有界新鲜告警应检查 `nodrop_analysis_scope_recent_high_rate`，并在 snapshot 的 `global.windows` 中定位实际命中的 bucket。当 `nodrop_analysis_latest_window_fresh` 变为 `0` 时，recent 值也必须消失。

Capture generation 或进程身份不可用时，会有意禁用精确进程聚合。核心 `.buf` 采集独立于 sidecar；其丢弃和架构不变量计数器应单独排查。

## Falco 没有收到事件

```bash
ls -l /tmp/nodrop.fifo
```

确认该路径是 FIFO、Falco 在 NoDrop 前启动、`plugins[0].open_params` 使用 `/tmp/nodrop.fifo`、plugin 已加载，并且采集使用 `/usr/lib/nodrop_bpf/lua/falco.lua`。Writer 是非阻塞的，因此不会为稍后启动的 reader 保留事件。

## Prometheus 或 Grafana 不健康

```bash
curl http://localhost:9108/metrics
curl http://localhost:9109/metrics
make demo-check
```

如果 `nodrop_bpf_up` 为 `0`，检查 `nodrop_bpf_status_error`，并直接运行 `sudo nodrop_bpf status --json`。如果 `nodrop_analysis_degraded` 为 `1`，应先检查 snapshot source counters，再信任 process 或 global 图表。确认 Prometheus 将 exporter 和 analysis targets 都报告为 up、Grafana datasource UID `Prometheus` 健康，且 Grafana 已加载中英文 Overview 与 Analysis dashboards。

## 丢弃或架构不变量证据非零

任何非零丢弃类别或架构不变量异常都违背无丢失契约。停止或重试前，应保存 `status --json`、exporter metrics、相关 `.buf`/analysis 文件身份、collector logs 和有界 dmesg 区间。不要把有意的 `filtered` 或 `skipped` 策略结果重新解释为丢弃，也不要先重启来清除证据。

## Stop 仍在 Drain 或返回 75

退出状态 `75` 表示 collector 已关闭新 admission，但某个已经 armed 的 syscall 或 teardown phase 仍在等待。应保留 state file，并检查 collector log、live `status --json`、armed/drain 证据，以及 state 中配置的 `completion_receipt` 路径。不要发送 SIGKILL、删除 state、卸载模块或启动替代 collector。释放被阻塞的 syscall 或解决报告的 teardown 错误后，重试同一个 stop 命令。成功要求 run ID/PID-start identity 匹配、receipt 有效、eBPF/threadlet 计数守恒、stop flush 恰好一次，并且 live `enabled=0`、`runtime_state=DISABLED`、`gate=0`、`active_threads=0`。

Sysdig 对比 Guest 会在四种模式前有意静默 `rsyslog.service` 与 `systemd-timesyncd.service`，同时保留 `syslog.socket`。如果 `passive-pending` drain 涉及意外的后台 daemon，应保留证据并调查，不能加入 broad signal 或 wake workaround。检查 `guest-noise-control.json` 中经过认证的双服务策略，并使用套件规定的精确 live 恢复或 clean-snapshot 路径。这个边界只适用于 benchmark，不表示任意生产 daemon 都能在固定 deadline 内停止。

## Benchmark 结果不可判定或不可比

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

Debug Guest 只用于功能回归。内部结论要求 `nodrop-perf-68`；Sysdig 对比结论要求 `nodrop-compare-68`、固定的离线工具 manifest，以及真实的 NoDrop `--uid all` scope。吞吐 CV 超过 5%、producer throughput CV 超过 5%或 latency-P99 CV 超过 10%时，对应结果均为不可判定；消除环境噪声后应重新运行完整 seeded block，不能只替换个别行。失败尝试、dmesg 证据、原始失败 artifact 和清理结果都必须保留。

Common-event 失败时，检查 `common_event_oracle.tsv`、case expected/canonical JSONL 和 `artifact_manifest.json`。NoDrop 要求 expected=matched，missing/duplicate/unexpected 全部为零，ratio 为 1.0。Sysdig missing event 或 self-reported drop 是有效对比结果，但 `.scap` 缺失、parser 失败、artifact hash 过期或清理不完整会使 case 失败。不要用 NoDrop 与 Sysdig 内部事件计数代替 oracle。

如果是 cgroup 或存储噪声失败，应检查 `manifest.json` 中 mount → project → case controller chain，确认全部 16 个 workload/collector 字段都是非负整数，并查看每个 case 的 writeback quiet-state 证据。Controller 文件缺失或畸形、清理错误、强制 `cgroup.kill`，或 Dirty/Writeback 边界未 settled，都会使正式运行无效，不能当作零值指标。

如果是后台噪声失败，应先检查 `guest-noise-control.json` 和 `suite-filesystem-settle.json`，再查看单个 case。在 `timer_discovery` 中，未实例化的 `name@.timer` 应出现在 `timer_template_units`，而任何 loaded `name@instance.timer` 都必须进入 concrete timer 集；查询前者或漏掉后者都属于 discovery bug。检查 `activation_sequence`：必须先 mask 并 settle timer/scheduler 触发源，活动工作自然结束期间 trigger service 必须保持未 mask，只有 quiescence 完成后才能 mask trigger。Mask/stop 返回成功还不够：`inactive_settle` 和 `active_attempt` 必须证明全部已选 unit 都 inactive、mask 生效、没有 job 且 reload-clean。Runtime mask 可能使 takeover 时 active 的 timer 停留在锁存 `failed` 状态；对这种 Runner 所属转换最多只能执行一次 `reset-failed`，而 takeover 前已失败的 unit 或 trigger service 永远不得 reset。非空 unit 级 `Job`、partial/非零查询、已选 unit 消失、timeout、late success、异常 `fuser` 返回或真实 package worker 都仍然表示失败。只有精确的 `unattended-upgrade-shutdown --wait-for-signal` 进程可以作为脱敏的 benign service-cgroup 角色出现；任何近似项即使 `write_bytes=0` 也仍然阻塞。Trigger service 和 apt/dpkg 工作绝不能被 stop 或 kill。不得放宽 quiet-state 阈值。

直接 Guest 执行或非正式 smoke 默认仍使用 `live` 路径及其 `restore_settle`：恢复必须在 180 秒内连续得到两个规范化状态精确一致的 sample，没有 pending job，trigger service 已 inactive，且状态 reload-clean。暂态 job 可以自然 settle，但 timeout 或 late success 仍表示本次运行失败。这不是正式 benchmark 的恢复合同。

正式运行中，`guest-noise-control.json` schema v2 应最终进入 `handoff-ready` / `awaiting-host-revert`，不能有 unit 被 unmask 或 restart，manifest 应记录 `runtime_evidence_disposition=provisional-awaiting-host-revert`。检查 `guest-handoff.pre-revert.json` 是否为 `verified`；它必须证明与封存内容相同的 projection，并且是最后一个 SSH 命令。随后检查 `guest-restoration.json` 是否为 `restored-by-clean-snapshot`，VM/snapshot 身份是否精确一致，最终状态是否为 `shut off`，以及有界 destroy/revert 证据是否成功。Verifier 之后，Host 不得再次启动 Guest 或连接 SSH。内部 accepted baseline 要求 `nodrop.benchmark.runner-attestation/v2` 和精确 16 文件 bundle；对比 baseline 要求 `nodrop.benchmark.sysdig-runner-attestation/v1` 和套件专用精确 bundle。任何阶段缺失、digest 过期、verifier 后又执行 Guest 命令、正式运行宣称 live restore，或 maintenance unit 被 unmask/restart，都会使本次运行无效。

在 Host 上应比较 CPU shield 的 before/active/pre-restore/after 证据，以及 `runner.log` 中 virsh 的 phase/result 行：只能限制 `system.slice`、`user.slice` 和 `init.scope`，`machine.slice` 的 CPU 控制状态必须保持不变。正式 VM 运行期间，应只出现一个与 plan v2 `vm_name` 匹配的 libvirt scope，其完整 inventory、`emulator` 和全部 `vcpuN` mask 必须与 domain pinning 一致。名称错误、子项缺失或多余、出现 default 第二 scope、`iothread` 或无关 mask 都是真实失败，不能当作允许的例外。Host systemctl 调用默认有五秒硬 timeout，virsh 调用默认十秒；virsh timeout 不能阻止后续 governor/shield 恢复尝试。Shutdown 后应检查 `host-cpu-shield.restore-ready.json` 及其 `.settle.json` sidecar：Runner 会最多等待 10 秒、间隔 100 毫秒，直到 Runner 所属 VM scope 消失，并拒绝在 deadline 之后才完成的结果。默认值瞬态 cgroup 自然出现或消失时，`cpuset_nodes_checked` 与 `cpuset_node_paths_sha256` 可以不同；该变化会被记录，但本身不属于失败。Enabled-controller 拓扑、接口完整性、machine/libvirt scope 状态、非目标 non-default cpuset、目标 mask、systemd/runtime-control 状态和 effective CPU 语义仍必须符合各阶段合同。Timeout 即使随后继续执行 Runner 所属的恢复尝试，仍属于清理失败。不要手工删除 libvirt cgroup，也不要通过手工清空 `cpuset.cpus` 修复 populated 的继承 cpuset；Linux 6.8 会拒绝该转换。应使用 Runner 所属的恢复路径；该路径可以从 owned sticky partial state 继续：systemd 已清除继承的 `AllowedCPUs`，但目标 live cpuset 仍保留 shield mask，随后再执行受保护的 controller recycle。不属于 Runner 的 partial state 仍然是失败。Logical shielding 不能消除 SMT、IRQ 或 root-cgroup 干扰，因此 CV 仍失败时，需要进一步隔离后完整重跑。

## Verifier、kfunc 或清理失败

保留完整的 verifier 或 kernel log。按顺序验证 build、load、attach、workload trigger、kfunc gate、event commit、monitor invocation、output 和 context restoration，并停在第一个尚未证明的边界。

对于清理失败，在重试前保留 module references、collector processes、active hooks、status output 和 dmesg。如果上一次 teardown 留下了无法解释的 warning 或 reference，不要反复卸载模块。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
