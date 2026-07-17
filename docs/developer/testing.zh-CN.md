[English](testing.md) | 简体中文

# 测试

## 按修改行为选择测试

每个修改任务都要记录实际运行的命令、精确结果、证据路径、主动跳过的检查和最终安全状态。后续成功不能抹去先前失败；应保留首个失败边界及解决它的证据。

| 修改范围 | 最低验证要求 |
| --- | --- |
| 文档或工作流 | `make check`、`make agent-check` |
| Build/CMake/Kbuild | `make check`、`make build`；目标行为变化时增加 VM 构建/运行测试 |
| 事件表或 filler | active check、table check、build、严格 smoke、专项 payload smoke |
| Loader、控制或状态 | build、确定性检查、命令/状态测试；运行时变化时增加严格 smoke |
| kfunc、threadlet、exit hook、RCU、monitor | 在临时 Guest 中执行 VM build 和严格 smoke |
| Lua 或 Falco monitor 路径 | VM build、严格 smoke、Lua smoke 及适用的 Falco 检查 |
| 可观测性或聚合 | exporter/sidecar/config 测试、`make demo-check`；语义变化时增加运行时 showcase 验收 |
| Lua 性能方法 | 正式运行 `make lua-bench` 前先执行 `make lua-bench-smoke` |
| Sysdig 对比方法 | 正式运行 `make sysdig-bench` 前先执行 `make sysdig-bench-smoke` |

## 确定性检查

```bash
make check
make agent-check
```

这些检查覆盖源码/schema 一致性、active filler、ABI 布局和 ioctl 编号、exporter 与 analysis-sidecar 单元测试、Python/shell 语法、Markdown 链接、开发工作流元数据、Agent/Skill 结构及空白错误。它们不会加载模块，也不能证明 verifier、attach、workload 或输出行为。

事件 schema 修改还应直接运行以下检查，便于定位失败：

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

## 构建验证

```bash
make build
```

确认预期的 loader、控制工具、内核模块、monitor 和 BPF 产物已经生成。仅编译 CI 的结果只是针对所选头文件的兼容性证据，不是运行时验收。

## 严格运行时 Smoke

以下内核运行命令在物理宿主机输入，但实际在临时 Guest 内执行：

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make watermark-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make raw-output-failure-smoke VM=kmod-noble-68
make armed-stop-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

严格 smoke 应证明模块可用、`/proc/nodrop_bpf` 控制路径、BPF load/attach、kfunc 和 gate 就绪、workload 执行、新 `.buf` 中的预期输出、最终统计、干净 dmesg 及状态恢复。

`watermark-smoke` 依次让一个和两个 producer 线程保持存活，并执行两个阶段；每个阶段产生的数据都超过一个完整的 per-thread buffer。它要求 watermark 计数增长而 exit/stop 计数不变，跨阶段保持相同输出 inode 和文件前缀，最终证明 `.buf` 行数与 eBPF/threadlet emitted 计数完全相等，且丢弃与 invariant failure 均为零。

`raw-output-failure-smoke` 验证负向 ACK 路径。它会在 producer 停止时把一个已经绑定、由目标用户所有的 `.buf` 临时改为只读，要求下一次 reopen 产生 `-EIO` 和 invariant violation，但不能关闭 capture gate 或破坏目标上下文；随后恢复 `0600`，并证明 exit flush、collector disable、模块卸载和 VM 清理仍能完成。该运行按预期违反无丢失不变量，因此不能作为成功采集证据；只有在违约被明确记录且 teardown 安全时，这个负向测试才算通过。

`armed-stop-smoke` 是专项 shutdown 契约。它让一个 syscall 跨越 stop，要求第一次控制 stop 在 state 和 collector ownership 保持完整时返回 `75`，证明 enter detach 后不再接纳新 entry，再释放 syscall 并要求恰好一个 exit event。控制层 pending 表示 teardown 尚在推进，不是错误：queued-work wait 到期会报告 `EINPROGRESS`/`nodrop-bpf-drain=stop-pending`，且不修改 `last_error`。只有 completion receipt、无丢失计数、disabled kernel state 和一次 stop flush 全部验证后，重试才能成功；inflight-builder timeout 和真实错误仍然失败。

只有测试明确需要替换 Guest 中已有模块，并记录初末状态时，才使用 `ALLOW_MODULE_RELOAD=1`。

## 专项事件测试

严格 hello-world target 有意保持窄范围。文件系统、进程、网络、IPC、内存、身份、向量 I/O 和其他事件组应使用或新增 `scripts/tests/` 下的脚本。专项测试应让 payload 可确定，并断言字段语义，而不是只统计任意事件数量。

## Lua 与 Falco

monitor/Lua 行为使用：

```bash
make lua-smoke VM=kmod-noble-68
```

Lua smoke 覆盖策略传递、严格沙箱行为、生命周期和失败隔离、有界 analysis JSONL、健康计数器、包括 `showcase.lua` 在内的安装策略、多线程状态隔离、result v2 身份元数据，以及默认 `.buf` 输出保持可用。

寄存器级上下文 sentinel 需要单独运行：

```bash
make xstate-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

`xstate-smoke` 会在重复 watermark flush 和 STOP task work 中验证 raw/Lua monitor handoff。两个线程使用不同的 x87 control/status/register、MXCSR 和 XMM0-15 图案；当 AVX 与对应 XCR0 位可用时，还会覆盖 YMM upper。普通 Lua smoke 不能替代这项寄存器级证明。

这项 XSTATE 验收不覆盖 supervisor `CET_USER`。CET shadow-stack 目标必须先通过专用 SSP/上下文恢复 sentinel，才能进入已验证目标集合。当前 accepted workloads 还会在 monitor 入口保持 CPUID 启用、默认 protection key 0 可访问。CPUID-disabled 或非默认 key bootstrap 目标需要独立兼容性门禁，不能从普通 smoke 的成功结果推断支持。

每线程 monitor image 与 XSTATE area 是不同实例，但它们仍是目标共享 `mm` 中的 mappings。多线程状态隔离测试证明普通 monitor 实例不会混淆结果或保存的用户态状态；它不声称能够防护恶意兄弟线程写入、修改权限或主动替换另一个实例的 mappings。

可选 Falco 集成使用：

```bash
make -C falco_plugin test
make falco-plugin
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
```

plugin 单元/构建检查不会加载内核模块。`falco-smoke` 在禁用 Falco 自身内核驱动的情况下执行完整 Guest 链路。

## 可观测性验收

```bash
python3 -m unittest discover -s observability/aggregator -p 'test_*.py'
observability/run_analysis_acceptance.sh
make demo-check
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
```

确定性 sidecar 验收使用 fixture JSONL，可安全地在开发宿主机运行。`make demo-check` 无需加载模块即可验证 exporter/sidecar 测试和 Prometheus/Grafana 配置。`demo-runtime` 证明采集指标；`demo-showcase` 还必须证明确定性分析结果、Lua 与 sidecar 健康、两种语言的 dashboards、零丢弃、零架构不变量异常以及 Guest 状态恢复。

## Benchmark 验证

```bash
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713

make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

Lua 套件在保持原始采集范围和 `.buf` 流不变的前提下，对比仅运行 workload、原始采集、Lua 计数和分析选择四种执行模式。Sysdig 套件在 `baseline`、`nodrop-global`、`sysdig-kmod` 和 `sysdig-modern-bpf` 之间固定 system-global scope、snaplen 80、原生未压缩输出、共同 workload 矩阵和 common-event oracle。Debug Guest 只用于功能回归；正式测量必须使用对应的固定性能 Guest。详见[性能测试](benchmarking.zh-CN.md)。

Sysdig provision v2 bundle 必须包含固定的 musl/Lua monitor 构建归档和受版本控制的配方哈希。对比 smoke 与 formal 都必须从已验证 bundle materialize 这些依赖；formal 必须在 egress isolation 生效后执行，并保留 `build-dependency-materialization.json`。测试必须拒绝 traversal、link、特殊或重复 archive member、配方/归档漂移、缺失的 materialization 证据、输出树漂移，以及任何恢复 snapshot 依赖保留或网络 bootstrap 的路径。

Lua 套件要求每种模式一次 warm-up、带 seed 的平衡顺序、正式运行十次记录、保留可见失败行，并分别统计 raw/analysis 字节。结果报告 P50/P95/P99 和 CV；吞吐或 producer throughput CV 超过 5%，或 latency-P99 CV 超过 10%时，整组结果均不可判定。

正式 Lua 运行要求 source tree 为 clean。完整 Host/Guest 验收通过后，Runner 会把精确 16 文件 bundle 原子保存在 `lua-overhead/accepted-runs/<full-source-commit>/<run-id>/`；现有 `series/<environment-fingerprint>/` 仍是唯一的 regression baseline 输入。测试必须证明 `accepted-runs/` 不会被 regression 选择扫描，多次 accepted run 不会替换 series，并且 acceptance committed 前的失败或中断会删除本次 run 的 pending 或已晋升路径。

### Lua Benchmark 证据门禁

三个 NoDrop 模式都使用同一个 `targeted-workload` 选择器，该选择器由 workload 可执行文件的 Linux `comm` 生成；collector、状态查询、编排进程和无关 Guest 活动不在被测采集范围内。正式 I/O case 要求每个默认 worker 恰好完成 400,000 次 write/read 迭代；debug smoke 使用 10,000 次。正式隔离 case 要求完整执行一轮 20,000 个 sample，两个固定 CPU 的 worker 都 ready 后统一释放，保持固定的一毫秒 interval，并符合预期的 producer-off/on 行为。正式调度会先完成全部隔离 warm-up 和测量，再进入大体量 I/O 组，同时保留带 seed 的 producer 状态和 mode 平衡顺序。

### Sysdig 对比证据门禁

每个 Nginx 对比 case 都必须使用 case-owned `nginx-prefix/html/test.html`，不能直接引用共享 provision 路径。Case 与 runtime 目录必须是权限为 `0755` 的普通目录；runtime 目录和文档必须由经过认证的非 root worker 所有，`test.html` 与 `nginx.conf` 必须是权限为 `0644` 的普通文件。Wrk 启动前，`nginx.document-root.json` 必须证明 HTTP 200，并证明响应 body 的字节数与 SHA256 同时精确匹配 provision 文档和 case 副本。Wrk parser 必须确认 non-2xx/3xx response 为零且 socket error 为零；非零、重复或畸形的错误记录都会使 case 失败。

文档、配置、proof、wrk stdout 和 wrk stderr 必须保留，并在 `artifact_manifest.json` 中绑定正确 role。Completed-result 与 accepted-series 验证必须重新计算这些文件的 hash，认证 case-owned 路径和固定命令，重新解析 wrk 输出，并与 `raw_runs.tsv` 对照。历史上所有请求均为 HTTP 403 的 Nginx run 属于无效 workload 证据，必须保持排除，不能根据后续一次成功运行推断其通过。

每个 Redis 对比 case 都必须在四个模式中证明同一生命周期：在 workload cgroup 中启动 Redis，在 collector 启动前认证 ready，在采集期间执行业务请求，重新认证并停止精确的 Redis leader，证明其 case-owned Unix socket 已消失，最后才停止 collector。Readiness 证明要求 `TGID == PID`、精确 workload cgroup、稳定的 process/executable 身份，以及由 root 所有且权限精确为 `0700` 的 listener。正式执行还要求独立的 Redis-ready 文件系统 quiet 门禁在采集前达到 settled；smoke 必须保留明确的 `skipped-smoke` 证据，不能宣称执行了该门禁。

Sysdig 套件有固定的采集前噪声合同：记录、runtime-mask 并停止 `rsyslog.service` 与 `systemd-timesyncd.service`，同时保持 `syslog.socket` 不变。四种对比模式都使用相同的 inactive 服务状态。Smoke 必须恢复两个服务并证明 takeover projection 精确一致；正式运行必须保持 mask 封存，直到 Host 恢复 `clean` snapshot。服务条目缺失、多余或被篡改都属于合同失败。这个受控 Guest 边界排除了已知会无限期阻塞 drain 的 rsyslog；它不会扩大产品 wake 策略，也不承诺任意活跃 daemon 都能 bounded stop。

正式 Redis row 的 CPU total/user/system 和 I/O 值必须使用 `redis-benchmark` 业务命令紧邻前后的 cgroup 差值；`memory.peak` 必须使用业务结束后的绝对值。前后 sample 和 row 语义都是必需证据，不能用完整 service 生命周期 cgroup 总量替代这些业务窗口字段。

NoDrop stop pending 必须把 enter/exit armed-map 证据与 queued same-thread task-work 完成分开。Armed map 为空只证明 enter/exit 配对。对于多 TID 集合，runner 最长只读采样三秒；map/BTF/owner 身份必须稳定，集合只能缩小。稳定余项会进入零唤醒 `passive-pending`，绝不能 broad wake。其 `pending_reason` 必须以确定性方式写明最终未解决 TID 数量，其他 status 禁止携带该字段。Singleton 只能使用现有经过精确认证的有界 journald adapter。

Phase-2 journald wake 测试除了观察 STOP ioctl，还必须取得队列穿越证明。经过认证的 journald wait rearm 后，测试会建立一份完整的 `collector.log` baseline；其中必须包含且只包含一个 `nodrop-bpf-drain=sys-exit-detached` marker，并且没有 `retry error=` 行。随后必须观察到 baseline 之后新追加的 `nodrop-bpf-drain=stop-pending`，从而证明某个 STOP epoch 已经过 `__proc_queue_stop_flush`。`post_stop_queue_proof` 会保留 baseline，以及截至该 marker 的 prefix 行数、字节数和 SHA256。日志替换或截断、prefix 改写、marker 缺失或顺序错误，以及 retry-error 行都会 fail closed。

随后测试会重新认证同一 collector PID/start ticks、executable identity、control FD、STOP request 和 `/proc/nodrop_bpf` path。Task state 与 `wchan` 仍是诊断字段；不能仅凭 `wchan` 名称授权 datagram，也不能把它作为 stable identity 比较。发送前，测试必须再次证明 armed map 为空且 map/BTF 身份不变，并重新认证最终 journald task 和 wait resource。如果 collector 在任一检查点自然完成，wake path 不发送 phase-2 datagram，并继续执行最终 completion/receipt 验证；任何 stable-identity 漂移都会 fail closed。

Collector settle 证据必须使用 `nodrop.collector.drain-settle/v2`。它为 `armed_pairing` 和 `stop_and_receipt` 分别提供最长 180 秒、绑定身份的独立绝对预算：第一阶段只有在同一个 `collector.log` 中观察到精确的 sys-exit-detached marker 后才结束，随后仅允许单向转换，并为 collector 退出、匹配的 disabled receipt 与 live state 启动全新的第二阶段预算。Sample 必须标明 phase、总 elapsed 和阶段内 elapsed；artifact 必须保留两个阶段的预算与 elapsed 值、`collector_log`、`sys_exit_detached_line`、`sys_exit_detached_prefix_bytes`、`sys_exit_detached_prefix_sha256` 和 `timeout_phase`。验证会独立重新计算完整 marker 行的行号、截至换行符的 prefix 字节数和 prefix SHA256，将其重新绑定到最终经过 hash 绑定的日志。PID/start/run 身份漂移、阶段回退、late result，或任一 deadline 之后才完成都会失败，且不能被追认。该 settle 转换不会取代或放宽上文现有的 phase-2 queue proof。

Queued-work STOP wait 可以返回 `EINPROGRESS` 并输出 `nodrop-bpf-drain=stop-pending`，同时不修改 `last_error`；这是有记录的进度。Inflight-builder timeout 和真实错误仍然失败，collector 日志中出现任何 `retry error=` 行也必须拒绝 case。验收要求 pending duration/progress count、每次尝试的 drain evidence、v2 `collector.drain-settle.json`、`nodrop.stop-liveness.json`、匹配的 disabled completion receipt 与 live state、零 drop/invariant counter，以及 raw 换行总数精确等于 `threadlet_emitted`。任何测试或公开结果都不得根据五秒 progress interval 推断固定停机延迟。

### 共享正式证据门禁

正式 cgroup 证据必须证明 `cpu`、`memory`、`io` 在 mount → project → case 三层启用并验证，同时提供 16 个非负整数 workload/collector 字段。Controller 文件缺失或畸形、writeback quiet-state 失败、cgroup 清理失败或强制使用 `cgroup.kill`，都会使运行失败。

正式环境隔离同样是硬门禁。Guest 会先 mask 并 settle timer/scheduler 触发源，再让已经运行的 trigger service 保持未 mask 并自然结束；只有 trigger、lock 和真实 package worker 都 quiescent 后，才 mask trigger service 并执行最终全 unit 检查。全部 timer 及 takeover 时处于 active 的 scheduler 都必须在 30 秒内以 250 毫秒间隔连续两个 sample 保持 inactive、mask 生效且没有 pending job；套件还必须通过 180 秒/八 sample 文件系统门禁。Timer discovery 必须合并 concrete unit file 与全部 loaded concrete timer instance，单独记录未实例化 template 定义，并在 inventory 畸形时失败，不能查询 `name@.timer`。状态查询必须以零返回并包含全部必需 property；partial/非零响应、已选 unit 消失、命令 timeout 和 late success 都会 fail-closed。即使 `JobType` 缺失，非空的 unit 级 `Job` 仍表示 unsettled。Package quiescence 会让 trigger 状态、`fuser` 和进程角色查询共享一个 180 秒 deadline。只有精确的 `unattended-upgrade-shutdown --wait-for-signal` service-cgroup 角色属于 benign；任何近似项和真实 worker 即使 write bytes 为零也仍然阻塞，完整 argv 不会被保留。只允许对 timer/scheduler unit 执行一次受控 daemon-reload/stop 重试，而且必须共享同一个剩余 30 秒预算。Takeover 时 active、随后进入 systemd 锁存 `failed` 状态的 timer 或原本 active 的 scheduler 可以执行一次有界 `reset-failed`；之后仍必须产生两个真实 inactive sample，takeover 前已经 failed 的 unit 或 trigger service 绝不能被 reset。Trigger service 绝不能被 stop、kill 或 reset。`activation_sequence`、`inactive_settle` 和完整 `active_attempt` 都属于必需证据，失败路径同样必须保存。

有界 `live` 恢复会保留完整的原始 takeover projection，只会针对一种经过认证的 systemd 瞬态派生不同目标：某个 present、loaded 且 active 的 `.timer` 在 takeover 时被捕获为 `sub_state=running`，并且至少一个列出的 trigger service 被捕获为 present、loaded 且 `active` 或 `activating`。该 trigger 自然 quiesce 后，这个 timer 的精确目标是 `active/waiting`。证据会记录原始与目标 hash，timer、原始/预期状态、已认证 trigger 状态和规范化原因。比较时不会规范化 sample；观测到的 timer 必须真实处于 `active/waiting`。其他每个 field/state 和 runtime mask 仍必须精确一致，trigger service 必须 inactive，job 必须为空，daemon-reload 状态必须干净，并且必须在单一绝对 180 秒 deadline 前获得连续两个精确匹配的 sample。Late result 仍属于失败。最后一次 `snapd.snap-repair.service` 查询跨过 deadline 不是 snapd 特例，也不会改变任何门禁。

正式 Sysdig 网络隔离是独立的强制门禁。Runner 必须只在源码/工具 handoff 完成后安装专用 nftables policy，使用阻断 probe 证明 IPv4 与 IPv6 reject counter 都发生增长，同时保留 loopback 和精确认证的 SSH 管理通道；运行后、handoff 紧前以及最后一个 Guest 命令中都必须验证 live policy 未变化。结果 manifest/fingerprint、pre-handoff 证据和 Sysdig v1 attestation 必须绑定同一 policy。Smoke 只能报告 `not-required-smoke`；缺少 `nft`、出现 ownership 冲突、语法不受支持、probe 失败、SSH peer 漂移或 ruleset/counter 漂移都会 fail-closed。

正式运行的 `guest-noise-control.json` 必须使用 schema `nodrop.benchmark.guest-noise-control/v2`，最终进入 `handoff-ready`，并报告 `awaiting-host-revert`，不能 unmask 或 restart maintenance unit。Manifest 必须记录 `runtime_evidence_disposition=provisional-awaiting-host-revert`。Host pre-restore 证据稳定后，最后一次只读 SSH verifier 必须生成状态为 `verified` 的 `guest-handoff.pre-revert.json`；这是最后一个 Guest 命令。随后 Runner 在需要时 destroy domain、还原 `clean`、证明最终状态为 `shut off` 且 VM/snapshot 身份精确一致，并写入状态为 `restored-by-clean-snapshot` 的 `guest-restoration.json`。直接 Guest 和非正式 smoke 执行则保留默认的有界 `live` 恢复及其 `restore_settle`；该路径不能生成正式性能证据。

`runtime_evidence_disposition` 根据观测到的 noise 证据派生，而不是根据配置的分支：精确的 live 恢复得到 `restored`，有效且已封存的 deferred handoff 得到 `provisional-awaiting-host-revert`，失败、不完整或不匹配的证据得到 `not-accepted`。非 deferred 运行只有在 live 证据精确时才能宣称已恢复。该 disposition 不决定 `accepted_baseline_eligible`：Guest candidate eligibility 仍独立要求 suite 完成、完整 formal contract、cgroup/filesystem 门禁和可接受的 runtime 证据。Deferred handoff 之后，最终 baseline 晋升还必须另外通过 outer Host 恢复和 attestation 门禁。

Host 必须证明 `system.slice`、`user.slice`、`init.scope` 的 before/active/pre-restore/after logical-CPU shielding，保持 `machine.slice` 的 CPU 控制状态不变，并拒绝无关的非默认 cpuset 状态。VM 活动期间只能接受一个与 plan v2 `vm_name` 匹配的 libvirt scope，并且完整 machine-scope inventory、层级与 `emulator`/`vcpuN` mask 都必须和 domain pinning 精确一致；名称、mask、子项错误，出现额外或 default scope、`iothread` 都会验证失败。Host 的全部 systemctl 操作默认都有五秒硬边界，全部 virsh 操作默认有十秒硬边界并保存 phase/result 证据。VM 停止后，Runner 会最多轮询 10 秒、间隔 100 毫秒等待 restore readiness，每次查询只能使用剩余预算并拒绝 late success；它会保留 `host-cpu-shield.restore-ready.json` 及其 `.settle.json` sidecar，然后恢复继承或显式 live cpuset 及 runtime-control 表示。恢复可以从 Runner 所属的 sticky partial state 重入：systemd 已清除继承的 `AllowedCPUs`，但目标 live cpuset 仍保留 shield mask。每份 snapshot 都会记录 cpuset node-set count 和 path digest；默认值瞬态 cgroup 的自然增删属于证据，不属于恢复失败。Enabled-controller 拓扑、接口完整性、machine/libvirt scope 状态、非目标 non-default cpuset、目标 mask、systemd/runtime-control 状态和 effective CPU 仍必须在语义上精确恢复。Virsh 失败必须把 cleanup 标记为失败，但不能跳过后续 governor/shield 恢复。证据缺失、与安全相关的漂移、settle timeout、语义恢复不一致或出现意外 writer，都会使正式运行无效。

正式存储检查同样是硬门禁。Guest 会根据 mode、workload、warm-up、重复次数、重试、固定工作量、10% 余量、最大 case 预留、辅助空间和 5 GiB reserve 动态计算剩余矩阵预算；当前默认完整矩阵要求 25,123,841,536 bytes（23.40 GiB）可用空间。Host 会按文件系统归并 VM 镜像、结果副本和 pending baseline；三者同盘时当前要求 44,946,082,816 bytes（41.86 GiB）。Rsync 前还会使用 Guest 结果的实际大小再次检查。Manifest 和 Host runner 会保留三个预算阶段的证据。

Workload 退出后，非 baseline case 必须在 collector 继续运行时生成连续两组相同的完整 status/statistics 数据。停止 collector 时必须验证匹配的 completion receipt 和 live disabled state，settled counter 不得变化，且该 case 所有 `.buf` 文件的换行总数必须等于 `threadlet_emitted`。这些检查是验收门禁，不是可选诊断项。

Accepted-series validator 还必须使用精确固定 argv grammar 和认证后的路径后缀解析每条 collector command。仅检查 token 是否存在远远不够：重复 control、NoDrop control 重排或缺失、targeted selector、executable 漂移、旧 Sysdig `--bpf`、压缩或尾随 event filter 都必须被拒绝。

正式内部结果只有在 `nodrop-perf-68` 生成 accepted `nodrop.benchmark.runner-attestation/v2` 后才能使用；正式对比要求 `nodrop-compare-68` 和 `nodrop.benchmark.sysdig-runner-attestation/v1`。新 baseline 会保留在隐藏 pending 目录，并沿固定状态链从 Guest active 推进到 `handoff-ready` / `awaiting-host-revert`、Host pre-revert `verified`，再到 `restored-by-clean-snapshot`。Guest/module/BPF 清理、Host governor 与 CPU shield 恢复、源码 snapshot 和工具 artifact digest、Host 安全检查、套件专用精确 bundle 以及 conclusive block 必须全部通过，之后才能原子晋升。Debug Guest、smoke、dirty-source 和 partial 结果只能作为回归或诊断证据。

## 必需证据

运行时测试应保存或记录：

- commit 与 dirty 状态、Guest 内核/config 和工具链；
- VM 与快照、精确命令和环境覆盖项；
- 初末模块、collector、BPF、taint 和 VM 状态；
- 状态 JSON、相关 verifier 输出、dmesg delta 和输出样本；
- 适用时的 benchmark manifest、raw rows、summaries、comparisons、invariant violations、common-event oracle、artifact inventory 和每 case 日志；
- Nginx 对比 row 的 case-owned 文档/配置、`nginx.document-root.json`、HTTP 200 与 body identity proof，以及 wrk stdout/stderr；
- Redis 对比 row 的 ready/stop 证明、独立 pre-capture quiet 证据和业务窗口 cgroup 证据；
- NoDrop armed-pairing/passive-pending drain 证明、pending duration/progress count、身份绑定的 `collector.drain-settle.json`、绑定 baseline/prefix 的 `post_stop_queue_proof`、`nodrop.stop-liveness.json`、completion receipt/disabled state 和精确 raw-line/threadlet 守恒；
- 正式 benchmark 的 settled status/statistics pairs、raw artifact 行数/字节/hash inventory、源码 snapshot 证据、封存 Guest handoff、`guest-restoration.json` 和 runner attestation；
- 持久化日志/产物目录及结果；
- 每个跳过的测试及原因。

每个 NoDrop 运行时或 benchmark case 都要求所有丢弃类别和架构不变量异常保持为零，否则即违背无丢失契约并失败。Lua case 还要求 ready、`events_seen == events_processed`、无 Lua/result 错误且结果输出合法。证据不完整时应标记为 `failed` 或 `unknown`。不得依据其他模式或后续一次成功运行推断本次通过。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
