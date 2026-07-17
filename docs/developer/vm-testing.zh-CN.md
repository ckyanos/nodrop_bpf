[English](vm-testing.md) | 简体中文

# VM 测试

## 安全边界

不得在物理宿主机加载实验版 NoDrop 模块、attach 项目 BPF 程序或注入 crash。`insmod`、`rmmod nodrop_bpf` 和 `modprobe -r nodrop_bpf` 只能在临时 Guest 内执行。

在物理宿主机上使用 VM-backed Make 目标。`guest-` 前缀目标是受 guard 保护的 Guest 内部入口，不要从宿主机直接调用。

## 标准入口

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make watermark-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make raw-output-failure-smoke VM=kmod-noble-68
make armed-stop-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make xstate-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
make sysdig-bench-provision VM=nodrop-compare-68
make sysdig-bench-smoke VM=nodrop-compare-68
make sysdig-bench VM=nodrop-compare-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

只选择修改范围需要的目标。纯构建或确定性检查通常不需要 VM，除非修改影响内核选择或 Guest provisioning。

## Debug 与性能 Guests

`kmod-noble-68` 是一次性 debug Guest，用于 build、严格采集、Lua/Falco、可观测性、showcase 和短时 benchmark 回归检查。其默认 2-vCPU/4-GiB 拓扑不能作为正式性能结论的来源。

`nodrop-perf-68` 是专用的 Ubuntu 24.04/kernel 6.8 性能 Guest，具有 4 vCPU、8 GiB RAM、固定 vCPU pinning、受控 storage/governor 设置和 clean snapshot。正式 Lua benchmark 必须记录并匹配环境指纹；kernel、toolchain、topology、governor、storage、workload 或 capture scope 变化时，应建立新的结果系列。

`nodrop-compare-68` 是独立的 Sysdig 对比 Guest，使用相同的 kernel、CPU、内存、pinning、governor 和 clean-snapshot 合约。传入的不可变 provision v2 bundle 包含哈希锁定的 Sysdig 0.41.4 kmod、启用 modern-BPF 的 Sysdig binary、Nginx/wrk/Redis workload binary 及对应仓库归档身份，还包含构建 NoDrop monitor 所需的固定 musl/Lua 源码输入和受版本控制的配方。Provision 可以联网，正式运行不得联网。

## Runner 生命周期

VM runner 负责：

1. 确认所选 Guest 处于可复用状态；
2. 恢复指定快照（默认 `clean`）；
3. 启动 Guest 并解析 DHCP lease；
4. 正式 benchmark 传输唯一的哈希源码 snapshot，其他 action 同步当前 worktree；
5. 运行受 guard 保护的 Guest 目标；
6. 收集 metadata、stdout/stderr、状态、dmesg 和测试产物；
7. 正式运行中，在记录 Host pre-restore 证据后执行最后一次只读 Guest verifier；
8. 在需要时 destroy domain、还原请求的 snapshot，并让 Guest 回到干净、已知状态；
9. 写入 `guest-restoration.json` 并恢复 Host 所属控制；
10. 只有完成清理和 runner attestation 后，才晋升正式 accepted baseline。

对于可能造成 panic、deadlock、上下文恢复失败、callback 泄漏或无法卸载的修改，首次执行必须使用可恢复快照。

## 正式 Benchmark Runner 契约

只有 `make lua-bench VM=nodrop-perf-68` 能生成正式内部开销证据，只有 `make sysdig-bench VM=nodrop-compare-68` 能生成正式对比证据。Runner 会拒绝不同 VM、非 `clean` snapshot、非 `performance` governor 请求、`KEEP_VM_ON_FAILURE=1`、任意并发运行的 VM、dirty formal source，以及未提供 Linux 6.8、恰好 4 vCPU 和预期内存的 Guest。Host 证据还必须证明静态且互不重叠的单 CPU vCPU pin、独立的 emulator pin、host-passthrough CPU mode、恰好 8 GiB 配置内存，以及所有可用 governor control 都为 `performance`。

正式 runner 只打包一次源码，记录 commit 和 clean 状态，并要求 tar snapshot SHA256 在传输前、传输后和 Guest 内完全相同。Lua Guest 完成四个模式、三个 workload 和至少十次记录重复，并保持固定 targeted-workload 合约。Sysdig Guest 完成四个 system-global 模式和五个逻辑 workload row，离线验证固定对比 artifact，并将正式 retry 固定为零。每个 NoDrop case 都在 workload 退出后得到连续两组相同的 settled status/statistics snapshot，验证匹配的 completion receipt 和 disabled kernel state，并证明 raw `.buf` 行数等于 `threadlet_emitted`；oracle case 还要求 common-event ratio 为 1.0。

正式 Sysdig action 会在全部源码、Host-environment 和不可变 bundle 传输完成后强制离线执行。Runner 安装归属于本次 run 的 `inet` nftables output chain，只允许 loopback 以及到精确 SSH peer 的 established/related 流量，其余 IPv4/IPv6 egress 都经过命名 counter 后被拒绝，并使用阻断 probe 证明两个 counter 都发生增长。同一 ruleset 会在安装后、封存 handoff 前以及最后一个 Guest 命令中验证。该 policy 不执行 live restore，而是一直保留到还原 `clean` snapshot。证据缺失或变化、管理身份丢失都会使 Sysdig v1 attestation 无效，同时不改变 Lua v2 文件合同。

该 egress barrier 生效后，Runner 会从已验证的本地 bundle 安全 materialize musl 与 Lua，按仓库根目录生成 `monitor/musl.specs`，重新验证安装树，并把 `build-dependency-materialization.json` 传给 Guest suite。对比 smoke 使用同一 materializer 路径，但不宣称 formal egress 证据。Runner 禁止从 `clean` 保留 ignored 依赖树、在 formal action 中调用 `getmusl.sh`/`getlua.sh`，也禁止任何网络 fallback。

每个 Sysdig Nginx case 都会在 case 目录内创建自己的 `nginx-prefix/html/test.html` 和配置。Runtime 目录必须保持 `0755`，文档与配置必须保持 `0644`；wrk 之前的 probe 必须证明 HTTP 200，并精确验证 body 字节数与 SHA256。Case 会把 `nginx.document-root.json`、文档、配置和 wrk 日志作为经过认证的 artifact 保留。Completed-result 和 accepted-series 验证会重复这些检查，并拒绝任何 non-2xx/3xx response、socket error、引用共享 bundle 的 document root，以及过期或被修改的 proof。早期全量 403 的 Nginx 结果无效，不能进入正式 series。

Redis case 在所有模式中都会围绕采集增加精确 service 边界。Runner 在 workload cgroup 中启动 Redis，在 collector 启动前认证 ready 状态，并证明 `TGID == PID`、精确 cgroup 身份、稳定 executable/启动身份，以及唯一的 root-owned `0700` case socket。正式运行随后要求 `redis.pre-capture-filesystem-settle.json` 状态为 `settled`；smoke 保留同一 artifact，并把状态记录为 `skipped-smoke`。业务请求全部在采集区间内执行。停止 collector 前，runner 会重新认证并终止同一个 Redis leader，并证明 process 与 Unix socket 均已消失。

正式 Redis row 的 CPU total/user/system 与 I/O 字段来自业务命令前后的 cgroup counter 差值，而 `memory.peak` 使用业务结束后的绝对值。`redis.business-cgroup.json`、`redis.service.ready.json` 和 `redis.service.stop.json` 会保存测量窗口与身份边界。

NoDrop 全局停止把 armed map 作为 enter/exit 配对证据，而不是全部 queued same-thread task work 已完成的证明。多 TID map 只进行三秒只读采样：map/BTF/owner 身份必须保持稳定，TID 集合必须单调不增。稳定余项会成为零唤醒 `passive-pending`，绝不授权 broad wake。其确定性 `pending_reason` 必须包含精确的最终未解决 TID 数量，并且在其他所有 status 中都必须缺失。Singleton 只能进入经过精确认证的有界 journald adapter。

`collector.drain-settle.json` 使用 `nodrop.collector.drain-settle/v2` 和两个最长各 180 秒、绑定身份的绝对预算。`armed_pairing` 等待同一个 case-owned `collector.log` 中精确的 sys-exit-detached marker；随后只允许单向转换，并为 collector 退出、匹配的 disabled receipt 与一致的 live state 启动全新的 `stop_and_receipt` 预算。证据会保留两个阶段的预算与 elapsed 值、`collector_log`、`sys_exit_detached_line`、`sys_exit_detached_prefix_bytes`、`sys_exit_detached_prefix_sha256`、`timeout_phase`，以及包含 phase、总/阶段内 elapsed、collector state、receipt readiness 和 marker-observed state 的 sample。Validator 会检查记录的行号，并重新计算截至该行换行符的 prefix 字节数和 SHA256，将完整 marker 行独立重新绑定到最终经过 hash 绑定的 `collector.log`。Collector PID/start ticks/run ID 必须保持稳定。即使 collector 随后完成，阶段超时仍然保持失败。现有 phase-2 `post_stop_queue_proof` 与 singleton wake 授权保持不变，并与该 settle 状态转换相互独立。

对于 adapter 的 phase-2 journald nudge，STOP ioctl sample 及其 `wchan` 不足以构成授权。Journald 在经过认证的 epoll resource 上 rearm 后，runner 会建立一份完整的 `collector.log` baseline；其中必须包含且只包含一个 `nodrop-bpf-drain=sys-exit-detached` marker，并且没有 `retry error=` 行。随后必须看到 baseline 之后新追加的 `nodrop-bpf-drain=stop-pending`，从而证明某个 STOP epoch 已经穿过 `__proc_queue_stop_flush`。保留的 `post_stop_queue_proof` 会绑定 baseline，以及截至新 marker 的 prefix 行数、字节数和 SHA256。日志替换、截断、prefix 改写、marker 缺失或顺序错误，以及 retry-error 行都会 fail closed。

接着 runner 会重新认证同一 collector PID/start ticks、executable identity、control FD、request 和 control path 上的 STOP ioctl。Task state 与 `wchan` 只保留用于诊断；`wchan` 值不是 stable-identity 比较字段。最终门禁是 armed map 保持相同身份且为空，并重新证明同一 journald task 和 wait resource，之后才发送零字节 datagram。如果 collector 在任一发送检查点前自然完成，则不发送 phase-2 datagram。

内核五秒 queued-work wait 到期时返回 `EINPROGRESS`，输出 `nodrop-bpf-drain=stop-pending`，且不更新 `last_error`；inflight-builder timeout 和真实错误仍然失败。只要 collector 出现任何 `retry error=` 行，`nodrop.stop-liveness.json` 就会拒绝该 case，无论后续 receipt 是否成功。证据必须保留 pending duration/progress count、每次尝试的 drain 文件、`collector.drain-settle.json`、receipt/disabled state，以及独立的 `.buf` raw-line 精确等于 `threadlet_emitted` 门禁。这是进度与证据合同，不是固定停机延迟保证。

正式 cgroup 证据必须验证 mount、project 和 case controller chain 中的 `cpu`、`memory`、`io`，并提供全部 16 个非负整数 workload/collector 字段，同时遵守上面的 Redis 业务窗口语义。Runner 还要求每 case 开始前满足文件系统 writeback quiet state，并保留 Host governor before/active/after 文件；after 文件必须与初始状态完全相同。

正式 Guest 启动前，runner 会记录 `guest-disk-plan.json`。Lua 套件继续使用动态剩余矩阵估算器，当前默认要求为 25,123,841,536 bytes。Sysdig 套件使用单 case 高水位合同：实际分配 5 GiB cleanup reserve 前要求 14 GiB，reserve 激活期间要求 9 GiB。当前 Host 单文件系统布局下，Sysdig 初始预算为 29 GiB，覆盖 qcow2 增长、一个失败结果副本、一个 accepted series 和 reserve 空间。`host-disk-budget.json` 记录按文件系统归并后的决策。Rsync 前，runner 会用 Guest 实际结果字节替换估算并再次检查；VM 还原后记录 completion 可用空间。

直接执行 `make guest-lua-bench` 和非正式 smoke 时，默认使用有界 `live` 噪声恢复。它会保留原始 takeover projection 及其 hash，然后派生恢复目标，且只允许一种规范化：某个 present、loaded 且 active 的 `.timer` 在 takeover 时处于瞬态 `sub_state=running`，只有当它列出的某个 trigger service 在 takeover 时被认证为 present、loaded 且 `active` 或 `activating`，并且随后自然 quiesce 时，才可以把 `active/waiting` 作为目标。规范化证据会记录 timer、原始和预期状态、已认证 trigger 状态、原因，以及原始/目标 hash。观测状态不会被规范化，而是必须真实进入 `active/waiting`。其他每个 field/state 和 mask 都仍必须精确一致；trigger 必须 inactive，job 必须为空，daemon-reload 状态必须干净。`restore_settle` 要求在单一绝对 180 秒 deadline 内得到连续两个精确匹配的 sample，并拒绝 late result。`snapd.snap-repair.service` 查询跨过该 deadline 不属于特例，也不会改变目标或 deadline。

只有正式 outer runner 可以请求 `host-clean-snapshot`。在该模式下，Guest 会保留 Runner 所属 runtime mask，把 `guest-noise-control.json` 封存为 `handoff-ready` / `awaiting-host-revert`，并在 manifest 中记录 `runtime_evidence_disposition=provisional-awaiting-host-revert`；Guest 不会宣称已经恢复。

Manifest 会对实际达成的证据进行分类：精确 live 恢复为 `restored`，有效且已封存的 deferred handoff 为 `provisional-awaiting-host-revert`，失败、不完整或不匹配的 restore 为 `not-accepted`。仅仅走非 deferred 路径不能产生 `restored`。该分类与 baseline eligibility 保持独立；晋升前仍必须通过 suite completed 状态以及所有正式 runtime、filesystem、Host 恢复和 attestation 门禁。

Guest 返回的完整 baseline candidate 会先复制到目标文件系统中的隐藏 pending 目录。记录 Host pre-restore 证据后，outer runner 会执行最后一次只读 SSH，重新验证全部已选 unit、Runner 所属 mask、pending-job/reload/package 门禁和封存的 quiet projection。生成的 `guest-handoff.pre-revert.json` 必须为 `verified`，且这次调用是最后一个 Guest 命令。随后 Runner 在需要时 destroy domain、还原 `clean`、不执行第二次启动，证明 VM/snapshot 身份精确一致且最终状态为 `shut off`，并写入状态为 `restored-by-clean-snapshot` 的 `guest-restoration.json`。

Host CPU shield 恢复比较的是安全语义，而不是要求原始 cgroup node set 逐字节一致。Before、readiness 和 after snapshot 仍会记录 `cpuset_nodes_checked` 与 `cpuset_node_paths_sha256`，但 cpuset 值为默认状态的瞬态 cgroup 自然增删不属于恢复失败。Enabled-controller 拓扑、完整 cpuset 接口、machine/libvirt scope 状态、全部非目标 non-default cpuset、目标 mask、systemd/runtime-control 表示和 effective CPU 值仍是严格门禁。Cleanup 还可以从 Runner 所属的 sticky partial state 重入：systemd 已经清除继承的 `AllowedCPUs`，但目标 live cpuset 仍保留 shield mask；任何不属于 Runner 的中间状态都会 fail-closed。

Guest/module/BPF、Host governor、CPU shield、磁盘和 Host 安全检查通过后，Lua runner 写入 `nodrop.benchmark.runner-attestation/v2`；环境 baseline 与 current-run 副本都保持现有精确 16 文件合同。只有缺少对应 immutable regression series 时，才创建 `series/<environment-fingerprint>/`。每次 clean formal run 还会单独晋升到 `accepted-runs/<full-source-commit>/<run-id>/`；该路径可以直接用于公开结果发布，但永不参与 regression 选择。对比 runner 写入 `nodrop.benchmark.sysdig-runner-attestation/v1`，哈希绑定 Guest 结果与 artifact inventory、固定工具与构建输入身份，以及共享的 Host/source/governor/shield/restoration 证据。只有匹配的固定 bundle 验证通过后，才允许原子 no-replace rename。Acceptance committed 前的失败或中断会删除 pending 状态以及本次失败运行拥有的 current-run 路径；缺少套件专用 attestation 的 bundle 无效。

## 常用控制项

| 变量 | 用途 |
| --- | --- |
| `VM` | libvirt domain，默认为 `kmod-noble-68` |
| `VM_SNAPSHOT` | 要恢复的快照，默认为 `clean` |
| `GUEST_USER` | Guest 内 SSH 用户 |
| `LAB_ROOT` | 持久化 lab metadata/log 根目录 |
| `SSH_KEY` | runner 使用的私钥，不得提交 |
| `VM_TIMEOUT` | 编排超时 |
| `KEEP_VM_ON_FAILURE=1` | 为有计划的人工排查保留失败 Guest 运行状态 |
| `ALLOW_MODULE_RELOAD=1` | 允许验收流程替换 Guest 中已有模块 |
| `DEMO_HOLD_SEC` | 在清理前保持 showcase dashboards 可访问的时长 |
| `BENCH_REPEATS` | Lua 性能套件的正式重复次数 |
| `BENCH_SEED` | 可复现的平衡模式顺序 seed |
| `BENCH_GOVERNOR` | 请求的 Host governor；正式 Lua 运行要求 `performance` |
| `BENCH_ACCEPTED_BASELINE` | 显式指定用于对比的不可变 baseline 或 baseline catalog |
| `BENCH_WRITE_ACCEPTED_BASELINE` | 显式指定新 baseline 目标；该路径不得已存在 |

只有在记录其内容和用途后才使用 `falco-clean` 等预配置快照；`clean` 保持为通用基线。

## 失败处理

默认应让 runner 收集证据并关闭 Guest。只有有人会立即检查时才设置 `KEEP_VM_ON_FAILURE=1`：

```bash
make smoke VM=kmod-noble-68 KEEP_VM_ON_FAILURE=1
```

下一次自动化不得静默复用仍在运行的失败 Guest。人工排查后，应终止当前任务创建的进程、保留证据、按需关机/销毁 Guest，并在恢复自动化前还原 clean 快照。

人工 SSH 时，使用 VM lease 以及配置的 `GUEST_USER`/`SSH_KEY`，并保持严格 host-key 检查。只有确认 shell 位于 Guest 内后，才可执行模块生命周期命令。

## 运行时证据

每次生命周期测试前后记录：

- VM domain、快照、Guest IP 身份、内核 release/config 和工具链；
- 复制进 Guest 的仓库 commit 和 dirty 状态；
- 模块 srcversion、collector 和 BPF attach 状态；
- 适用时的宿主机和 Guest taint；
- 状态 JSON 和相关输出文件样本；
- 运行 showcase 时的 analysis snapshot/metrics 和 dashboard 验收；
- 性能测量时的 benchmark manifest、raw/summary tables、invariant violations、每 case 日志和清理结果；
- Lua 性能 case 的 settled status/statistics 证据、raw artifact 行数/字节/SHA256 inventory 和源码 snapshot 证据；
- Sysdig Nginx case 的 case-owned 文档/配置、HTTP/body identity proof、wrk 错误证据和 accepted-series 重验；
- 验证 shutdown 时的 armed-stop pending/disabled status、armed-pairing 与 passive-pending 证据（包括确定性的未解决 TID `pending_reason`）、pending duration/progress count、使用时的 authenticated singleton wake proof 和绑定 baseline/prefix 的 `post_stop_queue_proof`、包含两个阶段预算/elapsed 值、timeout phase 及最终 `collector.log` 行号/字节/SHA256 绑定的身份绑定 v2 `collector.drain-settle.json`、completion receipt 和 `nodrop.stop-liveness.json`；
- watermark ready/phase/settled status、每 TID 的 inode/size/line/hash 快照、文件前缀保持、flush 增量以及最终 raw/counter 守恒；
- raw-output failure 的 status/process/file 快照、唯一预期的未确认 handoff warning、恢复后的 exit 文件增长、collector disable 和模块卸载；
- 正式 cgroup controller/字段证据、每 case writeback quiet state、Redis ready/stop 身份与 pre-capture quiet 证据、Redis 业务窗口 cgroup 差值及业务结束后的 `memory.peak`，以及 Host governor before/active/after 文件；
- Guest/Host disk-plan 证据、initial/pre-rsync/completion 容量阶段，以及 Guest 结果实际字节数；
- 正式运行中的封存 `guest-noise-control.json`、`guest-handoff.pre-revert.json` 和 `guest-restoration.json`；
- schema v2 `runner-attestation.json`、其精确 16 文件 bundle 和晋升后的最终 accepted-baseline 路径；
- verifier 日志或首个失败阶段；
- 有界 dmesg 区间，包括 warning；
- 最终模块/collector 状态及 VM 是否已关机。

如果模块引用、hook、collector、临时 mount 或 Guest 本身仍意外处于活动状态，不得把清理报告为成功。

正式性能运行必须保留失败行；只有保存行数、字节计数、hash、canonical parsing 和所需证据后，才可删除大型原始 `.buf` 或 `.scap` capture。内部数字只能来自 `nodrop-perf-68`，对比数字只能来自 `nodrop-compare-68`；`kmod-noble-68` 结果属于回归证据。NoDrop 运行时验收要求所有丢弃类别和架构不变量异常保持为零，不出现 collector `retry error=` 行，具备身份绑定的 drain/settle/receipt/disabled 证据，并满足精确 raw-line/threadlet 守恒。较长的 queued-work 自然 resume 只有在两个已记录的 drain-settle 阶段预算都通过时才有效；任一 deadline 之后的完成只属于诊断证据，不能表述为固定 stop latency 或 accepted 结果。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
