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
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make demo-showcase VM=kmod-noble-68 DEMO_HOLD_SEC=300 \
  ALLOW_MODULE_RELOAD=1
make bench-smoke VM=kmod-noble-68
make lua-bench-smoke VM=kmod-noble-68
make lua-bench-noise-smoke VM=nodrop-perf-68 VM_SNAPSHOT=clean
make lua-bench VM=nodrop-perf-68 \
  BENCH_REPEATS=10 BENCH_SEED=20260713
```

只选择修改范围需要的目标。纯构建或确定性检查通常不需要 VM，除非修改影响内核选择或 Guest provisioning。

## Debug 与性能 Guests

`kmod-noble-68` 是一次性 debug Guest，用于 build、严格采集、Lua/Falco、可观测性、showcase 和短时 benchmark 回归检查。其默认 2-vCPU/4-GiB 拓扑不能作为正式性能结论的来源。

`nodrop-perf-68` 是专用的 Ubuntu 24.04/kernel 6.8 性能 Guest，具有 4 vCPU、8 GiB RAM、固定 vCPU pinning、受控 storage/governor 设置和 clean snapshot。正式 Lua benchmark 必须记录并匹配环境指纹；kernel、toolchain、topology、governor、storage、workload 或 capture scope 变化时，应建立新的结果系列。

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

只有 `make lua-bench VM=nodrop-perf-68` 能生成正式 Lua 性能证据。Runner 会拒绝不同 VM、非 `clean` snapshot、非 `performance` governor 请求、`KEEP_VM_ON_FAILURE=1`、任意并发运行的 VM，以及未提供 Linux 6.8、恰好 4 vCPU 和预期内存的正式 Guest。Host 证据还必须证明静态且互不重叠的单 CPU vCPU pin、独立的 emulator pin、host-passthrough CPU mode、恰好 8 GiB 配置内存，以及所有可用 governor control 都为 `performance`。

正式 runner 只打包一次源码，记录 commit 和 dirty 状态，并要求 tar snapshot SHA256 在传输前、传输后和 Guest 内完全相同。Guest 必须完成全部四个模式、三个 workload 和至少十次记录重复。每个 NoDrop case 都使用定向 workload `comm`，完成固定工作预算，在 workload 退出后得到连续两组相同的 settled status/statistics snapshot，验证匹配的 completion receipt 和 disabled kernel state，并证明 raw `.buf` 行数等于 `threadlet_emitted`。

正式 cgroup 证据必须验证 mount、project 和 case controller chain 中的 `cpu`、`memory`、`io`，并提供全部 16 个非负整数 workload/collector 字段。Runner 还要求每 case 开始前满足文件系统 writeback quiet state，并保留 Host governor before/active/after 文件；after 文件必须与初始状态完全相同。

正式 Guest 启动前，runner 会导入 Guest 套件的磁盘估算器并记录 `guest-disk-plan.json`。Guest 会在套件开始前和每个 case 前强制执行动态剩余矩阵预算；当前默认完整矩阵要求 25,123,841,536 bytes。Host 会按文件系统归并可写 qcow2 磁盘、结果副本和 pending baseline，并记录 `host-disk-budget.json`；在当前实验室同盘布局下，初始门槛为 44,946,082,816 bytes。Rsync 前，runner 会查询 Guest 结果的实际字节数并再次强制检查 Host。Initial 和 pre-rsync 阶段必须通过，VM 还原后还会记录 completion 可用空间。

直接执行 `make guest-lua-bench` 和非正式 smoke 时，默认使用有界 `live` 噪声恢复，其中包括 exact-state `restore_settle` 门禁。只有正式 outer runner 可以请求 `host-clean-snapshot`。在该模式下，Guest 会保留 Runner 所属 runtime mask，把 `guest-noise-control.json` 封存为 `handoff-ready` / `awaiting-host-revert`，并在 manifest 中记录 `runtime_evidence_disposition=provisional-awaiting-host-revert`；Guest 不会宣称已经恢复。

Guest 返回的完整 baseline candidate 会先复制到目标文件系统中的隐藏 pending 目录。记录 Host pre-restore 证据后，outer runner 会执行最后一次只读 SSH，重新验证全部已选 unit、Runner 所属 mask、pending-job/reload/package 门禁和封存的 quiet projection。生成的 `guest-handoff.pre-revert.json` 必须为 `verified`，且这次调用是最后一个 Guest 命令。随后 Runner 在需要时 destroy domain、还原 `clean`、不执行第二次启动，证明 VM/snapshot 身份精确一致且最终状态为 `shut off`，并写入状态为 `restored-by-clean-snapshot` 的 `guest-restoration.json`。

Host CPU shield 恢复比较的是安全语义，而不是要求原始 cgroup node set 逐字节一致。Before、readiness 和 after snapshot 仍会记录 `cpuset_nodes_checked` 与 `cpuset_node_paths_sha256`，但 cpuset 值为默认状态的瞬态 cgroup 自然增删不属于恢复失败。Enabled-controller 拓扑、完整 cpuset 接口、machine/libvirt scope 状态、全部非目标 non-default cpuset、目标 mask、systemd/runtime-control 表示和 effective CPU 值仍是严格门禁。Cleanup 还可以从 Runner 所属的 sticky partial state 重入：systemd 已经清除继承的 `AllowedCPUs`，但目标 live cpuset 仍保留 shield mask；任何不属于 Runner 的中间状态都会 fail-closed。

Guest/module/BPF、Host governor、CPU shield、磁盘和 Host 安全检查通过后，Runner 会写入状态为 `accepted` 的 `nodrop.benchmark.runner-attestation/v2`。Accepted baseline 恰好包含 16 个普通文件：四个 Guest baseline 文件、十一个 Host/source/governor/shield/restoration 证据文件，以及 `runner-attestation.json`。只有这个固定 bundle 验证通过后，才允许执行 pending 到 accepted 的原子 rename。晋升前或晋升期间失败会删除 pending 目录；缺少该 attestation 的 accepted baseline 无效。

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
- 验证 shutdown 时的 armed-stop pending/disabled status、第一次与重试 stop 结果、live state、completion receipt 和 drain markers；
- watermark ready/phase/settled status、每 TID 的 inode/size/line/hash 快照、文件前缀保持、flush 增量以及最终 raw/counter 守恒；
- raw-output failure 的 status/process/file 快照、唯一预期的未确认 handoff warning、恢复后的 exit 文件增长、collector disable 和模块卸载；
- 正式 cgroup controller/字段证据、每 case writeback quiet state，以及 Host governor before/active/after 文件；
- Guest/Host disk-plan 证据、initial/pre-rsync/completion 容量阶段，以及 Guest 结果实际字节数；
- 正式运行中的封存 `guest-noise-control.json`、`guest-handoff.pre-revert.json` 和 `guest-restoration.json`；
- schema v2 `runner-attestation.json`、其精确 16 文件 bundle 和晋升后的最终 accepted-baseline 路径；
- verifier 日志或首个失败阶段；
- 有界 dmesg 区间，包括 warning；
- 最终模块/collector 状态及 VM 是否已关机。

如果模块引用、hook、collector、临时 mount 或 Guest 本身仍意外处于活动状态，不得把清理报告为成功。

正式性能运行必须保留失败行；只有保存行数、字节计数、hash 和所需证据后，才可删除大型原始 `.buf` capture。正式数字只能来自 `nodrop-perf-68`；`kmod-noble-68` 结果属于回归证据。NoDrop 运行时验收要求所有丢弃类别和架构不变量异常保持为零。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260713-013-lua-performance-evidence-and-aggregate-analysis-demo -->
