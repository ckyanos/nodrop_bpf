[English](vm-testing.md) | 简体中文

# VM 测试

## 安全边界

不得在物理宿主机加载实验版 NoDrop 模块、attach 项目 BPF 程序或注入 crash。`insmod`、`rmmod nodrop_bpf` 和 `modprobe -r nodrop_bpf` 只能在临时 Guest 内执行。

在物理宿主机上使用 VM-backed Make 目标。`guest-` 前缀目标是受 guard 保护的 Guest 内部入口，不要从宿主机直接调用。

## 标准入口

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
make lua-smoke VM=kmod-noble-68
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
make demo-runtime VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
make bench-smoke VM=kmod-noble-68
```

只选择修改范围需要的目标。纯构建或确定性检查通常不需要 VM，除非修改影响内核选择或 Guest provisioning。

## Runner 生命周期

VM runner 负责：

1. 确认所选 Guest 处于可复用状态；
2. 恢复指定快照（默认 `clean`）；
3. 启动 Guest 并解析 DHCP lease；
4. 同步当前 worktree 和相关构建输入；
5. 运行受 guard 保护的 Guest 目标；
6. 收集 metadata、stdout/stderr、状态、dmesg 和测试产物；
7. 关机并让 Guest 回到干净、已知状态。

对于可能造成 panic、deadlock、上下文恢复失败、callback 泄漏或无法卸载的修改，首次执行必须使用可恢复快照。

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
- verifier 日志或首个失败阶段；
- 有界 dmesg 区间，包括 warning；
- 最终模块/collector 状态及 VM 是否已关机。

如果模块引用、hook、collector、临时 mount 或 Guest 本身仍意外处于活动状态，不得把清理报告为成功。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
