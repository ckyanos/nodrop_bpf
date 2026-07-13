[English](debugging.md) | 简体中文

# 调试

## 定位首个未被证明的边界

应按主链路顺序调试，不要从“没有输出”直接跳到假定的内核缺陷：

```text
源码/构建
  -> 模块加载和 kfunc 注册
  -> BPF verifier/load
  -> tail-call 安装和 attach
  -> 过滤条件和 workload trigger
  -> kfunc begin/append/commit
  -> 每线程缓冲区和刷新
  -> 同线程 monitor 调用
  -> 解析器/策略/输出
  -> stop、exit、RCU 和 unload 清理
```

为每个阶段找一个能够证明它的可观测事实。在第一个缺少证据的阶段停止，并在修改配置或代码前保存原始错误。

## 安全基线

先在宿主机进行非运行时检查：

```bash
make check
make build
```

运行时检查应在临时 Guest 内完成，通常通过 VM-backed 目标进入。Guest 内常用观察包括：

```bash
nodrop_bpf doctor
nodrop_bpf status --json
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

记录 commit、构建目录、模块 srcversion、内核 release/BTF、过滤模式、workload 身份、初末模块状态和精确 dmesg 区间。不得为了“快速复现”Guest 故障而在物理宿主机加载或 attach 项目。

## 边界指南

| 边界 | 证据 | 常见原因 |
| --- | --- | --- |
| 构建 | 预期模块、loader、monitor 和 BPF 产物 | 陈旧 `BUILD_DIR`、头文件/BTF 不匹配、生成表漂移 |
| 模块/kfunc | 成功加载、`/proc` 控制节点、BTF/kfunc 可见 | monitor 路径错误、未解析符号、内核不匹配、注册失败 |
| Verifier/load | 完整 verifier 日志和对象加载成功 | helper/kfunc 不支持、边界无效、类型/签名不匹配 |
| Attach/tail call | attach 计数/日志和 active filler 检查 | 程序未安装、映射漂移、attach 权限 |
| Trigger/filter | 目标 PID/TID/UID/comm 和 seen/filtered 计数 | workload 早于 attach、namespace/UID 错误、`task->comm` 不匹配 |
| Commit/buffer | seen、success/drop、gate、threadlet 计数 | gate 未就绪、append 不一致、容量/watermark、所有权错误 |
| Monitor/output | monitor 调用、`.buf`/JSONL 路径、解析错误 | 编译的 monitor 路径不匹配、record 畸形、输出权限、策略失败 |
| 清理 | collector 停止、程序 detach、卸载结果、干净 dmesg | 引用泄漏、活动 task work/RCU callback、误清理非本任务进程 |

## 常见排查

### 模块报告缺少 monitor

monitor 路径会编译进 `nodrop_bpf.ko`。构建和安装使用同一个安装路径：

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

在临时 Guest 中测试这组安装产物。

### 已加载模块与构建产物不同

比较 srcversion 和构建来源。只停止当前任务拥有的 collector，在 Guest 内卸载旧模块，再通过验收路径加载预期产物。替换前保存状态和 dmesg。

### 没有输出文件

依次确认：collector 存活、过滤条件、gate/kfunc 就绪、target 在 attach 后执行、seen/emitted/drop 计数、monitor 调用、输出目录权限和当前 dmesg 区间。进程名过滤匹配 `task->comm`，不是一次性 PID 查询。

### Verifier 或 kfunc 失败

保存完整 verifier/内核消息。检查签名和 BTF 身份、参数顺序、程序 section/tail-call 安装及所选内核。不要把日志裁剪到最后一条泛化错误。

### Lua 策略失败

检查 `lua_status_available`、`lua_state`、`lua_ready`、load/init/runtime/result 错误、已处理事件、未知字段和已输出结果。Lua 失败不得清除核心 capture gate，也不得抑制默认 `.buf` 路径。语法、初始化、运行时和输出失败应分别复现。

### 卸载或上下文恢复失败

停止继续重试，保存模块引用、活动 hook、待处理 task work/RCU 状态、collector 进程、状态、可用的寄存器/上下文证据、taint 和 dmesg。后续操作只能在可恢复 Guest 快照中继续。之后一次干净卸载不能否定首次失败。

## 报告诊断结果

有效诊断应说明：

- 首个失败边界；
- 直接证据及产物路径；
- 已排除的前置边界；
- 根因，而不只是表面症状；
- 最小修复和防止复发的测试；
- 清理状态及未解决的 warning 或风险。

如果证据无法区分两个原因，应把结果报告为 unknown，并指出下一项具有区分能力的检查。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
