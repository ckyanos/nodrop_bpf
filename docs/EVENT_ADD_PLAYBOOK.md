# nodrop_bpf 事件新增交接流程（给下一个 Agent）

本文档已过期，不再作为当前事件新增流程使用。当前实现以 `NODROP_EBPF_STATUS.md` 中的
NoDrop BPF active filler / kfunc builder 流程为准。

## 1. 目标与节奏

- 每次补 **5 组 syscall**（可验证优先）。
- 每次都做完整闭环：
  1. 内核映射与编码接入
  2. NoDrop BPF filler/kfunc builder 接入
  3. `clean + bpf` 编译
  4. 真实运行验证
  5. 更新 `NODROP_EBPF_STATUS.md`

## 2. 必改文件（固定顺序）

1. `include/nodrop_bpf/shared_defs.h`
- 新增 `NODE_SYSCALL_*` 事件 ID。

2. `kmodule/bpf/generated/*`
- 通过 NoDrop 表同步脚本生成/校验事件 schema、filler 表和 syscall 映射。

3. `kmodule/bpf/syscall_table.h`
- 将 `__NR_xxx` 映射到 `event_type + enter_action + exit_action`。
- 优先复用已有 action（目前常用 `NOD_BPF_ENTER/EXIT_PROC_MISC`）。

4. `kmodule/bpf/tailcalls/*`
- enter: `store_*_args(...)` 缓存参数到 inflight map。
- exit: `emit_*_event(...)` 按 ABI 顺序 push 参数并 emit。

5. `kmodule/bpf/nodrop.bpf.c`
- 在 dispatch enter/exit 补分支（如果 action 复用可能无需新增枚举分支）。

6. `NODROP_EBPF_STATUS.md`
- 写一节新进度：实现内容 + 编译验证 + 运行验证。

## 3. 编译与验证（必须）

### 3.1 必须用 clean

不要只 `make bpf`，要用：

```bash
rm -rf /root/nodrop_bpf/build
cmake -S /root/nodrop_bpf -B /root/nodrop_bpf/build
cmake --build /root/nodrop_bpf/build --target bpf -j"$(nproc)"
```

原因：增量构建可能只重编用户态，导致“代码改了但 BPF 内核对象没更新”。

### 3.2 运行验证模板

1. 写一个最小触发程序 `/tmp/nodrop_batchXX_test.c`，只触发本批 5 个 syscall。  
2. 启动采集：

```bash
rm -rf /tmp/nodrop_bpf && mkdir -p /tmp/nodrop_bpf
timeout 10 /root/nodrop_bpf/build/nodrop --live --duration-sec 5 --format text
```

3. 从测试程序输出提取 tid，检查对应日志：

```bash
rg -n 'eventA\\(|eventB\\(|eventC\\(' /tmp/nodrop_bpf/<tid>-*.buf
```

判定标准：目标 tid 日志中 5 个事件全部命中。

## 4. 常见坑位

- `jump out of range` verifier 报错：
  - 优先把新 emit 路径 `__noinline` 子程序化。
  - 必要时拆分 dispatch（当前已拆为 fs/net/proc）。

- syscall 在 trace 可见但不命中：
  - 先检查 `syscall_table.h` 是否有映射。
  - 检查是否被 x32 位影响（已有 `__X32_SYSCALL_BIT` 归一化）。
  - 仍异常可加“快速分支”临时兜底（参考 `getpid/gettid` 批次做法）。

- 某 syscall 在当前架构不存在：
  - 不要硬补（例如 x86_64 无 `__NR_nice`）。
  - 立即替换为同类可用 syscall，保证该批可验证闭环。

## 5. 本项目当前口径

- “已实现事件数”按 `syscall_table.h` 中 `out->event_type` 去重统计。
- 目前这一口径已到 **101 个事件**。

统计命令：

```bash
python3 - <<'PY'
import re
from pathlib import Path
p=Path('/root/nodrop_bpf/kmodule/bpf/syscall_table.h').read_text()
ev=set(re.findall(r'out->event_type\\s*=\\s*(NODE_[A-Z0-9_]+)\\s*;',p))
print(len(ev))
PY
```
