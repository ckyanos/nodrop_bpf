# NoDrop BPF Status

更新时间: 2026-05-07

## 最高优先级约束

- 不糊弄: 表、filler、测试、文档必须对应真实 active path。不能用假表、占位 filler、空初始化或自造结构冒充完成。
- 不生造结构: filler、tail-called、event table 的设计只能参考 NoDrop kmod 和 Sysdig BPF。没有参考依据的结构不得进入 active path。
- 不绕过问题: 多线程、exit/restore、monitor/threadlet、drop/skip、ready 时序问题必须做根因修复，禁止用延长窗口、吞错误、保护性跳过代替修复。
- 不动参考实现: 顶层 `kmodule/` 只作为 NoDrop kmod 参考源码，不参与当前 nodrop_bpf 构建和测试。
- 不危险重载: 默认测试和 benchmark 不卸载 `nodrop_bpf`。模块卸载只在明确维护窗口执行。
- 不自动替换旧模块: 如果 `nodrop_hybrid` 已加载，`/usr/bin/nodrop_bpf load/start` 必须拒绝继续，不能自动 `rmmod`。

## 当前架构

```text
eBPF 采集和事件语义封装
  -> typed kfunc begin/append/commit
  -> nodrop_bpf kmod threadlet/data path
  -> 上级 monitor/ 用户态
  -> /tmp/nodrop/*.buf
```

职责边界:

- eBPF: syscall/event 识别、参数采集、NoDrop event ABI 参数顺序和类型封装。
- kfunc: 只承接 eBPF 的 typed event builder 指令，不做 syscall 语义补全。
- kmod: 只负责 NoDrop 数据面、threadlet、buffer、monitor 装载和统计。
- monitor: 使用上级 `monitor/`，不使用 `bpf/user/monitor_compat`。

禁止路径:

- eBPF ringbuf/relay 事件输出。
- eBPF 侧大 raw-event buffer。
- kmod 侧重新做 syscall parser/filler。
- 顶层 `kmodule/` 构建或运行作为 nodrop_bpf active path。

## Active 文件

构建入口:

- `CMakeLists.txt`: 只进入 `monitor/`、`scripts/`、`bpf/`，不再 `add_subdirectory(kmodule ...)`。
- `bpf/CMakeLists.txt`: 构建 `nodrop`、`nodrop_bpf_ctl`、`nodrop_bpf_kmodule`。
- `bpf/lkm/kmodule/CMakeLists.txt`: 构建 active `nodrop_bpf.ko`。

BPF 采集面:

- `bpf/kernel/nodrop.bpf.c`: tracepoint/ftrace attach 入口和 tail call dispatch。
- `bpf/kernel/event_table.h`: NoDrop BPF event -> filler 真表。
- `bpf/kernel/syscall_table.h`: syscall -> event 映射。
- `bpf/kernel/nod_event_fillers_list.h`: active filler manifest。
- `bpf/kernel/nodrop_bpf_tail_called/*.bpf.c`: active per-event tail-called fillers。
- `bpf/kernel/filler_helpers.h`: typed append helpers，不保留旧 raw-event builder。
- `bpf/kernel/nodrop_bpf_kfunc.h`: BPF 侧 kfunc ABI 声明。

kmod 数据面:

- `bpf/lkm/kmodule/main.c`: `nodrop_bpf.ko` module init/exit。
- `bpf/lkm/kmodule/kfunc.c`: kfunc begin/append/commit/abort 实现。
- `bpf/lkm/kmodule/threadlet.c`: NoDrop buffer/threadlet 数据面。
- `bpf/lkm/kmodule/runtime.c`: runtime 配置、统计和 gating。
- `bpf/lkm/kmodule/proc.c`: `/proc/nodrop_bpf` ioctl/mmap 入口。
- `bpf/lkm/kmodule/trace.c`: ftrace 辅助，不承担事件语义解析。
- `bpf/lkm/kmodule/exit_hook.c`: exit/exit_group flush/restore 相关路径。

用户态:

- `bpf/user/nodrop.c`: eBPF loader 和 live collector。
- `bpf/lkm/nodrop_bpf_ctl.c`: `nodrop_bpf_ctl start|stop|status`。
- `scripts/nodrop_bpf`: 系统级 `/usr/bin/nodrop_bpf` wrapper，统一 `load|start|stop|status|doctor` 入口。
- `monitor/`: 生产 monitor，消费 kmod buffer 并写 `/tmp/nodrop/*.buf`。

参考实现:

- `kmodule/`: 只参考 NoDrop kmod 的 event table、filler、buffer 和 monitor 约束。
- `/root/sysdig`: 只参考 Sysdig BPF 的 syscall 取参和 tail-called 组织，不采用其 ringbuf/auxmap 数据面。

## 已清理内容

- 顶层 `kmodule/` 从根 CMake 构建图移除。
- `bpf/lkm/hybrid_kmod.c/.h` 删除。
- `bpf/lkm/threadlet_kmod.c/.h` 删除。
- `bpf/kernel/event_abi.h` 旧 raw-event builder 删除。
- `bpf/user/monitor_compat*` 删除。
- active scan 不允许 `ringbuf__`、`auxmap__`、`nod_bpf_emit_event_data()`、`nod_bpf_fill_header()` 进入 active BPF path。

## 当前验证命令

构建:

```bash
cd /root/nodrop_bpf
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bpf -j2
cmake --build build --target install_nodrop_bpf -j2
```

active 检查:

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
cmake --build build --target help | rg '^\\.\\.\\. (kmodule|nodrop_bpf_kmodule|bpf|nodrop_bpf_ctl)'
```

预期:

- `nodrop_bpf_active_check.py` 通过。
- `nodrop_bpf_table_check.py` 通过。
- help 里有 `nodrop_bpf_kmodule`，没有顶层 `kmodule` target。
- `/usr/bin/nodrop_bpf doctor` 可以看到 wrapper、collector、module、proc 状态。

当前机器注意:

- 已安装 `/usr/bin/nodrop_bpf`。
- 当前仍加载旧 `nodrop_hybrid` 时，`nodrop_bpf load` 会拒绝自动替换。
- 直接 `insmod nodrop_bpf.ko` 曾触发 `dmesg` 中的 `Could not allocate 4120 bytes percpu data`，因此后续切换必须在维护窗口处理旧模块和 percpu 资源问题。

最小运行验证:

```bash
cd /root/nodrop_bpf
lsmod | awk '{print $1}' | grep -qx nodrop_bpf || \
  insmod build/bpf_framework/lkm_kmodule/src/nodrop_bpf.ko

BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh

dmesg --ctime | tail -120
```

## 当前完成度

- eBPF -> kfunc -> nodrop_bpf kmod -> monitor -> `/tmp/nodrop/*.buf` 主链路已建立。
- 常见执行、I/O、进程、fd/vector/poll、socket/sockopt/msg、IPC/mount、misc fs/mem/id、execveat 等 smoke 已有脚本覆盖。
- active event table/filler table 已由检查脚本约束，不能再引入假表或空 filler。
- benchmark 当前只比较 active nodrop_bpf 与 sysdig 三种模式；顶层 NoDrop kmod 不作为当前项目 benchmark 构建目标。

## 仍需关注

- 脚本文件名中仍有历史 `hybrid_` 前缀。这是命名债，不代表 active 模块名；后续可做脚本批量改名，但必须同步文档和调用方。
- `NODROP_BPF` 用户态参数中仍有 `--nodrop-bpf-threadlet-enable` 等兼容字段。它们是当前 CLI 接口，不是旧 hybrid 路径。
- 每次新增事件时必须同时更新 event table、tail-called filler、manifest、smoke workload 和 active check。
