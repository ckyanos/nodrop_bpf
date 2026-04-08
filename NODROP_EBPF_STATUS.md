# NODROP eBPF 迁移状态文档

更新时间: 2026-04-08  
项目路径: `/root/bpf2/nodrop_bpf`

## 1. 目标与当前思路

### 1.1 总体目标
- 把 `nodrop` 的采集主链路从旧 `kmodule` 迁到 eBPF。
- 保持 `nodrop` 事件语义和 ABI 尽量兼容，优先保证用户态可消费。
- 分阶段推进: 先保证事件“可采可用”，再逐步补齐“原版语义细节”。

### 1.2 设计原则
- 事件发出时机保持 `nodrop` 风格（以 `sys_exit` 为主），必要参数在 `sys_enter` 缓存。
- verifier 优先: 遇到复杂变长拷贝时，先采用固定槽位/固定布局保守实现。
- 先覆盖高价值 syscall 簇，再补图谱字段（如 cgroup/cwd/vm_rss 等）。

### 1.3 代码分层
- BPF 主入口: `/root/bpf2/nodrop_bpf/bpf/nodrop.bpf.c`
- 用户态 loader/解析: `/root/bpf2/nodrop_bpf/bpf/nodrop.c`
- 公共 ABI: `/root/bpf2/nodrop_bpf/bpf/shared_defs.h`, `/root/bpf2/nodrop_bpf/bpf/event_abi.h`
- 公共 maps: `/root/bpf2/nodrop_bpf/bpf/maps.h`
- 事件族实现:
  - 文件: `/root/bpf2/nodrop_bpf/bpf/fillers/fs.h`
  - 进程: `/root/bpf2/nodrop_bpf/bpf/fillers/process.h`
  - 网络: `/root/bpf2/nodrop_bpf/bpf/fillers/net.h`

## 2. 已实现能力（按阶段汇总）

### 2.1 基础框架（已完成）
- `bpf/` 目录分层完成。
- skeleton + ringbuf + rodata 过滤（`NODROP_TARGET_PID` / `NODROP_TARGET_UID`）已通。
- 事件头与参数长度表基础 ABI 已通。

### 2.2 文件与 I/O（已完成并验证）
- `openat` / `openat2`
- `read` / `write`
- `pread64` / `pwrite64`

现状:
- 事件可稳定加载、输出、解析。
- I/O data 走固定 snaplen 思路，稳定通过 verifier。

### 2.3 进程生命周期（已跑通主链路）
- `execve` / `execveat`
- `clone` / `fork` / `vfork` / `clone3`
- `exit` / `exit_group`

现状:
- 主干字段可用（如 pid/tid/flags/comm/exe/args 等关键项）。
- enter 缓存 + exit 发事件模式已建立。

### 2.4 网络主链路（已完成第一批并验证）
- `socket`
- `bind`
- `connect`
- `accept`
- `accept4`
- `sendto`
- `recvfrom`

最新状态:
- `recvfrom` 地址解析已修正（用户态偏移对齐固定 data 槽位）。
- `sendto/recvfrom` 的 `data` 已恢复（非空，已验证）。

## 3. 哪些“已经完备”

> 这里的“完备”指在当前阶段里，功能可稳定运行并有验证证据。

- eBPF 框架层（加载、attach、ringbuf 消费、过滤）
- 文件基础事件簇（`openat/openat2`）
- 基础 I/O 事件簇（`read/write/pread/pwrite`）
- 网络第一批事件簇（`socket/bind/connect/accept/accept4/sendto/recvfrom`）

## 4. 哪些“可跑但不完善”

- 进程事件簇:
  - 主链路通，但尚未补满原版画像字段。
- `accept/accept4`:
  - `queuepct/queuelen/queuemax` 当前先置 `0`。
- 网络地址:
  - 主要完成 `AF_INET/AF_INET6` 主路径，`AF_UNIX` 仍是弱支持。

## 5. 哪些是明确“妥协实现”

- 为通过 verifier，部分变长数据路径采用固定槽位（例如 80B data 槽位）。
- 一些复杂画像字段先占位:
  - `vm_rss`、`vm_swap`
  - `cwd`
  - `cgroups`
  - `tty` / `pgid` / `loginuid`
- `accept/accept4` 队列相关指标暂未接真实值（目前为 0）。

## 6. 已验证事实（可复现）

### 6.1 常用构建
```bash
cmake --build /tmp/nodrop_bpf_build_stage6 --target nodrop --clean-first -j2
```

### 6.2 网络验证（已实测）
- TCP 场景可触发并输出:
  - `socket` / `bind` / `connect` / `accept` 或 `accept4`
- UDP 场景可触发并输出:
  - `sendto` / `recvfrom`，且 `data` 与 `addr` 可见

## 7. 下一步建议（优先级）

1. 完成 `sendmsg/recvmsg`（网络簇连续推进，收益高）
2. 回补 `accept/accept4` 队列字段（`queuepct/queuelen/queuemax`）
3. 继续补进程画像缺口（`cwd/cgroups/tty/pgid/loginuid`）
4. 再评估 `vm_rss` 读取方案（需要 verifier 友好实现）

## 8. 后续“喂给我”模板（推荐）

每次可按下面格式给一包任务，减少来回上下文成本:

```text
任务包名: <例如 网络-sendmsg 第一版>
目标事件: <例如 sendmsg/recvmsg>
要求:
- 是否要求 ABI 完全对齐: <是/否，若否写可接受妥协>
- 是否必须带 data: <是/否>
- 是否要求地址解析完整: <AF_INET/AF_INET6/AF_UNIX>
验证方式:
- 给出一个最小触发脚本或行为描述
验收标准:
- 期望看到的事件 type / 字段样例
```

---

如果你只想一句话继续，可以直接说:  
`按这个文档继续做第 1 条`  
我会按这份状态文档接着推进。

## 9. Monitor 复用第一步（安全重设计，已完成）

背景:
- 曾出现系统崩溃风险，因此第一步调整为“零内核风险”路径。

本步目标:
- 先抽离 monitor 兼容解析层，不进行任何 eBPF 加载/attach。

已完成:
- 新增纯用户态解析模块:
  - `/root/bpf2/nodrop_bpf/bpf/monitor_compat.h`
  - `/root/bpf2/nodrop_bpf/bpf/monitor_compat.c`
- `nodrop.c` 已改为通过 `nod_monitor_compat_print_event()` 调用解析层（结构已解耦）。
- 新增离线自测程序（仅构造内存事件，不触发内核路径）:
  - `/root/bpf2/nodrop_bpf/bpf/monitor_compat_selftest.c`

离线验证命令（安全）:
```bash
cd /root/bpf2/nodrop_bpf/bpf
cc -std=c11 -O2 -Wall -Wextra -I. monitor_compat.c monitor_compat_selftest.c -o /tmp/monitor_compat_selftest
/tmp/monitor_compat_selftest
```

离线验证结果（已通过）:
- `openat` 样例输出正常
- `sendto` 样例输出正常（含地址与 data）
- `exit` 样例输出正常

本步边界:
- 未执行 `nodrop_bpf__load()`
- 未执行 `nodrop_bpf__attach()`
- 未启动 ringbuf poll 实际采集

## 10. 当前风险与真实状态（迁移前必读）

更新时间: 2026-04-08 23:40 CST

- 本机在开发过程中出现过多次系统级崩溃/重启（`last -x` 可见 `crash` 记录）。
- 目前无法从现有日志中还原明确 panic call trace（`journalctl -k` 无明显 `BUG/Oops/Call Trace`）。
- `kdump` 已启用，但未见可用 `vmcore` 文件，意味着历史崩溃证据不完整。
- 因此后续策略是:
  1. 默认只做“离线/静态/用户态”工作  
  2. 任何 `load/attach` 必须显式开关  
  3. 每次 live 验证要有小流量、短时、可回退

## 11. 第二步状态（Monitor 复用接入）

目标:
- 把 `monitor_compat` 接到真实消费路径，同时保持默认安全。

当前进展:
- `nodrop.c` 已调用 `nod_monitor_compat_print_event()` 作为统一解析入口。
- `nodrop.c` 已加安全开关: 不带 `--live` 默认不触发 eBPF 加载/挂载。
- 尚未完成“稳定 live 验证结论”（因环境发生崩溃，需要在新机器重做验证）。

## 12. 新机器迁移步骤（建议严格按顺序）

1. 复制代码到新机器后，先只做只读检查:
```bash
cd /path/to/nodrop_bpf
git status
uname -a
```

2. 先做离线自测（不触发内核路径）:
```bash
cd bpf
cc -std=c11 -O2 -Wall -Wextra -I. monitor_compat.c monitor_compat_selftest.c -o /tmp/monitor_compat_selftest
/tmp/monitor_compat_selftest
```

3. 再做编译验证（不运行）:
```bash
cmake -S bpf -B bpf/build
cmake --build bpf/build --target nodrop -j2
```

4. 只有在你明确允许时才做 live:
```bash
./bpf/build/nodrop --live
```

## 13. 给新机器 Codex 的提示词（可直接粘贴）

### 13.1 启动上下文提示词（推荐先发）
```text
你在 /path/to/nodrop_bpf 项目中继续开发。
请先阅读 NODROP_EBPF_STATUS.md 全文，再开始任何改动。
当前机器要求“安全优先”:
1) 默认不运行任何会 load/attach eBPF 的动作
2) 先做离线验证，再做编译验证
3) 只有我明确说“可以 live”才允许执行 ./nodrop --live
先给我一个简短的当前状态总结和下一步最小风险计划。
```

### 13.2 继续第二步开发提示词
```text
继续 NODROP_EBPF_STATUS.md 的“第二步状态（Monitor 复用接入）”。
目标是完善 nodrop.c 的安全开关与 monitor_compat 接入，不改变事件 ABI。
要求:
- 默认安全模式（无 --live 不触发 load/attach）
- 保持现有解析输出兼容
- 修改后只做离线测试与编译测试，不做 live 运行
最后给出改动摘要和验证结果。
```

### 13.3 准备 live 验证时的提示词（仅在你允许后使用）
```text
现在允许做最小范围 live 验证。
请使用最小事件流量和最短运行时间验证 nodrop --live 是否可用。
要求:
- 先说明风险控制（过滤 PID/UID、运行时长、退出条件）
- 出现异常立即停止并收集日志
- 输出验证命令、观察结果、回退建议
```

## 14. 交接备注

- 当前文档是“单一事实来源”，迁移后请优先更新本文件再继续开发。
- 每完成一个阶段，至少补充:
  - 改了什么
  - 怎么验证
  - 哪些仍是妥协
  - 下一步是什么

## 15. Monitor 线重建（2026-04-08）

背景:
- 工作区曾被恢复到较早状态，本节记录重新完成后的 monitor 可用能力。

本次已完成:
- `bpf/nodrop.c` 重建为可用版运行入口，支持:
  - `--live`
  - `--self` / `--pid` / `--uid`
  - `--duration-sec`
  - `--stats-interval-sec`
  - `--format text|jsonl`
  - `--output <FILE>`
- 默认日志行为（不传 `--output`）:
  - 自动创建目录 `/tmp/nodrop_bpf`
  - 文件名使用 `<tid>-<timestamp_us>.buf`
- `monitor_compat` 文本输出恢复为 NoDrop 风格:
  - `<timestamp_ns> <tid> (<cpu>): event(param=..., ...)`
  - 未匹配事件兜底: `syscall(ID=...)`
- 新增/恢复扩展接口:
  - `nod_monitor_compat_print_event_ex(..., format)`（text/jsonl）
- 恢复离线自测目标:
  - CMake target `monitor_compat_selftest`

## 16. 验证结果（2026-04-08）

离线验证:
```bash
cc -std=c11 -O2 -Wall -Wextra -I/root/bpf2/nodrop_bpf/bpf \
  /root/bpf2/nodrop_bpf/bpf/monitor_compat.c \
  /root/bpf2/nodrop_bpf/bpf/monitor_compat_selftest.c \
  -o /tmp/monitor_compat_selftest
/tmp/monitor_compat_selftest
```

构建验证:
```bash
cmake -S /root/bpf2/nodrop_bpf/bpf -B /tmp/nodrop_bpf_live_build -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/nodrop_bpf_live_build --target nodrop monitor_compat_selftest -j2
```

live（text）验证:
```bash
timeout 8s /tmp/nodrop_bpf_live_build/nodrop --live --self --duration-sec 2 --format text
```
- 实测输出路径示例:
  - `/tmp/nodrop_bpf/40865-1775671895355961.buf`
- 实测日志样式示例:
  - `12299298739549 40865 (2): openat(fd=58, dirfd=-100, name=..., flags=0x1001, mode=00, dev=0xc)`

live（jsonl）验证:
```bash
timeout 8s /tmp/nodrop_bpf_live_build/nodrop --live --self --duration-sec 2 --format jsonl --output /tmp/nodrop_jsonl.log
sed -n '1,3p' /tmp/nodrop_jsonl.log
```

当前边界:
- `jsonl` 目前稳定输出事件头字段 + `event` 文本字段，事件参数尚未逐项拆分为结构化键值。

## 17. Monitor jsonl v2（结构化字段）（2026-04-08）

本次目标:
- 把 `--format jsonl` 从“文本包裹”升级为可直接消费的结构化字段输出。

已完成:
- `monitor_compat.c` 的 `jsonl` 输出新增结构化字段（已实装）:
  - `openat/openat2`: `name/fd/dirfd/path/flags/mode/dev|resolve`
  - `read/write`: `name/fd/size/res/data`
  - `sendto/recvfrom`: `name/fd/size/res/data/addr`
- 其它未结构化事件保留 `event` 文本兜底（兼容旧处理逻辑）。

示例:
```json
{"type":137,"pid":41294,"cpu":2,"nargs":6,"len":135,"magic":3405691582,"name":"openat","fd":58,"dirfd":-100,"path":"/sys/kernel/debug/tracing/events/syscalls/sys_enter_openat2/id","flags":4097,"mode":0,"dev":12}
{"type":3,"pid":41294,"cpu":2,"nargs":4,"len":140,"magic":3405691582,"name":"read","fd":66,"size":4096,"res":5,"data":"1445\n"}
```

验证命令:
```bash
cmake --build /tmp/nodrop_bpf_live_build --target nodrop -j2
timeout 8s /tmp/nodrop_bpf_live_build/nodrop \
  --live --self --duration-sec 2 --format jsonl --output /tmp/nodrop_jsonl.log
sed -n '1,8p' /tmp/nodrop_jsonl.log
```

当前边界:
- `openat` 相关 type=137 在当前实现按 `openat` 名称输出（与旧事件号语义兼容）。
- 更细粒度字段拆分（如 `exec/clone` 全字段 JSON 化）可在下一步继续扩展。

## 18. 一键运行入口（简化版）（2026-04-08）

目标:
- 从仓库根目录直接使用:
  - `make bpf`
  - `make bpf_load`

已完成:
- 新增根目录 `/root/bpf2/nodrop_bpf/Makefile`，封装 CMake 构建与运行:
  - `make bpf` -> 自动 `cmake -S . -B build` 后构建 `bpf` 目标
  - `make bpf_load` -> 自动配置后执行 `load_bpf`（`nodrop --live --self --duration-sec 10 --format text`）
- 顶层 `CMakeLists.txt` 保留:
  - `bpf`（构建 `nodrop + monitor_compat_selftest`）
  - `load_bpf`（短时 live 自检）

注意事项:
- 工程内已有 kmodule 线的 `load` 目标；根目录 `Makefile` 不再定义 `load`，避免影响原有流程。
- 默认构建目录为 `build/`，可通过 `BUILD_DIR=<dir>` 覆盖。

实测结果:
```bash
cd /root/bpf2/nodrop_bpf
make bpf
make bpf_load
```
- 两条命令均已通过。
- `make bpf_load` 实测输出示例:
  - `event output: /tmp/nodrop_bpf/50894-1775673025831853.buf`
  - `duration reached (10 sec), stopping`
  - `nodrop-final stats seen=111 emitted=111 dropped=0`
