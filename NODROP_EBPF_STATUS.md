# NoDrop eBPF 重整计划

更新时间: 2026-05-05
项目路径: `/root/nodrop_bpf`

## 最高优先级

不允许再糊弄。

多线程、exit/restore、monitor/threadlet 这类问题必须做根因级修复，禁止用保护性绕过冒充修复。尤其禁止:

- 因为 worker thread exit 触发 pthread join/futex 问题，就跳过非 thread-group leader 的 `exit` flush。
- 因为某类事件会破坏 monitor restore，就把该事件从 active 路径临时移除后宣称问题解决。
- 因为测试能通过，就降低 NoDrop 论文语义要求；worker thread exit 后必须恢复到正常 `do_exit()` 路径，并保留 `clear_child_tid` futex wake 语义。
- 用“只监控主线程”“只跑单线程 workload”“延长 timeout”作为修复结论；这些只能作为定位手段，不能作为修复。

每做完一个设计、结构调整、事件适配或大审查，必须先回答并记录:

- NoDrop kmod 是怎么做的，参考文件和函数是什么。
- sysdig eBPF 是怎么做的，参考文件和函数是什么。
- 当前实现选择的是 NoDrop 模式、sysdig 模式，还是二者的明确组合。
- 如果 NoDrop/sysdig 都没有对应结构，默认结论是不能新增结构；必须先降级为 blocked/reference-only，不能生造 active 结构。

大审查代码时，审查入口必须先看 NoDrop 和 sysdig 的对应实现，再看本项目代码；不能从当前代码出发反推一套新设计。

这里的“糊弄”包括:

- 把一部分文件说成全部文件。
- 把核心文件说成完整版本。
- 把机械生成、复制、能编译、能绑定说成已经适配。
- 把未完成事件用默认值、`NONE`、`proc_misc`、空 filler、占位表冒充完成。
- 把 NoDrop/sysdig 没有的分类、表结构、完成口径加进来。
- 设计完成后没有写明 NoDrop/sysdig 的对应参考，就直接落 active 代码。
- 代码大审查时只看本项目现状，不先对照 NoDrop/sysdig，导致继续维护生造结构。
- 只列新增文件，不交代旧文件怎么处理。
- 只说文件名，不说这个文件在链路里具体承担什么、输入是什么、输出是什么、不能做什么。

后续任何计划和实现都必须先给完整文件口径: 新增、保留、改造、撤出 active、归档、删除候选都要列清楚。只列五分之一的文件，不算计划。

## 归档

旧 status 已原样归档，不再作为当前事实依据:

- `/root/nodrop_bpf/docs/archive/NODROP_EBPF_STATUS_2026-05-05_pre_replan.md`

本文件重新定义后续实现计划。当前阶段先停止“补丁式扩展事件”，先把参照系和架构边界定死，再按真实表逐项重做。

## 当前问题

我之前的问题不是单个 bug，而是方法错了:

- 把“能编译、能 tail bind”说成“已适配”。`bpf/kernel/nodrop_bpf_tail_called/*.bpf.c` 目前很多文件只是从宏大桶拆出来，并不等于按 NoDrop kmod filler 真实实现。
- 把 `NOD_TAIL_BIND` 当成完成清单。绑定存在只代表用户态会填 prog array，不代表参数顺序、类型、长度、过滤、提交语义都对齐。
- 把部分事件塞进 `nod_bpf_store_proc_misc_args()` / `nod_bpf_emit_proc_misc_event()`，这不是 NoDrop kmod 的真实 filler 语义。
- 没有完整复刻 NoDrop kmod 的 `sys_empty + APT_REG/APT_SOCK + autofill_args` 机制，却把一些空 enter/exit 路径包装成简单事件完成。
- 参考 sysdig 时借了名字和目录形态，但没有系统性复用它的 dispatcher/tail-called/参数采集结构。
- 参考 NoDrop kmod 时只抽了 `events_table` 和部分字段，没有以 `g_nod_events[]` 和 `fillers.c` 作为事件处理的主准绳。

这些内容后续必须降级处理: 没有逐项对齐 NoDrop kmod 的事件，不能放在 `nod_` active 路径里，也不能在文档里写成已完成。

## 完整版本文件口径

这部分是完整文件范围，不是挑几个“核心文件”。正确版本必须覆盖这些文件和目录的去向。

### 实现视角仍然糊弄的地方

下面这些是当前计划从实现角度仍然不合格的地方，必须先改计划再写代码。

| 糊弄点 | 为什么从实现角度不成立 | 正确改法 |
| --- | --- | --- |
| 仍然写 `nod_hybrid_bpf_submit(data, size, flags)` 提交完整 raw event | 这要求 eBPF 侧保留完整事件大 buffer，和“eBPF 不留大 buffer，buffer 在 kmod 侧”冲突；复杂事件、execve、bytebuf、socktuple 都会把 verifier/栈/map scratch 问题重新带回来 | 改成 kfunc 数据面 builder: `begin_event(type, flags)`、`append_param(idx, type, data, len)`、`commit_event()`、`abort_event()`。eBPF 决定 event/type/param 顺序和内容，kmod 只按 eBPF 指令写 NoDrop buffer |
| 说“表同步脚本”但没说明如何从 C initializer 变成 BPF 可用布局 | NoDrop 表里有宏、enum、dynamic params、flags、条件编译；直接文本同步会产生看似完整但字段错位的假表 | 表同步必须先生成中间 JSON 审计文件，再生成 BPF header；校验脚本同时比较源 C、JSON、header 三者 |
| BPF 真表里保留字符串参数名/format | BPF runtime 不需要参数名，字符串会扩大 rodata，也会让 verifier/CO-RE 访问变复杂 | BPF header 只保留运行必需字段: type、nparams、dyn id、filler、autofill；参数名/format 只放用户态审计表 |
| `sys_empty` 写成运行时查表 + 按类型循环 push | BPF 对复杂表间接索引、按类型 switch、可变 nparams 循环很容易 verifier 爆炸，也难证明每个 event 真实 | 对每个 `sys_empty` event 生成小 wrapper，wrapper 展开固定参数来源，调用 typed append helper；公共函数只做小 helper，不做万能解释器 |
| “一个 NoDrop filler 一个 `.bpf.c`”还不够精确 | 一个 `f_sys_*` 可能服务多个 event 版本，参数数量/类型不同；只按 filler 文件会漏 event variant | 每个 filler 文件内必须有 event-specific wrapper，例如 `sys_execve_19`、`sys_execveat`，再共用小 helper |
| 说 exit 侧直接读 regs 参数 | 有些用户指针到 exit 可能已经不可读或语义变化；NoDrop kmod 某些 filler 在 enter/exit 的取参时机不同 | 每个 event 必须在 manifest 标明 `capture_at=enter/exit/both` 和 `saved_args`，没有这张表不能实现 |
| `APT_SOCK` 只写“按 NoDrop socket 参数约定” | x86_64 direct syscall、ia32 compat、socketcall 的参数布局不同；不列规则就是空话 | 生成 socket ABI adapter 表，明确 direct/compat/socketcall 三种路径；当前不支持的路径标 blocked，不伪造 |
| `PT_SOCKADDR/PT_SOCKTUPLE/PT_FDLIST` 只写“对照 NoDrop” | 这些依赖 fd/file/socket/task 上下文，不是简单读 syscall 参数；BPF 是否能安全读要逐项证明 | 每个复杂类型必须有 `bpf_source` 字段: syscall arg、task_struct、fdtable、sock、current fs、kfunc assist；没有来源不得 active |
| kmod 校验写得像会查 `g_event_info`，但 bpf/lkm/kmodule 不是完整 NoDrop kmod | 当前 hybrid kmod 未必编进 NoDrop `events_table.c`，校验没有表就只能做弱校验 | kmod 数据面必须共享同一份 NoDrop BPF table ABI，或直接链接 NoDrop kmod 表；否则不能声称 schema 校验 |
| active manifest 只说“不能列未实现” | 没说 CMake、loader、prog array、测试如何共同使用同一 manifest，容易又出现绑定多于实现 | manifest 必须是单一源: 同时生成 `programs.h`、loader binding、CMake deps、active check，不能手写四份 |
| 旧错误构件只隔离不删除 | 隔离目录容易变成新的暂存区，后续又被 include 或被 CMake glob 编进去 | 错误构件已删除；外部对照代码只允许放 `bpf/kernel/reference/sysdig_tail_called/` 且 CMake 默认排除 |
| 测试说按 active filler，但没定义每个 filler 的 expected buf | 没有 expected schema/param value，就会变成“有 buf 就算过” | 每个 active test 必须包含 expected event type、nparams、每个参数长度/值匹配规则、dmesg 增量规则 |

这意味着当前计划里的“完整 raw event 在 eBPF 侧构造再 submit”要撤掉。正确实现是: eBPF 做事件选择、过滤、参数采集、参数顺序和类型决策；kfunc 只是按 eBPF 给出的 param append 指令把 bytes 写进 kmod 侧 NoDrop buffer。大 buffer 不在 eBPF。

### 构建和状态文件

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `NODROP_EBPF_STATUS.md` | 当前唯一状态和计划入口 | 本项目现状、NoDrop/sysdig 对照 | 可执行计划、完成口径、测试口径 | 不能把部分完成写成全部完成 |
| `docs/archive/NODROP_EBPF_STATUS_2026-05-05_pre_replan.md` | 旧 status 原样归档 | 旧 status | 历史记录 | 不能作为当前事实依据 |
| `Makefile` | 顶层构建入口 | bpf/kmod/user/scripts 子构建 | 一键构建/测试目标 | 不能绕过表校验直接构建 active BPF |
| `bpf/CMakeLists.txt` | BPF 和用户态构建入口 | `bpf/kernel`、`bpf/user`、生成的 NoDrop BPF 真表 | BPF object、loader、测试工具 | 不能把 reference 文件编进 active，不能依赖已删除的旧错误构件 |
| `bpf/lkm/kmodule/CMakeLists.txt` | kfunc threadlet kmod 构建入口 | `bpf/lkm/kmodule/*.c` | kmod object | 不能把旧用户态中转路径当 active 路径 |
| `bpf/lkm/kmodule/Makefile.in` | kmod Makefile 模板 | CMake 配置 | kernel module build | 不能改变 NoDrop kmod 外部 ABI 而不记录 |
| `scripts/CMakeLists.txt` | 脚本/测试构建入口 | `scripts/tests`、`scripts/ctrl` | 测试和控制工具 | 不能让压力测试成为事件正确性的替代 |

### NoDrop BPF 表同步和校验

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `scripts/nodrop_bpf_table_sync.py` | 把 NoDrop kmod 源表同步为 BPF 可包含真表 | NoDrop `events_table.c`、`dynamic_params_table.c`、`flags_table.c`、`fillers_table.c`、`syscall_table.c`、`fillers.h` | `bpf/kernel/nodrop_bpf_tables/*.h` | 不能叫 extract，不能补默认值，不能手写投影 |
| `scripts/nodrop_bpf_table_check.py` | 校验 NoDrop BPF 真表与 NoDrop kmod 源表一致 | 源表和 `nodrop_bpf_tables/*.h` | pass/fail 和差异 | 不能只校验数量 |
| `scripts/nodrop_bpf_active_check.py` | 校验 active filler 真实可用 | active manifest、tail files、loader binding | pass/fail 和差异 | 不能允许 `proc_misc`、`ringbuf__`、`auxmap__` 进入 active |
| `scripts/nodrop_bpf_wire_check.py` | 离线校验 raw NoDrop event wire format | 构造事件、monitor parser | 字段顺序/长度/解析结果 | 不能跳过 parser 只看 hex |
| `bpf/kernel/nodrop_bpf_tables/table_audit.json` | NoDrop BPF 真表中间审计文件 | 源 C 表解析结果 | 人可读、脚本可校验的 schema/filler/syscall JSON | 不能只生成 header 而没有审计中间态 |

### NoDrop BPF 真表目录

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `bpf/kernel/nodrop_bpf_tables/event_schema.h` | BPF 版 NoDrop `g_event_info[]` | `tables/events_table.c` | event id -> nparams/param schema | 不能出现 `NONE`、占位参数、手写空 schema |
| `bpf/kernel/nodrop_bpf_tables/dynamic_params.h` | BPF 版 dynamic params | `tables/dynamic_params_table.c` | dynamic id -> real type/format | 不能把 `PT_DYN` 当普通整数 |
| `bpf/kernel/nodrop_bpf_tables/flags_table.h` | BPF 版 flags/enum 翻译表 | `tables/flags_table.c` | flags 转换辅助数据 | 不能照搬 sysdig `PPM_*` 输出格式 |
| `bpf/kernel/nodrop_bpf_tables/event_filler_table.h` | BPF 版 NoDrop `g_nod_events[]` | `fillers_table.c` | event -> filler/autofill/APT/args | 不能拆成自造 autofill 投影表 |
| `bpf/kernel/nodrop_bpf_tables/syscall_event_table.h` | BPF 版 NoDrop syscall 表 | `syscall_table.c` | syscall -> flags/event | 不能用空 syscall 表或工程推进表 |
| `bpf/kernel/nodrop_bpf_tables/filler_ids.h` | BPF 版 `FILLER_LIST_MAPPER` | `fillers.h` | filler id enum，保持原顺序 | 不能按 IO/进程/网络重排 |
| `bpf/kernel/nodrop_bpf_tables/table_meta.h` | 表版本和源文件指纹 | 同步脚本 | source hash/count | 不能让表静默漂移 |

### BPF 采集面主文件

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `bpf/kernel/nodrop.bpf.c` | NoDrop BPF syscall dispatcher | syscall enter/exit regs、配置、NoDrop BPF syscall 表 | tail call 到 active filler 或 skipped 统计 | 不能在 dispatcher 里写假事件 |
| `bpf/kernel/types.h` | BPF 侧基础类型兼容 | kernel/BTF/libbpf 类型 | 稳定类型定义 | 不能放事件语义 |
| `bpf/kernel/event_abi.h` | NoDrop raw event ABI | NoDrop kmod/monitor wire format | BPF builder/kfunc 共用 header | 不能发明新 monitor 格式 |
| `bpf/kernel/hybrid_kfunc.h` | kfunc 调用声明 | kmod exported kfunc | BPF submit 调用 | 不能变成 ringbuf 路径 |
| `bpf/kernel/maps.h` | BPF maps | dispatcher、active filler、配置、统计 | prog array/config/stats/必要 inflight state | 不能为每个 syscall 随意加 map |
| `bpf/kernel/helpers.h` | 通用 BPF helper | regs/task/user pointer | 参数读取、task 信息读取 | 不能放 NoDrop event 表逻辑 |
| `bpf/kernel/filler_helpers.h` | NoDrop `val_to_ring()` 风格 typed append helper | event type、schema、参数值 | kfunc begin/append/commit 调用 | 不能在 eBPF 侧攒完整 event，不能让 filler 自己乱写 nargs/lengths |
| `bpf/kernel/nodrop_bpf_filters.h` | NoDrop/sysdig dispatcher 过滤合并 | uid/pid/tid、flags、ret、配置 | trace/drop decision | 不能把默认监控 UID 1000 丢掉 |
| `bpf/kernel/nodrop_bpf_syscall_args.h` | syscall args/ret 读取封装 | regs、arch compat 信息 | arg0..arg5/ret/syscall id | 不能在 filler 里重复写一堆不一致的取参 |
| `bpf/kernel/nodrop_bpf_submit.h` | BPF 到 kfunc builder 封装 | event type、param bytes、flags | begin/append/commit/abort 和统计 | 不能提交半成品事件，不能隐藏 append 失败 |
| `bpf/kernel/nodrop_bpf_stats.h` | BPF 侧 drop/skipped/error 统计定义 | dispatcher/builder/submit | 统计 map key/value | 不能只用 printk 猜原因 |

### Active filler 和 tail-called 目录

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `bpf/kernel/nodrop_bpf_active_fillers.h` | 当前 active filler manifest | 已实现 filler、测试结果、NoDrop source 对照 | loader binding 和 `programs.h` include 清单 | 不能把未实现 filler 列进去 |
| `bpf/kernel/nodrop_bpf_tail_called/programs.h` | active tail program include 入口 | active manifest | 编译 active filler `.bpf.c` | 不能 include reference 文件，不能 include 未适配文件 |
| `bpf/kernel/nodrop_bpf_tail_called/macros.h` | tail program section/name 宏 | libbpf SEC、filler id | 统一 BPF prog 定义 | 不能放事件参数逻辑 |
| `bpf/kernel/nodrop_bpf_tail_called/sys_empty.bpf.c` | NoDrop 真实 `sys_empty` autofill | event_filler_table、schema、regs/ret | typed append kfunc 调用 | 不能是空 filler |
| `bpf/kernel/nodrop_bpf_tail_called/<filler>.bpf.c` | 一个 NoDrop `f_sys_*()` 对应一个 active filler 文件，文件内必须显式定义 tail-called `SEC/BPF_PROG` 和该 filler 的参数封装主体 | NoDrop `fillers.c`、schema、sysdig 取参参考 | typed append kfunc 调用 | 不能只是宏壳，不能把事件主体藏在中心大 switch 里 |

`<filler>.bpf.c` 的全量候选来自 NoDrop `FILLER_LIST_MAPPER`，顺序固定如下，不允许自造分类:

`sys_generic`, `sys_open`, `sys_empty`, `sys_read`, `sys_write`, `sys_execve`, `sys_procstart`, `sys_socket_bind`, `sys_connect`, `sys_send`, `sys_sendto`, `sys_recv`, `sys_recvfrom`, `sys_shutdown`, `sys_socketpair`, `sys_setsockopt`, `sys_getsockopt`, `sys_sendmsg`, `sys_recvmsg`, `sys_creat`, `sys_pipe`, `sys_eventfd`, `sys_futex`, `sys_poll`, `sys_lseek`, `sys_llseek`, `sys_pread`, `sys_pwrite`, `sys_readv_preadv`, `sys_writev`, `sys_preadv`, `sys_pwritev`, `sys_nanosleep`, `sys_getrlimit_setrlrimit`, `sys_prlimit`, `sys_fcntl`, `sys_brk_munmap_mmap`, `sys_ptrace`, `sys_renameat`, `sys_symlinkat`, `sys_sendfile`, `sys_quotactl`, `sys_getresuid_and_gid`, `proc_startupdate`, `sys_setns`, `sys_flock`, `sys_accept`, `sys_accept4`, `sys_semop`, `sys_semctl`, `sys_ppoll`, `sys_mount`, `sys_semget`, `sys_access`, `sys_unshare`, `sys_bpf`, `sys_unlinkat`, `sys_mkdirat`, `sys_openat`, `sys_linkat`, `sys_fchmodat`, `sys_chmod`, `sys_fchmod`, `sys_renameat2`, `sys_openat2`, `sys_mprotect`, `sys_execveat`, `sys_copy_file_range`, `terminate_filler`.

### 当前 BPF 旧文件的去向

| 当前文件/目录 | 去向 | 原因 |
| --- | --- | --- |
| `bpf/kernel/event_table.h` | 替换为 `nodrop_bpf_tables/event_schema.h` + `event_filler_table.h` 的 include facade，或撤出 active | 当前简写表不能证明参数真实 |
| `bpf/kernel/event_dispatch_table.h` | 撤出 active，改由 dispatcher 查 NoDrop BPF event-filler table | 不能维护第二套自造 dispatch 表 |
| `bpf/kernel/event_fillers.h` | 撤出 active，改由 `filler_ids.h` + active manifest 管理 | 不能用手写 filler 列表替代 NoDrop `FILLER_LIST_MAPPER` |
| `bpf/kernel/syscall_table.h` | 替换为 `nodrop_bpf_tables/syscall_event_table.h` 的 include facade，或撤出 active | syscall 表必须来自 NoDrop kmod |
| `bpf/kernel/syscall_table_entries.h` | 撤出 active | 不能维护第二套 syscall 投影 |
| `bpf/kernel/nod_event_fillers_list.h` | 撤出 active，改为 `nodrop_bpf_active_fillers.h` | 名字和职责都不准确 |
| `bpf/kernel/fillers/` | 已从 active 删除 | 自造分类，NoDrop/sysdig 不按 common/fs/net/process 推进 |
| `bpf/kernel/nodrop_bpf_tail_called/fillers.h` | 当前 active NoDrop BPF filler 单一实现入口 | 对齐 nodrop-kmod `fillers.c` 的单文件 filler 组织，内部只允许真实 filler 参数封装和 kfunc append | 不能再按 file/process/socket 或 helpers/impl shard 分类 |
| `bpf/kernel/nodrop_bpf_tail_called/nodrop_bpf_filler_impls.h` | 兼容 include facade | 不再承载实现，只保留 active include 链路稳定 | 不能再 include 分类实现 |
| `bpf/kernel/nodrop_bpf_tail_called/*.bpf.c` | sysdig 风格平铺 tail-called 程序；一个 active NoDrop filler 一个文件 | 调用 `fillers.h` 中对应 NoDrop filler 逻辑 | 不能把未适配 filler 伪装成 active |
| `bpf/kernel/reference/sysdig_tail_called/*.bpf.c` | reference-only，不进 active 编译 | 只能借取参方法，不能继承 sysdig 数据面/事件格式 |
| `bpf/kernel/sysdig_fillers_table.c` | 已删除 | 不能作为 NoDrop 表来源 |
| `bpf/kernel/sysdig_ppm_fillers.h` | 已删除 | 不能把 PPME/PPM filler 混入 NoDrop |
| `bpf/kernel/verify_nodrop_event_table.py` | 替换/并入 `scripts/nodrop_bpf_table_check.py` | 校验入口统一 |
| `bpf/kernel/verify_sysdig_dispatch.py` | reference 校验或删除候选 | active 校验必须以 NoDrop BPF 为准 |
| `bpf/kernel/test.bpf.c` | 测试专用，不进生产 active | 不能混入主 BPF object |
| `bpf/archive/threadiso_poc/*` | 已删除 | 不是当前 NoDrop BPF 链路，且无 active 构建/include 引用 |

### kfunc 和 kmod 数据面文件

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `bpf/lkm/kmodule/nod_hybrid_main.c` | NoDrop BPF kmod 入口 | kernel module init/exit | 注册 kfunc/proc/runtime | 不能卸载路径破坏现有 NoDrop 数据面 |
| `bpf/lkm/kmodule/nod_hybrid_kfunc.c` | kfunc builder 实现 | BPF begin/append/commit/abort 指令 | kmod 侧 NoDrop event builder 操作 | 不能解析 syscall 或补 filler |
| `bpf/lkm/kmodule/nod_hybrid_kfunc.h` | kfunc 声明 | kfunc C 实现/BPF ABI | kmod 内部接口 | 不能和 BPF `hybrid_kfunc.h` 漂移 |
| `bpf/lkm/kmodule/nod_bpf_threadlet.c` | kmod threadlet append/flush | kfunc builder 状态、procinfo/buffer | NoDrop buffer 事件 | 不能决定事件语义，不能改参数顺序 |
| `bpf/lkm/kmodule/nod_bpf_threadlet.h` | threadlet 接口 | threadlet C | append/flush API | 不能暴露 filler 语义 |
| `bpf/lkm/kmodule/nod_hybrid_runtime.c` | 运行配置和统计 | ioctl/proc/BPF submit | runtime config/stats/drop reason | 不能只靠 dmesg |
| `bpf/lkm/kmodule/nod_hybrid_runtime.h` | runtime 接口 | runtime C | config/stats API | 不能和用户态配置不一致 |
| `bpf/lkm/kmodule/nod_hybrid_proc.c` | proc/ioctl/mmap 入口 | monitor/user ctl | NoDrop monitor 兼容接口 | 不能切到 Lua 新路径 |
| `bpf/lkm/kmodule/nod_hybrid_proc.h` | proc 接口 | proc C | kmod 内部 API | 不能改变 monitor ABI 不记录 |
| `bpf/lkm/kmodule/nod_hybrid_trace.c` | 只保留安全辅助 trace/stats，非 syscall 事件采集主路径 | runtime/kmod | debug/stats | 不能重新变成 kmod 采集面 |
| `bpf/lkm/kmodule/nod_hybrid_trace.h` | trace 辅助声明 | trace C | kmod 内部 API | 不能承载 filler |
| `bpf/lkm/kmodule/nod_bpf_exit_hook.c` | 进程退出/flush 安全点 | task exit | flush/cleanup | 不能卸载模块触发不安全路径 |
| `bpf/lkm/kmodule/nod_bpf_exit_hook.h` | exit hook 接口 | exit hook C | kmod 内部 API | 不能承载事件封装 |
| `bpf/lkm/kmodule/nodrop.h` | NoDrop 默认约束和公共配置 | NoDrop kmod 约束 | 默认 UID 1000 等配置 | 不能丢掉默认监控约束 |
| `bpf/lkm/kmodule/procinfo.h` | per-process buffer/procinfo 定义 | NoDrop 数据面 | task -> procinfo/buffer | 不能让 eBPF 绕过 procinfo |
| `bpf/lkm/kmodule/syscall.h` | kmod 兼容 syscall 定义 | NoDrop headers | kmod 内部兼容 | 不能作为 BPF 真表来源 |
| `bpf/lkm/kmodule/elf.c` | BPF ELF loader 兼容代码 | BPF object | loader 支持 | 不在本阶段随意改 |
| `bpf/lkm/kmodule/loader.c` | BPF loader 兼容代码 | BPF object | load/attach 支持 | 不在本阶段随意改 |
| `bpf/lkm/kmodule/privil.c` | 权限/控制辅助 | kmod/user ctl | 权限检查 | 不能绕过 NoDrop 权限模型 |

### bpf/lkm 顶层旧文件去向

| 文件 | 去向 | 原因 |
| --- | --- | --- |
| `bpf/lkm/hybrid_abi.h` | 若仍被用户态/kmod include，则保留为兼容 facade；否则撤出 active | ABI 应统一到 NoDrop raw event/kfunc |
| `bpf/lkm/hybrid_kmod.c` | 删除候选或 legacy-only | 新数据面在 `kmodule/nod_hybrid_*` |
| `bpf/lkm/hybrid_kmod.h` | 删除候选或 legacy-only | 同上 |
| `bpf/lkm/nodrop_hybrid_ctl.c` | 控制工具保留/改名到 NoDrop BPF 控制路径 | 需要配置 UID/PID/TID/stats | 不能替代 monitor |
| `bpf/lkm/threadlet_abi.h` | 保留 active | kfunc/threadlet 共享事件结果码和 flush reason |
| `bpf/lkm/threadlet_kmod.c` | legacy kmodule 复用的 threadlet submit shim | 对齐 NoDrop kmod record path，不作为 BPF 事件采集面 |
| `bpf/lkm/threadlet_kmod.h` | threadlet submit shim 声明 | 同上 |

### 用户态和 monitor 兼容文件

| 文件 | 最终职责 | 输入 | 输出 | 不能做什么 |
| --- | --- | --- | --- | --- |
| `bpf/user/nodrop.c` | BPF loader/control | BPF object、active manifest、config | attach、tail binding、stats | 不能绑定未实现 filler |
| `bpf/user/event_table.c` | 用户态表显示/测试辅助 | NoDrop BPF 真表或同步产物 | human-readable schema | 不能作为 BPF 表来源 |
| `bpf/user/event_table.h` | 用户态表接口 | event_table.c | parser/test API | 不能和 kmod NoDrop 表分叉 |
| `bpf/user/monitor_compat.c` | 旧 monitor buffer 兼容解析/桥接测试 | NoDrop raw buffer | `.buf`/parser 兼容 | 不能参与事件封装 |
| `bpf/user/monitor_compat.h` | monitor compat 接口 | compat C | 用户态 API | 不能定义新 wire format |
| `bpf/user/monitor_compat_selftest.c` | monitor compat 自测 | 构造 raw event | parser pass/fail | 不能替代真实 workload |
| `bpf/user/test.c` | 开发测试工具 | 本地测试输入 | debug 输出 | 不进生产链路 |

### 测试文件

| 文件/目录 | 最终职责 | 去向 |
| --- | --- | --- |
| `scripts/tests/hybrid_kfunc_selfcheck.sh` | kfunc builder + kmod 数据面自检 | 保留，改成只验证 begin/append/commit 数据面 |
| `scripts/tests/hybrid_helloworld_buf_smoke.sh` | 最小链路 smoke | 保留，但不能扩大成压力测试 |
| `scripts/tests/hybrid_helloworld_target.c` | helloworld 目标程序 | 保留 |
| `scripts/tests/helloworld.c` | 简单目标程序 | 保留或合并 |
| `scripts/tests/hybrid_buf_event_smoke.sh` | buffer/parser smoke | 保留，改为按 active filler 输入 |
| `scripts/tests/hybrid_fs_net_event_smoke.sh` | 分类测试名不正确 | 改名/拆分为按 NoDrop filler 的测试 |
| `scripts/tests/hybrid_fs_net_workload.c` | 分类 workload 不正确 | 拆成每个 active filler 的最小 workload |
| `scripts/tests/hybrid_process_event_smoke.sh` | 分类测试名不正确 | 改名/拆分为按 NoDrop filler 的测试 |
| `scripts/tests/hybrid_process_workload.c` | 分类 workload 不正确 | 拆成每个 active filler 的最小 workload |
| `scripts/tests/bpf_runtime_smoke.sh` | BPF runtime smoke | 保留，加入 table/active 校验前置 |
| `scripts/tests/bpf_drop_policy_bench.sh` | drop policy 验证 | 保留，但先小规模 |
| `scripts/tests/kfunc_sysdig_compare_bench.py` | sysdig 参考对比 | reference-only，不作为 NoDrop 正确性标准 |
| `scripts/tests/syscall_storm.c` | 压力工具 | 后置，不用于事件适配验收 |
| `scripts/tests/multithread.c` | 并发工具 | 后置 |
| `scripts/tests/redis_benchmark_100k_wrapper.sh` | 压力包装 | 后置 |
| `scripts/StressTesting/*` | 压力测试 | 后置，不能替代单事件正确性 |

## 参照源

后续只允许以两个实现为准。

Sysdig eBPF 参考:

- dispatcher: `/root/sysdig/driver/modern_bpf/programs/attached/dispatchers/syscall_exit.bpf.c`
- tail-called events: `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/*.bpf.c`
- maps/control tables: `/root/sysdig/driver/modern_bpf/maps/maps.h`
- fixed event builder: `/root/sysdig/driver/modern_bpf/helpers/store/ringbuf_store_params.h`
- variable event builder: `/root/sysdig/driver/modern_bpf/helpers/store/auxmap_store_params.h`
- syscall/filter helpers: `/root/sysdig/driver/modern_bpf/helpers/interfaces/syscalls_dispatcher.h`

NoDrop kmod 参考:

- event schema: `/root/test/NoDrop/kmodule/tables/events_table.c`
- dynamic params: `/root/test/NoDrop/kmodule/tables/dynamic_params_table.c`
- flags table: `/root/test/NoDrop/kmodule/tables/flags_table.c`
- event -> filler/autofill: `/root/test/NoDrop/kmodule/fillers_table.c`
- syscall -> event/filter flags: `/root/test/NoDrop/kmodule/syscall_table.c`
- filler implementation and `val_to_ring()`: `/root/test/NoDrop/kmodule/fillers.c`
- tracing/filter entry: `/root/test/NoDrop/kmodule/trace.c`
- per-process data plane: `/root/test/NoDrop/kmodule/events.c`
- procinfo/buffer ownership: `/root/test/NoDrop/kmodule/procinfo.c`
- monitor mmap/ioctl path: `/root/test/NoDrop/kmodule/proc.c`
- monitor parser/consumer: `/root/test/NoDrop/monitor/src/main.c`, `/root/test/NoDrop/monitor/src/parser.c`, `/root/test/NoDrop/monitor/src/startup.c`
- default monitor constraint: `/root/test/NoDrop/kmodule/nodrop.h`

## 目标架构

最终链路固定为:

`eBPF 采集/过滤/封装 -> kfunc 直传 -> NoDrop kmod 数据面 -> monitor 用户态`

### eBPF 负责什么

eBPF 负责全部事件操作:

- 捕获 syscall enter/exit。
- 根据 syscall id 查询 NoDrop syscall 表，决定 event type 和 flags。
- 做过滤: UID/PID/TID 目标过滤、NoDrop `UF_USED/UF_NEVER_DROP/UF_ALWAYS_DROP/UF_SIMPLEDRIVER_KEEP` 等语义、必要的 drop_failed 逻辑。
- 按 NoDrop `g_nod_events[]` 决定使用专用 filler 还是 `sys_empty` autofill。
- 按 NoDrop `g_event_info[]` 的参数顺序和类型采集参数。
- 通过 kfunc builder 指令把参数追加到 kmod 侧 NoDrop buffer。

eBPF 不负责:

- 不做 sysdig ringbuf 数据面。
- 不保留 sysdig auxmap 大 buffer。
- 不让 monitor/userspace 参与 syscall 参数采集。
- 不让 kmod 修正参数顺序或补 filler 语义。

### kmod 负责什么

kmod 只做数据面:

- 暴露 kfunc builder，例如:
  - `nod_bpf_event_begin(type, flags)`
  - `nod_bpf_event_append_param(idx, param_type, data, len)`
  - `nod_bpf_event_commit()`
  - `nod_bpf_event_abort(reason)`
- 校验 eBPF 的 builder 指令:
  - `type < NODE_EVENT_MAX`
  - `idx` 必须等于当前 `curarg`
  - `param_type` 必须等于 NoDrop schema 当前参数类型
  - `len` 必须符合类型和 buffer 边界
  - commit 时 `curarg == g_event_info[type].nparams`
- 根据当前 task/procinfo 找 per-process NoDrop buffer。
- 在 kmod 侧 NoDrop buffer 中写 header、lengths、payload。
- 在 watermark、force flush、进程退出安全点触发 monitor。

kmod 不负责:

- 不解析 syscall regs。
- 不执行 filler。
- 不修改参数顺序。
- 不自行决定 event/filler/参数顺序，也不补 eBPF 没有采集的参数。

### monitor 负责什么

monitor 只消费 NoDrop buffer:

- mmap `nod_buffer_info` 和 `nod_buffer`。
- 按 NoDrop `nod_event_hdr + lengths + payload` 解析。
- 输出 `.buf`。
- 通过 ioctl 完成 restore/context/security 交互。

monitor 不负责:

- 不从 eBPF ringbuf 读事件。
- 不做事件封装。
- 不用 Lua 路径替代旧路径，除非之后明确切换。

## 2026-05-05 当前实现进度

已经完成:

- 旧 status 已归档到 `docs/archive/NODROP_EBPF_STATUS_2026-05-05_pre_replan.md`。
- 新增 `scripts/nodrop_bpf_table_sync.py`，从 `/root/test/NoDrop` 的 NoDrop kmod 源表生成 `bpf/kernel/nodrop_bpf_tables/`。
- 新增 `scripts/nodrop_bpf_table_check.py`，重新解析 NoDrop 源表并校验生成表；当前通过: `events=146`, `fillers=130`, `syscalls=151`。
- 生成表把源表不一致项写入 audit，不静默补假值:
  - `NODE_SYSCALL_MMAP2`: `nparams=10`, 源 initializer 解析到 14 项，运行表只取前 10 项。
  - `NODE_SYSCALL_SPLICE`: `nparams=4`, 源 initializer 解析到 5 项，运行表只取前 4 项。
  - `NODE_SYSCALL_SIGNALFD`: `n_autofill_args=4`, 源 initializer 解析到 3 项，缺失项按 C 零初始化记录在 audit。
  - `events_without_filler` 被列出，不冒充已经有 filler。
- `bpf/CMakeLists.txt` 已把 `nodrop_bpf_table_check` 挂到 BPF skeleton 构建依赖里，构建 `nodrop` 会先跑表校验。
- 新增 `scripts/nodrop_bpf_active_check.py`，校验 active manifest、program include、用户态 tail binding、NoDrop source 对照，并禁止 active 文件包含 `proc_misc/ringbuf__/auxmap__/helpers/impl/nod_bpf_emit_event_data()/nod_bpf_fill_header()` 等旧 raw-buffer 或自造分类痕迹。
- `bpf/kernel/nodrop_bpf_active_fillers.h` 已成为 active manifest 单一源；当前保守开放 57 个 NoDrop filler，prog-array key 使用 NoDrop `FILLER_LIST_MAPPER` 的 filler id。
- active manifest 的 NoDrop filler 名、BPF tail stem、tail prog 名已统一为同一个 NoDrop filler 名；旧 `*_x` tail 文件名已撤出 active。
- `sys_execve`、`sys_execveat`、`proc_startupdate` 已拆成独立 tail 文件，不再把 execve 和 proc/clone 逻辑混在同一个 `proc_startupdate` tail 文件里。
- `bpf/kernel/nodrop_bpf_tail_called/` 当前只保留 sysdig 风格平铺 tail-called `.bpf.c`、`programs.h`、`macros.h`、`fillers.h` 和兼容 facade；active 目录内没有 `helpers/`、`impl/`、`fillers/{fs,net,process}` 这类第三套分类。
- `bpf/kernel/nodrop_bpf_tail_called/fillers.h` 是 NoDrop BPF filler 的单一实现入口，承载 `sys_empty`/autofill、I/O、执行、网络等 active filler 的真实参数封装；结构上对齐 nodrop-kmod `fillers.c`，不是按事件领域分目录。
- `sys_procstart` 已从 active manifest 移除: NoDrop `fillers_table.c` 引用了 `FILLER_REF(sys_procstart)`，但 `/root/test/NoDrop/kmodule/fillers.c` 没有 `f_sys_procstart()` 实现，不能 active。
- `bpf/kernel/nodrop_bpf_tail_called/programs.h` 已改为从 active manifest emit program includes，不再手写 include 全量机械拆分文件。
- `bpf/user/nodrop.c` 的 tail binding 已改为 `NODROP_BPF_ACTIVE_FILLERS(NOD_TAIL_BIND)`，不再维护独立手写绑定表。
- `bpf/kernel/nodrop_bpf_tail_called/` 只保留 active manifest 需要 include 的 57 个 active tail 文件；未 active 的机械拆分文件已删除，不能作为“待补救实现”继续留在 active 树。
- 旧投影表、旧校验脚本、自造分组 filler、机械拆分 legacy tail 文件已删除；后续未适配代码不能再建新的暂存目录冒充实现。
- `bpf/CMakeLists.txt` 已排除 `kernel/reference/`；`kernel/reference/` 只能保存 sysdig 外部参考，不能进入 active BPF deps。
- `bpf/kernel/event_table.h` 已改成 NoDrop 生成表 facade，运行时 `nparams/param_type/event_filler/autofill` 读 `bpf/kernel/nodrop_bpf_tables/*`，不再维护手写 schema 大表。
- `bpf/kernel/syscall_table.h` 已切换为读取生成的 `nodrop_bpf_tables/syscall_event_table.h`，不再包含手写 `syscall_table_entries.h`。
- `bpf/kernel/syscall_table.h` 的 dispatch 已改为 `syscall -> event -> generated event_filler_table -> NoDrop filler id`，不再 include `event_dispatch_table.h`。
- `bpf/lkm/kmodule` 已链接 NoDrop 原始 `events_table.c`、`flags_table.c`、`dynamic_params_table.c`，kmod builder 校验直接用 NoDrop `g_event_info[]`，不是 BPF 影子表。
- kfunc ABI 已从 raw submit 改为 typed builder:
  - `nod_bpf_event_begin(type, flags)`
  - `nod_bpf_event_append_param(idx, param_type, data, len)`
  - `nod_bpf_event_commit()`
  - `nod_bpf_event_abort(reason)`
- raw BPF kfunc `nod_hybrid_bpf_submit(data, size, flags)` 已从 BPF ksym 声明和 kfunc BTF set 撤出；`nod_bpf_threadlet_submit_raw()` 只作为 kmod 内部 commit 落 buffer 函数保留。
- `bpf/kernel/filler_helpers.h` 的 builder path 已改成 typed append: active eBPF filler 不再提交完整 raw event；历史 raw 兼容函数只留在非 active helper 层，不允许 active tail-called 路径调用。
- BPF scalar append helper 已按 NoDrop schema 类型选择写入宽度，并用 `__noinline` 避免把宽度 switch 内联进所有 filler 导致 clang BPF 后端跳转超距。
- kmod builder 增加 param index/type/length 边界校验，固定宽度类型必须匹配 NoDrop 类型宽度。
- 离线构建已通过:
  - `cmake --build build --target nodrop_hybrid_kmodule -j2`
  - `cmake --build build --target nodrop -j2`

仍未完成，不能说采集面完成:

- active 结构正在切到 sysdig 风格平铺 tail-called `.bpf.c`: 每个完成迁移的 `.bpf.c` 文件必须显式定义 `SEC("tp_btf/sys_enter")/SEC("tp_btf/sys_exit")` 和对应 `BPF_PROG`，并把该 filler 的参数封装主体放在本文件内；`fillers.h` 只允许保留薄公共 helper 和尚未迁移的旧实现，不能再把宏壳文件写成完成状态。
- active tail-called 路径已经禁止 `helpers/`、`impl/`、`proc_misc`、`ringbuf__`、`auxmap__`、`nod_bpf_emit_event_data()`、`nod_bpf_fill_header()`。
- `bpf/kernel/nodrop_bpf_tail_called/` 已是 active 目录名，但每个 filler 还需要继续补 NoDrop `fillers.c` source 对照和小规模 `.buf` 测试。
- 还没有做 live helloworld 测试；当前只完成离线构建和表一致性校验。考虑之前断连/kdump，live 测试必须只测 helloworld 且不卸载模块。

本轮新增 active filler 对照记录:

- `sys_brk_munmap_mmap`:
  - NoDrop kmod 参考: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_brk_munmap_mmap()`、`f_sys_mmap()`；`/root/test/NoDrop/kmodule/tables/events_table.c` 的 `NODE_SYSCALL_BRK_4`、`NODE_SYSCALL_MMAP`、`NODE_SYSCALL_MMAP2`、`NODE_SYSCALL_MUNMAP`；`/root/test/NoDrop/kmodule/syscall_table.c` 的 brk/mmap/mmap2/munmap 映射。
  - sysdig eBPF 参考: `bpf/kernel/reference/sysdig_tail_called/brk.bpf.c`、`mmap.bpf.c`、`mmap2.bpf.c`、`munmap.bpf.c`，只参考 exit 侧取参和 `current->mm` 读取方式，不采用 sysdig ringbuf。
  - 当前实现: eBPF 侧按 NoDrop 参数顺序封装 addr/length/prot/flags/fd/offset/res/vm_size/vm_rss/vm_swap，kfunc 逐参数 append 到 kmod 数据面。
- `sys_ptrace`:
  - NoDrop kmod 参考: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_ptrace()`、`parse_ptrace_addr()`、`parse_ptrace_data()`；`/root/test/NoDrop/kmodule/tables/events_table.c` 的 `NODE_SYSCALL_PTRACE`；`/root/test/NoDrop/kmodule/tables/dynamic_params_table.c` 的 ptrace dynamic params；`/root/test/NoDrop/kmodule/flags.h` 的 `ptrace_requests_to_scap()`。
  - sysdig eBPF 参考: `bpf/kernel/reference/sysdig_tail_called/ptrace.bpf.c`，只参考 exit 侧读取 request/addr/data，不采用 auxmap。
  - 当前实现: eBPF 侧按 NoDrop 5 参数顺序 `request,pid,res,addr,data` 封装；`PT_DYN` 参数按 NoDrop `dyn_idx + value` wire 语义写入。
- `sys_quotactl`:
  - NoDrop kmod 参考: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_quotactl()`；`/root/test/NoDrop/kmodule/tables/events_table.c` 的 `NODE_SYSCALL_QUOTACTL` 18 参数 schema；`/root/test/NoDrop/kmodule/flags.h` 的 `quotactl_cmd_to_scap()`、`quotactl_type_to_scap()`、`quotactl_fmt_to_scap()`。
  - sysdig eBPF 参考: `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/quotactl.bpf.c`，只参考 BPF 侧读取 `if_dqblk/if_dqinfo` 和 `addr` 用户指针的方式，不采用 auxmap/PPM 参数顺序。
  - 当前实现: eBPF 侧按 NoDrop 18 参数顺序封装 `cmd,type,id,quota_fmt,res,special,quotafilepath,dqblk,dqinfo,quota_fmt_out`；kmod 只做 typed builder 校验和 buffer 写入。

本轮 tail-called 结构修正:

- 结论: 之前 `nodrop_bpf_tail_called/*.bpf.c` 大多只是 `NOD_BPF_*_TAIL_PROG` 宏壳，真实事件主体集中在 `fillers.h`，相对 sysdig modern BPF 是假的 flat tail-called 口径。
- 已按第一种方案继续修正: active manifest 中 66 个 `nodrop_bpf_tail_called/*.bpf.c` 均已改成显式 `SEC/BPF_PROG` 文件；不再使用 `NOD_BPF_*_TAIL_PROG` 宏壳，也不再走中心 `nod_bpf_store_syscall_event_args()` / `nod_bpf_emit_syscall_event()`。
- `fillers.h` 不再为 active tail-called 文件承担中心 `store/emit` 事件主体；后续不能再把中心 switch 里的兼容实现当成 true tail-called 完成项。
- `scripts/nodrop_bpf_active_check.py` 已新增 `real_tail_called` 检查口径: 对 active 66 个文件禁止 `NOD_BPF_*_TAIL_PROG` 宏壳、禁止 `nod_bpf_store_syscall_event_args()`、禁止 `nod_bpf_emit_syscall_event()`；当前 `real_tail_called=66`。
- active `.bpf.c` 的结构层面已全部完成 flat tail-called；剩余工作是逐个复杂事件做 NoDrop/sysdig 语义审计和 `.buf` 运行验证，不能把离线构建通过等同于 live 语义验收完成。

## 技术实现方式

### 1. NoDrop BPF 真表来源

必须由 NoDrop kmod 源表同步生成 NoDrop BPF 真表，不能手写三张影子表。

`bpf/kernel/nodrop_bpf_tables/event_schema.h`:

- 内容来自 `/root/test/NoDrop/kmodule/tables/events_table.c` 和 `dynamic_params_table.c`。
- 每项必须包含:
  - event id
  - nparams
  - 参数类型
  - dynamic id
  - BPF runtime 必需的类型信息
- 不能出现为了占位填的 `1`、`NONE`、空 schema。

`bpf/kernel/nodrop_bpf_tables/event_filler_table.h`:

- 内容来自 `/root/test/NoDrop/kmodule/fillers_table.c`。
- 每项必须包含:
  - filler id
  - 是否 `sys_empty`
  - autofill 参数来源 `APT_REG/APT_SOCK`
  - 每个 autofill 参数的 arg index / retval / default 值

`bpf/kernel/nodrop_bpf_tables/syscall_event_table.h`:

- 内容来自 `/root/test/NoDrop/kmodule/syscall_table.c`。
- 保持类似 kmod 的形式:
  - `[__NR_xxx - SYSCALL_TABLE_ID0] = {flags, NODE_xxx}`
- 不用“工程推进表”或自造投影表替代。

`bpf/kernel/nodrop_bpf_tables/filler_ids.h`:

- 内容来自 NoDrop `FILLER_LIST_MAPPER`。
- active filler 只允许两种:
  - 已实现的专用 eBPF filler。
  - 已实现 NoDrop autofill 机制的 `sys_empty`。
- 未实现事件不能假装成 `proc_misc`。

校验脚本:

- 对比 NoDrop BPF event schema 与 NoDrop `events_table.c` 的 nparams 和 param schema。
- 对比 NoDrop BPF event-filler table 与 NoDrop `fillers_table.c` 的 filler/autofill。
- 对比 NoDrop BPF syscall-event table 与 NoDrop `syscall_table.c` 的 syscall -> event/flags。
- 对比 `nodrop_bpf_tail_called/` 文件数与已实现 filler 清单，而不是与 `NOD_TAIL_BIND` 粗暴相等。

### 2. eBPF dispatcher

参考 sysdig，不照抄其 ringbuf。

实现方式:

- `tp_btf/sys_enter`:
  - 读取 syscall id 和 6 个参数。
  - 查询 syscall table。
  - 做 should-trace 过滤。
  - 对需要 enter 参数暂存的 filler，把最小必要参数存入 per-tid inflight map。
  - 对 enter-only 事件才在 enter 侧直接封装。
  - tail call 到 `sys_enter_filler_tail_table[filler]`。

- `tp_btf/sys_exit`:
  - 从 regs 读取 syscall id、返回值和 6 个参数。
  - 查询 syscall table。
  - 做 NoDrop flags 过滤。
  - 对大多数 syscall，直接使用 exit regs 参数封装，参考 sysdig exit filler 模式。
  - tail call 到 `sys_exit_filler_tail_table[filler]`。

为什么这样做:

- sysdig modern BPF 已证明 syscall-exit tail call + per-event file 是 verifier 可接受的组织方式。
- NoDrop kmod 原版在 tracepoint exit 能拿到 regs 和 ret，很多 `sys_empty`/简单 filler 本来就不需要 enter map。
- eBPF map 只用于确实需要跨 enter/exit 保存的用户指针、sockaddr、argv/env 等，不再给每个 syscall 加 map。

### 3. eBPF 参数追加器

参考 NoDrop `val_to_ring()`，不是 sysdig `ringbuf__store_*()`。

实现方式:

- begin:
  - 输入 event type。
  - 查 NoDrop BPF event schema 得到 `nparams`。
  - 调用 `nod_bpf_event_begin(type, flags)`，让 kmod 在当前 task/procinfo 的 buffer 上建立事件 builder 状态。
  - eBPF 不分配完整 raw event 大 buffer。

- append 参数:
  - 根据 `g_event_info[event_type].params[curarg].type` 选择写法。
  - 固定长度类型放在小局部变量里，通过 `append_param()` 交给 kmod。
  - string 从 user/kernel 读取到小 scratch，按 NoDrop `val_to_ring()` 的长度语义 append，包含结尾 NUL。
  - bytebuf 按 snaplen 分块 append，snaplen 上限必须可配置。
  - dynamic param 先 append dyn index，再按对应实际类型 append 值，复刻 NoDrop `PT_DYN` 逻辑。

- commit:
  - eBPF 校验自己追加的参数数量。
  - kmod 校验 `curarg == nparams`、lengths、payload 边界。
  - 调用 `nod_bpf_event_commit()`。
  - 任一步失败调用 `nod_bpf_event_abort(reason)`。

不能做:

- 不能每个 filler 自己传 `nargs`。
- 不能推断参数类型。
- 不能因为字段难采集就塞空字符串或 0，除非 NoDrop kmod 原始 filler 就是这样做。
- 不能在 eBPF map/栈里攒完整 event。

### 4. `sys_empty` 和 autofill

`sys_empty` 必须按 NoDrop kmod 做，不能是假空函数。

实现方式:

- 从 NoDrop BPF event-filler table 读取该 event 的 autofill 配置。
- `APT_REG`:
  - `{0}` 表示 syscall arg0。
  - `{1}` 表示 syscall arg1。
  - `{AF_ID_RETVAL}` 表示 syscall 返回值。
  - `{AF_ID_USEDEFAULT, val}` 表示默认值。
- `APT_SOCK`:
  - 对 socketcall 或 socket family syscall 按 NoDrop kmod 的参数约定取值。
  - 如果当前架构无 socketcall，按 direct syscall arg 取。
- 每个参数仍通过 NoDrop BPF typed append helper 写入 kmod 侧 builder。

验收:

- `getuid/geteuid/getgid/getegid/close/dup/ioctl/timerfd_create/inotify_init/setuid/setgid/setsid` 等简单事件必须无需专用假 filler 就能按 NoDrop 表输出。

### 5. 专用 filler

专用 filler 必须以 NoDrop kmod `f_sys_*()` 为主准绳，sysdig 只辅助 eBPF 取参。

每个 filler 文件需要包含:

- 对应 NoDrop filler 名。
- 对应 NoDrop event type 列表。
- enter 是否需要暂存参数。
- exit 如何读 syscall args / ret。
- 每个参数对应 NoDrop `g_event_info` 中哪一项。
- 和 NoDrop kmod `f_sys_*()` 的差异说明。

示例:

- `sys_openat`:
  - NoDrop event: `NODE_SYSCALL_OPENAT_2`
  - 参数顺序: `fd, dirfd, name, flags, mode, dev`
  - eBPF exit 读取 ret、arg0、arg1、arg2、arg3。
  - name 用 `bpf_probe_read_user_str()` 读取。
  - flags/mode 用 NoDrop flags 转换。
  - dev 如果 eBPF 无法安全从 fd 解析，必须明确写“暂缺 dev，与 kmod 差异”，不能假装完整。

- `sys_read/sys_write`:
  - 参数顺序按 NoDrop: `fd, size, res, data`。
  - data 从 user buffer 读 snaplen。
  - ret < 0 时 data 为空，行为对齐 NoDrop filler。

- `sys_execve/proc_startupdate`:
  - 必须按 NoDrop 19/20/21/23 参数版本处理。
  - argv/env/cwd/fdlimit/mm stats/comm/cgroups/tty/pgid/loginuid/flags 逐项确认能否在 eBPF 安全采集。
  - 不能用旧 8 参数或空字段冒充 19/21/23 参数完整实现。

### 6. kfunc 数据面

实现方式:

- eBPF 调用 kfunc builder:
  - `nod_bpf_event_begin(type, flags)`
  - `nod_bpf_event_append_param(idx, param_type, data, len)`
  - `nod_bpf_event_commit()`
  - `nod_bpf_event_abort(reason)`
- `flags` 至少表达:
  - 是否 force flush。
  - 是否来自 exit path。
  - 是否 NoDrop never-drop event。
- kmod builder 函数只做:
  - type/schema/param index/length 校验。
  - 找当前 task 对应 `nod_proc_info`。
  - 在 kmod buffer 里 append header、lengths、payload。
  - 必要时触发 monitor。

需要补的校验:

- kmod commit 拒绝 `curarg` 与 NoDrop `g_event_info[type].nparams` 不一致的事件。
- kmod append 拒绝长度数组和 payload 越界。
- kmod 对 begin/append/commit/abort 的 drop reason 做计数，便于测试区分 verifier/未 ready/空间不足/schema 错。

### 7. 过滤

过滤按 NoDrop + sysdig dispatcher 思路合并。

实现方式:

- 默认监控 UID 1000，参考 NoDrop `nodrop.h` 的默认约束。
- 支持显式 `--uid/--pid/--tid`。
- syscall table flags:
  - `UF_USED`: 非 used 直接丢。
  - `UF_ALWAYS_DROP`: 默认丢，除非控制面启用。
  - `UF_NEVER_DROP`: sampling/drop 时仍保留。
  - `UF_SIMPLEDRIVER_KEEP`: 保持 NoDrop 原始语义，不自作解释。
- drop_failed: ret < 0 时是否丢弃由配置控制。

### 8. 测试方式

先做小而准，不再用压力测试掩盖问题。

静态测试:

- 表对齐:
  - NoDrop BPF event schema vs NoDrop `events_table.c`
  - NoDrop BPF event-filler table vs NoDrop `fillers_table.c`
  - `syscall_table.h` vs NoDrop `syscall_table.c`
- active filler 对齐:
  - 只有已实现 filler 才进入 `nodrop_bpf_tail_called/`
  - 每个 active filler 必须有对应 NoDrop filler 来源
- 禁止检查:
  - active `nodrop_bpf_tail_called/` 中不得出现 `ringbuf__`、`auxmap__`。
  - active path 中不得出现 `proc_misc` 兜底冒充。

离线 wire-format 测试:

- 按 active manifest 当前加入的 filler 构造 raw event。
- 每个 raw event 的参数顺序必须来自 NoDrop BPF 真表 schema。
- 用 monitor parser 解析。
- 校验字段名、顺序、长度、无 NUL/控制字符。

运行测试:

- 每次只测一个 active filler 对应的最小 workload。
- workload 名称写在 active manifest 的测试字段里，不另起分类。
- 每次记录:
  - 新 `.buf`
  - stats
  - dmesg 增量
  - 是否加载/卸载模块
- 默认不卸载 kmodule，不做百万级压力。

## 撤回后的正确实现方式

撤回错误 active 状态只是前置动作，真正要做的是按 NoDrop kmod 的表和 filler 语义重建 eBPF 采集面，并用 sysdig modern BPF 的 flat tail-called 组织方式承载实现。

后续不再按 IO、进程、网络分组。NoDrop kmod 的事件处理不按这种分类组织，sysdig modern BPF 的 tail-called 目录也是 flat syscall-dispatched files。我后续只能按源实现的平铺顺序推进。

### 0. 当前糊弄部分如何改回正确实现

这一步不是简单删除文件，而是把每个错误构件替换回 NoDrop/sysdig 对应的真实机制。

| 当前错误构件 | 为什么错 | 撤回后正确做法 | 完成标准 |
| --- | --- | --- | --- |
| `bpf/common/event_param_defs.h` 里手填 `NONE`、缺失真实 dynamic 信息的参数表 | 这是我自造的投影表，不是 NoDrop `g_event_info[]` | 删除 active 依赖，改由 `nodrop_bpf_table_sync.py` 从 NoDrop `tables/events_table.c` 同步出 `bpf/kernel/nodrop_bpf_tables/event_schema.h` | NoDrop BPF schema 与 NoDrop event name/type/nparams/dyn 信息逐项一致 |
| `bpf/common/event_table_defs.h` 里的 `NOD_EVENT_AUTOFILL_TABLE` | 这是我把 autofill 抽成另一张假表，破坏了 NoDrop `g_nod_events[]` 的原始结构 | 删除 active 依赖，改从 NoDrop `fillers_table.c` 生成 event -> filler/autofill 配置 | 每个 `FILLER_REF()`、`APT_REG/APT_SOCK`、autofill arg 都能回溯到 kmod 源表 |
| `bpf/kernel/event_table.h` 里只有 `NOD_BPF_EVENT(sys_execve, 19)` 这种简写 | 只写 nparams 没有列出 19 个参数的来源和类型，无法证明可用 | 改成 `bpf/kernel/nodrop_bpf_tables/event_schema.h + event_filler_table.h`，schema 列完整参数，filler 表列真实 filler/autofill | `execve` 19/21/23 参数每一项都有 schema 和实现来源；不能采集的项 marked blocked，不进入 active |
| `nod_bpf_store_proc_misc_args()` / `nod_bpf_emit_proc_misc_event()` 兜底 | NoDrop kmod 没有这种泛化 filler，属于假事件封装 | 从 active path 移除；对应事件要么走真实 `sys_empty` autofill，要么走对应 `f_sys_*` eBPF 实现 | active 检查禁止 `proc_misc` 兜底 |
| 机械生成的 `bpf/kernel/nodrop_bpf_tail_called/*.bpf.c` | 文件存在不等于按 NoDrop filler 真实适配 | 删除或从 active manifest 移除；只把完成对照和测试的文件重新加入 `nodrop_bpf_active_fillers.h` | `NOD_TAIL_BIND` 只绑定 active manifest，不绑定机械拆分文件 |
| 从 sysdig 复制来的 `ringbuf__` / `auxmap__` 路径 | sysdig 的数据面不是 NoDrop kmod 数据面 | active NoDrop tail file 只使用 NoDrop typed append + kfunc builder；sysdig 文件只当参考，不进 active 编译路径 | active 文件中搜索不到 `ringbuf__`、`auxmap__` |
| 为每个 syscall 加 map 保存参数 | sysdig 不是这样全部保存，NoDrop kmod 也不是这样组织；map 只能用于必须跨 enter/exit 的状态 | dispatcher 默认 exit 取 regs/ret；只有 argv/env、sockaddr、路径指针等确需跨阶段时才加最小 inflight map | map 清单能逐项说明对应 NoDrop filler 的哪个参数需要跨阶段 |
| 按 IO/进程/网络推进 | 这是我自己分类，和 NoDrop `FILLER_LIST_MAPPER`、sysdig flat tail-called 都不一致 | 严格按 NoDrop `FILLER_LIST_MAPPER` 顺序推进；sys_empty/autofill 也按 NoDrop 表覆盖 | status 和测试报告不再用自造分类作为完成口径 |
| 设计完成后直接落代码 | 没有先查 NoDrop/sysdig 参考，就容易继续生造第三套结构 | 每个设计完成前必须写清 NoDrop 参考、sysdig 参考、采用哪种模式；没有参考的结构默认 blocked/reference-only | active 变更和大审查记录必须包含参考来源，否则不算完成 |

正确实现的总入口是:

1. 表先由 NoDrop kmod 源表生成，不再手写假表。
2. dispatcher 按 NoDrop syscall table 找 event/filler，按 active manifest 决定是否 tail call。
3. filler 按 NoDrop `f_sys_*()` 或 `sys_empty` autofill 真实封装参数。
4. eBPF 按 NoDrop `val_to_ring()` 的参数顺序和类型发出 typed append。
5. kfunc builder 在 kmod 侧写完整 NoDrop wire event。
6. 未完成事件只统计 skipped/blocked，不允许用默认值或兜底事件冒充完成。

### 1. 先建立 NoDrop BPF 真表

正确做法:

- 写一个 NoDrop BPF 表同步脚本 `scripts/nodrop_bpf_table_sync.py`，输入只允许是:
  - `/root/test/NoDrop/kmodule/tables/events_table.c`
  - `/root/test/NoDrop/kmodule/fillers_table.c`
  - `/root/test/NoDrop/kmodule/syscall_table.c`
  - `/root/test/NoDrop/kmodule/fillers.h`
- 脚本输出 BPF 可包含的 NoDrop BPF 真表:
  - `bpf/kernel/nodrop_bpf_tables/event_schema.h`
  - `bpf/kernel/nodrop_bpf_tables/event_filler_table.h`
  - `bpf/kernel/nodrop_bpf_tables/syscall_event_table.h`
  - `bpf/kernel/nodrop_bpf_tables/filler_ids.h`
- NoDrop BPF 真表每一项都保留 source 注释，例如 `/* from fillers_table.c: NODE_SYSCALL_OPENAT_2 */`，方便对照。
- 表同步逻辑不能补默认值。源表没有的就是没有；源表有 `sys_empty + APT_REG/APT_SOCK` 就原样同步 autofill 配置。

技术细节:

- `events_table.c` 提取 event id、nparams、param name/type/print format/dynamic info。
- `fillers_table.c` 提取 event id、filler id、autofill nargs、APT 类型、每个 autofill arg 的来源。
- `syscall_table.c` 提取 syscall number macro、flags、event id。
- `fillers.h` 提取 `FILLER_LIST_MAPPER` 顺序，作为后续实现顺序。
- 校验脚本 `scripts/nodrop_bpf_table_check.py` 重新读取源 C 表和 NoDrop BPF 真表，逐项比较；NoDrop BPF 真表不能手工改。

完成标准:

- BPF 侧真表来自 NoDrop 原始表，不再手写投影表。
- 没有 `NONE`、占位 `1`、手填空 schema。
- 表覆盖率只描述“源表已提取”，不描述“事件已实现”。

### 2. 再做 flat active manifest

正确做法:

- 建立 `bpf/kernel/nodrop_bpf_active_fillers.h`。
- 这个文件不是完成清单，而是 active manifest，只列当前已经实现或真实 autofill 的 filler。
- `bpf/kernel/nodrop_bpf_tail_called/programs.h` 只 include `nodrop_bpf_active_fillers.h` 中列出的 filler 文件。
- `bpf/user/nodrop.c` 的 `NOD_TAIL_BIND` 只能绑定 active manifest 中的 filler。
- 未实现 filler 保留在 NoDrop BPF filler id 表里，但不进入 active manifest、不进入 tail binding、不进入 active dispatch。

技术细节:

- active manifest 每项包含:
  - filler id
  - 对应 NoDrop `f_sys_*` 或 `sys_empty` autofill
  - 状态: `autofill`、`implemented`、`blocked`
  - 对照源文件和行号
  - 测试名称
- `verify_nodrop_active_fillers.py` 检查:
  - active filler 必须存在对应 `.bpf.c`
  - `.bpf.c` 必须没有 `ringbuf__`、`auxmap__`
  - `.bpf.c` 必须没有 `proc_misc` 兜底
  - userspace binding 不能多于 active manifest

完成标准:

- `NOD_TAIL_BIND` 不再决定完成度。
- active 目录只包含已经按 NoDrop 语义完成的文件。

### 3. dispatcher 按 NoDrop syscall table + sysdig tail call 方式做

正确做法:

- `tp_btf/sys_enter` 和 `tp_btf/sys_exit` 保持 sysdig modern BPF 的 dispatcher 思路。
- syscall id 来自 regs。
- 先查 NoDrop BPF syscall-event table:
  - 不在表里或无 `UF_USED`，直接返回。
  - `UF_ALWAYS_DROP`、`UF_NEVER_DROP`、`UF_SIMPLEDRIVER_KEEP` 按 NoDrop 语义处理。
  - 得到 event type。
- 再查 NoDrop BPF event-filler table:
  - 得到 filler id。
  - 得到是否 autofill。
- 只有 filler 在 active manifest 中，才 tail call。
- 不在 active manifest 中的 event 只计数 skipped/unimplemented，不封装假事件。

技术细节:

- tail table 可以按 filler id 索引，保留 NoDrop event->filler 复用关系。
- `sys_enter` 只保存跨 enter/exit 必需的最小状态。
- `sys_exit` 默认直接使用 regs/ret 取参数，参考 sysdig 的 exit-only filler 模式。
- socketcall/ia32 兼容逻辑参考 sysdig dispatcher，但输出仍映射到 NoDrop event id。

完成标准:

- dispatcher 不把未实现事件导向 fake filler。
- skipped 统计能区分:
  - syscall 未启用
  - filler 未实现
  - kfunc not ready
  - filter drop

### 4. typed append 复刻 NoDrop `val_to_ring()`

正确做法:

- eBPF append helper 以 NoDrop event type 初始化。
- 根据 NoDrop BPF event schema 取得 nparams 和当前参数类型。
- 每 append 一个参数，都按 NoDrop `val_to_ring()` 的规则决定:
  - lengths array
  - payload
  - `curarg`
  - `arg_data_offset`
- 实际 header/lengths/payload 写入发生在 kmod 侧 builder。
- 最后 eBPF 调用 commit，kmod 校验 `curarg == nparams` 后写 `hdr->len`。

技术细节:

- 固定整数类型按 NoDrop 类型宽度写入，不按 C 变量宽度随意写。
- `PT_CHARBUF/PT_FSPATH/PT_FSRELPATH`:
  - user 指针用 `bpf_probe_read_user_str`
  - kernel 字符串用 `bpf_probe_read_kernel_str`
  - 按 NoDrop `val_to_ring()` 的长度语义包含结尾 NUL
  - 失败按 NoDrop 语义写 `(INVAL)` 或空值，不能随意填 0
- `PT_BYTEBUF`:
  - 按 snaplen 截断
  - ret < 0 时按 NoDrop 原 filler 行为处理
- `PT_DYN`:
  - 先写 dyn index
  - 再按 dynamic param table 的真实类型写值
- `PT_SOCKADDR/PT_SOCKTUPLE/PT_FDLIST`:
  - 编码必须对照 NoDrop `pack_addr/fd_to_socktuple`，不能照 sysdig tuple 格式。

完成标准:

- 离线通过 kfunc builder 构造每种基础类型的 raw event，monitor 能按 NoDrop schema 正确解析。
- kmod kfunc builder 校验 param index/type、lengths 和 payload 边界。

### 5. `sys_empty` 先做成真的

正确做法:

- `sys_empty` 是 NoDrop kmod 的真实 autofill，不是假空 filler。
- eBPF 不写万能 `sys_empty` 解释器。
- `nodrop_bpf_table_sync.py` 为每个 `FILLER_REF(sys_empty)` event 生成固定 wrapper:
  - wrapper 固定 event type。
  - wrapper 固定 nparams。
  - wrapper 固定每个参数来源。
  - wrapper 调用 typed append helper。
- 公共 `sys_empty` 代码只保留小 helper，不做运行时大表解释。

技术细节:

- `AF_ID_RETVAL` 取 syscall ret。
- `{0}` 到 `{5}` 取 syscall args。
- `AF_ID_USEDEFAULT` 写表中 default value。
- `APT_REG` 直接从 regs args 取。
- `APT_SOCK` 按 NoDrop socket 参数约定取；当前 x86_64 direct syscall 下没有 socketcall 时，不伪造 socketcall 路径。
- 每个 wrapper 展开固定参数，不依赖可变 nparams 循环通过 verifier。

完成标准:

- 所有 NoDrop `FILLER_REF(sys_empty)` 且参数只依赖 regs/retval/default 的事件，先通过 NoDrop BPF 固定 wrapper 真实输出。
- 不能采集的 `APT_SOCK` 或特殊 case 标 `blocked`，不填假值。

### 6. 专用 filler 按 NoDrop `FILLER_LIST_MAPPER` 顺序做

正确做法:

从 `/root/test/NoDrop/kmodule/fillers.h` 的 `FILLER_LIST_MAPPER` 第一项开始，按原顺序逐个实现，不按我自己的分类跳跃。

每个 filler 的实现步骤固定:

1. 打开 NoDrop `fillers.c` 的 `f_sys_xxx()`，列出它实际 push 的参数顺序。
2. 打开 NoDrop `events_table.c`，确认 event schema。
3. 打开 NoDrop `fillers_table.c`，确认哪些 event 使用这个 filler，是否带 autofill args。
4. 如果 sysdig 有相近 tail-called 文件，只借鉴 eBPF 取参方法。
5. 新建或修改 `bpf/kernel/nodrop_bpf_tail_called/<filler>.bpf.c`。
6. 为这个 filler 覆盖的每个 event variant 写固定 wrapper；不能只写一个泛化函数。
7. 在 manifest 中声明每个 event 的 `capture_at=enter/exit/both`、`saved_args`、复杂参数来源。
8. enter 侧只保存 manifest 声明的必要状态；exit 侧完成参数采集和 typed append。
9. 加入 active manifest，由 manifest 生成 include、binding、CMake deps。
10. 加离线 raw event 测试或最小 workload。

每个 filler 文件必须写清楚:

- `NoDrop source: f_sys_xxx in fillers.c`
- `Events: NODE_...`
- `Params: param0 <- ret/arg/current/...`
- `Capture: enter/exit/both`
- `Saved args: ...`
- `Differences: none` 或明确差异/blocked 原因

完成标准:

- 没有这个对照注释的 filler 文件不能进 active manifest。
- 没有测试的 filler 不能算 `implemented`。

### 7. sysdig 只作为 eBPF 技术参考

正确做法:

- 对照 sysdig flat 文件:
  - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/*.bpf.c`
- 从 sysdig 学:
  - `tp_btf/sys_exit` 如何拿 regs/ret
  - 如何处理 syscall 参数
  - 如何分拆 tail-called program
  - verifier-friendly 的读内核对象方式
- 不从 sysdig 继承:
  - `PPME_*` event id
  - `ringbuf__*`
  - `auxmap__*`
  - sysdig event header
  - sysdig event parameter order

完成标准:

- active NoDrop tail file 中可以看到 sysdig 取参思路，但输出只能是 NoDrop builder/kfunc。

### 8. kfunc 数据面按 append 指令写 NoDrop event

正确做法:

- eBPF submit 的不是完整 raw event，而是 event begin/param append/commit 指令。
- kmod 不调用 filler，也不解析 syscall regs。
- kmod 只按 eBPF 指令写 NoDrop wire format。

技术细节:

- kfunc builder 参数:
  - `begin(type, flags)`: 开始一个当前 task 的 event。
  - `append_param(idx, param_type, data, len)`: 追加一个参数。
  - `commit()`: 完成事件。
  - `abort(reason)`: 放弃事件并计数。
- kmod 校验:
  - header magic
  - `type < NODE_EVENT_MAX`
  - `idx == curarg`
  - `param_type == g_event_info[type].params[idx].type`
  - commit 时参数数量等于 schema nparams
  - lengths array 总和不越界
- commit 成功后只更新 per-process buffer metadata。

完成标准:

- kmod 不需要知道这个事件来自 open/read/exec/socket。
- monitor 能直接按 NoDrop buffer 解析。

### 9. 测试按 NoDrop 顺序附带

正确做法:

- 每实现一个 NoDrop filler 或 autofill，就添加对应最小测试。
- 测试顺序跟 NoDrop `FILLER_LIST_MAPPER` / `g_nod_events[]` 走，不按 IO/进程/网络打包。

测试内容:

- 静态表校验。
- active manifest 校验。
- 离线 raw event parser 校验。
- 必要时单 syscall workload。
- dmesg 增量。

完成标准:

- 一个 filler 没有这些测试，不进入 active manifest。

## 当前状态口径

现在不能说“eBPF 采集面已经做完”。

只能说:

- kfunc 直传 builder 已接入 active 构建: eBPF 调 `begin/append/commit/abort`，kmod 数据面写 NoDrop buffer。
- NoDrop 表已由 `/root/test/NoDrop` 源表生成到 `bpf/kernel/nodrop_bpf_tables/`，构建前执行 `nodrop_bpf_table_check` 和 `nodrop_bpf_active_check`。
- `sys_empty`/autofill 已改为读取 NoDrop `event_filler_table` 和 `event_schema`，不再手写事件白名单和参数默认表。
- 常见 I/O/执行相关的 active helper 已从 eBPF raw event buffer 改为参数级 kfunc builder:
  - `read/write/pread/pwrite/readv/writev/preadv/pwritev`
  - `openat/openat_2/openat2`
  - `lseek/llseek`
  - `poll/ppoll/epollwait`
  - `nanosleep`
  - `renameat/symlinkat/sendfile`
  - `execve/execveat`
  - `exit/exit_group`
- active 网络复杂事件已撤掉 raw event buffer submit:
  - `socket/getname/bind/connect/accept/socketpair/listen/shutdown`
  - `send/sendto/recv/recvfrom`
  - `sendmsg/recvmsg`
  - `setsockopt/getsockopt`
  - `sendmmsg/recvmmsg`
- sockaddr/bytebuf 当前在 eBPF 侧完成参数封装后逐参数 kfunc append 给 kmod；`nod_bpf_builder_reserve_netaddr()` 这种旧 scratch-buffer 写法已从 active 路径删除。
- active 路径 `rg "nod_bpf_emit_event_data\\(|nod_bpf_fill_header\\(|ringbuf__|auxmap__"` 无匹配；`scripts/nodrop_bpf_active_check.py` 已把这些列为禁止项。
- 当前 `nodrop_bpf_tail_called/` 仍只代表 active 编译/绑定清单，不代表每个 filler 都已完成 NoDrop source 级核验。
- 后续完成状态只以 NoDrop 对齐脚本、小规模 `.buf` 测试、dmesg 增量三者同时通过为准。

本轮离线验证:

- `cmake --build build --target nodrop -j2`: 通过。
- `cmake --build build --target nodrop_hybrid_kmodule -j2`: 通过。
- `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
- `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍报告源表审计差异，不能忽略。
- `dmesg --since '10 minutes ago' | tail -80`: 无新增输出。

本轮 live helloworld 结论:

- 当前已加载内核模块未重载，本轮不卸载/重载模块；因此 live 测试只能反映旧数据面运行状态，不能证明新构建的 kfunc 数据面补丁已生效。
- `helloworld` 目标程序已改为写出 `helloworld` 后短暂保活，避免 pid 退出过快导致用户态 loop 提前停止。
- 在旧模块下先启动 nodrop 再运行 uid 1000 helloworld，BPF 入口能命中事件: `seen=197`。
- BPF 统计下溢已修正: 失败不再把 `seen` 减成 `2^64-N`；当前旧模块验证结果为 `seen=197 emitted=0 dropped=185 skipped=12`。
- `.buf` 仍未生成，根因不是目标程序，而是旧 kfunc threadlet 提交依赖已有 `proc_info`: `nod_bpf_threadlet_submit_raw()` 原来只 `find_proc_info(current->pid)`，kfunc 直传路径不保证旧 ftrace prepare 已建上下文。
- 已在 BPF 版 threadlet 修正: `bpf/lkm/kmodule/nod_bpf_threadlet.c` 的 kfunc submit 路径找不到 `proc_info` 时调用 `nod_bpf_get_or_create_current()` 懒创建上下文。这个补丁已通过 `nodrop_hybrid_kmodule` 编译，但需要安全窗口重载 `nodrop_hybrid` 后才能 live 验证 `.buf`。
- `scripts/nodrop_bpf_active_check.py` 已增加防回退检查: kfunc 数据面 submit 函数必须包含懒创建 `proc_info`，否则 active check 失败。
- `dmesg --since '5 minutes ago' | tail -80`: 无新增输出。

本轮 live helloworld 更新:

- 已安全重载 `nodrop_hybrid` 并只运行 `TARGET_UID=1000 DURATION_SEC=3 scripts/tests/hybrid_helloworld_buf_smoke.sh`。
- `PASS: hybrid helloworld .buf smoke verified`。
- 新 `.buf`: `/tmp/nodrop/207758-1778014294444221.buf`，大小 `9389` 字节。
- `.buf` 中有 `helloworld` payload 和 `write(fd=1, size=11, res=11, data=helloworld\n)`；`access/write` 常见事件没有控制字符乱码。
- `dmesg --since '2026-05-05 20:51:32'`: 无新增输出；本轮通过后的增量 dmesg 无 oops/segfault/verifier。
- 根因修正:
  - stop 阶段不再用 `TWA_SIGNAL` 异步 task_work 硬改寄存器；stop 只标记待 flush。
  - 真正 `nod_load_monitor_regs()` 只在 `hybrid_sys_exit_probe` 提供的 syscall `pt_regs` 上直接执行，恢复 NoDrop kmod 的“syscall 上下文改 regs”约束。
  - monitor loader 改为 NoDrop 6.8 的 bootstrap + separated stack 模型；monitor 启动后由 `__libc_start_main()` 初始化 libc，再进入旧 monitor 处理路径，不走新版 lua。
  - BPF/kfunc append 标量由 kmod 数据面按 NoDrop event schema 编码，eBPF 不再动态索引 schema 表来决定 scalar 类型。
- 当前 smoke 不再强制要求 exit/exit_group 出现在 stop 前 flush 文件里；stop 前 flush 的目标是验证 helloworld 的实际 I/O 事件和 buffer 落盘，exit 覆盖应单独用 exit-hook 小测试验证。

本轮 strict helloworld / exit-hook 更新:

- 新增严格 helloworld 测试:
  - `scripts/tests/nodrop_bpf_strict_helloworld_target.c`: 目标进程启动后先 `SIGSTOP`，被 `SIGCONT` 后只执行 `write(1, "helloworld\n", 11)` 和 `_exit(0)`。
  - `scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh`: 启动目标、等待 stopped、启动 nodrop、确认 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；禁止旧 smoke 的 `access/open/read/getpid` 噪声。
- 新增 exit 专项测试:
  - `scripts/tests/hybrid_exit_target.c`: 目标进程启动后先 `SIGSTOP`，被 `SIGCONT` 后只执行 `_exit(42)`。
  - `scripts/tests/hybrid_exit_event_smoke.sh`: 只验证单进程 `exit/exit_group(code=42)` 落盘，不跑压力测试，不卸载模块。
- 根因修正:
  - NoDrop kmod 原版不是从 `g_syscall_event_table` 普通项覆盖 exit，而是在 `trace.c` 里单独 `set_syscall_filter(__NR_exit, exit_filter)` / `set_syscall_filter(__NR_exit_group, exit_filter)`。
  - BPF 侧 `bpf/kernel/syscall_table.h` 已按这个 NoDrop 参考补特殊映射: `__NR_exit -> NODE_SYSCALL_EXIT`，`__NR_exit_group -> NODE_SYSCALL_EXIT_GROUP`，二者都走真实 NoDrop `sys_empty` autofill 表，不写入生成表假项。
- 验证:
  - `cmake --build build --target bpf -j2`: 通过。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍报告源表审计差异，不能忽略。
  - `TARGET_UID=1000 DURATION_SEC=1 scripts/tests/hybrid_exit_event_smoke.sh`: 通过。
    - `.buf`: `/tmp/nodrop/14173-1778051920947083.buf`
    - 内容: `exit_group(code=42)`
    - `nodrop-final`: `seen=11 emitted=11 dropped=0 drop_build_fail=0`
    - `dmesg --since '2026-05-06 07:18:40'`: 无新增输出。
  - `TARGET_UID=1000 DURATION_SEC=1 scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh`: 通过。
    - `.buf`: `/tmp/nodrop/14644-1778051931612362.buf`
    - 内容: `write(fd=1, size=11, res=11, data=helloworld\n)` 和 `exit_group(code=0)`
    - `nodrop-final`: `seen=12 emitted=12 dropped=0 drop_build_fail=0`
    - `dmesg --since '2026-05-06 07:18:51'`: 无新增输出。

本轮 NoDrop filler 顺序语义验收更新:

- 已按 NoDrop `FILLER_LIST_MAPPER` 顺序继续验收 `sys_open/sys_read/sys_write`，同时覆盖 `sys_empty` 的 `close/exit_group`。
- 参考:
  - NoDrop kmod: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_open()`、`f_sys_read()`、`f_sys_write()`；`/root/test/NoDrop/kmodule/fillers_table.c` 中 `NODE_SYSCALL_CLOSE` 走 `sys_empty` autofill。
  - sysdig eBPF: `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/open.bpf.c`、`read.bpf.c`、`write.bpf.c` 只作为取参/flat tail-called 组织参考，不采用 sysdig ringbuf/auxmap 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_open_read_write_target.c`: 目标进程启动后先 `SIGSTOP`，被 `SIGCONT` 后只用 direct syscall 执行 `open -> read -> write -> close -> _exit(0)`。
  - `scripts/tests/hybrid_open_read_write_smoke.sh`: 启动目标、等待 stopped、启动 nodrop、确认 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；逐项匹配 `.buf` 中的 `open/read/write/close/exit_group`。
- 验证:
  - `TARGET_UID=1000 DURATION_SEC=1 scripts/tests/hybrid_open_read_write_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/15935-1778052124128823.buf`
  - 内容:
    - `open(fd=3, name=/tmp/nodrop-open-read-write-input.Kb0T4y, flags=0x1, mode=00, dev=0xfc00000)`
    - `read(fd=3, size=32, res=30, data=nodrop-open-read-write-payload)`
    - `write(fd=1, size=30, res=30, data=nodrop-open-read-write-payload)`
    - `close(fd=3, res=0)`
    - `exit_group(code=0)`
  - `nodrop-final`: `seen=15 emitted=15 dropped=0 drop_build_fail=0`
  - `dmesg --since '2026-05-06 07:22:03'`: 无新增输出。

本轮 `sys_execve` 语义验收更新:

- 参考:
  - NoDrop kmod: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_execve()` 先写 `filename`，再调用 `f_proc_startupdate()` 写 `res/exe/args/tid/pid/ptid/cwd/fdlimit/pgfault/mm/comm/cgroups/env/tty/pgid/loginuid/flags`。
  - sysdig eBPF: `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/execve.bpf.c` 说明成功 exec 通常需要进程 exec 上下文辅助；这里只参考分段取参和 flat tail-called 组织，不采用 sysdig auxmap 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_exec_target.c`: 目标进程启动后先 `SIGSTOP`，被 `SIGCONT` 后执行 `execve("/bin/echo", ["echo", "nodrop-execve-payload"], ["NODROP_EXECVE_SMOKE=1"])`。
  - `scripts/tests/hybrid_exec_event_smoke.sh`: 等 nodrop ready 后放行目标，逐项检查 `execve(filename=/bin/echo, res=0, exe=/bin/echo, args=nodrop-execve-payload, ...)`、post-exec `write` 和 `exit_group`。
- 重要测试修正:
  - 之前一次 `DURATION_SEC=1` 失败不是目标“来不及被 ftrace 改执行流”，目标当时已经 `SIGSTOP`；失败原因是脚本把 `--duration-sec 1` 同时当采集窗口和 ready 窗口，nodrop 用户态在 ready 前被 duration 截止。
  - `hybrid_exec_event_smoke.sh` 已改为传 `--duration-sec 0`，由 `target pid exited` 停止采集；外层仍保留 `timeout` 防挂死。这不是延长默认 duration，而是修正测试控制语义。
- 验证:
  - `TARGET_UID=1000 DURATION_SEC=1 scripts/tests/hybrid_exec_event_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/17701-1778052435566444.buf`
  - 关键内容:
    - `execve(filename=/bin/echo, res=0, exe=/bin/echo, args=nodrop-execve-payload, ... env=NODROP_EXECVE_SMOKE=1, ... flags=0x0)`
    - `write(fd=1, size=22, res=22, data=nodrop-execve-payload\n)`
    - `exit_group(code=0)`
  - `nodrop-final`: `seen=46 emitted=46 dropped=0 drop_build_fail=0`
  - `dmesg --since '2026-05-06 07:27:15'`: 无新增输出。

本轮 `proc_startupdate` / `clone` 语义验收更新:

- 参考:
  - NoDrop kmod: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_proc_startupdate()`；`/root/test/NoDrop/kmodule/tables/events_table.c` 中 `NODE_SYSCALL_CLONE_20/FORK_20/VFORK_20/CLONE3` 均为 20 参数事件。
  - NoDrop kmod syscall 映射: `/root/test/NoDrop/kmodule/syscall_table.c` 中 `__NR_clone -> NODE_SYSCALL_CLONE_20`、`__NR_fork -> NODE_SYSCALL_FORK_20`、`__NR_vfork -> NODE_SYSCALL_VFORK_20`、`__NR_clone3 -> NODE_SYSCALL_CLONE3`。
  - sysdig eBPF: `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/clone.bpf.c`、`fork.bpf.c`、`vfork.bpf.c`、`clone3.bpf.c` 作为 BPF 侧取参和 tail-called 分段参考；本项目不采用 sysdig auxmap/ringbuf，仍由 eBPF 完成参数封装并通过 kfunc 直传 kmod 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_clone_target.c`: 目标进程启动后先 `SIGSTOP`，被 `SIGCONT` 后只执行一次 `fork()`，子进程 `_exit(7)`，父进程 `waitpid()` 后输出 child pid/status，再 `_exit(0)`。
  - `scripts/tests/hybrid_clone_event_smoke.sh`: 启动目标、等待 stopped、启动 nodrop、确认 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由 `target pid exited` 停止采集，外层 `timeout` 只防挂死。
- 重要测试约束:
  - stopped-target 测试中，如果 nodrop 没进入 ready 状态，不能解释为目标“来不及执行就退出”；目标已经被 `SIGSTOP`，问题只能在采集启动、ready 状态、控制脚本或内核路径中定位。
  - 禁止通过调大默认 duration 掩盖 readiness 问题；duration 不是 ready 同步机制。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_clone_event_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/18637-1778052854146545.buf`
  - 内容:
    - `clone(res=18704, exe=/tmp/nodrop-hybrid-clone-target, args=\x00, tid=18637, pid=18637, ptid=18278, cwd=, fdlimit=1048576, pgft_maj=0, pgft_min=234, vm_size=1008, vm_rss=512, vm_swap=0, comm=nodrop-hybrid-c, cgroups=\x00, flags=0x21800000, uid=1000, gid=1000, vtid=18637, vpid=18637)`
    - `write(fd=1, size=21, res=21, data=child=18704 status=7\n)`
    - `exit_group(code=0)`
  - `nodrop-final`: `seen=13 emitted=13 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 07:34:13'`: 无新增输出。

本轮 `proc_startupdate` / direct syscall 语义验收更新:

- 目的:
  - `fork()` libc 可能走 `clone`，不能用它证明 `NODE_SYSCALL_FORK_20`。
  - 本轮增加 direct syscall/明确 syscall 入口验证，分别确认 `fork/vfork/clone3` 映射到 NoDrop kmod event table 中的真实事件。
- 新增严格小测试:
  - `scripts/tests/hybrid_procstart_syscall_target.c`: 目标进程启动后先 `SIGSTOP`；按参数分别执行 `SYS_fork`、`vfork()`、`SYS_clone3`，子进程 `_exit(7)`，父进程 `waitpid()` 后输出 child pid/status。
  - `scripts/tests/hybrid_procstart_syscall_smoke.sh`: 对 `fork/vfork/clone3` 分别启动一次采集；每次都等待 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后再放行；nodrop 使用 `--duration-sec 0`，由目标退出停止采集。
- 实现修正:
  - 初版 `vfork` 使用 `syscall(SYS_vfork)` 包在普通 C 函数中，目标进程自身出现 `Segmentation fault`。这不是采集路径错误，而是 `vfork` 子进程共享父栈，普通 `syscall()` 返回路径不满足 `vfork` 约束。
  - 已改为 `vfork()` 包装；验收标准仍以 `.buf` 中真实 `vfork(...)` 事件为准，不伪造事件。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_procstart_syscall_smoke.sh`: 通过。
  - `fork` `.buf`: `/tmp/nodrop/20586-1778053026754328.buf`
    - `fork(res=20653, exe=/tmp/nodrop-hybrid-procstart-target, args=fork, tid=20586, pid=20586, ptid=20226, cwd=, fdlimit=1048576, pgft_maj=0, pgft_min=241, vm_size=1004, vm_rss=512, vm_swap=0, comm=nodrop-hybrid-p, cgroups=\x00, flags=0x20000000, uid=1000, gid=1000, vtid=20586, vpid=20586)`
    - `nodrop-final`: `seen=13 emitted=13 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `vfork` `.buf`: `/tmp/nodrop/20675-1778053027059810.buf`
    - `vfork(res=20742, exe=/tmp/nodrop-hybrid-procstart-target, args=vfork, tid=20675, pid=20675, ptid=20226, cwd=, fdlimit=1048576, pgft_maj=0, pgft_min=245, vm_size=1004, vm_rss=512, vm_swap=0, comm=nodrop-hybrid-p, cgroups=\x00, flags=0x20000000, uid=1000, gid=1000, vtid=20675, vpid=20675)`
    - `nodrop-final`: `seen=13 emitted=13 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `clone3` `.buf`: `/tmp/nodrop/20764-1778053027359293.buf`
    - `clone3(res=20831, exe=/tmp/nodrop-hybrid-procstart-target, args=clone3, tid=20764, pid=20764, ptid=20226, cwd=, fdlimit=1048576, pgft_maj=0, pgft_min=248, vm_size=1004, vm_rss=512, vm_swap=0, comm=nodrop-hybrid-p, cgroups=\x00, flags=0x20000000, uid=1000, gid=1000, vtid=20764, vpid=20764)`
    - `nodrop-final`: `seen=13 emitted=13 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 07:37:06'`: 无新增输出。

本轮 `sys_setns/sys_flock/sys_accept/sys_accept4` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_setns()`、`f_sys_flock()`、`f_sys_accept_common()`、`f_sys_accept()`、`f_sys_accept4()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 `NODE_SYSCALL_SETNS` 为 `fd/nstype/res`，`NODE_SYSCALL_FLOCK` 为 `fd/operation/res`，`NODE_SOCKET_ACCEPT_5` 为 `fd/tuple/queuepct/queuelen/queuemax`，`NODE_SOCKET_ACCEPT4_5` 为 `flags/fd/tuple/queuepct/queuelen/queuemax`。
  - sysdig:
    - `/root/sysdig/driver/ppm_fillers.c` 的 `f_sys_setns_x()`、`f_sys_flock_x()`、`f_sys_accept_x()`、`f_sys_accept4_x()`。
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/accept.bpf.c`、`accept4.bpf.c` 的 BPF 侧 socket/queue 取参方式。
- 实现修正:
  - 发现并修正 `bpf/kernel/nodrop_bpf_tail_called/fillers.h` 中 `nod_bpf_builder_push_socktuple_from_fd()` 的 raw tuple 布局。
  - 旧布局错误地按 `family, src_addr, dst_addr, src_port, dst_port` 写入 IPv4/IPv6。
  - 已改为 NoDrop/sysdig 布局: `family, src_addr, src_port, dst_addr, dst_port`。
  - 当前 monitor 文本输出尚未实现 `PT_SOCKTUPLE` 解析，所以 `.buf` 仍显示 `tuple=<unknown>`；这不是本轮 raw 布局修正的完成证明，后续若要文本可读 socket tuple，需要改 monitor/parser。当前本轮只把 raw 布局对齐 NoDrop/sysdig，并验证 kfunc 数据面无 drop。
- 新增严格小测试:
  - `scripts/tests/hybrid_setns_flock_accept_target.c`: 目标在 `SIGSTOP` 前预建 lock fd 和两组已经排队的 loopback TCP 连接；`SIGCONT` 后只执行 `setns(-1, CLONE_NEWNS)`、`flock(fd, LOCK_EX|LOCK_NB)`、`accept()`、`accept4(..., SOCK_CLOEXEC)`、输出结果并退出。
  - `scripts/tests/hybrid_setns_flock_accept_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 中字段顺序、NoDrop flags 转换、queue 字段和 final stats。
- 测试修正:
  - 初版 workload 在采集窗口内做 `socket/bind/listen/connect`，导致 `drop_build_fail=2`。这不能作为通过。
  - 已把 socket/lock 资源准备移到 `SIGSTOP` 前，采集窗口只保留本轮要验证的事件，复测 `drop_build_fail=0`。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_setns_flock_accept_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/22812-1778053442311313.buf`
  - 内容:
    - `setns(fd=, nstype=0x20, res=-9)`
    - `flock(fd=, operation=0x6, res=0)`
    - `accept(fd=8, tuple=<unknown>, queuepct=0, queuelen=0, queuemax=4)`
    - `accept(flags=0x0, fd=8, tuple=<unknown>, queuepct=0, queuelen=0, queuemax=4)`
    - `exit_group(code=0)`
  - `nodrop-final`: `seen=23 emitted=23 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 07:44:02'`: 无新增输出。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。

本轮 `sys_semop/sys_semctl/sys_ppoll/sys_mount/sys_semget` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_semop()`、`f_sys_semctl()`、`f_sys_ppoll()`、`f_sys_mount()`、`f_sys_semget()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 `semop` 为 9 参数，`semctl` 为 5 参数，`ppoll` 为 5 参数，`mount` 为 5 参数，`semget` 为 4 参数。
  - sysdig:
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/semget.bpf.c`、`ppoll.bpf.c`、`mount.bpf.c` 作为 BPF 侧取参和 flags/timeout/fdlist 组织参考。
- 新增严格小测试:
  - `scripts/tests/hybrid_ipc_ppoll_mount_target.c`: 目标在 `SIGSTOP` 前预建 pipe；`SIGCONT` 后依次执行 `semget(IPC_PRIVATE, 1, IPC_CREAT|IPC_EXCL|0600)`、`semctl(..., SETVAL, 1)`、direct `syscall(SYS_semop, ...)` 两个 sembuf 操作、`ppoll()`、失败路径 `mount("none", dir, "tmpfs", MS_RDONLY|MS_NOSUID, NULL)`、`semctl(..., IPC_RMID)`。
  - `scripts/tests/hybrid_ipc_ppoll_mount_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 中 SysV IPC 字段、mount 字符串/flags、ppoll timeout/sigmask/res 和 final stats。
- 测试修正:
  - 初版目标调用 libc `semop()` 时 `.buf` 没有 `semop` 事件，stats 无 drop，说明没有打到当前 NoDrop syscall table 的 `__NR_semop` 入口。已改为 direct `syscall(SYS_semop, semid, ops, 2)`。
  - `ppoll` 的 timeout 字段在 `.buf` 中是 syscall 返回后读取到的剩余时间，不能断言精确等于传入的 `5000000ns`；断言改为正数 timeout，并同时验证 `sigmask=0,res=1`。
  - `PT_FDLIST` 和 `PT_SOCKTUPLE` 一样，NoDrop monitor 文本层没有专门解析，所以 `ppoll` 中 `fds=<unknown>` 符合当前 NoDrop monitor 行为；本轮不新增 monitor 文本解析。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_ipc_ppoll_mount_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/25116-1778053928240440.buf`
  - 内容:
    - `semget(key=0x0, nsems=1, semflg=0x6000, res=2)`
    - `semctl(semid=2, semnum=0, cmd=0x1000, val=1, res=0)`
    - `semop(semid=2, res=0, nsops=2, sem_num_0=0, sem_op_0=-1, sem_flg_0=0x3, sem_num_1=0, sem_op_1=1, sem_flg_1=0x0)`
    - `ppoll(fds=<unknown>, timeout=4998020, sigmask=0, res=1, fds=<unknown>)`
    - `mount(flags=0x3, res=-1, dev=none, dir=/tmp/nodrop-mount-target.fL1ags, type=tmpfs)`
    - `semctl(semid=2, semnum=0, cmd=0x4, val=0, res=0)`
  - `nodrop-final`: `seen=20 emitted=20 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 07:52:07'`: 无新增输出。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。

本轮 `sys_access/sys_unshare/sys_bpf/sys_unlinkat/sys_mkdirat` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_access()`、`f_sys_unshare()`、`f_sys_bpf()`、`f_sys_unlinkat()`、`f_sys_mkdirat()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 `access` 为 `mode/res/name`，`unshare` 为 `flags/res`，`bpf` 为 `cmd/res_or_fd` 动态参数，`unlinkat_2` 为 `res/dirfd/name/flags`，`mkdirat` 为 `res/dirfd/path/mode`。
  - sysdig:
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/access.bpf.c`、`unshare.bpf.c`、`bpf.bpf.c` 作为 BPF 侧取参/flags/dynamic 参考；不采用 sysdig ringbuf 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_access_unshare_bpf_fs_target.c`: 目标在 `SIGSTOP` 前预建工作目录和文件；`SIGCONT` 后执行 `access(path, R_OK|W_OK)`、`unshare(CLONE_NEWNS)` 失败路径、`bpf(-1, NULL, 0)` 失败路径、`mkdirat(dirfd, "newdir", 0755)`、`unlinkat(dirfd, "victim", 0)`。
  - `scripts/tests/hybrid_access_unshare_bpf_fs_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 字段顺序、flags、路径、动态参数和 final stats。
- 说明:
  - `bpf` 的 `res_or_fd` 是 `PT_DYN`，当前 NoDrop monitor 文本层没有专门解析 `PT_DYN`，所以 `.buf` 显示 `res_or_fd=<unknown>`；本轮不新增 monitor 文本解析，保持 NoDrop monitor 行为。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_access_unshare_bpf_fs_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/26032-1778054115215334.buf`
  - 内容:
    - `access(mode=0x6, res=0, name=/tmp/nodrop-access-unshare-bpf-fs.RpeGsE/access-file)`
    - `unshare(flags=0x20, res=-1)`
    - `bpf(cmd=-1, res_or_fd=<unknown>)`
    - `mkdirat(res=0, dirfd=3, path=newdir, mode=0x1ed)`
    - `unlinkat(res=0, dirfd=3, name=victim, flags=0x0)`
  - `nodrop-final`: `seen=18 emitted=18 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 07:55:14'`: 无新增输出。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。

本轮 `sys_openat/sys_linkat/sys_fchmodat/sys_chmod/sys_fchmod` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_openat()`、`f_sys_linkat()`、`f_sys_fchmodat()`、`f_sys_chmod()`、`f_sys_fchmod()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 `openat_2` 为 `fd/dirfd/name/flags/mode/dev`，`linkat_2` 为 `res/olddir/oldpath/newdir/newpath/flags`，`fchmodat/chmod/fchmod` 均按 NoDrop chmod mode 表输出。
- 新增严格小测试:
  - `scripts/tests/hybrid_openat_linkat_chmod_target.c`: 目标在 `SIGSTOP` 前预建工作目录、source 文件、chmod 文件和 dirfd；`SIGCONT` 后执行 direct `SYS_openat`、direct `SYS_linkat`、direct `SYS_fchmodat`、`chmod()`、`fchmod()`。
  - `scripts/tests/hybrid_openat_linkat_chmod_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 字段顺序、NoDrop portable flags/mode、路径和 final stats。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_openat_linkat_chmod_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/26876-1778054341651102.buf`
  - 内容:
    - `openat(fd=4, dirfd=3, name=open-created, flags=0x1007, mode=0644, dev=0xfc00000)`
    - `linkat(res=0, olddir=3, oldpath=source, newdir=3, newpath=hardlink, flags=0x0)`
    - `fchmodat(res=0, dirfd=3, filename=source, mode=0640)`
    - `chmod(res=0, filename=/tmp/nodrop-openat-linkat-chmod.0QRj4l/chmod-file, mode=0600)`
    - `fchmod(res=0, fd=4, mode=0666)`
  - `nodrop-final`: `seen=19 emitted=19 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 07:59:01'`: 无新增输出。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。

本轮 `sys_renameat2/sys_openat2/sys_mprotect/sys_copy_file_range` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_renameat2()`、`f_sys_openat2()`、`f_sys_mprotect()`、`f_sys_copy_file_range()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 `renameat2` 为 `res/olddirfd/oldpath/newdirfd/newpath/flags`，`openat2` 为 `fd/dirfd/name/flags/mode/resolve`，`mprotect` 为 `addr/length/prot/res`，`copy_file_range` 为 `fdin/offin/len/res/fdout/offout`。
  - sysdig:
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/renameat2.bpf.c`、`openat2.bpf.c`、`mprotect.bpf.c`、`copy_file_range.bpf.c` 作为 BPF 侧取参/flags/offset 读取参考；本项目不采用 sysdig ringbuf/auxmap 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_renameat2_openat2_mprotect_copy_target.c`: 目标在 `SIGSTOP` 前预建工作目录和 copy 输入/输出 fd；`SIGCONT` 后执行 direct `SYS_renameat2`、direct `SYS_openat2`、`mprotect()`、direct `SYS_copy_file_range`。
  - `scripts/tests/hybrid_renameat2_openat2_mprotect_copy_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 字段顺序、flags/mode/resolve、offset 和 final stats。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_renameat2_openat2_mprotect_copy_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/28970-1778054722726609.buf`
  - 内容:
    - `renameat2(res=0, olddirfd=5, oldpath=oldname, newdirfd=5, newpath=newname, flags=0x1)`
    - `openat2(fd=6, dirfd=5, name=openat2-created, flags=0x1007, mode=0644, resolve=0x1)`
    - `mprotect(addr=0x7568b96fe000, length=4096, prot=0x1, res=0)`
    - `copy_file_range(fdin=3, offin=0, len=4, res=4, fdout=4, offout=0)`
  - `nodrop-final`: `seen=21 emitted=21 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 08:05:22'`: 无新增输出。

本轮集中 stopped-target 回归:

- 范围:
  - `scripts/tests/hybrid_clone_event_smoke.sh`
  - `scripts/tests/hybrid_procstart_syscall_smoke.sh`
  - `scripts/tests/hybrid_setns_flock_accept_smoke.sh`
  - `scripts/tests/hybrid_ipc_ppoll_mount_smoke.sh`
  - `scripts/tests/hybrid_access_unshare_bpf_fs_smoke.sh`
  - `scripts/tests/hybrid_openat_linkat_chmod_smoke.sh`
  - `scripts/tests/hybrid_renameat2_openat2_mprotect_copy_smoke.sh`
- 验证:
  - 7 个脚本均通过，均为 `TARGET_UID=1000`、stopped target、ready 后 `SIGCONT`、`--duration-sec 0`、目标退出触发停止。
  - 最新 `.buf`:
    - clone: `/tmp/nodrop/29451-1778054743237805.buf`
    - fork/vfork/clone3: `/tmp/nodrop/29897-1778054744474049.buf`、`/tmp/nodrop/29986-1778054744770480.buf`、`/tmp/nodrop/30075-1778054745071888.buf`
    - setns/flock/accept/accept4: `/tmp/nodrop/30522-1778054746302922.buf`
    - sem/ppoll/mount: `/tmp/nodrop/30972-1778054747516209.buf`
    - access/unshare/bpf/mkdirat/unlinkat: `/tmp/nodrop/31434-1778054748763811.buf`
    - openat/linkat/chmod: `/tmp/nodrop/31890-1778054749976050.buf`
    - renameat2/openat2/mprotect/copy_file_range: `/tmp/nodrop/32341-1778054751218096.buf`
  - `dmesg --since '2026-05-06 08:05:42'`: 无新增输出。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。

本轮 `sys_creat/sys_pipe/sys_eventfd/sys_futex/sys_poll/sys_lseek/sys_pread/sys_pwrite/sys_readv_preadv/sys_writev/sys_preadv/sys_pwritev/sys_nanosleep/sys_getrlimit_setrlrimit/sys_prlimit/sys_fcntl` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的对应 `f_sys_creat()`、`f_sys_pipe()`、`f_sys_eventfd()`、`f_sys_futex()`、`f_sys_poll()`、`f_sys_lseek()`、`f_sys_pread()`、`f_sys_pwrite()`、`f_sys_readv_preadv()`、`f_sys_writev()`、`f_sys_preadv()`、`f_sys_pwritev()`、`f_sys_nanosleep()`、`f_sys_getrlimit_setrlrimit()`、`f_sys_prlimit()`、`f_sys_fcntl()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中这些事件的参数顺序保持为 NoDrop 原表顺序；BPF 侧只负责按该顺序封装并 kfunc 直传数据面。
  - sysdig:
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/` 中同名 syscall tail-called 文件作为 BPF 取参、user buffer/iov 读取、timeout/flags 转换参考；不采用 sysdig ringbuf/auxmap 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_fd_vector_poll_target.c`: 目标启动后先 `SIGSTOP`；被放行后执行 `creat/pipe/eventfd/futex/poll/lseek/pread/pwrite/readv/writev/preadv/pwritev/nanosleep/getrlimit/setrlimit/prlimit/fcntl`。
  - `scripts/tests/hybrid_fd_vector_poll_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 中 event 名、关键字段顺序、bytebuf snaplen 行为和 final stats。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_fd_vector_poll_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/33922-1778055068534495.buf`
  - 关键内容:
    - `creat(fd=3, name=/tmp/nodrop-fd-vector-poll.../creat-file, mode=0600, dev=0xfc00000)`
    - `pipe(res=0, fd1=4, fd2=5, ino=0)`
    - `eventfd(initval=3, flags=0x80000, res=6)`
    - `futex(addr=..., op=0x1, val=1, res=0)`
    - `poll(fds=<unknown>, timeout=0, res=1, fds=<unknown>)`
    - `lseek(fd=3, offset=4, whence=0, res=4)`
    - `pread(fd=3, size=5, pos=0, res=5, data=01234)`
    - `pwrite(fd=3, size=2, pos=6, res=2, data=PW)`
    - `readv(fd=3, res=6, size=6, data=012)`
    - `writev(fd=3, size=4, res=4, data=WV)`
    - `preadv(fd=3, pos=0, res=4, size=4, data=01)`
    - `pwritev(fd=3, size=4, pos=8, res=4, data=PV)`
    - `nanosleep(interval=1000000, res=0)`
    - `getrlimit(resource=7, res=0, cur=1048576, max=1048576)`
    - `setrlimit(resource=7, res=0, cur=1048576, max=1048576)`
    - `prlimit(pid=0, resource=7, res=0, newcur=0, newmax=0, oldcur=1048576, oldmax=1048576)`
    - `fcntl(fd=3, cmd=2, res=1)`
  - `nodrop-final`: `seen=42 emitted=42 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 08:11:08'`: 无新增输出。

本轮 `sys_socket_bind/sys_connect/sys_sendto/sys_recvfrom/sys_shutdown/sys_socketpair/sys_setsockopt/sys_getsockopt/sys_sendmsg/sys_recvmsg` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_socket()`、`f_sys_bind()`、`f_sys_connect()`、`f_sys_sendto()`、`f_sys_recvfrom()`、`f_sys_shutdown()`、`f_sys_socketpair()`、`f_sys_setsockopt()`、`f_sys_getsockopt()`、`f_sys_sendmsg()`、`f_sys_recvmsg()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 socket/sockopt/msg 的参数顺序；尤其 `setsockopt/getsockopt` 是 `res/fd/level/optname/val/optlen`，`sendmsg` 是 `fd/size/tuple/res/data`，`recvmsg` 是 `fd/res/size/data/tuple`。
  - sysdig:
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/` 中 socket/sockopt/msg 对应文件作为 BPF 取参、socktuple、iovec/msg 读取参考；本项目不采用 sysdig ringbuf/auxmap 数据面。
- 实现修正:
  - `bpf/kernel/nodrop_bpf_tail_called/fillers.h` 中 `sendmsg/recvmsg` 原来少写 `PT_SOCKTUPLE` 参数，导致 builder 参数数与 NoDrop event schema 不一致。
  - 已修正为:
    - `sendmsg`: `fd -> size -> tuple -> res -> data`
    - `recvmsg`: `fd -> res -> size -> data -> tuple`
  - `setsockopt/getsockopt` 原来按 `fd/level/optname/val/optlen/res` 写入，和 NoDrop kmod 表不一致；已修正为 `res/fd/level/optname/val/optlen`。
- 新增严格小测试:
  - `scripts/tests/hybrid_socket_sockopt_msg_target.c`: 目标启动后先 `SIGSTOP`；被放行后执行 `socket/setsockopt/getsockopt/bind/connect/sendto/recvfrom/socketpair/sendmsg/recvmsg/shutdown`。测试目标不在采集窗口里调用 `getsockname()`，避免把非本批事件混入并产生 drop。
  - `scripts/tests/hybrid_socket_sockopt_msg_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 中 event 名、关键字段顺序、payload 和 final stats。
- 验证:
  - `cmake --build build --target bpf -j2`: 通过。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。
  - `TARGET_UID=1000 scripts/tests/hybrid_socket_sockopt_msg_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/36871-1778055418328703.buf`
  - 关键内容:
    - `socket(domain=2, type=524290, proto=0, fd=3)`
    - `setsockopt(res=0, fd=3, level=1, optname=2, val=<unknown>, optlen=4)`
    - `getsockopt(res=0, fd=3, level=1, optname=3, val=<unknown>, optlen=4)`
    - `bind(fd=3, res=0, addr=<unknown>)`
    - `connect(fd=4, res=0, tuple=<unknown>)`
    - `sendto(fd=4, size=14, tuple=<unknown>, res=14, data=sendto-payload)`
    - `recvfrom(fd=3, size=64, res=14, data=sendto-payload, tuple=<unknown>)`
    - `socketpair(domain=1, type=524289, proto=0, res=0, fd1=5, fd2=6, source=0x0, peer=0x0)`
    - `sendmsg(fd=5, size=15, tuple=<unknown>, res=15, data=sendmsg-payload)`
    - `recvmsg(fd=6, res=15, size=15, data=sendmsg-payload, tuple=<unknown>)`
    - `shutdown(fd=5, how=0x1, res=0)`
  - `nodrop-final`: `seen=30 emitted=30 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 08:16:58'`: 无 NoDrop/oops/verifier 新增错误。

本轮 `sys_renameat/sys_symlinkat/sys_sendfile/sys_getresuid_and_gid/sys_brk_munmap_mmap/sys_ptrace/sys_quotactl` 语义验收更新:

- 参考:
  - NoDrop kmod:
    - `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_renameat()`、`f_sys_symlinkat()`、`f_sys_sendfile()`、`f_sys_getresuid_and_gid()`、`f_sys_brk_munmap_mmap()`、`f_sys_ptrace()`、`f_sys_quotactl()`。
    - `/root/test/NoDrop/kmodule/tables/events_table.c` 中 `renameat/symlinkat/sendfile/getresuid/getresgid/brk/mmap/munmap/ptrace/quotactl` 的参数顺序。
  - sysdig:
    - `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/` 中同名事件作为 BPF 取参、mmap/vm stats、ptrace/quotactl dynamic 参数参考；本项目不采用 sysdig ringbuf/auxmap 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_misc_fs_mem_identity_target.c`: 目标在 `SIGSTOP` 前预建工作目录、rename/sendfile 文件和 fd；被放行后执行 `getresuid/getresgid/brk/mmap/munmap/ptrace/renameat/symlinkat/sendfile/quotactl`。
  - `scripts/tests/hybrid_misc_fs_mem_identity_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `.buf` 中字段顺序、uid/gid、路径、sendfile offset、ptrace dynamic 参数和 final stats。
- 说明:
  - NoDrop kmod `f_sys_sendfile()` 在 exit filler 中读取 offset 指针，两次 offset 输出都读取 syscall 返回后的用户态 offset；当前 BPF 输出 `offset=4 ... offset=4` 与这个行为一致，不强行改成“前 0 后 4”。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_misc_fs_mem_identity_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/38342-1778055605221602.buf`
  - 关键内容:
    - `getresuid(res=0, ruid=1000, euid=1000, suid=1000)`
    - `getresgid(res=0, rgid=1000, egid=1000, sgid=1000)`
    - `brk(addr=0x0, res=..., vm_size=..., vm_rss=..., vm_swap=0)`
    - `mmap(addr=0x0, length=4096, prot=0x3, flags=0xa, fd=-1, offset=0, res=..., vm_size=..., vm_rss=..., vm_swap=0)`
    - `munmap(addr=..., length=4096, res=0, vm_size=..., vm_rss=..., vm_swap=0)`
    - `ptrace(request=3, pid=-1, res=-3, addr=<unknown>, data=<unknown>)`
    - `renameat(res=0, olddirfd=3, oldpath=oldname, newdirfd=3, newpath=newname)`
    - `symlinkat(res=0, target=target-value, linkdirfd=3, linkpath=linkname)`
    - `sendfile(out_fd=5, in_fd=4, offset=4, size=4, res=4, offset=4)`
    - `quotactl(cmd=4, type=1, id=0, quota_fmt=1, res=-15, special=/, quotafilepath=, ... quota_fmt_out=1)`
  - `nodrop-final`: `seen=27 emitted=27 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 08:20:04'`: 无新增输出。

本轮 `sys_execveat` 语义验收更新:

- 参考:
  - NoDrop kmod: `/root/test/NoDrop/kmodule/fillers.c` 的 `f_sys_execveat()`，先写 `dirfd/pathname/flags`，再写 `res/exe/args/.../env/.../flags`。
  - sysdig: `/root/sysdig/driver/modern_bpf/programs/tail_called/events/syscall_dispatched_events/execveat.bpf.c` 作为 BPF 取参参考；本项目仍由 eBPF 封装 NoDrop 参数并通过 kfunc 直传 kmod 数据面。
- 新增严格小测试:
  - `scripts/tests/hybrid_execveat_target.c`: 目标启动后先 `SIGSTOP`；被放行后 direct `SYS_execveat(AT_FDCWD, "/bin/echo", ...)`。
  - `scripts/tests/hybrid_execveat_event_smoke.sh`: 等 stopped 和 `enabled=1/kfunc_ready=1/hybrid_full_gate=1` 后放行目标；nodrop 使用 `--duration-sec 0`，由目标退出停止采集；断言 `execveat` 主事件、env 字段、post-exec `write` 和 final stats。
- 验证:
  - `TARGET_UID=1000 scripts/tests/hybrid_execveat_event_smoke.sh`: 通过。
  - `.buf`: `/tmp/nodrop/39553-1778055703695213.buf`
  - 关键内容:
    - `execveat(dirfd=-100, pathname=/bin/echo, flags=0x0, res=0, exe=echo, args=nodrop-execveat-payload, ... env=NODROP_EXECVEAT_SMOKE=1, ... flags=0x0)`
    - `write(fd=1, size=24, res=24, data=nodrop-execveat-payload\n)`
    - `exit_group(code=0)`
  - `nodrop-final`: `seen=46 emitted=46 dropped=0 drop_build_fail=0 fallback_exit_regs=0`
  - `dmesg --since '2026-05-06 08:21:43'`: 无新增输出。

本轮新增批次集中回归:

- 范围:
  - `scripts/tests/hybrid_fd_vector_poll_smoke.sh`
  - `scripts/tests/hybrid_socket_sockopt_msg_smoke.sh`
  - `scripts/tests/hybrid_misc_fs_mem_identity_smoke.sh`
  - `scripts/tests/hybrid_execveat_event_smoke.sh`
- 验证:
  - 4 个脚本均通过，均为 `TARGET_UID=1000`、stopped target、ready 后 `SIGCONT`、`--duration-sec 0`、目标退出触发停止。
  - 最新 `.buf`:
    - fd/vector/poll: `/tmp/nodrop/40036-1778055720700601.buf`
    - socket/sockopt/msg: `/tmp/nodrop/40516-1778055722014370.buf`
    - misc fs/mem/identity: `/tmp/nodrop/40974-1778055723257433.buf`
    - execveat: `/tmp/nodrop/41430-1778055724536453.buf`
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。
  - `dmesg --since '2026-05-06 08:21:59'`: 无 NoDrop/oops/verifier 新增错误。

本轮架构清理: sysdig reference 隔离和 active fallback 移除:

- `sysdig_tail_called` 隔离:
  - `bpf/kernel/sysdig_tail_called/` 已移动到 `bpf/kernel/reference/sysdig_tail_called/`。
  - 当前 active include 仍只来自 `bpf/kernel/nodrop_bpf_active_fillers.h` 中的 `bpf/kernel/nodrop_bpf_tail_called/*.bpf.c`。
  - `find bpf/kernel/sysdig_tail_called -maxdepth 1 -type f`: 0。
  - `find bpf/kernel/reference/sysdig_tail_called -maxdepth 1 -type f`: 158。
  - `bpf/kernel/sysdig_fillers_table.c`、`bpf/kernel/sysdig_ppm_fillers.h` 已删除；NoDrop BPF 表只来自 NoDrop kmod 同步表。
- active fallback 移除:
  - 已从 active `bpf/kernel/nodrop_bpf_tail_called/*.bpf.c` 和 `fillers.h` 删除 exit-regs 重建参数路径。
  - 影响范围:
    - `sys_open/sys_creat/sys_openat/sys_openat2` helper。
    - `sys_read/sys_write/sys_pread/sys_pwrite/sys_readv/sys_writev/sys_preadv/sys_pwritev` helper。
    - `proc_startupdate/clone/fork/vfork/clone3` helper。
    - `sys_renameat/sys_symlinkat/sys_sendfile/sys_brk_munmap_mmap/sys_ptrace/sys_quotactl`。
  - 现在缺少 enter 缓存时只 `skipped` 并返回，不再从 exit regs 重建参数，不再递增 `fallback_exit_regs`。
  - `rg "fallback_args|nod_bpf_count_fallback_exit_regs" bpf/kernel/nodrop_bpf_tail_called`: 无输出。
  - `fallback_exit_regs` 统计字段仍保留在 userspace stats 中作为兼容/回归监控字段；active 代码不再调用它，正常运行应保持 0。
- 验证:
  - `cmake --build build --target bpf -j2`: 通过。
  - `python3 scripts/nodrop_bpf_active_check.py`: 通过，`active_fillers=66 real_tail_called=66`。
  - `python3 scripts/nodrop_bpf_table_check.py`: 通过，`events=146 fillers=130 syscalls=151`；仍有既有 audit 项，不能声称已修完。
  - 受影响路径 stopped-target 回归通过:
    - `scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh`: `/tmp/nodrop/43808-1778056481403951.buf`
    - `scripts/tests/hybrid_open_read_write_smoke.sh`: `/tmp/nodrop/44265-1778056482675969.buf`
    - `scripts/tests/hybrid_clone_event_smoke.sh`: `/tmp/nodrop/44715-1778056483909700.buf`
    - `scripts/tests/hybrid_procstart_syscall_smoke.sh`: `/tmp/nodrop/45159-1778056485153028.buf`、`/tmp/nodrop/45251-1778056485463062.buf`、`/tmp/nodrop/45340-1778056485784443.buf`
    - `scripts/tests/hybrid_misc_fs_mem_identity_smoke.sh`: `/tmp/nodrop/45806-1778056487100189.buf`
  - `dmesg --since '2026-05-06 08:34:40'`: 无 NoDrop/oops/verifier 新增错误。

下一步:

- `exit/exit_group`、`open/read/write`、`execve/execveat`、`proc_startupdate`、fd/vector/poll、socket/sockopt/msg、fs/mem/identity、以及 manifest 后半段若干事件的小规模 `.buf` 语义验收已完成。下一步继续按 NoDrop `FILLER_LIST_MAPPER` 顺序补剩余 active filler 的 live `.buf` 验收，仍然不跑压力测试。
- 继续按 NoDrop `FILLER_LIST_MAPPER` 顺序推进，而不是按 I/O/进程/网络分类推进；当前 x86_64 环境没有 `__NR_send/__NR_recv/__NR__llseek/__NR_mmap2` 这类入口的直接 live 触发，不能把这些写成已实测，只能保留为表/代码对齐或在对应架构上验证。
- `sys_brk_munmap_mmap/sys_ptrace/sys_quotactl` 已从简化 generic case 改为 active NoDrop filler 实现，并已完成 live `.buf` 语义验证: mm stats、ptrace dynamic addr/data、quotactl 18 参数均按 NoDrop `fillers.c` 顺序封装。
- `sys_renameat/sys_symlinkat/sys_sendfile` 已 active 且已完成 live `.buf` 语义验证: dirfd 按 NoDrop 归一化 `AT_FDCWD -> NOD_AT_FDCWD`；sendfile 按 NoDrop kmod exit filler 行为读取用户 offset 指针，因此当前测试中前后两个 offset 都是 syscall 返回后的 `4`。
- `sys_getresuid_and_gid/sys_setns/sys_flock` 已从宏壳迁移为真实 flat tail-called 文件，并已完成 live `.buf` 语义验证；`getresuid/getresgid` 按 NoDrop 4 参数顺序读取用户指针，`setns/flock` 按 NoDrop `flags.h` 转成 NoDrop flags 表值后再 append，不再传 raw Linux flags。
- `proc_startupdate` 已从宏壳迁移为真实 flat tail-called 文件: 文件内按 NoDrop `f_proc_startupdate()` 和 sysdig `clone/fork/vfork` 的 BPF 取参方式封装 clone/fork/vfork 20 参数事件，包含 exe/args、tid/pid/ptid、cwd 空兼容参数、fdlimit、pgfault、vm_size/vm_rss/vm_swap、comm、cgroups 空兼容参数、NoDrop clone flags、uid/gid、vtid/vpid；`NOD_CL_CHILD_IN_PIDNS` 使用 NoDrop `events.h` 的真实 bit 位，不再使用旧近似 `1<<0`。
- `sys_ppoll/sys_unshare` 已从宏壳迁移为真实 flat tail-called 文件；`ppoll` 按 NoDrop `poll_parse_fds -> timeout -> sigmask -> poll_x_common` 的参数顺序封装，`unshare` 按 NoDrop `clone_flags_to_scap()` 语义转成 NoDrop clone flags 后 append。
- `sys_accept/sys_accept4` 已从宏壳迁移为真实 flat tail-called 文件；按 NoDrop `f_sys_accept_common()` 从返回 fd 对应 socket 提取 inbound `PT_SOCKTUPLE`，并从监听 fd 读取 `sk_ack_backlog/sk_max_ack_backlog` 计算 `queuepct/queuelen/queuemax`。`accept4` flags 按 NoDrop kmod 和 sysdig 当前实现保持 0。
- `sys_unlinkat/sys_mkdirat/sys_openat/sys_linkat` 已从宏壳迁移为真实 flat tail-called 文件；按 NoDrop 新版 `*_2` 事件顺序封装，dirfd 做 `AT_FDCWD -> NOD_AT_FDCWD`，`unlinkat/linkat` flags 转 NoDrop flags，`openat` flags/mode/dev 按 NoDrop `f_sys_openat()` 语义处理。
- `sys_fchmodat/sys_chmod/sys_fchmod/sys_openat2` 已从宏壳迁移为真实 flat tail-called 文件；`chmod/fchmod/fchmodat` 按 NoDrop mode 语义只保留权限位，`openat2` 从用户态 `open_how` 读取 `flags/mode/resolve` 并按 NoDrop flags/mode/resolve 表值封装。
- `sys_lseek/sys_llseek/sys_pread/sys_pwrite/sys_readv_preadv/sys_writev/sys_preadv/sys_pwritev` 已从宏壳迁移为真实 flat tail-called 文件；按 NoDrop `f_sys_lseek/f_sys_llseek/f_sys_pread/f_sys_pwrite/f_sys_readv_preadv/f_sys_writev/f_sys_preadv/f_sys_pwritev` 的 fd/size/pos/res/data 参数顺序封装，vector 事件仍按当前 active snaplen/slot 策略采集首段 bytebuf。
- `sys_open/sys_empty/sys_read/sys_write/sys_pipe/sys_eventfd/sys_futex/sys_poll/sys_creat/sys_getrlimit_setrlrimit/sys_prlimit/sys_fcntl/sys_nanosleep/sys_shutdown` 已从宏壳迁移为真实 flat tail-called 文件；其中 `fcntl` 修正为按 NoDrop `fcntl_cmd_to_scap()` 语义转换 cmd，`rlimit/prlimit` 修正为按 NoDrop `rlimit_resource_to_scap()` 语义转换 resource，`shutdown` 修正为按 NoDrop `shutdown_how_to_scap()` 语义转换 how。
- `sys_execve/sys_execveat/sys_socket_bind/sys_connect/sys_sendto/sys_recvfrom/sys_socketpair/sys_setsockopt/sys_getsockopt/sys_sendmsg/sys_recvmsg` 已从宏壳迁移为真实 flat tail-called 文件，并已完成 live `.buf` 语义验证；`sys_send/sys_recv` 在当前 x86_64 环境没有直接 syscall 入口，暂不能写成 live 验收完成。
- `sys_semop/sys_semctl/sys_mount/sys_semget/sys_access/sys_bpf/sys_renameat2/sys_mprotect/sys_copy_file_range` 已按 NoDrop `fillers.c` 和 sysdig tail-called 参考接入 active manifest，均为显式 flat tail-called 文件；`semop/semctl/semget/access/bpf/renameat2/mprotect` 做 NoDrop flags/dynamic 参数转换，`mount` 去掉 NoDrop kmod 同样处理的 `MS_MGC_VAL` 高位，`copy_file_range` 按 NoDrop 参数顺序封装。
- active manifest 66 个文件已全部从宏壳迁移为真实 flat tail-called 文件，并从中心 `nod_bpf_store_syscall_event_args()` / `nod_bpf_emit_syscall_event()` 路径移除。除 `sys_generic/sys_procstart/terminate_filler` 这类非 active syscall filler 外，NoDrop `FILLER_LIST_MAPPER` 的真实 syscall filler 已进入 active manifest。
- 每个新增 active filler 必须满足: NoDrop `fillers.c` 有源实现、sysdig 有对应取参/组织参考或明确说明“不采用 sysdig 数据面”、active `.bpf.c` stem/filler/prog 名一致、参数逐项 kfunc append、通过 active/table 检查、构建通过。
- 每次大审查代码必须先列 NoDrop/sysdig 对照点，再审查本项目差异；不能只从当前代码结构出发继续维护生造结构。
- 网络复杂参数后续剩余事项:
  - `PT_SOCKTUPLE/PT_SOCKADDR` 从 socket/fd/user sockaddr 安全采集。
  - `PT_BYTEBUF` 按 snaplen 和读写方向采集。
  - `setsockopt/getsockopt` 已按 NoDrop 顺序验收，但 monitor 文本层仍按当前 NoDrop monitor 行为把 `PT_DYN` 显示为 `<unknown>`；不在本轮修改。
- 改完后再做最小 workload `.buf` 验证；不跑压力测试，不做模块卸载测试。
