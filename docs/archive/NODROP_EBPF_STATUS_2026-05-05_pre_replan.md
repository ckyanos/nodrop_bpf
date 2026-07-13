# NODROP eBPF 状态（精简版）

更新时间: 2026-05-05
项目路径: `/root/nodrop_bpf`

## 归档说明
- 历史完整版本已归档:
  - `/root/nodrop_bpf/docs/archive/NODROP_EBPF_STATUS_2026-04-24.md`
- 本文件只保留当前研发和运行必需信息。

## 1. 当前主链路（现状）
- 默认 `--live` 走 `hybrid_global`（`--hybrid-threadlet-full-enable=1`）。
- 当前默认目标路径已改为:
  - `eBPF syscall 采集/事件封装 -> kfunc 直传 -> nodrop_hybrid kmodule 数据面 buffer -> monitor/threadlet flush`
- 采集侧边界:
  - syscall 事件采集、事件选择、参数读取、字段顺序、字符串/bytebuf 转义、NoDrop raw event wire format 封装全部在 eBPF `tp_btf/sys_enter` / `tp_btf/sys_exit` 中完成。
  - eBPF 侧不保留 ringbuf/auxmap/thread ring 这类大事件 buffer；只允许 per-event builder 和必要 scratch，完成封装后通过 kfunc 直传给 kmod。
  - kmod tracepoint 不做 syscall 采集、不做参数 filler、不修正事件语义，只负责 procinfo/线程数据面、接收 kfunc raw event、写入 NoDrop-style buffer，并在安全点触发 monitor flush。
- 采集范围约束:
  - 对齐 nodrop-kmod `nodrop.h` 中 `NOD_TEST(task) if (!(task->cred->uid.val == 1000))` 的默认约束。
  - eBPF `nodrop --live` 默认只监控 UID 1000；需要监控其它用户时必须显式传 `--uid N` 或设置 `NODROP_TARGET_UID=N`。
  - 如果使用 `--self`/`--pid` 监控 root 进程，也必须显式加 `--uid 0`；默认不会再因为以 root 启动而采集所有 root 进程。
- 2026-05-05 eBPF 侧事件语义适配进展:
  - 已移除自造的 `NOD_EVENT_AUTOFILL_TABLE` 和 `event_param_defs.h` 宏适配层；用户态 monitor metadata 不再使用 BPF 侧生成副本，改为直接链接 NoDrop `kmodule/tables/events_table.c` 的真实 `g_event_info[]`。
  - 已新增 BPF 侧真事件表 `bpf/kernel/event_table.h`: 事件/filler/autofill 来源对齐 NoDrop `kmodule/fillers_table.c`，参数数量来源对齐 NoDrop `kmodule/tables/events_table.c` 的真实 `g_event_info[]`。
  - `nod_bpf_builder_init()` 已恢复为按 event type 查 `g_nod_bpf_events[]`，不再由各 filler 显式传 `nargs`，也不再依赖自造投影表。
  - eBPF 侧 `sys_empty`/简单事件按 NoDrop filler 参数顺序封装；复杂事件仍走专用 eBPF filler。输出仍为标准 `nod_event_hdr + lengths + payload`，kmod dataplane 只接收完整 raw event，不做 syscall 参数解析。
  - 当前已切到通用 auto-fill 的核心简单事件包括: `exit/exit_group`、`close`、`fcntl`、`ioctl`、`dup`、`socket`、`listen`、`shutdown`、`kill/tkill/tgkill`、`setuid/setgid/setresuid/setresgid`、`getpid/gettid/getuid/getgid` 等 get-id 类、`setsid/setpgid`。
  - 复杂事件仍保留专用 eBPF filler: exec/clone、read/write、open/openat/openat2、socket addr、send/recv、pipe、rlimit/prlimit 等。
  - 初版曾因运行时循环扫描自定义 metadata 表导致 `handle_sys_exit` verifier `-E2BIG`；该路径已删除，当前主路径不依赖自造投影表。
- 2026-05-04 新增 `.buf` 验收门槛:
  - 测试只以 monitor 生成的 `.buf` 为事件可读产物，不引入 `.log` 离线解析路径，也不引入 Lua monitor 路径。
  - `.buf` 中必须能直接看到基础事件和关键字段，例如 `ioctl/write/kill/openat/read/close` 的事件名、fd、retval、path/data 等。
  - `.buf` 文本不允许出现 NUL 或其它不可读控制字符；字符串/bytebuf 参数中的换行、回车、tab、非打印字节统一转义为 `\n`、`\r`、`\t`、`\xNN`。
  - 任何 `.buf` 事件语义验证都必须同时检查 dmesg 增量；有 `Oops/BUG/WARNING/invalid opcode/segfault` 立即判失败。
- 用户态 relay 数据面已从 hybrid-full 主路径移除:
  - hybrid-full 不再通过 ringbuf 把事件搬到 userspace。
  - userspace 不再打开 `/proc/nodrop_hybrid` 提交事件 ioctl。
  - `/proc/nodrop_hybrid` 仍保留为 hybrid 控制面/状态面。
- 当前 Ubuntu `6.8.0-110-generic` 运行时结论:
  - 开发环境已在 `/root/nodrop_bpf` 构建完成，`make -C build bpf -j$(nproc)` 通过。
  - 产物包括 `build/bpf_framework/nodrop`、`nodrop.bpf.o`、`nodrop.skel.h`、`nodrop_hybrid_ctl`、`lkm_kmodule/src/nodrop_hybrid.ko`。
  - `nodrop_hybrid.ko` 可加载，`/proc/nodrop_hybrid` 和控制面可用。
  - 已通过 `vmlinux -> /sys/kernel/btf/vmlinux` symlink 补出 module BTF，`/sys/kernel/btf/nodrop_hybrid` 可生成并能看到 `nod_hybrid_bpf_submit`。
  - hybrid-full kfunc 直连路径已在 6.8 打通: eBPF 采集面可直接调用 `nod_hybrid_bpf_submit()` 把事件提交给 `nodrop_hybrid` kmodule。
  - kmodule kfunc 注册使用 `BPF_PROG_TYPE_TRACING`；BPF 采集程序从 `tp/raw_syscalls/*` 切到 `tp_btf/sys_enter` / `tp_btf/sys_exit`。
  - 已接入当前 syscall dispatch 的 fs/net/process 等事件 filler 共用 `nod_bpf_emit_event_data()` 出口；hybrid-full 开启时统一走 kfunc 提交给 kmodule。
  - userspace 只负责控制面: 启用 hybrid、启动 recording、加载/attach BPF，退出时 stop/disable，不再搬运事件数据。
  - classic 用户态 ringbuf/`.buf` 输出、thread isolation ring 分流已从 `nodrop` 主程序和主 BPF skeleton 移除；`threadiso_poc` 已归档到 `bpf/archive/threadiso_poc/`，`test` 样例保留为 `EXCLUDE_FROM_ALL`，`--hybrid-threadlet-full-enable 0` 不再支持。
  - 2026-04-26 默认 nodrop-bpf 最小 IO 统计测试已通过，命令为 `scripts/tests/bpf_super_producer.sh 6 4 4096 1`。
  - 最新默认最小 IO 统计回归结果: `seen=1143138 emitted=1143138 dropped=0 skipped=0`。
  - 该测试中无 userspace spooler 递交；没有 `/tmp/nodrop_bpf` 输出。
  - 注意: `bpf_super_producer.sh` 高频启动 `dd/head` 短生命周期子进程，当前仍受 exit-family pending flush 未收口影响，不能用它证明 monitor 落盘完整。
  - 2026-04-26 targeted 长生命周期 IO 已验证 monitor/threadlet 主路径可落盘:
    - workload: 单个 `dd if=/dev/zero of=/dev/null bs=4096 count=3000000 status=none`，nodrop-bpf 使用 `--pid <dd-pid>`。
    - final stats: `seen=3660994 emitted=3660994 dropped=0 skipped=0`。
    - `dd` 退出码为 `0`，即 monitor flush/restore 不再打崩目标进程。
    - monitor 文件示例: `/tmp/nodrop/<tid>-*.buf` 约 9 MiB。
    - monitor 解析内容已恢复为正常 IO 参数，例如 `write(fd=1, size=4096, res=4096)`、`read(fd=0, size=4096, res=4096)`。
    - dmesg 增量无 `Oops/BUG/cannot transfer/segfault`。
  - 本轮修复:
    - kmod append 路径在 `p->status == NOD_IN/NOD_RESTORE_*` 时跳过 monitor 自身 syscall，避免 monitor 自污染。
    - BPF shared `struct nod_event_hdr` 加 `packed`，与内核/monitor 的 28-byte NoDrop wire header 对齐；需要强制重建 `nodrop.bpf.o`/`nodrop.skel.h` 才会生效。
    - sys_enter/sys_exit trampoline 的 context restore 不再受 recording gate 限制；即使控制面 stop 后，in-flight monitor 仍可通过 `NOD_IOCTL_RESTORE_CONTEXT` 回到原线程。
    - `NOD_IOCTL_STOP_RECORDING` 不再 unregister trampoline tracepoints；tracepoints 保留到模块卸载，避免 stop/disable 与 monitor restore 竞态导致目标进程继续执行 monitor 上下文并 segfault。

## 1.1 exit-family flush 状态（未完全收口）
- 普通 syscall 路径已经能通过 `sys_exit` 安全点 flush 给 monitor；最小 IO 已验证 `dropped=0`、`skipped=0`、`seen==emitted`。
- `exit` / `exit_group` 属于特殊路径: 进程退出后没有普通 `sys_exit` 返回机会，因此短生命周期线程在退出前残留的 pending per-thread buffer 需要单独 flush。
- NoDrop kmod 原版依赖 syscall-table hook 在 `exit/exit_group` 入口前完成这类 flush。
- nodrop-bpf 当前状态:
  - eBPF 仍负责构造 exit 事件并通过 kfunc 写入 kmod buffer。
  - kmod 不启用 exit-family hook，避免 6.8 上不安全的 syscall-table/ftrace 改写影响系统稳定。
  - 2026-04-26 已复测 `unsafe_exit_hooks=1` 的 ftrace/IPMODIFY 两种方向:
    - 手写 skip: 能触发 `nod_load_monitor()`，但不能可靠阻止原 `exit_group` 继续执行，monitor 没有真正接管。
    - replacement hook: 能触发 `nod_load_monitor()`，但返回后在 6.8 上会进入损坏的 `__x64_sys_exit` 调用栈并 Oops。
  - 当前代码已把 `unsafe_exit_hooks=1` 改为显式拒绝启动 recording，防止再次走会 Oops 的实验路径。
  - 因此该路径仍不能作为通过标准；后续需要继续对齐“退出前 pending buffer -> monitor -> restore/exit”的完整语义。
- 结论口径:
  - “最小 IO 不丢”已经成立，覆盖普通 syscall 大量写入路径。
  - “进程退出前最后一小段 pending buffer 必定由 monitor flush”尚未完全收口，不能把它和普通 IO 不丢结论混为一谈。
  - 当前可运行基线优先保持默认路径稳定；exit-family 方案重新设计前不要再启用 ftrace/syscall-table 实验 hook。

关键文件:
- 用户态主程序: `/root/nodrop_bpf/bpf/user/nodrop.c`
- Hybrid 控制: `/root/nodrop_bpf/bpf/lkm/nodrop_hybrid_ctl.c`
- Hybrid kmodule: `/root/nodrop_bpf/bpf/lkm/`
- BPF 侧 kfunc 声明: `/root/nodrop_bpf/bpf/kernel/hybrid_kfunc.h`
- BPF syscall 表: `/root/nodrop_bpf/bpf/kernel/syscall_table.h`
- kmodule 侧 kfunc submit: `/root/nodrop_bpf/bpf/lkm/kmodule/nod_hybrid_kfunc.c`

## 1.2 kfunc 支持边界
- 如果坚持 `eBPF -> kmod` 直连，内核侧必须支持 BPF kfunc 机制，并且模块函数必须能被 verifier 识别为允许调用的 kfunc。
- `EXPORT_SYMBOL_GPL()`、模块 BTF、`/sys/kernel/btf/<module>` 只能解决符号/BTF 可见性，不能替代 kfunc 注册/验证。
- 旧 5.15 环境缺少的关键能力:
  - `register_btf_kfunc_id_set`
  - `BTF_KFUNCS_START`
  - `BTF_ID_FLAGS`
- 当前 6.8 环境已经解决 module BTF 可见性，并已通过 `BPF_PROG_TYPE_TRACING + tp_btf/sys_enter/sys_exit` 让自定义 kfunc 进入 verifier 允许调用路径。
- `BPF_PROG_TYPE_TRACEPOINT` / `BPF_PROG_TYPE_RAW_TRACEPOINT` 在当前 Ubuntu 6.8 上注册模块 kfunc set 会返回 `-EINVAL`，因此不要把 hybrid-full 主链路放回 `tp/raw_syscalls/*`。

## 1.3 当前项目环境构建
当前已验证过的构建环境:
- OS: Ubuntu Jammy 22.04 系
- 当前内核: `6.8.0-110-generic`
- 必要工具:
  - `clang-18`
  - `llvm-18`
  - `llvm-18-tools`
  - `llvm-18-dev`
  - `linux-tools-$(uname -r)`
  - `dwarves`/`pahole`
  - `libelf-dev`
  - `zlib1g-dev`
  - `pkg-config`
  - 本地 musl: `/root/nodrop_bpf/musl`，由 `scripts/getmusl.sh` 生成
- 当前工具版本:
  - `clang-18`: `18.1.8`
  - system `bpftool`: `v7.4.0 / libbpf v1.4`
  - `pahole`: `v1.25`
- 项目 vendored 工具:
  - `build/bpf_framework/bpftool/bootstrap/bpftool`
  - `build/bpf_framework/libbpf/libbpf/libbpf.a`

Ubuntu Jammy 默认源没有 `clang-18`，需要添加 apt.llvm.org 的 LLVM 18 源:
```bash
apt-get update
apt-get install -y wget gnupg ca-certificates lsb-release software-properties-common
wget -qO- https://apt.llvm.org/llvm-snapshot.gpg.key | \
  gpg --dearmor > /usr/share/keyrings/llvm-snapshot.gpg
echo "deb [signed-by=/usr/share/keyrings/llvm-snapshot.gpg] http://apt.llvm.org/jammy/ llvm-toolchain-jammy-18 main" \
  > /etc/apt/sources.list.d/llvm-toolchain-jammy-18.list
apt-get update
```

安装命令:
```bash
apt-get install -y \
  clang-18 llvm-18 llvm-18-tools llvm-18-dev \
  linux-tools-$(uname -r) \
  dwarves
apt-get install -y libelf-dev zlib1g-dev pkg-config
./scripts/getmusl.sh /root/nodrop_bpf
```

构建命令:
```bash
cd /root/nodrop_bpf
cmake -S . -B build
make -C build bpf -j$(nproc)
```

构建开关:
- `NOD_BPF_ENABLE_HYBRID_KFUNC=ON` 固定开启。
- kfunc 模式要求 clang >= 18；否则 CMake 会报错。
- classic/userspace fallback 已删除，`-DNOD_BPF_ENABLE_HYBRID_KFUNC=OFF` 会直接配置失败。

已处理的当前环境构建问题:
- `monitor/musl.specs` 缺失: 运行 `./scripts/getmusl.sh /root/nodrop_bpf` 生成。
- vendored `libbpf/bpftool` 缺 `libelf.h`/`pkg-config`: 安装 `libelf-dev zlib1g-dev pkg-config`。
- BPF 编译使用 generic `/usr/include/asm/unistd.h` 时 syscall 号与 x86_64 fallback 冲突: `bpf/kernel/syscall_table.h` 在 `__TARGET_ARCH_x86` 下改为包含 `<asm/unistd_64.h>`。
- Ubuntu headers 目录缺少 `vmlinux` 导致外部模块跳过 BTF: 当前用 `ln -sf /sys/kernel/btf/vmlinux /usr/src/linux-headers-$(uname -r)/vmlinux` 后强制重编模块，可生成 `/sys/kernel/btf/nodrop_hybrid`。

当前环境验证步骤:
```bash
cd /root/nodrop_bpf
cmake -S . -B build
make -C build bpf -j$(nproc)

rmmod nodrop_hybrid 2>/dev/null || true
ln -sf /sys/kernel/btf/vmlinux /usr/src/linux-headers-$(uname -r)/vmlinux
make -C build/bpf_framework/lkm_kmodule/src clean
make -C build bpf -j$(nproc)
insmod build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko
ls -l /proc/nodrop_hybrid /sys/kernel/btf/nodrop_hybrid 2>&1 || true
./build/bpf_framework/nodrop_hybrid_ctl status --json
./build/bpf_framework/nodrop --live --self --duration-sec 1 --hybrid-threadlet-full-enable 1
```

当前验证结果:
- `make -C build bpf -j$(nproc)` 成功。
- 2026-05-04 本轮验证:
  - `make -C build/bpf_framework/lkm_kmodule/src clean` 后，`cmake --build build --target nodrop_hybrid_kmodule -j$(nproc)` 成功。
  - `cmake --build build --target bpf -j$(nproc)` 成功。
  - `./build/bpf_framework/nodrop --live --self --duration-sec 1 --hybrid-threadlet-full-enable 1` 成功，最终统计 `seen=11 emitted=11 dropped=0 skipped=0 isolated=0 fallback_exit_regs=0`。
  - `./build/bpf_framework/monitor_compat_selftest` 成功，能解析 openat/sendto/exit 示例事件。
  - dmesg 增量检查: 本轮加载/运行窗口只出现 `nodrop_hybrid: uninstalled/installed`，无新的 `Oops/BUG/WARNING/invalid opcode/segfault`。
  - 注意: 不要用顶层 `cmake --build build` 作为本轮判定标准；它会额外编译历史旧 `kmodule/` target，该 target 当前仍有 Linux 6.8 API 兼容问题，和 hybrid eBPF 主链路验证无关。
- 2026-05-04 `.buf` 基础事件/乱码门槛验证:
  - `cmake --build build --target monitor -j$(nproc)` 成功；monitor 仍为当前非 Lua `.buf` 直接文本输出路径。
  - `make -C build/bpf_framework/lkm_kmodule/src clean && cmake --build build --target nodrop_hybrid_kmodule -j$(nproc) && cmake --build build --target bpf -j$(nproc)` 成功。
  - `./build/bpf_framework/nodrop --live --self --duration-sec 1 --hybrid-threadlet-full-enable 1` 成功，最终统计 `seen=34 emitted=34 dropped=0 skipped=0 isolated=0 fallback_exit_regs=0`。
  - 本次 monitor 产物: `/tmp/nodrop/35872-1777847124726061.buf`，大小 `2297` 字节。
  - `.buf` 中直接验证到 `ioctl`、`write`、`kill`、`openat`、`read`、`close` 等基础事件；示例字段包括 `openat(... name=/sys/devices/system/cpu/possible ...)`、`read(... data=0-127\n)`。
  - `LC_ALL=C perl -ne 'if(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/){...}' /tmp/nodrop/35872-1777847124726061.buf` 返回 `BUF_TEXT_OK`，无 NUL/控制字符乱码。
  - dmesg 增量检查: 从 `2026-05-04 06:25:23` 加载前基线到卸载后无新增内核告警输出。
- 2026-05-04 已固化 `.buf` 验收 smoke:
  - 新增脚本: `/root/nodrop_bpf/scripts/tests/hybrid_buf_event_smoke.sh`。
  - 脚本顺序执行 `monitor`、`nodrop_hybrid_kmodule`、`bpf` 构建，加载 `nodrop_hybrid.ko`，运行 `nodrop --live --self --duration-sec 1 --hybrid-threadlet-full-enable 1`，结束后卸载模块。
  - 验收只看新生成的 `.buf`，不生成/读取 `.log`，不引入 Lua monitor。
  - 当前固定检查: `.buf` 非空、无 NUL/不可读控制字符、包含 `write/openat/read/close` 基础事件、包含可读 path/data 字段、dmesg 增量无内核/verifier 错误。
  - 本次脚本验证通过: `seen=44 emitted=44 dropped=0 skipped=0 isolated=0 fallback_exit_regs=0`，产物 `/tmp/nodrop/36998-1777847716729305.buf`，dmesg 基线 `2026-05-04 06:35:02` 后无错误。
  - 2026-05-04 后续修正: smoke 脚本默认不再卸载已存在的 `nodrop_hybrid`，只在脚本自己插入模块时清理；如确需强制重载，显式设置 `NODROP_ALLOW_MODULE_RELOAD=1`。
  - 2026-05-04 后续修正: eBPF 字符串封装不再把 `bpf_probe_read_user_str()` 的结尾 NUL 计入 raw event length，覆盖通用 user string、open/openat/openat2、exec/clone/env 字符串路径，避免老 monitor `.buf` 中出现 `\0` 控制字节。
  - 本次无卸载模块复测通过: `DURATION_SEC=1 scripts/tests/hybrid_buf_event_smoke.sh`，最终 `seen=46 emitted=46 dropped=0 skipped=0 isolated=0 fallback_exit_regs=0`，产物 `/tmp/nodrop/42698-1777854854498699.buf`，dmesg 基线 `2026-05-04 00:34:09` 后无错误。
- 2026-05-04 第二批基础 fs/net smoke:
  - 新增 workload: `/root/nodrop_bpf/scripts/tests/hybrid_fs_net_workload.c`。
  - 新增脚本: `/root/nodrop_bpf/scripts/tests/hybrid_fs_net_event_smoke.sh`。
  - 该脚本使用独立临时 build 目录 `/tmp/nodrop_bpf_hybrid_fs_net_build`，并以 `BUFFER_SIZE=64*Kib` 构建 kmodule/monitor/BPF，避免污染主 `build` 的 8MiB 默认配置，同时让测试通过 watermark 而不是 stop-flush 路径落盘。
  - fs 侧本轮修复: `chmod/mkdir/link/linkat/unlink/unlinkat` 不再填 `(path)` 占位，改为 eBPF 侧 `bpf_probe_read_user_str()` 读取真实用户路径。
  - net 侧 workload 改为单线程触发 `socket/socketpair/bind/listen/connect/accept/sendto/recvfrom/shutdown/close`，保证 target pid 的 `.buf` 能覆盖完整基础 net 链路。
  - 验收只看新 `.buf`，要求无 NUL/控制字符乱码，且包含 `openat/write/read/pwrite/pread/dup/fcntl/ioctl/mkdir/linkat/unlinkat/socket/socketpair/bind/listen/connect/accept/sendto/recvfrom/shutdown/close`。
  - 本次脚本验证通过: `seen=3163 emitted=3163 dropped=0 skipped=0 isolated=0 fallback_exit_regs=1`，产物 `/tmp/nodrop/43304-1777848561486293.buf`，dmesg 基线 `2026-05-04 06:49:05` 后无错误。
  - 抽查产物中路径和 payload 可读，例如 `linkat(... oldpath=/tmp/nodrop-fs-net-43304/dir/file.txt, newpath=/tmp/nodrop-fs-net-43304/dir/link.txt ...)`、`sendto(... data=client-ping\n)`、`recvfrom(... data=server-pong\n ...)`。
- `insmod .../nodrop_hybrid.ko` 成功，`/proc/nodrop_hybrid` 存在。
- `/sys/kernel/btf/nodrop_hybrid` 存在，`bpftool btf dump` 可看到 `FUNC 'nod_hybrid_bpf_submit'`。
- hybrid-full 模式正常加载/attach/运行，启动日志可见 `hybrid threadlet-full kfunc enabled: eBPF events submit directly to nodrop_hybrid module`。
- hybrid-full 2 秒 self trace 示例最终统计: `seen=89 emitted=88 dropped=1 dropped_ring_full=1 dropped_not_ready=0`。
- hybrid-full 5 秒运行中 `nodrop_hybrid_ctl status --json` 示例关键字段: `enabled=1 seen=81 emitted=81 relay_seen=81 relay_emitted=81 kfunc_ready=1 relay_ready=1 hybrid_full_gate=1`。
- hybrid-full 5 秒 self trace 示例最终统计: `seen=245 emitted=244 dropped=1 dropped_ring_full=1 dropped_not_ready=0`。

## 1.4 eBPF/kmod/monitor 适配流程
- 目标链路固定为:
  - eBPF: 只做 syscall 采集、事件选择、参数读取、NoDrop raw event 封装。
  - kmod 数据面: 只接收 eBPF 已封装好的 raw event，写入 NoDrop per-thread buffer，并在 watermark/exit/stop 等安全点触发 monitor。
  - monitor 用户态: 只消费 kmod buffer 并落盘 `.buf`；不参与 syscall 采集，不通过 eBPF ringbuf 搬运事件。
- 当前事件边界:
  - 不再追求额外补齐 sysdig/新扩展事件全集；以 NoDrop kmod 已有事件语义为当前验收边界。
  - `bpf/common/nodrop_event_info_table.h` 已删除；eBPF 不再查 BPF 侧 compact `g_event_info[]` 副本，也不再由各 filler 显式传 `nargs`。当前唯一 BPF 侧事件元数据表是 `bpf/kernel/event_table.h`，由 NoDrop `g_nod_events[]` + `g_event_info[]` 生成/校验。
  - `bpf/kernel/syscall_table.h` 保持 NoDrop/sysdig 风格 `g_syscall_event_table[] = { [__NR_xxx] = {UF_USED, NODE_xxx} }`，用于 syscall 到事件的映射。
  - `bpf/common/shared_defs.h` 中 NoDrop 已有 `NODE_*` event id 已重新对齐 `include/events.h` 的 `NODE_EVENT_MAX=150` 边界；BPF-local 扩展事件保留在 150 之后，不进入 NoDrop 真表。
- 当前代码分层状态:
  - `bpf/kernel/nodrop.bpf.c` 是当前真正构建进 `nodrop` 的 BPF 主程序。
  - `bpf/kernel/filler_helpers.h` 的 `nod_bpf_builder_emit()` 在 `hybrid_threadlet_full_enable=1` 时走 `nod_hybrid_bpf_submit()` kfunc，这是当前唯一事件提交路径；这里是 kfunc 直传，不是 userspace relay。
  - `bpf/lkm/kmodule/nod_hybrid_kfunc.c` 将 kfunc submit 转入 `nod_bpf_dataplane_submit_raw()`，再进入 kmod buffer/monitor 路径。
  - `bpf/kernel/sysdig_tail_called/*.bpf.c` 当前是参考素材，不被 `nodrop` BPF 主程序编译；`bpf/CMakeLists.txt` 只 glob `bpf/kernel/*.bpf.c`，不会递归编译 `sysdig_tail_called/`。
  - 复制来的 158 个 sysdig tail-called 文件仍是 sysdig 原生输出模型: 84 个使用 `ringbuf__reserve_space()/ringbuf__submit_event()`，74 个使用 `auxmap__submit_event()`；这些不能直接进入当前 dispatch。
- 单事件适配步骤:
  1. 确认事件属于当前 NoDrop 边界: 先查 NoDrop 原始 `kmodule/tables/events_table.c` 的 `g_event_info[]`，再查 `syscall_table.h/syscall_table_entries.h` 的 syscall 映射。
  2. 确认 dispatch: `event_dispatch_table.h` 只能指向已经改造成 NoDrop builder/kfunc 语义的 filler；不能指向原始 sysdig `ringbuf/auxmap` filler。
  3. 借鉴 sysdig 代码时优先照搬其 `tp_btf/sys_exit` regs 取参模式: exit filler 从 `struct pt_regs *regs`/当前 `nod_bpf_sys_exit_args.args[]` 直接读取 syscall 参数，不为 `lseek/close/fcntl/ioctl/dup/poll` 这类简单 syscall 另建 per-event inflight map。
  4. 只取 sysdig 的参数读取、地址解析、flags 转换等局部逻辑；删除或绕开 `ringbuf__*`、`auxmap__*`、sysdig event header、sysdig PPM event id。
  5. 用 `nod_bpf_event_builder` 重写输出: `nod_bpf_builder_init()`、`nod_bpf_builder_push_*()`、`nod_bpf_builder_emit()`。
  6. 输出必须使用 NoDrop event id、NoDrop 参数顺序、NoDrop wire format；参数数量由 `bpf/kernel/event_table.h` 的真表按 event type 查得，该表必须通过 `verify_nodrop_event_table.py` 与 NoDrop `g_nod_events[]/g_event_info[]` 对齐。
  7. 字符串/bytebuf 必须按 NoDrop 老 monitor 可读规则处理: 不把结尾 NUL 计入 raw event length，不让 `.buf` 出现未转义 NUL 或不可读控制字符。
  8. 编译和静态检查通过后，只做对应场景的小规模 `.buf` smoke；失败先修字段顺序/长度/触发路径，不做压力测试掩盖问题。
- ringbuf 旧路径清理要求:
  - 2026-05-04 已完成第一阶段清理: `bpf/kernel/filler_helpers.h` 的 event emit 主路径不再 fallback 到 `bpf_ringbuf_output()`；`nod_bpf_emit_event_data()` 只允许 hybrid kfunc 数据面，未启用 kfunc/full path 时按 not-ready 计数。
  - 2026-05-04 已完成第一阶段清理: `bpf/user/nodrop.c` 显式拒绝 `--hybrid-threadlet-full-enable 0`，避免误走 userspace ringbuf 数据面。
  - 2026-05-04 已完成第二阶段清理: `bpf/user/nodrop.c` 删除 userspace ringbuf consumer、strict thread ring channel、legacy relay ioctl submit 代码；`nodrop` 用户态只保留 BPF load/attach、kmod 控制、统计、停止。
  - 2026-05-04 已完成第二阶段清理: `bpf/kernel/maps.h` 删除 `events/events_1..events_7/thread_rings/tid_channel_map/thread_state_map`，主 BPF skeleton 不再携带 ringbuf 数据面 maps。
  - 2026-05-04 已完成第二阶段清理: `bpf/CMakeLists.txt` 中 `nodrop` 不再链接 `monitor_compat.c/event_table.c/pthread`；这些解析代码只保留给 `monitor_compat_selftest`。
  - 2026-05-04 已完成第三阶段清理: `threadiso_poc` 源文件移到 `bpf/archive/threadiso_poc/`，不再落在 `bpf/kernel/*.bpf.c`/`bpf/user/*.c` 的 CMake app 扫描范围内。
  - 2026-05-04 已把 `test` executable 标记为 `EXCLUDE_FROM_ALL`，避免默认 all 构建把 trace_pipe 样例混入主路径。
  - 2026-05-04 已开始按 sysdig modern BPF 的 exit-regs 模式收敛 per-event inflight map: `close/fcntl/ioctl/dup/lseek/epoll_wait/poll/ppoll` 不再 enter-side 存 map，`maps.h` 删除对应 `inflight_*` map，exit filler 直接使用 `nod_bpf_sys_exit_args.args[]` 封装事件。
  - 剩余 `inflight_open/inflight_rw/inflight_exec/inflight_clone/inflight_net/inflight_misc` 仍需继续按事件复杂度收敛；优先把能从 exit regs 直接重建的事件改成 sysdig-style，无需新增 map。
- 用户态角色清理要求:
  - hybrid-full 下 `bpf/user/nodrop.c` 应只负责加载/attach BPF、配置 kmod、读统计、停止控制。
  - `.buf` 落盘应来自 kmod monitor；`bpf/user/monitor_compat.c` 只保留为兼容 selftest/解析辅助，不应作为主数据面。

## 1.5 适配验收流程
- 静态检查:
```bash
cd /root/nodrop_bpf
make bpf
python3 bpf/kernel/verify_sysdig_dispatch.py
python3 bpf/kernel/verify_nodrop_event_table.py
./build/bpf_framework/monitor_compat_selftest
rg "event_param_defs|event_table_defs|NOD_EVENT_PARAM_META_TABLE|NOD_EVENT_AUTOFILL_TABLE|nod_bpf_event_autofill_lookup|nod_bpf_autofill_spec" bpf -n
rg "ringbuf__|auxmap__submit_event" bpf/kernel/nodrop.bpf.c bpf/kernel/fillers bpf/kernel/event_dispatch_table.h -n
```
  - `make bpf` 必须通过。
  - `verify_sysdig_dispatch.py` 必须确认 dispatch 与已复制 sysdig filler/tail binding 对齐。
  - `verify_nodrop_event_table.py` 必须确认 `bpf/kernel/event_table.h` 与 NoDrop `kmodule/fillers_table.c`、`kmodule/tables/events_table.c` 对齐，包括 filler id、nparams、autofill 数量、paramtype、autofill arg id/default。
  - `monitor_compat_selftest` 必须能输出可读 `openat/sendto/exit`。
  - 第一个 `rg` 不应再找到旧的自造参数/auto-fill 表、lookup 或 spec。
  - 第二个 `rg` 不应在当前主路径里找到 sysdig ringbuf/auxmap 提交流程；`sysdig_tail_called/` 作为参考素材可以保留命中。
- 2026-05-04 第一阶段静态验收结果:
  - `make bpf` 通过。
  - `python3 bpf/kernel/verify_sysdig_dispatch.py` 通过。
  - `./build/bpf_framework/monitor_compat_selftest` 通过，输出可读 `openat/sendto/exit`。
  - 主路径检查 `rg "ringbuf__|auxmap__submit_event|bpf_ringbuf_output" bpf/kernel/nodrop.bpf.c bpf/kernel/fillers bpf/kernel/event_dispatch_table.h bpf/kernel/filler_helpers.h -n` 无命中。
- 2026-05-04 第二阶段静态验收结果:
  - `make bpf` 通过；删除主 skeleton ringbuf maps 后 `nodrop.bpf.o/nodrop.skel.h/nodrop` 均可重建。
  - `python3 bpf/kernel/verify_sysdig_dispatch.py` 通过。
- 2026-05-05 表清理静态验收结果:
  - `bpf/common/event_table_defs.h` 已删除，`bpf/kernel/event_abi.h` 不再包含 auto-fill lookup/spec。
  - `bpf/common/event_param_defs.h` 已删除，`bpf/user/event_table.c` 改为直接读取 NoDrop `g_event_info[]`；`monitor_compat_selftest` 直接链接 `kmodule/tables/events_table.c`、`dynamic_params_table.c`、`flags_table.c`。
  - `bpf/kernel/event_table.h` 已重建为 BPF 侧真事件表，包含 130 个 NoDrop `g_nod_events[]` 事件条目；NoDrop filler id 使用独立 `NOD_BPF_NOD_FILLER_*` 命名，避免和 sysdig/BPF `_x` dispatch filler 混淆。
  - `bpf/kernel/filler_helpers.h` 的 `nod_bpf_builder_init()` 已改为 `event_type -> nod_bpf_event_nparams()` 查表；`bpf/kernel/fillers/*` 不再向 builder 显式传 `nargs`。
  - `bpf/common/shared_defs.h` 中 NoDrop event id 已对齐 `include/events.h`；原先 150 之后的 BPF-local 扩展事件不进入 NoDrop 真表。
  - `bpf/kernel/syscall_table_entries.h` 和 `bpf/kernel/event_dispatch_table.h` 已移除所有 `event_type >= NODE_EVENT_MAX` 的 BPF-local 扩展事件入口；当前可触发 syscall/dispatch 边界只指向 NoDrop 真表内事件。
  - `verify_nodrop_event_table.py` 已加入边界检查: `syscall_table_entries.h`/`event_dispatch_table.h` 中不能再出现 `NODE_EVENT_MAX` 之外的事件。
  - `cmake --build build --target nodrop -j$(nproc)` 通过。
  - `python3 bpf/kernel/verify_nodrop_event_table.py` 通过: `verified 130 BPF event table entries against NoDrop g_nod_events/g_event_info`。
  - `python3 bpf/kernel/verify_sysdig_dispatch.py` 通过。
  - `cmake --build build --target monitor_compat_selftest -j$(nproc) && ./build/bpf_framework/monitor_compat_selftest` 通过，输出 `openat/sendto/exit` 可读。
  - `./build/bpf_framework/monitor_compat_selftest` 通过，输出可读 `openat/sendto/exit`。
  - `./build/bpf_framework/nodrop --hybrid-threadlet-full-enable 0` 返回 `exit=2`，明确拒绝 retired ringbuf userspace data path。
  - 主路径检查 `rg "ringbuf__|auxmap__submit_event|bpf_ringbuf_output|BPF_MAP_TYPE_RINGBUF|ring_buffer__|struct ring_buffer" bpf/kernel/nodrop.bpf.c bpf/kernel/fillers bpf/kernel/event_dispatch_table.h bpf/kernel/filler_helpers.h bpf/kernel/maps.h bpf/user/nodrop.c -n` 无命中。
  - 本轮未做 live attach、未卸载/加载模块；`dmesg -T | tail -80` 未见本轮新增 `Oops/BUG/invalid opcode/segfault`，尾部存在的 `nodrop_bpf: ftrace exit/exit_group hook enabled` 是此前历史日志。
- 2026-05-04 第三阶段静态验收结果:
  - `threadiso_poc` 已归档到 `bpf/archive/threadiso_poc/`，当前 CMake target help 只列出 `bpf/nodrop/test`，不再列出 `threadiso_poc`。
  - `make bpf` 通过。
  - `python3 bpf/kernel/verify_sysdig_dispatch.py` 通过。
  - `./build/bpf_framework/monitor_compat_selftest` 通过，输出可读 `openat/sendto/exit`。
  - 主源码路径检查 `rg "BPF_MAP_TYPE_RINGBUF|ring_buffer__|bpf_ringbuf_output|ringbuf__|auxmap__submit_event" bpf/kernel/nodrop.bpf.c bpf/kernel/fillers bpf/kernel/event_dispatch_table.h bpf/kernel/filler_helpers.h bpf/kernel/maps.h bpf/user/nodrop.c bpf/common -n` 无命中；剩余命中只应来自 `bpf/kernel/sysdig_tail_called/` 参考素材或 `bpf/archive/threadiso_poc/` 历史 POC。
- 2026-05-04 kfunc live selfcheck 结果:
  - 新增 `scripts/tests/hybrid_kfunc_selfcheck.sh`，只使用已加载的 `nodrop_hybrid`，不执行 `insmod/rmmod`。
  - 脚本检查 `/proc/nodrop_hybrid`、`/sys/kernel/btf/nodrop_hybrid`、BTF 中 `nod_hybrid_bpf_submit`，然后运行一次 `nodrop --live --self --duration-sec 4 --hybrid-threadlet-full-enable 1`。
  - 本次通过: `during_relay_seen=13 during_relay_emitted=13`，final stats 为 `seen=178 emitted=178 dropped=0 skipped=0 drop_submit_not_ready=0 drop_output_full=0 fallback_exit_regs=0`。
  - `relay_seen/relay_emitted/relay_ready` 是 `nodrop_hybrid_ctl status --json` 的历史字段名；在当前路径中只作为 kmod 数据面接收/输出计数观察项，不表示 userspace ringbuf relay。
  - dmesg 基线 `2026-05-04 19:10:31` 后无新增输出，无 verifier/kernel 错误。
  - 2026-05-04 默认 UID 改为 1000 后复测通过: `scripts/tests/hybrid_kfunc_selfcheck.sh` 显式使用 `--self --uid 0` 只采 nodrop 自身，final stats `seen=169 emitted=169 dropped=0 skipped=0`，dmesg 基线 `2026-05-04 19:26:44` 后无新增错误。
- 2026-05-04 helloworld smoke 事故记录:
  - `scripts/tests/hybrid_helloworld_buf_smoke.sh` 初版用 `--uid "$(id -u)"` 启动；在 root 环境等价于 `--uid 0`，实际采集所有 root 进程，不是只采 helloworld。
  - dmesg 在 `2026-05-04 19:16:33` 出现多条 `nodrop_bpf: flush pending ... status=2`，随后 `vmtoolsd`、`HangDetector`、`multipathd`、`sshd`、`GUsbEventThread` segfault；这导致 SSH/IDE 断连。
  - 直接原因: root 全局采集触发多个系统进程进入 kmod monitor flush/threadlet 路径，`nod_load_monitor()` 改写这些进程的用户态上下文执行 monitor；部分 daemon/sshd 无法安全恢复并 segfault。
  - 该次不是 verifier/Oops，也不是 kdump；`nodrop_hybrid_ctl status --json` 后续显示 `enabled=0`、`status=stopped`，没有残留 nodrop 进程。
  - 事故产物中 `/tmp/nodrop/88086-1777922189334075.buf` 可见 `/bin/echo` 和 `write(fd=1, size=11, res=11, data=helloworld)`，说明事件确实能落盘；但测试方式不合格，结果只能作为问题定位证据。
  - 已把 eBPF 用户态默认 target uid 改为 1000，和 nodrop-kmod `NOD_TEST` 默认一致。
  - 已把 `scripts/tests/hybrid_helloworld_buf_smoke.sh` 改为先创建 UID 1000 的等待子进程，再用 `--pid <child> --uid 1000` 精准采集，最后触发该子进程 exec `/bin/echo helloworld`。
  - 后续禁止使用 `--uid 0`、无过滤 global、root 全系统采集来做 `.buf` smoke；必须使用明确 target pid/tid 或 UID 1000 默认约束，且先确认不会把 sshd/system daemon 纳入 monitor flush。
- 2026-05-04 targeted helloworld smoke 结果:
  - `scripts/tests/hybrid_helloworld_buf_smoke.sh` 首次复测通过，不加载/卸载模块，目标过滤为 `pid=92987 uid=1000`。
  - 首次产物 `/tmp/nodrop/92987-1777922852710945.buf` 可见 `execve(filename=/bin/echo)`、`write(fd=1, size=11, res=11, data=helloworld)`、`exit_group(code=0)`；但该版本 helper 仍通过 bash/sleep/动态 `/bin/echo` 触发，事件噪音偏多。
  - 已新增 `scripts/tests/hybrid_helloworld_target.c`，脚本运行时编译为 `/tmp/nodrop-hybrid-helloworld-target`，目标进程只等待 trigger、`write("helloworld\n")`、`_exit(0)`，避免 bash/sleep/动态 echo 噪音。
  - helper 版复测通过: final stats `seen=19 emitted=19 dropped=0 skipped=0 drop_submit_not_ready=0 drop_output_full=0 fallback_exit_regs=0`。
  - helper 版产物 `/tmp/nodrop/93815-1777923102253049.buf` 只有 8 行: 6 个等待 trigger 产生的 `syscall(ID=8)`，以及 `write(fd=1, size=11, res=11, data=helloworld)`、`exit_group(code=0)`。
  - dmesg 基线 `2026-05-04 19:27:31` 后无新增 `Oops/BUG/WARN/segfault/verifier/nodrop` 错误；测试后 `nodrop_hybrid_ctl status --json` 为 `enabled=0 status=stopped`。
- 2026-05-04 FS/path + network smoke 结果:
  - 已把 `scripts/tests/hybrid_fs_net_event_smoke.sh` 改为安全 targeted 模式: 使用当前 `build`、要求 `nodrop_hybrid` 已加载、不执行 `insmod/rmmod`，workload 以 UID 1000 运行，并用 `--pid <workload> --uid 1000` 精准采集。
  - 已给 `scripts/tests/hybrid_fs_net_workload.c` 增加 trigger 等待，避免 workload 在 BPF attach 前跑完。
  - 本次通过: `scripts/tests/hybrid_fs_net_event_smoke.sh`，final stats `seen=152 emitted=149 dropped=0 skipped=0 drop_submit_not_ready=0 drop_output_full=0 fallback_exit_regs=0`。
  - 产物 `/tmp/nodrop/95432-1777923295827935.buf` 共 147 行，包含 `openat/write/read/pwrite/pread/dup/fcntl/ioctl/mkdir/linkat/unlinkat/socket/socketpair/bind/listen/connect/accept/sendto/recvfrom/shutdown/close/exit_group`。
  - 路径和 payload 可读，例如 `/tmp/nodrop-fs-net-95432/dir/file.txt`、`fs-smoke-write`、`pair-ping`、`client-ping`、`server-pong`；`.buf` 无 NUL/不可读控制字符。
  - dmesg 基线 `2026-05-04 19:34:50` 后无新增 `Oops/BUG/WARN/segfault/verifier/nodrop` 错误；测试后 `nodrop_hybrid_ctl status --json` 为 `enabled=0 status=stopped`。
  - 待修语义: 网络 tuple 目前仍显示 `<unknown>`，后续应修 socket addr filler；`seen/emitted` 有 3 个 gap 但 dropped/skipped 为 0，需要单独核对统计口径或提交返回路径。
- 2026-05-04 Process/cred/signal smoke 结果:
  - 新增 `scripts/tests/hybrid_process_workload.c` 和 `scripts/tests/hybrid_process_event_smoke.sh`，同样使用 UID 1000 + 指定 PID + trigger，同样不加载/卸载模块。
  - 本次通过: final stats `seen=35 emitted=35 dropped=0 skipped=0 drop_submit_not_ready=0 drop_output_full=0 fallback_exit_regs=0`。
  - 产物 `/tmp/nodrop/96593-1777923408246348.buf` 共 22 行，包含 `getuid/geteuid/getgid/getegid/setpgid/kill/tkill/tgkill/prlimit/fork/clone/exit_group`；`.buf` 无 NUL/不可读控制字符。
  - dmesg 基线 `2026-05-04 19:36:46` 后无新增 `Oops/BUG/WARN/segfault/verifier/nodrop` 错误；测试后 `nodrop_hybrid_ctl status --json` 为 `enabled=0 status=stopped`。
  - 待修语义: `fork/clone/execve` 的部分扩展字段仍有异常数值，属于 eBPF process filler 需要继续对齐 NoDrop kmod 的问题。
- live smoke 基本流程:
```bash
cd /root/nodrop_bpf
dmesg --ctime > /tmp/nodrop_dmesg_before.txt
DURATION_SEC=1 scripts/tests/hybrid_buf_event_smoke.sh
dmesg --ctime > /tmp/nodrop_dmesg_after.txt
diff -u /tmp/nodrop_dmesg_before.txt /tmp/nodrop_dmesg_after.txt | \
  rg "Oops|BUG|WARNING|invalid opcode|segfault|verifier|nodrop|BPF" || true
```
  - 默认不卸载已存在的 `nodrop_hybrid`；只有显式 `NODROP_ALLOW_MODULE_RELOAD=1` 才允许脚本重载模块。
  - kfunc 通路优先用 `scripts/tests/hybrid_kfunc_selfcheck.sh`；该脚本默认不重载模块，适合验证 eBPF builder -> kfunc 直传 -> kmod 数据面是否打开。
  - 验收只看新 `.buf`，不走 `.log`，不引入 Lua monitor。
  - `.buf` 必须非空、无 NUL/不可读控制字符、基础事件名和关键字段可读。
  - dmesg 增量不能出现 `Oops/BUG/WARNING/invalid opcode/segfault` 或 verifier 错误。
- 分场景 smoke 顺序:
  1. helloworld: 只运行一次 `/bin/echo helloworld` 或等价最小程序，验证 `exec/exit/write/close` 主链路可读；严禁 root `--uid 0` 全系统过滤。
  2. FS/path: `openat/read/write/pread/pwrite/dup/fcntl/ioctl/mkdir/linkat/unlinkat`，验证路径、fd、retval、payload 可读。
  3. Network: `socket/socketpair/bind/listen/connect/accept/sendto/recvfrom/shutdown/close`，验证地址和 payload 可读。
  4. Process/cred/signal: `fork/clone/get*/set*/kill/rlimit/prlimit` 小样本触发，重点看字段顺序和参数数量。
  5. Misc: mmap/time/sched/ipc 等单事件小样本，发现缺口再按 NoDrop 原表语义修对应 filler。
- 失败处理顺序:
  1. 没有 `.buf`: 查 kmod 状态、monitor/threadlet flush、水位和 target 生命周期。
  2. 有 `.buf` 但事件缺失: 查 syscall table、event dispatch、tail binding、enter/exit 触发点。
  3. 有事件但字段乱码: 查对应 eBPF filler 的参数顺序、长度、字符串/bytebuf 终止处理。
  4. 有 ringbuf/auxmap 命中进入主路径: 先停止迁移，改成 NoDrop builder/kfunc 后再继续。
  5. 有 dmesg 报错: 立即停止 live 测试，先修 verifier/kfunc/kmod 状态问题。

## 2. 启动
- 快速启动脚本:
  - `/root/nodrop_bpf/start.sh`
- 启动方式:
  - `./start.sh`
  - 如需过滤或控制时长，直接追加 `nodrop` 参数，例如 `./start.sh --self --duration-sec 5`。
- 当前不再指定模式；数据面固定为 `eBPF 事件封装 -> kfunc 直传 -> nodrop_hybrid kmodule 数据面`。

文档:
- `/root/nodrop_bpf/docs/STARTUP.md`
- `/root/nodrop_bpf/docs/HYBRID_STARTUP.md`

## 3. 事件与输出状态（摘要）
- 事件覆盖: 已完成主要文件/I-O/进程/网络主链路（含历史持续补充）。
- 输出:
  - `bpf/` 下不再保留用户态事件格式化与 `.buf` 落盘路径，事件只通过 kfunc 直传进入 `nodrop_hybrid` kmodule 数据面。
- 观测字段:
  - Hybrid 状态已支持区分 `ebpf_seen` 与 `relay_seen`（通过 `status --json`）；其中 `relay_*` 是历史命名，当前含义是 kmod 数据面计数，不代表 userspace relay。

## 4. threadlet 对齐状态（务实口径）
- 已有:
  - threadlet 风格触发与消费/flush 机制（含退出链路触发）。
  - Hybrid 控制面与 gate 字段（`kfunc_ready/relay_ready/hybrid_full_gate` 等）。
- 未完全同构于论文/kmodule 原版注入语义的点:
  - 仍存在实现路径与原始注入式 threadlet 的机制差异。
  - 一些“论文级”强约束与完整恢复细节仍在后续里程碑。

## 5. benchmark 与结果使用约定
- 当前约定:
  - 先保证功能和口径，再做公平对比 benchmark。
  - 瓶颈 workload 可跳过，不重复重跑整轮。
- 测试流程文档:
  - `/root/nodrop_bpf/docs/BENCHMARK_FLOW.md`
- 2026-04-24 已新增并运行 6.8 kfunc 对比小 benchmark:
  - runner: `/root/nodrop_bpf/scripts/tests/kfunc_sysdig_compare_bench.py`
  - 正式 benchmark 对比指标固定为:
    - `tool`
    - `mode`
    - `workload`
    - `ebpf_seen`
    - `driver_seen`
    - `userspace_success`
    - `dropped_total`
    - `capture_success_ratio`
  - runner 会输出 `compact_metrics.csv` / `compact_metrics.md`，字段参考仓库根目录 `compact_seen_compare.csv`。
  - 当前 sysdig 对比环境改用 `/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open`:
    - `sysdig-kmod`: `scap-open --kmod` + `/root/sysdig/build-nodrop-bench/driver/scap.ko`
    - `sysdig-bpf`: `scap-open --bpf /root/sysdig/build-nodrop-bench/driver/bpf/probe.o`
  - `/root/sysdig` 构建产物已在 6.8 上通过短烟测，`sysdig-kmod` 和 `sysdig-bpf` 都可运行。
  - benchmark workload 已扩展为三类:
    - `io_super_producer_6s`: 仓库内 IO syscall producer。
    - `nginx_wrk_6s`: `/root/nodrop_bpf/benchmark/nginx/nginx_` + `wrk`，访问 `http://127.0.0.1:8089/test.html`。
    - `redis_benchmark_300k`: `/root/nodrop_bpf/benchmark/redis/redis_` 的 `redis-server` + `redis-benchmark`。
  - nginx、wrk、redis-server、redis-benchmark、memtier_benchmark 已在本机完成构建；nginx/Redis workload 已单独 smoke 通过。
  - 三 workload 短烟测已通过:
    - 结果目录: `/root/nodrop_bpf/bench/kfunc_sysdig_three_workloads_smoke_20260424_235837/`
    - 覆盖 `io_super_producer_6s`、`nginx_wrk_6s`、`redis_benchmark_300k`。
    - 覆盖 `sysdig-kmod`、`sysdig-bpf`、`hybrid-full`，9 个组合均为 `ok`。
  - 2026-04-25 hybrid 指标专项检查已通过:
    - 修复 `nodrop_hybrid_ctl status --json` 在 state 缺失但 hybrid-full 正在 recording 时 `ebpf_seen=0` 的显示问题；现在会 fallback 到 kmod 数据面计数。代码字段仍叫 `relay_seen`，但当前不表示 userspace relay。
    - benchmark runner 的 hybrid-full 路径改为 `nodrop_hybrid_ctl start/status/stop`。
    - 2026-04-25 已进一步修正 runner: hybrid-full 指标以 stop 后 `hybrid_stats.env` 的 `tag=nodrop-final` 为准，不再用 stop 前 `status --json` 快照填最终表。
    - 结果目录: `/root/nodrop_bpf/bench/hybrid_metric_check_20260425_000807/`
    - Redis 小测 hybrid 行: `ebpf_seen=57832 driver_seen=58175 userspace_success=57764 dropped_total=8 capture_success_ratio=0.992935`。
  - 2026-04-25 已完成三 workload 一轮 benchmark:
    - 结果目录: `/root/nodrop_bpf/bench/kfunc_sysdig_1round_20260425_001106/`
    - 输出重点: `compact_metrics.csv` / `compact_metrics.md`
    - 9 个组合均为 `ok`，无失败行。
    - hybrid-full 结果:
      - IO: `ebpf_seen=1874821 driver_seen=1863455 userspace_success=1863084 dropped_total=14 capture_success_ratio=0.999801`
      - nginx: `ebpf_seen=5157626 driver_seen=5157672 userspace_success=5157512 dropped_total=15 capture_success_ratio=0.999969`
      - Redis: `ebpf_seen=5614556 driver_seen=5614563 userspace_success=5614476 dropped_total=17 capture_success_ratio=0.999985`
  - 2026-04-25 benchmark 日志策略已固化:
    - 每个小项保留小日志到 `bench/<run>/logs/<workload>/<mode>_runN/`。
    - sysdig/scap-open 保存 stdout/stderr；hybrid 保存 `hybrid_collector.log` 和 `hybrid_stats.env`。
    - `.scap`、`.buf` 等大事件文件默认每个小项结束后立即清理；只有显式 `--keep-event-logs` 才保留。
    - 日志策略 smoke: `/root/nodrop_bpf/bench/logging_policy_smoke_20260425_010121/`，确认生成小日志且无残留 `.scap/.buf`。
    - 2026-04-25 已完成三 workload 大压力一轮 benchmark:
    - 结果目录: `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/`
    - 已生成接近 `compact_seen_compare.csv` 格式的扩展表:
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_seen_compare_like.csv`
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_seen_compare_like.md`
    - 已补充 hybrid final 修正表:
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_metrics_corrected.csv`
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_metrics_corrected.md`
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/final_metrics_full.csv`
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/final_metrics_full.md`
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/hybrid_final_metrics.csv`
      - `/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/hybrid_final_metrics.md`
    - 9 个组合均为 `ok`，无失败行；大日志已按每小项清理，无残留 `.scap/.buf`。
    - IO producer 压力参数: `--workload-sec 12 --producer-workers 32`。
    - nginx 压力参数: `wrk -t 8 -c 800 -d 12s`。
    - Redis 压力参数: `redis-benchmark -n 1000000 -c 300 -t get,set`。
    - IO producer 下 sysdig drop 被明显放大:
      - `sysdig-kmod`: `driver_seen=8695686 userspace_success=6539195 success_gap=2156491 dropped_total=2145433 capture_success_ratio=0.752004`
      - `sysdig-bpf`: `driver_seen=8414948 userspace_success=5929582 success_gap=2485366 dropped_total=2484259 capture_success_ratio=0.704649`
      - 原始运行表中的 `hybrid-full`: `ebpf_seen=3616018 driver_seen=3594233 userspace_success=3593681 success_gap=552 dropped_total=19 capture_success_ratio=0.999846`
      - 该 hybrid 行混用了 stop 前 status 快照和 final stats，不能用于守恒校验；准确数据以 `hybrid_final_metrics.*` 为准。
    - 大压力 hybrid final stats:
      - IO: `seen=3616670 emitted=3594310 dropped=40 skipped=22320 isolated=0 loss_total=22360 emit_ratio=0.993818`
      - nginx: `seen=8769532 emitted=8769368 dropped=42 skipped=122 isolated=0 loss_total=164 emit_ratio=0.999981`
      - Redis: `seen=18716842 emitted=18716565 dropped=119 skipped=158 isolated=0 loss_total=277 emit_ratio=0.999985`
      - 三个 workload 均满足 `seen = emitted + dropped + skipped + isolated`。
      - drop 归因: `drop_submit_enospc=0`、`drop_output_full=0`，没有 kfunc ENOSPC 或输出 buffer full；drop 主要来自 `drop_build_fail` 和少量 `drop_submit_not_ready`。
    - nginx/Redis 下 sysdig 自报 drop 仍接近 0，但保留 `success_gap/gap_rate` 一起判断。
  - 2026-04-25 已完成 nginx/Redis 增压一轮:
    - 结果目录: `/root/nodrop_bpf/bench/kfunc_sysdig_nginx_redis_pressure2_20260425_015008/`
    - 正式表: `/root/nodrop_bpf/bench/kfunc_sysdig_nginx_redis_pressure2_20260425_015008/final_metrics_full.csv`
    - 压力参数: nginx `wrk -t16 -c2000 -d20s`；Redis `redis-benchmark -n 2000000 -c 800 -t get,set`。
    - sysdig 在 nginx/Redis 下仍未出现明显自报 drop:
      - nginx kmod: `throughput=19908.30 requests/sec driver_seen=18560313 userspace_success=18560046 dropped_total=0 success_gap=267 capture_success_ratio=0.999986`
      - nginx bpf: `throughput=18762.69 requests/sec driver_seen=17355302 userspace_success=17354813 dropped_total=0 success_gap=489 capture_success_ratio=0.999972`
      - Redis kmod: `throughput=84235.41 requests/sec driver_seen=37979049 userspace_success=37979002 dropped_total=0 success_gap=47 capture_success_ratio=0.999999`
      - Redis bpf: `throughput=69639.39 requests/sec driver_seen=38294757 userspace_success=38293651 dropped_total=0 success_gap=1106 capture_success_ratio=0.999971`
    - 已检查 `scap-open.stdout.log` 和 `/root/sysdig` 源码口径:
      - `dropped_total` 来自 `[1] n_drops`，不是 runner 解析错误。
      - kmod 的 `n_drops` 为 `n_drops_buffer + n_drops_page_faults`；bpf 的 `n_drops` 为 `n_drops_buffer + n_drops_scratch_map + n_drops_page_faults + n_drops_bug`。
      - nginx/Redis 本轮 sysdig 的所有相关 kernel drop counter 均为 0。
      - 该 0 只代表 sysdig 已计入 `n_evts` 的事件没有发生这些 driver 统计到的 drop；不覆盖未进入 `n_evts` 口径的事件，仍需同时看 `success_gap/gap_rate`。
    - 进一步盲目提高连接数会先撞到 workload/服务上限；nginx `wrk -t64 -c8000` 和 Redis `-n 5000000 -c2000` 的尝试不纳入正式对比。
  - 2026-04-25 已完成公平可比一轮 benchmark:
    - 结果目录: `/root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041/`
    - 主表: `/root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041/comparable_metrics.csv`
    - 字段口径: `seen/success/reported_drop/delivery_gap/delivery_gap_rate/delivery_ratio`。
    - 9 个组合均为 `ok`，无 `.scap/.buf` 大文件残留。
    - IO:
      - sysdig kmod: `throughput=594.00 loops/sec seen=8503673 success=7017685 reported_drop=1485869 delivery_ratio=0.825253`
      - sysdig bpf: `throughput=571.33 loops/sec seen=8114594 success=6684612 reported_drop=1346693 delivery_ratio=0.823777`
      - hybrid full: `throughput=627.33 loops/sec seen=3645190 success=3622683 reported_drop=40 delivery_ratio=0.993826`
      - hybrid full final stats: `dropped=40 skipped=22467 isolated=0 drop_build_fail=27 drop_submit_enospc=0 drop_submit_not_ready=13 drop_output_full=0`。
      - `skipped=22467` 不是 kfunc/kmod buffer 满；它来自 eBPF exit 侧已计入 `seen`，但 filler 找不到对应 enter-side inflight 参数或无法构造完整事件后调用 `nod_bpf_count_skipped()`。IO producer 高频启动 `dd/head`，read/write/open/close/exec/exit 配对压力明显高于 nginx/Redis，因此该 workload 的 `skipped` 明显更高。
      - 已核对原版 kmodule: `kmodule/trace.c` 只注册 `sys_exit`，并把 tracepoint 的 `struct pt_regs *regs` 传给 kmodule filler；`kmodule/fillers.c` 在 exit 阶段通过 `syscall_get_arguments()`/`syscall_get_return_value()` 从 `regs` 读取参数，因此不需要 eBPF enter-side inflight map。
      - 旧思路曾考虑“eBPF exit -> kfunc 传 syscall context -> kmod 侧 filler 构造事件”，该方向已废弃: 当前架构要求 eBPF 完成事件全部语义和 raw event 封装，kmod 只负责数据面。
      - 降低 `skipped` 的首选方案是在 eBPF exit filler 内增加 `pt_regs` 参数读取 fallback: `tp_btf/sys_exit` 已经拿到 `struct pt_regs *regs`，可在 exit 侧通过 `PT_REGS_PARM*_CORE_SYSCALL(regs)` 读取 syscall 入参；当 `inflight_*` lookup 失败时，用 exit regs 构造降级事件，而不是直接 `skipped++`。这比单纯扩大 inflight map 更能覆盖采集启动窗口、enter 未执行、enter map update 失败等场景，同时不把事件构造下放给 kmod。
      - 2026-04-25 已实现当前路线的首批 exit-regs fallback:
        - `handle_sys_exit()` 填充 6 个 syscall 参数。
        - `open/close/read/write` 和 `clone/fork/vfork/clone3` 在 `inflight_*` lookup 失败时使用 exit regs 降级封装。
        - 新增 `fallback_exit_regs` 计数，并接入 `hybrid_stats.env`、benchmark raw/final/comparable 表。
      - 短烟测 `/root/nodrop_bpf/bench/hybrid_exit_regs_fallback_smoke3_20260425_024653/`:
        - `seen=707029 emitted=706927 dropped=41 skipped=61 fallback_exit_regs=4186 emit_ratio=0.999856`
        - 同参数改造前烟测为 `skipped=4164 fallback_exit_regs=0`，说明主要缺失 enter inflight 的事件已被 fallback 接住。
      - 曾尝试 exit 侧通用调用 `dispatch_enter()` 补种所有 inflight map，但 6.8 verifier 拒绝加载，报 `combined stack size ... 608`；后续应继续按事件类型做小栈 fallback，尤其谨慎处理 `exec` 这类带 pathname 大缓冲的事件。
      - 2026-04-25 新版本公平可比一轮:
        - 结果目录: `/root/nodrop_bpf/bench/fair_comparable_exit_regs_fallback_1round_20260425_152206/`
        - IO hybrid: `throughput=650.75 loops/sec seen=3784965 success=3784875 dropped=39 skipped=51 gap=90 delivery_ratio=0.999976 fallback_exit_regs=23559`
        - nginx hybrid: `throughput=19270.75 requests/sec seen=9973895 success=9973796 dropped=41 skipped=58 gap=99 delivery_ratio=0.999990 fallback_exit_regs=38`
        - Redis hybrid: `throughput=88895.64 requests/sec seen=18644980 success=18644469 dropped=434 skipped=77 gap=511 delivery_ratio=0.999973 fallback_exit_regs=80`
        - 三个 workload 均为 `drop_submit_enospc=0`、`drop_output_full=0`；hybrid gap 不是 kfunc/kmod buffer 满，而是 `dropped + skipped + isolated`。本轮 `isolated=0`，所以 gap 分别为 IO `39+51=90`、nginx `41+58=99`、Redis `434+77=511`。
      - 2026-04-25 已删除旧 cooperative self-consume 旁路线，保留 hybrid-full/threadlet 主线:
        - 删除 `bpf/user/coop_self_consume.c`、`bpf/user/coop_self_consume.h`、`bpf/user/coop_self_consume_demo.c`、`scripts/tests/bpf_coop_self_consume_smoke.sh`。
        - 从 `bpf/CMakeLists.txt` 删除 `coop_self_consume_demo` target。
        - 从顶层 `Makefile` 删除 `bpf_coop_verify` target。
        - 从 `bpf/user/nodrop.c` 删除 `--coop-self-consume-enable`、`--coop-thread-rings-pin`、`NODROP_COOP_*` 配置和 pin/unpin 分支。
    - nginx:
      - sysdig kmod: `throughput=22686.79 requests/sec seen=12419245 success=12417871 reported_drop=0 delivery_ratio=0.999889`
      - sysdig bpf: `throughput=19963.51 requests/sec seen=11023523 success=11020786 reported_drop=0 delivery_ratio=0.999752`
      - hybrid full: `throughput=18570.97 requests/sec seen=9673694 success=9673554 reported_drop=40 delivery_ratio=0.999986`
    - Redis:
      - sysdig kmod: `throughput=109849.76 requests/sec seen=19696054 success=19694282 reported_drop=0 delivery_ratio=0.999910`
      - sysdig bpf: `throughput=92374.87 requests/sec seen=18925091 success=18924732 reported_drop=1 delivery_ratio=0.999981`
      - hybrid full: `throughput=76920.15 requests/sec seen=18779632 success=18779427 reported_drop=55 delivery_ratio=0.999989`
  - 结果目录: `/root/nodrop_bpf/bench/kfunc_sysdig_compare_20260424_231936/`
  - 旧结果 workload: `scripts/tests/bpf_super_producer.sh 6 4 4096 1`
  - 每个 collector 跑 3 轮；采集窗口 8 秒，workload 6 秒。
  - sysdig kmod 可运行；hybrid-full 可运行；sysdig bpf 在当前 Ubuntu sysdig `0.27.1` + kernel `6.8.0-101-generic` 环境失败。
  - sysdig bpf 失败原因:
    - 包内缺 `sysdig-probe-loader` 和 `/root/.sysdig/sysdig-probe-bpf.o`。
    - 尝试从 `/usr/src/sysdig-0.27.1/bpf` 编译 BPF probe 时，6.8 headers 下报 `mm->rss_stat.count[member]` 结构不兼容。

本轮 benchmark 汇总:

| mode | ok_runs | throughput_avg | throughput_median | seen_avg | success_avg | dropped_avg | capture_ratio_avg |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig-kmod | 3 | 611.11 | 651.17 | 4413371.67 | 4279649.67 | 0.00 | 0.969573 |
| sysdig-bpf | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| hybrid-full | 3 | 688.67 | 687.33 | 1732390.00 | 1721379.67 | 1.00 | 0.993651 |

- 最近一次可用对比产物（精简）:
  - `/root/nodrop_bpf/compact_seen_compare.csv`
- 注意:
  - `sysdig` 行的 `ebpf_seen` 为空属正常（口径不适用）。

## 6. monitor 与 mmheap 说明
- `bpf/` 侧 monitor 兼容输出代码已删除；当前数据面不再依赖 monitor formatter 或 mmheap。

## 7. 当前高优先级待办（只列必要）
1. exit-family flush 仍未收口，不能用 daemon 或全局小 watermark 兜底。
   - 2026-04-26 dmesg/状态定位:
     - 原 8MiB watermark 下，IO 压测 `seen/emitted` 可闭合，但 `flush_watermark=0`、`flush_event_exit=0`，`/tmp/nodrop` 无 monitor `.buf`。
     - 单独 `/bin/true` 退出测试同样 `flush_event_exit=0`。
     - 直接搬 `/root/NoDrop/kmodule/daemon.c` 能让残留 buffer 落盘，但这是 kmod 采集侧的 residual fallback，不是 eBPF 采集 + monitor 主链路，已撤回。
     - 把 watermark 降到 4KiB 会触发 monitor 输出，但全系统模式下会把 rsyslog/producer shell 等短路径频繁切进 monitor，出现 `cannot transfer logging buffer (-17)` 和 producer segfault，已撤回。
   - 当前判断:
     - eBPF 已在 `sys_enter(exit/exit_group)` 构造 exit event，但当前 kmod flush trampoline 只在 `sys_exit` 调用 `nod_load_monitor()`。
     - `exit/exit_group` 没有 syscall-exit 返回点；原 NoDrop kmod 通过 syscall-table `exit_filter()` 在真正 exit 前返回 `-EAGAIN` 并先切 monitor。
     - tracepoint `sys_enter` 不能像 syscall-table hook 那样阻止原 exit syscall；不能用它粗暴替代 exit hook。
   - 下一步只允许设计安全的 exit 前 trampoline，例如受控 ftrace/IPMODIFY 或等价可阻断 exit 的机制；不要再使用 daemon、userspace spooler、或降低全局 watermark 来掩盖。
2. 固化 6.8 hybrid-full kfunc 直传路径的自动化自检，覆盖 module BTF、kfunc ready、BPF attach、kmodule 数据面计数增长。
3. 持续对齐 threadlet full-path 机制细节，减少与论文/kmodule 的语义差距。
4. 统一并固化统计口径（`seen/emitted/dropped/...`）与校验规则，特别是 `status --json` 用户态状态文件缺失时的 `status` 文本。
5. 事件工作不再按“补齐更多事件”推进；当前以 NoDrop 事件集够用为边界，优先验证现有事件能触发、`.buf` 可读、dmesg 无错误。
   - 适配流程固定为: 确认 NoDrop 事件边界 -> 查 syscall/dispatch -> 剥离 sysdig ringbuf/auxmap 输出 -> 改成 NoDrop builder/kfunc 直传 -> 小规模 `.buf` smoke。
   - 验证顺序固定按场景推进，不再随机挑 syscall:
     1. helloworld: `exec/exit/write/close`。
     2. FS/path: `openat/read/write/pread/pwrite/dup/fcntl/ioctl/mkdir/linkat/unlinkat`。
     3. Network: `socket/socketpair/bind/listen/connect/accept/sendto/recvfrom/shutdown/close`。
     4. Process/cred/signal: `fork/clone/get*/set*/kill/rlimit/prlimit`。
     5. Misc: mmap/time/sched/ipc 等单事件小样本。
   - 每个场景都只做小规模 `.buf` smoke；验收仍以 monitor `.buf` 可读、无 NUL/控制字符、dmesg 增量无错误为准。
6. 清理旧 ringbuf 数据面残留:
   - 已完成: `filler_helpers.h` 不再有 ringbuf emit fallback；`nodrop.c` 拒绝 `--hybrid-threadlet-full-enable 0`。
   - 已完成: `maps.h` 删除主 skeleton ringbuf maps；`nodrop.c` 删除旧 ringbuf consumer/strict thread isolation helper；`nodrop` 不再链接 `monitor_compat.c/event_table.c/pthread`。
   - 已完成: `threadiso_poc` 源文件已归档到 `bpf/archive/threadiso_poc/`，不再参与默认 CMake app 扫描。
   - 当前目标已收敛为: `nodrop` 主程序只负责 load/attach、kmod 控制、统计、停止；事件处理固定在 eBPF，事件提交固定为 eBPF event builder + kfunc 直传 -> kmod 数据面。
7. 保持启动/停止与日志产物稳定，避免环境差异导致观测偏差。

## 8. 快速自检命令
```bash
cd /root/nodrop_bpf/build
make bpf -j$(nproc)
ls -l /proc/nodrop_hybrid
./bpf_framework/nodrop_hybrid_ctl status --json
```

## Related Development Record

- [DR-20260713-005-history-event-coverage-restructure](../development-records/DR-20260713-005-history-event-coverage-restructure.md)
