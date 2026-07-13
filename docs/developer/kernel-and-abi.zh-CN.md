[English](kernel-and-abi.md) | 简体中文

# 内核与 ABI 开发

## 范围

内核相关修改包括 typed kfunc provider、每线程缓冲区、task work/threadlet 调用、ftrace 退出处理、内存映射、RCU 所有权、卸载以及 `/proc/nodrop_bpf` 控制操作。共享 ABI 修改即使 diff 中只有一个头文件，也会同时影响内核和用户态。

核心不变量为：

- 每个被跟踪线程拥有独立缓冲区和 monitor 状态；
- 事件布局仍由 schema/eBPF 层负责；
- begin/append/commit 校验与共享事件 ABI 一致；
- watermark、event-exit、process-exit 和 stop 刷新保持正确所有权；
- monitor 错误必须可见，并始终沿上下文恢复路径返回；
- 卸载必须等待或安全分离 callback 和 in-flight user；
- 主链路不得引入集中式事件缓冲区。

## 共享 ABI 文件

| 文件 | Contract |
| --- | --- |
| `include/nodrop_bpf/nodrop_bpf_abi.h` | 主 policy、enable、status 和 ioctl 控制 ABI |
| `include/nodrop_bpf/lua_status_abi.h` | 版本化 Lua 健康/状态扩展 ABI |
| `include/nodrop_bpf/threadlet_abi.h` | 内核到 monitor/threadlet 的交接及共享页 |
| `include/nodrop_bpf/shared_defs.h` | BPF、内核和用户态消费者共享的定义 |

字段顺序、宽度、对齐、结构大小、枚举值、ioctl 编号、ioctl 编码和参数顺序都属于兼容性敏感内容。

## 同步修改所有消费者

ABI 修改必须在同一任务中同步更新：

- 共享头文件和编译期 layout 断言；
- 内核 ioctl 分发、copy/校验逻辑和运行时存储；
- 读取相关字段的 typed kfunc 或 threadlet 代码；
- 用户态 loader、控制 CLI 和状态 JSON；
- 状态语义变化时的 exporter 指标；
- 结构大小、ioctl 编号、旧扩展 fallback 和修改后运行时路径的测试；
- 面向用户和开发者的公开行为文档。

不要重编号已有 ioctl，也不要原地重新解释已有字段。无法保持兼容时，优先增加版本化扩展或新命令，并用决策记录说明有意的迁移。

## 兼容行为

新扩展不可用时，原有基础状态查询仍应可用。用户态必须区分“扩展不可用”和合法的 disabled 或零值状态。新用户态工具连接旧模块时必须明确失败或降级；旧工具连接新模块时不得破坏基础控制路径。

模块、monitor 和控制工具通常来自同一次构建并一起部署，但这一部署假设不能替代对已有 ioctl 编码和有界 copy 的兼容保护。

## 内核生命周期修改

修改 exit hook、线程上下文恢复、task work、RCU callback、内存映射、PKEY 处理或卸载前：

1. 明确所有权和每一次引用转换。
2. 记录初始模块、collector、BPF、VM、dmesg 和 taint 状态。
3. 为部分初始化和每个失败边界定义清理行为。
4. 首次执行必须使用可恢复的 clean VM 快照。
5. 影响卸载行为时必须验证 stop 和 unload。
6. 保存对应 dmesg 区间和最终模块状态。

不得用后续一次成功运行掩盖 warning、verifier 拒绝、taint 变化、引用泄漏或清理失败。

## 验证

共享 ABI 或内核数据面修改通常至少执行：

```bash
make check
make build
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

kfunc contract 变化时，`scripts/tests/nodrop_bpf_kfunc_selfcheck.sh` 只能在已经准备好的临时 Guest 内运行。Lua/状态扩展还需要：

```bash
make lua-smoke VM=kmod-noble-68 ALLOW_MODULE_RELOAD=1
```

验证必须证明结构布局、ioctl 兼容性、BPF/kfunc 参数顺序、状态输出、修改字段的实际运行路径、上下文恢复和清理。物理宿主机边界见 [VM 测试](vm-testing.zh-CN.md)。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
