# NODROP eBPF 状态（精简版）

更新时间: 2026-04-24  
项目路径: `/root/bpf2/nodrop_bpf`

## 归档说明
- 历史完整版本已归档:
  - `/root/bpf2/nodrop_bpf/docs/archive/NODROP_EBPF_STATUS_2026-04-24.md`
- 本文件只保留当前研发和运行必需信息。

## 1. 当前主链路（现状）
- 默认 `--live` 走 `hybrid_global`（`--hybrid-threadlet-full-enable=1`）。
- 当前代码目标路径已改为:
  - `eBPF 纯采集 -> kfunc -> nodrop_hybrid kmodule threadlet 风格消费/flush`
- 用户态 relay 数据面已从 hybrid-full 主路径移除:
  - hybrid-full 不再通过 ringbuf 把事件搬到 userspace。
  - userspace 不再打开 `/proc/nodrop_hybrid` 提交事件 ioctl。
  - `/proc/nodrop_hybrid` 仍保留为 hybrid 控制面/状态面。
- 当前 Ubuntu `5.15.0-139-generic` 运行时结论:
  - 构建链路已打通，BPF object 可生成 `.ksyms`/kfunc extern BTF。
  - `nodrop_hybrid.ko` 可加载，`/sys/kernel/btf/nodrop_hybrid` 可看到 `nod_hybrid_bpf_submit`。
  - BPF load 仍被 verifier 拒绝:
    - `kernel btf_id 118899 is not a function`
  - 判定为当前 5.15 发行版内核缺少外部模块自定义 kfunc 注册/验证链路，不是项目源码或 clang 生成 `.ksyms` 的问题。

关键文件:
- 用户态主程序: `/root/bpf2/nodrop_bpf/bpf/user/nodrop.c`
- Hybrid 控制: `/root/bpf2/nodrop_bpf/bpf/lkm/nodrop_hybrid_ctl.c`
- Hybrid kmodule: `/root/bpf2/nodrop_bpf/bpf/lkm/`
- BPF 侧 kfunc 声明: `/root/bpf2/nodrop_bpf/bpf/kernel/hybrid_kfunc.h`
- kmodule 侧 kfunc submit: `/root/bpf2/nodrop_bpf/bpf/lkm/kmodule/nod_hybrid_kfunc.c`
- monitor 兼容输出: `/root/bpf2/nodrop_bpf/bpf/user/monitor_compat.c`

## 1.1 kfunc 支持边界
- 如果坚持 `eBPF -> kmod` 直连，内核侧必须支持 BPF kfunc 机制，并且模块函数必须能被 verifier 识别为允许调用的 kfunc。
- `EXPORT_SYMBOL_GPL()`、模块 BTF、`/sys/kernel/btf/<module>` 只能解决符号/BTF 可见性，不能替代 kfunc 注册/验证。
- 当前 5.15 环境缺少的关键能力:
  - `register_btf_kfunc_id_set`
  - `BTF_KFUNCS_START`
  - `BTF_ID_FLAGS`
- 不升级/不替换正在运行内核 binary 的前提下，真正的 eBPF 直接调用 kmod 函数不可行；只能使用 relay/map 搬运或改成 kmodule 内采集。
- 下一步建议切换到带模块 kfunc 注册支持的内核版本后，复用当前项目代码继续验证。

## 1.2 当前项目环境构建
当前已验证过的构建环境:
- OS: Ubuntu focal 系
- 当前内核: `5.15.0-139-generic`
- 必要工具:
  - `clang-18`
  - `llvm-18`
  - `llvm-18-tools`
  - `llvm-18-dev`
  - `linux-tools-$(uname -r)`
  - `linux-tools-generic-hwe-20.04`
  - `dwarves`/`pahole`
- 项目 vendored 工具:
  - `build/bpf_framework/bpftool/bootstrap/bpftool`，当前为 `bpftool v7.3.0 / libbpf v1.3`

安装命令:
```bash
sudo apt-get update
sudo apt-get install -y \
  clang-18 llvm-18 llvm-18-tools llvm-18-dev \
  linux-tools-$(uname -r) linux-tools-generic-hwe-20.04 \
  dwarves
```

构建命令:
```bash
cd /root/bpf2/nodrop_bpf
cmake -S . -B build
make -C build bpf
```

构建开关:
- `NOD_BPF_ENABLE_HYBRID_KFUNC=ON` 默认开启。
- kfunc 模式要求 clang >= 18；否则 CMake 会报错。
- 如需临时关闭 kfunc 直连构建:
```bash
cmake -S . -B build -DNOD_BPF_ENABLE_HYBRID_KFUNC=OFF
make -C build bpf
```

切换到新内核后的验证步骤:
```bash
cd /root/bpf2/nodrop_bpf
cmake -S . -B build
make -C build bpf

sudo rmmod nodrop_hybrid 2>/dev/null || true
sudo insmod build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko
ls -l /sys/kernel/btf/nodrop_hybrid
sudo ./build/bpf_framework/nodrop --live --self --duration-sec 1 --format text --hybrid-threadlet-full-enable 1
```

期望:
- 不再出现 `kernel btf_id ... is not a function`。
- hybrid-full 输出显示 `eBPF events submit directly to nodrop_hybrid module`。
- `nodrop_hybrid_ctl status --json` 中 hybrid runtime 计数随事件变化。

## 2. 启动与模式
- 快速启动脚本:
  - `/root/bpf2/nodrop_bpf/start.sh`
- 默认模式:
  - `sudo ./start.sh` -> Hybrid（全局）
- 经典用户态输出模式:
  - `sudo ./start.sh --classic`（等价追加 `--hybrid-threadlet-full-enable 0`）

文档:
- `/root/bpf2/nodrop_bpf/docs/STARTUP.md`
- `/root/bpf2/nodrop_bpf/docs/HYBRID_STARTUP.md`

## 3. 事件与输出状态（摘要）
- 事件覆盖: 已完成主要文件/I-O/进程/网络主链路（含历史持续补充）。
- 输出格式:
  - `text-plain`（默认，尽量可读，二进制 data 不直接展示乱码）
  - `raw`（原始数据模式）
- 日志命名与目录:
  - 经典用户态路径在 `/tmp/nodrop_bpf` 下按规范命名。
- 观测字段:
  - Hybrid 状态已支持区分 `ebpf_seen` 与 `relay_seen`（通过 `status --json`）。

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
- 最近一次可用对比产物（精简）:
  - `/root/bpf2/bench/retest_seen_split_skip_bottleneck_v2_20260413_000525/compact_seen_compare.csv`
- 注意:
  - `sysdig` 行的 `ebpf_seen/relay_seen` 为空属正常（口径不适用）。

## 6. monitor 与 mmheap 说明
- `monitor/mmheap/*` 存在于独立 monitor 工程。
- `bpf/user/monitor_compat.*` 这条 monitor 兼容线未直接接入该 mmheap。

## 7. 当前高优先级待办（只列必要）
1. 持续对齐 threadlet full-path 机制细节，减少与论文/kmodule 的语义差距。
2. 统一并固化统计口径（`seen/emitted/dropped/...`）与校验规则。
3. 事件覆盖补齐按“kmodule 对齐优先”继续推进，避免新增无关扩展。
4. 保持启动/停止与日志产物稳定，避免环境差异导致观测偏差。

## 8. 快速自检命令
```bash
cd /root/bpf2/nodrop_bpf/build
make bpf
ls -l /proc/nodrop_hybrid
./bpf_framework/nodrop_hybrid_ctl status --json
```
