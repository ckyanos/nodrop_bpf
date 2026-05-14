# NoDrop BPF 事件新增流程

本文档给后续维护者使用，记录新增 syscall/event filler 的最小闭环。当前实现以 active filler manifest、kfunc builder、`nodrop_bpf.ko` 数据面和 monitor 落盘为准。

## 1. 目标

每次新增事件都要完成同一条链路:

```text
syscall table -> BPF filler -> kfunc event builder -> nodrop_bpf.ko -> monitor -> /tmp/nodrop/*.buf
```

默认每批只补少量 syscall，优先选择能用最小用户态程序稳定触发、稳定验证 payload 的事件。

## 2. 常改文件

1. `tables/`
   - 源事件表和参数定义。
   - 表内容生成后不要手工改 generated 文件绕过来源。

2. `kmodule/bpf/generated/`
   - 生成的 event schema、filler 表、syscall 映射和动态参数表。
   - 用校验脚本确认生成结果和源码一致。

3. `kmodule/bpf/syscall_table.h`
   - 将 `__NR_xxx` 映射到 `event_type + enter_action + exit_action`。
   - 优先复用已有 action。

4. `kmodule/bpf/tailcalls/`
   - enter 路径缓存参数。
   - exit 路径按 event ABI 顺序 append 参数并 commit。

5. `kmodule/bpf/nodrop.bpf.c`
   - 只在 dispatch 需要新增 action 分支时修改。

6. `kmodule/bpf/nodrop_bpf_active_fillers.h`
   - 确认新增 filler 纳入 active manifest。

7. `NODROP_EBPF_STATUS.md`
   - 记录新增事件、验证命令和已知限制。

## 3. 构建与校验

使用 fresh build 或明确的 build 目录，避免增量构建掩盖 BPF 对象未更新的问题。

```bash
cd /root/nodrop_bpf
rm -rf build

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --target bpf -j"$(nproc)"

python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
```

`bpf` 目标会同时构建 monitor。开发模式下模块默认查找 `build/monitor/monitor`；如果只构建 ko 而没有 monitor，加载模块会失败。

安装验证时使用安装路径配置:

```bash
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DMONITOR_PATH=/usr/lib/nodrop_bpf/monitor
cmake --build build --target bpf -j"$(nproc)"
sudo cmake --build build --target install_nodrop_bpf -j"$(nproc)"
```

## 4. Payload 运行验证

新增事件必须有能看见目标 payload 的最小验证。已有基础 smoke:

```bash
BUILD_DIR=/root/nodrop_bpf/build \
TARGET_UID=1000 \
DURATION_SEC=1 \
  sudo -E scripts/tests/nodrop_bpf_strict_helloworld_buf_smoke.sh
```

更具体的事件验证按这个模式写:

1. 在 `scripts/tests/` 下增加一个最小 target 程序或 shell smoke。
2. 运行 collector 时优先使用 `--duration-sec 0` 跟随目标退出；确实需要时间窗口时才设置固定 duration。
3. 用 marker 只扫描本轮之后生成的 `/tmp/nodrop/*.buf`。
4. 用 `rg` 检查目标 tid 的事件名和 payload 字段。
5. 失败时保存 stdout、stderr、status、最近 dmesg。

示例检查:

```bash
find /tmp/nodrop -maxdepth 1 -type f -name '*.buf' -mmin -5 -print
rg -n 'execve\\(|write\\(|openat\\(' /tmp/nodrop/*.buf
dmesg --ctime | tail -120
```

## 5. 常见坑位

- monitor 未构建或安装:
  - `nodrop_bpf.ko` 初始化会打开编译时 `MONITOR_PATH`。
  - `dmesg` 中 loader init failed `-2` 通常表示路径不存在。

- `jump out of range` verifier 报错:
  - 优先把新 emit 路径 `__noinline` 子程序化。
  - 必要时拆分 dispatch。

- syscall 在 trace 可见但不命中:
  - 先检查 `syscall_table.h` 是否有映射。
  - 再检查 active filler manifest。
  - 最后检查 x32 位归一化和架构上是否存在该 syscall。

- payload 没出现在 `.buf`:
  - 先确认过滤条件是否命中目标 UID、PID、TID 或 `comm`。
  - 再确认 target 真的执行了预期 syscall。
  - 检查 collector 是否过早退出，`status --json` 中 `seen`/`emitted` 是否增长。

## 6. 状态口径

“已实现事件数”按 `kmodule/bpf/syscall_table.h` 中 `out->event_type` 去重统计。

```bash
python3 - <<'PY'
import re
from pathlib import Path
p = Path('/root/nodrop_bpf/kmodule/bpf/syscall_table.h').read_text()
ev = set(re.findall(r'out->event_type\s*=\s*(NODE_[A-Z0-9_]+)\s*;', p))
print(len(ev))
PY
```
