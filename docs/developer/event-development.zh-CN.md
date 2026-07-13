[English](event-development.md) | 简体中文

# 事件开发

## 职责模型

一次事件修改会跨越多个文件，但事件语义只有一个归属：源 schema 和 eBPF 层。预期流程为：

```text
源表
  -> 生成 schema 快照
  -> 系统调用映射和 active filler 清单
  -> 明确的 enter/exit tail 程序
  -> typed kfunc 事件构建器
  -> 每线程内核缓冲区
  -> monitor 解析器
```

内核模块负责校验和传输编码后的事件，不得实现第二套系统调用解析器，也不得重新解释参数顺序。

## 事实来源

- `tables/events_table.c`：事件定义及有序参数；
- `tables/dynamic_params_table.c`：动态参数变体；
- `tables/flags_table.c`：符号 flag 表；
- `kmodule/bpf/syscall_table.h`：系统调用到事件/filler 的映射；
- `kmodule/bpf/nodrop_bpf_active_fillers.h`：active filler contract；
- `kmodule/bpf/tailcalls/programs.h`：已安装的 tail-call 程序；
- `kmodule/bpf/tailcalls/*.bpf.c`：enter/exit filler 实现；
- `kmodule/bpf/generated/`：从源表派生的内置快照。

生成目录被提交到仓库，使构建不依赖外部表目录；它不是重新定义事件的独立位置。

## 修改顺序

1. 在源表中定义事件名称、方向、有序参数、大小和动态参数规则。
2. 使用仓库生成流程重新生成或更新内置快照，并保留来源和 table audit。
3. 将系统调用映射、active filler 清单、filler ID 和 tail-call 安装作为一个一致修改同步更新。
4. 实现或更新明确的 enter 和/或 exit tail 程序，保持 verifier 友好，并使用共享 filler helper。
5. 保证 typed kfunc 的 append 顺序与生成 schema 和 monitor 预期完全一致。
6. 更新所有受字段 contract 影响的解析器、格式化器、状态消费者或策略 fixture。
7. 如果严格 hello-world smoke 无法证明 payload，则增加确定性 workload target 和专项 smoke。

不要仅因为二进制布局方便就复用已有事件。事件身份、方向和参数含义必须保持明确。

## 参数规则

- 参数顺序属于 ABI：必须严格按 schema 顺序 append 字段。
- 使用 schema 声明的宽度和有符号性，不依赖隐式 C 类型转换。
- 保持动态参数 tag 及其允许的 payload 变体。
- 对可变长度读取设置边界，并明确处理不可访问的用户态内存。
- enter-only 数据留在 enter 路径，依赖结果的数据放在 exit 路径。
- 当映射同时包含 native/compat 系统调用路径时，验证二者兼容性。
- 不得把不支持的字段静默伪装成看似合理的零值。

## 确定性验证

在仓库根目录运行：

```bash
python3 scripts/nodrop_bpf_active_check.py
python3 scripts/nodrop_bpf_table_check.py
make build
```

active check 证明清单、filler 标识、tail 程序、系统调用映射和 loader 安装保持一致。table check 证明生成头文件及审计与源快照一致。两者都不能证明运行时 payload。

## Payload 验证

运行时证据必须在临时 Guest 中取得：

```bash
make vm-build VM=kmod-noble-68
make smoke VM=kmod-noble-68
```

当通用严格 target 无法触发事件时，在 `scripts/tests/` 下新增专项 target 和 smoke。测试应发出一个易识别的调用，并在适用时捕获两个方向，同时断言：

- 事件类型和方向；
- 精确的参数数量与顺序；
- 代表性取值，包括系统调用结果；
- 字符串或字节缓冲区的边界与格式；
- 窄范围目标 workload 下不存在意外事件；
- dmesg 干净，模块/collector 状态已恢复。

测试中只保留小型、脱敏的预期输出。原始 `.buf` 证据留在 Git 外，并从开发记录链接。

## 审查清单

- 源表与生成快照一致。
- 映射、active 清单、filler ID、tail 程序和 loader 安装一致。
- enter/exit 语义与参数顺序保持不变，或已进行明确迁移。
- 内核模块仍是传输/数据面组件，而不是 schema 解析器。
- 严格 smoke 未覆盖的字段均有专项运行时测试证明。
- 失败证据能够区分构建、verifier/load、attach、trigger、commit、monitor 和输出边界。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
