[English](build.md) | 简体中文

# 构建

## 前置条件

支持的开发基线为 Linux x86-64，并具备：

- 与目标内核匹配的内核头文件和内核 BTF；
- CMake 3.16 或更高版本，以及支持静态 PIE 的 GCC 兼容主机编译器；
- 用于编译 eBPF 的 Clang/LLVM；
- Python 3、Git、Make、bpftool、Cargo、wget 和 tar；
- 递归初始化的仓库子模块。

构建默认选择 `/lib/modules/<release>/build` 和 `/sys/kernel/btf/vmlinux`。仅成功针对头文件完成编译，不能证明模块能够加载或运行时链路可用。

## 准备并构建

在仓库根目录执行：

```bash
make bootstrap
make configure
make build
```

`make bootstrap` 会初始化依赖，并在不会覆盖其他 `core.hooksPath` 的情况下启用仓库内 Git Hooks。如果已经配置了不同路径，应明确决定保留它，还是通过 `make hooks-install FORCE=1` 替换。

`make configure` 默认在 `build/` 下进行源码外 CMake 配置。可在不修改源码树的情况下切换构建目录和类型：

```bash
make build BUILD_DIR=build-debug BUILD_TYPE=Debug
```

不要在仓库根目录直接运行 CMake。

## 为指定内核构建

内核 release、Kbuild 目录和 BTF 文件必须来自同一套内核：

```bash
make build \
  NODROP_KERNEL_RELEASE=6.8.0-124-generic \
  NODROP_KDIR=/path/to/linux-headers-6.8.0-124-generic \
  NODROP_KBUILD_BTF=/path/to/vmlinux.btf
```

不要混用不同内核的 release 字符串、头文件、生成配置和 BTF。对标准临时 Guest，优先使用：

```bash
make vm-build VM=kmod-noble-68
```

## 主要产物

常规构建会生成或更新：

```text
build/nodrop
build/nodrop_bpf_ctl
build/nodrop_bpf.ko
build/monitor/monitor
build/... BPF 对象和 skeleton 产物
```

monitor 路径会编译进模块。用于安装布局时，构建和安装必须使用同一个值：

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

安装只负责复制产物，并不意味着可以在物理宿主机加载实验模块。

## 可选组件

Falco source plugin 单独构建：

```bash
make -C falco_plugin test
make falco-plugin
```

其 Go 依赖固定在 `falco_plugin/go.mod` 和 `falco_plugin/go.sum` 中。

## 构建故障排查

- 缺少内核头文件或 BTF：把 `NODROP_KERNEL_RELEASE`、`NODROP_KDIR` 和 `NODROP_KBUILD_BTF` 作为整体核对。
- 配置陈旧：使用新的 `BUILD_DIR`，或通过 `make clean BUILD_DIR=<dir>` 仅删除当前任务拥有的构建目录。
- 运行时找不到 monitor：使用安装后的 `MONITOR_PATH` 重新构建模块。
- 生成表或 active filler 检查失败：同时修正源 schema、映射和快照，不要把直接修改生成头文件当作捷径。
- 内核模块编译器不匹配：使用项目的 Kbuild 目标，不要手工拼装内核编译参数。

构建相关修改至少运行：

```bash
make check
make build
```

影响运行时行为的修改还必须按照[测试](testing.zh-CN.md)选择用例，并通过 [VM 测试](vm-testing.zh-CN.md)执行。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
