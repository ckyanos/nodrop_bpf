# NoDrop eBPF 启动教程

本文档只说明 eBPF 版本的启动与停止，不包含 kmodule/ioctl 控制面。

## 1. 构建

```bash
mkdir -p /root/bpf2/nodrop_bpf/build
cd /root/bpf2/nodrop_bpf/build
cmake ..
make bpf
```

可执行文件位置:

```bash
./bpf_framework/nodrop
```

## 2. 启动采集

全局采集（持续运行，文本输出）:

```bash
sudo ./bpf_framework/nodrop --live --format text
```

说明：

- 现在 `--live` 默认是 `hybrid_global`（`--hybrid-threadlet-full-enable=1`）。
- 需要内核侧已加载 `nodrop_hybrid.ko`（提供 `/proc/nodrop_hybrid`）。
- 如果只想用旧的纯用户态输出路径，可显式关闭：

```bash
sudo ./bpf_framework/nodrop --live --hybrid-threadlet-full-enable 0 --format text
```

仅采集自身（快速验证）:

```bash
sudo ./bpf_framework/nodrop --live --self --duration-sec 5 --format text
```

仅采集指定 PID:

```bash
sudo ./bpf_framework/nodrop --live --pid <PID> --format text
```

## 3. 停止采集

两种常用方式:

```bash
Ctrl+C
```

或在启动时设置自动停止:

```bash
sudo ./bpf_framework/nodrop --live --duration-sec 10 --format text
```

## 4. 日志输出

默认输出目录与命名:

```bash
/tmp/nodrop_bpf/<tid>-<timestamp_us>.buf
```

`data` 字段编码方式（避免二进制乱码）:

```bash
# 默认：text-plain（文本保留，二进制 data 置空）
sudo ./bpf_framework/nodrop --live --format text

# 可选：raw（原始模式，行为与最开始一致）
sudo ./bpf_framework/nodrop --live --format text --data-format raw
```

查看帮助:

```bash
./bpf_framework/nodrop --help
```

## 5. 可选：复制到 /usr/bin

如果希望全局直接执行，可以把 eBPF 可执行文件复制到 `/usr/bin`。

安装:

```bash
cd /root/bpf2/nodrop_bpf/build
make bpf
sudo cp ./bpf_framework/nodrop /usr/bin/nodrop_ebpf
sudo chmod 755 /usr/bin/nodrop_ebpf
```

验证:

```bash
nodrop_ebpf --help
```

更新（二次构建后覆盖):

```bash
cd /root/bpf2/nodrop_bpf/build
make bpf
sudo cp ./bpf_framework/nodrop /usr/bin/nodrop_ebpf
```

卸载:

```bash
sudo rm -f /usr/bin/nodrop_ebpf
```

## Related Development Record

- [DR-20260713-005-history-event-coverage-restructure](../development-records/DR-20260713-005-history-event-coverage-restructure.md)
