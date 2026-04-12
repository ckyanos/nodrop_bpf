# NoDrop eBPF 快速启动（默认 Hybrid Global）

下面这套命令基于你已经执行过 `make bpf`。

## 1) 在项目根目录启动

```bash
cd /root/bpf2/nodrop_bpf
sudo ./start.sh
```

`start.sh` 会自动做三件事：
- 检查 `build/bpf_framework/nodrop` 是否存在；
- 加载 `build/nodrop_hybrid.ko`（如果未加载）；
- 启动 `build/bpf_framework/nodrop --live`（默认 hybrid_global）。

## 2) 如果你要“直接看到 .buf 日志”，用 classic 模式

```bash
cd /root/bpf2/nodrop_bpf
sudo ./start.sh --classic
```

- `--classic` 会自动追加 `--hybrid-threadlet-full-enable 0`。
- 日志路径：`/tmp/nodrop_bpf/<tid>-<timestamp_us>.buf`。

## 3) 停止

前台运行时直接 `Ctrl+C`。

如果有残留进程：

```bash
sudo pkill -f "/root/bpf2/nodrop_bpf/build/bpf_framework/nodrop --live"
```

## 4) 直接调用 nodrop（二选一）

```bash
cd /root/bpf2/nodrop_bpf/build
sudo ./bpf_framework/nodrop --live --hybrid-threadlet-full-enable 0
```
