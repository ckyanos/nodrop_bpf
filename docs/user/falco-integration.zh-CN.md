# Falco 集成

[English](falco-integration.md) | 简体中文

可选的 Falco source plugin 从 `/tmp/nodrop.fifo` 读取 NoDrop 原始事件 JSONL，并向 Falco rule engine 暴露选定字段。

## 数据流

```text
NoDrop same-thread monitor
  -> Lua falco.lua
  -> evt.emit_json()
  -> /tmp/nodrop.fifo (O_NONBLOCK)
  -> NoDrop Falco source plugin
  -> Falco rules
```

FIFO 写入是非阻塞的，因此缺失或缓慢的 Falco consumer 不会阻塞被跟踪线程。应先启动 reader；当 FIFO 没有可用容量时，NoDrop 不会将事件排队等待后续投递。

## 构建 Plugin

```bash
make falco-plugin
```

Plugin 产物为 `falco_plugin/libnodrop_bpf.so`。

## 启动 Falco 与 NoDrop

先创建固定 FIFO 并启动 Falco，再启用 NoDrop 桥接：

```bash
mkfifo /tmp/nodrop.fifo

falco -X falco_plugin/libnodrop_bpf.so \
  -r falco_plugin/rules/nodrop_rules.yaml \
  --disable-source syscall \
  -o plugins[0].open_params=/tmp/nodrop.fifo
```

在另一个终端中，使用内置桥接策略启动采集：

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/falco.lua
```

`falco.lua` 会为每个事件调用 `evt.emit_json()`。该 helper 始终写入 `/tmp/nodrop.fifo`，不接受调用方指定的路径。

## 可用字段

Plugin 暴露：

- `nodrop.type`
- `nodrop.tid`
- `nodrop.cpu`
- `nodrop.path`
- `nodrop.fd`

内置规则检测 source `nodrop` 中对 `/etc/shadow` 或 `/etc/gshadow` 的 `open` 和 `openat` 访问。

## 运行注意事项

- 将 `.buf` 输出保留为默认文件型采集链路；Falco FIFO 是可选的实时集成。
- 在 NoDrop 前启动 Falco，确保非阻塞 writer 已有 reader。
- 如果没有出现告警，检查 FIFO 类型和权限、plugin 路径、`open_params`、策略路径和 Falco source name。
- 替换 plugin、rule 文件或已安装采集组件前，先停止 NoDrop。

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
