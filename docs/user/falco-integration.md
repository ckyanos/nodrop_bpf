# Falco Integration

English | [简体中文](falco-integration.zh-CN.md)

The optional Falco source plugin reads raw NoDrop event JSONL from `/tmp/nodrop.fifo` and exposes selected fields to the Falco rule engine.

## Data Flow

```text
NoDrop same-thread monitor
  -> Lua falco.lua
  -> evt.emit_json()
  -> /tmp/nodrop.fifo (O_NONBLOCK)
  -> NoDrop Falco source plugin
  -> Falco rules
```

The FIFO write is non-blocking, so a missing or slow Falco consumer cannot stall the traced thread. Start the reader first; events written without available FIFO capacity are not queued by NoDrop for later delivery.

## Build the Plugin

```bash
make falco-plugin
```

The plugin artifact is `falco_plugin/libnodrop_bpf.so`.

## Start Falco and NoDrop

Create the fixed FIFO and start Falco before enabling the NoDrop bridge:

```bash
mkfifo /tmp/nodrop.fifo

falco -X falco_plugin/libnodrop_bpf.so \
  -r falco_plugin/rules/nodrop_rules.yaml \
  --disable-source syscall \
  -o plugins[0].open_params=/tmp/nodrop.fifo
```

In another shell, start capture with the bundled bridge policy:

```bash
sudo nodrop_bpf start --mode global --uid all \
  --script /usr/lib/nodrop_bpf/lua/falco.lua
```

`falco.lua` calls `evt.emit_json()` for each event. The helper always targets `/tmp/nodrop.fifo` and does not accept a caller-selected path.

## Available Fields

The plugin exposes:

- `nodrop.type`
- `nodrop.tid`
- `nodrop.cpu`
- `nodrop.path`
- `nodrop.fd`

The bundled rule detects `open` or `openat` access to `/etc/shadow` and `/etc/gshadow` from source `nodrop`.

## Operational Notes

- Keep `.buf` output as the default file-backed capture path; the Falco FIFO is an optional live integration.
- Start Falco before NoDrop so the non-blocking writer has a reader.
- If no alert appears, confirm the FIFO type and permissions, the plugin path, `open_params`, policy path, and Falco source name.
- Stop NoDrop before replacing the plugin, rule files, or installed capture components.

<!-- Development records: DR-20260713-012-bilingual-documentation-structure-reorganization, DR-20260715-001-sysdig-comparison-and-public-project-evidence -->
