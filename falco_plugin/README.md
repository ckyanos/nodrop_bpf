# NoDrop BPF Falco Plugin

The optional Falco source plugin reads JSONL events from `/tmp/nodrop.fifo`.
The same-thread monitor writes to the FIFO with `O_NONBLOCK`, so a missing or
slow Falco consumer cannot stall the traced thread.

```bash
mkfifo /tmp/nodrop.fifo
make falco-plugin
# Start Falco first so the non-blocking monitor writer has a reader.
falco -X falco_plugin/libnodrop_bpf.so -r falco_plugin/rules/nodrop_rules.yaml \
  -o plugins[0].open_params=/tmp/nodrop.fifo

# In another Guest shell:
nodrop_bpf start --mode global --lua /usr/lib/nodrop_bpf/lua/falco.lua
```

The plugin exports `nodrop.type`, `nodrop.tid`, `nodrop.cpu`, `nodrop.path`,
and `nodrop.fd`.

Run `make -C falco_plugin test` for JSONL and extraction unit tests. Build and runtime commands that load NoDrop remain Guest-only.

For a complete disposable-Guest acceptance test, run:

```bash
make falco-smoke VM=kmod-noble-68 FALCO_VERSION=0.44.1
```

This verifies the official package signing key, installs Falco with `FALCO_DRIVER_CHOICE=none` when needed, builds the plugin, captures a NoDrop write event, and checks that the Falco rule engine emits `NODROP_FALCO_SMOKE`. The VM is restored to the selected snapshot afterward.

If the lab has a preprovisioned `falco-clean` snapshot, select it explicitly:

```bash
make falco-smoke VM=kmod-noble-68 VM_SNAPSHOT=falco-clean
```

## Related Development Record

- [DR-20260713-008-history-lua-falco-integration](../docs/development-records/DR-20260713-008-history-lua-falco-integration.md)
