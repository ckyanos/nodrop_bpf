# 故障排查

[English](troubleshooting.md) | 简体中文

先查看控制面状态，再依次检查 collector 和内核边界。

## 首轮检查

```bash
nodrop_bpf doctor
nodrop_bpf status --json
lsmod | grep '^nodrop_bpf'
ls -l /proc/nodrop_bpf /sys/kernel/btf/nodrop_bpf
tail -100 /tmp/nodrop_bpf/nodrop_bpf_collector.log 2>/dev/null || true
dmesg --ctime | tail -120
```

应保留第一个失败边界。后续步骤成功，并不能证明之前的 load、attach、gate 或 emit 步骤成功。

## 模块加载报告缺少 Monitor

Monitor 路径会编译进模块。构建和安装时应使用相同的安装路径：

```bash
make build MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
sudo -E make install MONITOR_PATH=/usr/lib/nodrop_bpf/monitor
```

加载新模块前，确认 `/usr/lib/nodrop_bpf/monitor` 存在。

## 已加载与已安装模块不一致

运行 `nodrop_bpf doctor`，比较 loaded 和 installed `srcversion`。替换活动模块前先停止采集：

```bash
sudo nodrop_bpf stop
```

重新加载或替换模块属于维护操作。陌生的模块构建应先在可恢复环境中测试。

## 没有 `.buf` 输出

按顺序检查以下边界：

1. Collector 存活且 runtime 已启用。
2. 选择的 PID、UID、TID 或 `task->comm` filter 与工作负载匹配。
3. BPF 程序已 attach，kfunc/threadlet gates 已 ready。
4. `seen` 和 `emitted` 持续增加，`dropped`、`skipped` 和 `filtered` 能解释其他结果。
5. `/tmp/nodrop` 可写，并且 collector log 中没有输出错误。

## Lua 未 Ready 或没有结果

- 第一个事件到达 same-thread monitor 前，`pending` 属于正常状态。
- 确认 `--script` 路径是绝对路径、可读且指向已安装的普通文件。
- 检查 `lua_load_errors`、`lua_init_errors`、`lua_runtime_errors`、`lua_unknown_fields` 和 `lua_result_errors`。
- 确认策略调用 `output.emit()`，并检查 `/tmp/nodrop/*.analysis.jsonl`。
- 记住每个线程都有独立状态和单独的结果文件。

Lua 失败不代表核心采集失败。应分别检查 `.buf` 输出和核心计数器。

## Falco 没有收到事件

```bash
ls -l /tmp/nodrop.fifo
```

确认该路径是 FIFO、Falco 在 NoDrop 前启动、`plugins[0].open_params` 使用 `/tmp/nodrop.fifo`、plugin 已加载，并且采集使用 `/usr/lib/nodrop_bpf/lua/falco.lua`。Writer 是非阻塞的，因此不会为稍后启动的 reader 保留事件。

## Prometheus 或 Grafana 不健康

```bash
curl http://localhost:9108/metrics
make demo-check
```

如果 `nodrop_bpf_up` 为 `0`，检查 `nodrop_bpf_status_error`，并直接运行 `nodrop_bpf status --json`。确认 Prometheus 将 exporter target 报告为 up，且 Grafana 已加载预置的 datasource 和 dashboards。

## Verifier、kfunc 或清理失败

保留完整的 verifier 或 kernel log。按顺序验证 build、load、attach、workload trigger、kfunc gate、event commit、monitor invocation、output 和 context restoration，并停在第一个尚未证明的边界。

对于清理失败，在重试前保留 module references、collector processes、active hooks、status output 和 dmesg。如果上一次 teardown 留下了无法解释的 warning 或 reference，不要反复卸载模块。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
