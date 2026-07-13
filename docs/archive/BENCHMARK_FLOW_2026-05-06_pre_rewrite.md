# Benchmark 流程说明

更新时间: 2026-04-24
项目路径: `/root/nodrop_bpf`

## 1. 目标

本文档用于固定当前 6.8 环境下的 benchmark 测试流程，便于后续重复对比:

- `sysdig-kmod`
- `sysdig-bpf`
- `nodrop hybrid-full`

当前重点不是跑全量业务 benchmark，而是先得到一张口径清楚、可重复的小表，用来观察 `eBPF -> kfunc -> kmod` 路径是否稳定。

注意: 当前对比中的 `sysdig-kmod` / `sysdig-bpf` 使用 `/root/sysdig` 源码树构建出的 `scap-open` 和 driver，不再使用 Ubuntu 系统包里的 `/usr/bin/sysdig --bpf`。

## 2. 当前测试脚本

脚本:

```bash
/root/nodrop_bpf/scripts/tests/kfunc_sysdig_compare_bench.py
```

默认输出目录:

```bash
/root/nodrop_bpf/bench/kfunc_sysdig_compare_<timestamp>/
```

输出文件:

- `raw_runs.csv`: 每一轮原始数据。
- `summary.csv`: 按 collector 聚合后的 CSV。
- `summary.md`: 便于直接阅读/粘贴的 Markdown 表格。
- `compact_metrics.csv`: 正式对比口径，字段对齐 `compact_seen_compare.csv`。
- `compact_metrics.md`: 正式对比口径的 Markdown 表格。
- `compact_seen_compare_like.csv`: 接近仓库根目录 `compact_seen_compare.csv` 的扩展表，含吞吐字段。
- `compact_seen_compare_like.md`: 上述扩展表的 Markdown 版本。
- `logs/<workload>/<mode>_runN/`: 每个小项的落盘日志目录。

## 3. 测试前准备

确认 nodrop eBPF/kmodule 已构建:

```bash
cd /root/nodrop_bpf
make -C build bpf -j$(nproc)
```

确认 hybrid module BTF 可生成:

```bash
ln -sf /sys/kernel/btf/vmlinux /usr/src/linux-headers-$(uname -r)/vmlinux
```

确认 sysdig 可用:

```bash
ls -l /root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open
ls -l /root/sysdig/build-nodrop-bench/driver/scap.ko
ls -l /root/sysdig/build-nodrop-bench/driver/bpf/probe.o
```

如 `/root/sysdig` 尚未构建:

```bash
python3 -m pip install --user 'cmake>=3.24,<3.30'

/root/.local/bin/cmake -S /root/sysdig -B /root/sysdig/build-nodrop-bench \
  -DUSE_BUNDLED_DEPS=ON \
  -DBUILD_LIBSCAP_GVISOR=OFF \
  -DCREATE_TEST_TARGETS=OFF \
  -DBUILD_DRIVER=ON \
  -DBUILD_BPF=ON \
  -DBUILD_LIBSCAP_MODERN_BPF=ON \
  -DBUILD_WARNINGS_AS_ERRORS=OFF \
  -DMODERN_CLANG_EXE=/usr/bin/clang-18 \
  -DMODERN_BPFTOOL_EXE=/usr/sbin/bpftool \
  -DCMAKE_BUILD_TYPE=Release

/root/.local/bin/cmake --build /root/sysdig/build-nodrop-bench \
  --target scap-open driver ProbeSkeleton -j$(nproc)

CLANG=clang-18 LLC=llc-18 DEBUG= \
  /root/.local/bin/cmake --build /root/sysdig/build-nodrop-bench \
  --target bpf -j$(nproc)
```

Ubuntu 系统包 `sysdig 0.27.1` 的 `--bpf` 路径在 kernel `6.8.0-101-generic` 上不可作为本轮对比依据。已观察到的问题包括:

- 缺少 `sysdig-probe-loader`。
- 缺少 `/root/.sysdig/sysdig-probe-bpf.o`。
- 从 `/usr/src/sysdig-0.27.1/bpf` 编译 probe 时，6.8 headers 下存在 `mm->rss_stat.count[member]` 结构兼容问题。

因此，本轮 `sysdig-bpf` 使用 `/root/sysdig/build-nodrop-bench/driver/bpf/probe.o`。

## 4. 当前默认 workloads

默认跑三类 workload:

| workload | 工具 | 默认参数 | 吞吐口径 |
| --- | --- | --- | --- |
| `io_super_producer_6s` | `/root/nodrop_bpf/scripts/tests/bpf_super_producer.sh` | `6 4 4096 1` | `loops/sec` |
| `nginx_wrk_6s` | nginx + wrk | `wrk -t 4 -c 200 -d 6s http://127.0.0.1:8089/test.html` | `requests/sec` |
| `redis_benchmark_300k` | redis-server + redis-benchmark | `redis-benchmark -q -n 300000 -c 100 -t get,set` | `requests/sec` |

二进制路径:

```bash
ls -l /root/nodrop_bpf/benchmark/nginx/nginx_/sbin/nginx
ls -l /root/nodrop_bpf/benchmark/nginx/wrk_/wrk
ls -l /root/nodrop_bpf/benchmark/redis/redis_/src/redis-server
ls -l /root/nodrop_bpf/benchmark/redis/redis_/src/redis-benchmark
ls -l /root/nodrop_bpf/benchmark/redis/memtier_/memtier_benchmark
```

nginx 当前安装在 `/root/nodrop_bpf/benchmark/nginx/nginx_`，监听 `8089`。由于测试页面位于 `/root/nodrop_bpf` 下，runner 使用 `nginx -g 'user root;'` 启动，避免 worker 降权后无法读取 `/root/.../html/test.html`。

原始 IO workload:

```bash
/root/nodrop_bpf/scripts/tests/bpf_super_producer.sh 6 4 4096 1
```

含义:

- 运行 6 秒。
- 4 个 worker。
- 每次写/读 4096 bytes。
- 每轮 `dd` 写入 1 个 block。

该 workload 主要用于制造稳定的文件 I/O syscall 事件。

## 5. 标准运行命令

运行三种 collector、三类 workload，每个组合 3 轮:

```bash
cd /root/nodrop_bpf
./scripts/tests/kfunc_sysdig_compare_bench.py
```

显式指定参数示例:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 3 \
  --workload-sec 6 \
  --capture-sec 8 \
  --workloads io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k \
  --producer /root/nodrop_bpf/scripts/tests/bpf_super_producer.sh \
  --nginx-bin /root/nodrop_bpf/benchmark/nginx/nginx_/sbin/nginx \
  --wrk-bin /root/nodrop_bpf/benchmark/nginx/wrk_/wrk \
  --redis-server /root/nodrop_bpf/benchmark/redis/redis_/src/redis-server \
  --redis-benchmark /root/nodrop_bpf/benchmark/redis/redis_/src/redis-benchmark \
  --redis-requests 300000 \
  --scap-open /root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open \
  --scap-ko /root/sysdig/build-nodrop-bench/driver/scap.ko \
  --scap-bpf-probe /root/sysdig/build-nodrop-bench/driver/bpf/probe.o \
  --nodrop-bin /root/nodrop_bpf/build/bpf_framework/nodrop \
  --nodrop-hybrid-ko /root/nodrop_bpf/build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko
```

## 5.1 日志落盘与清理约束

benchmark 运行时必须有可追溯日志，但不能无限保留大事件文件。

默认策略:

- 每个小项，即 `workload + mode + run`，都会创建独立目录:

```bash
/root/nodrop_bpf/bench/<run>/logs/<workload>/<mode>_runN/
```

- `sysdig-kmod` / `sysdig-bpf` 当前使用 `scap-open`，会保留:
  - `scap-open.stdout.log`
  - `scap-open.stderr.log`
- `hybrid-full` 使用 `nodrop_hybrid_ctl start/status/stop`，会保留:
  - `hybrid_collector.log`
  - `hybrid_stats.env`
- 可能写爆磁盘的大事件文件默认不保留，每个小项结束后立即清理:
  - sysdig fallback 生成的 `*.scap`
  - nodrop classic/hybrid output dir 中的 `*.buf`
  - `/tmp/nodrop_bpf/*.buf`
- 只有显式加 `--keep-event-logs` 时才保留大事件文件。正式 benchmark 默认不要加这个参数。

注意:

- `scap-open` 没有写 `.scap` 文件的选项；它的 per-run stdout/stderr 会被保存为小日志。
- hybrid-full 主链路是 `eBPF -> kfunc -> kmod`，userspace 只保留控制/统计日志，不搬运完整事件数据。
- 如果后续改成 sysdig CLI `-w file.scap` 或 nodrop classic 输出事件文件，必须仍然遵守“每个小项结束立即清理大日志”的规则。

## 6. 表格字段口径

正式对比表以 `compact_metrics.csv` 为准，字段固定为:

| 字段 | 含义 |
| --- | --- |
| `tool` | 工具族，当前为 `sysdig` 或 `nodrop_ebpf`。 |
| `mode` | 采集模式，当前为 `kmod`、`bpf`、`hybrid_full`。 |
| `workload` | workload 名称，当前为 `io_super_producer_6s`、`nginx_wrk_6s`、`redis_benchmark_300k`。 |
| `ebpf_seen` | eBPF 侧看到的事件数；sysdig 行为空，nodrop hybrid 行使用 hybrid 采集侧 seen 口径。 |
| `driver_seen` | driver/kmod 侧看到的事件数。 |
| `userspace_success` | userspace 成功收到或 collector 成功捕获的事件数。 |
| `success_gap` | `driver_seen - userspace_success`，用于观察未成功交付/未成功捕获的差值。 |
| `gap_rate` | `success_gap / driver_seen`。 |
| `dropped_total` | collector 明确上报的 drop counter；这是自报 drop，不等价于 end-to-end loss。 |
| `capture_success_ratio` | `userspace_success / driver_seen`。 |

`compact_metrics.csv` 字段参考仓库根目录的 `compact_seen_compare.csv`，并额外保留 `success_gap/gap_rate`。读取 sysdig 结果时不要只看 `dropped_total`，因为 sysdig/scap 的 `n_drops` 不一定覆盖 skip/filter/filler 非 success 等所有未进入 userspace success 的路径。

sysdig/scap-open 的 `dropped_total` 口径:

- 当前 benchmark 的 sysdig 行来自 `/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open`。
- runner 解析的是 scap-open 输出中的 `[1] n_drops`。
- `n_drops` 是 sysdig driver/libscap 的 kernel-side drop counter，不是“workload 理论 syscall 总量 - userspace success”。
- kmod 下 `n_drops = n_drops_buffer + n_drops_page_faults`；bpf 下 `n_drops = n_drops_buffer + n_drops_scratch_map + n_drops_page_faults + n_drops_bug`。
- 因此 `dropped_total=0` 只能说明 sysdig 已经计入 `n_evts` 的事件没有发生这些 driver 统计到的 drop，不代表所有 workload 产生的系统事件都被捕获。
- 如果事件在 sysdig 采集策略、事件兴趣集合、内核/BPF 分支、过滤或 stop 窗口之前就没有进入 `n_evts`，它不会体现在 `n_drops` 中。
- 所以 sysdig 行需要同时看 `driver_seen`、`userspace_success`、`success_gap`、`gap_rate`。其中 `success_gap = driver_seen - userspace_success` 是本 benchmark 对“driver 已见但 userspace 未成功返回”的补充观察。

hybrid-full 的 benchmark runner 使用 `nodrop_hybrid_ctl start/status/stop` 采集指标。2026-04-25 起，hybrid 行以 stop 后写入 `hybrid_stats.env` 的 `tag=nodrop-final` 为准，而不是运行中 `status --json` 快照。

- `ebpf_seen` 来自 final stats 的 `seen`，即 eBPF 采集侧最终 seen。
- `driver_seen` 在 compact 兼容表中对 hybrid-full 填 final `seen`，避免把 kmod 运行中快照和 eBPF final stats 混用。
- `userspace_success` 在 compact 兼容表中对 hybrid-full 填 final `emitted`；这里的 userspace 只是为了对齐表头，不代表 hybrid-full 把完整事件搬运到 userspace。
- `success_gap = seen - emitted = dropped + skipped + isolated`。
- `dropped_total` 只表示 final `dropped`，不包含 `skipped`/`isolated`。
- runner 额外输出 `hybrid_final_metrics.csv` / `hybrid_final_metrics.md`，用于查看准确 hybrid 口径和 drop 归因。
- runner 额外输出 `final_metrics_full.csv` / `final_metrics_full.md`，用于最终整理。该表包含正式对比指标和 hybrid 细分指标。

最终整理表字段:

| 字段 | 含义 |
| --- | --- |
| `tool` | 工具族。 |
| `mode` | 采集模式。 |
| `workload` | workload 名称。 |
| `run` | 第几轮。 |
| `throughput_per_sec` | workload 吞吐。 |
| `throughput_metric` | workload 吞吐单位，当前为 `requests/sec` 或 `loops/sec`。 |
| `ebpf_seen` | eBPF 侧看到的事件数；sysdig 行为空。 |
| `driver_seen` | 对 sysdig 是 driver seen；对 hybrid-full 使用 final `seen`。 |
| `userspace_success` | 对 sysdig 是 userspace success；对 hybrid-full 使用 final `emitted`。 |
| `dropped_total` | 明确 drop counter；对 hybrid-full 是 final `dropped`。 |
| `capture_success_ratio` | `userspace_success / driver_seen`。 |
| `success_gap` | `driver_seen - userspace_success`。 |
| `gap_rate` | `success_gap / driver_seen`。 |
| `hybrid_seen` | hybrid final `seen`。 |
| `hybrid_emitted` | hybrid final `emitted`。 |
| `hybrid_dropped` | hybrid final `dropped`。 |
| `hybrid_skipped` | hybrid final `skipped`。 |
| `hybrid_isolated` | hybrid final `isolated`。 |
| `hybrid_loss_total` | hybrid final `seen - emitted`。 |
| `drop_build_fail` | hybrid 事件构造/filler 失败。 |
| `drop_submit_enospc` | hybrid kfunc submit 返回 ENOSPC。 |
| `drop_submit_not_ready` | hybrid submit/kfunc 非 ENOSPC not-ready 类失败。 |
| `drop_output_full` | 非 hybrid 输出 buffer full 类失败；hybrid-full 中应为 0。 |
| `fallback_exit_regs` | hybrid exit 侧在 `inflight_*` 缺失时，使用 `sys_exit` 的 `pt_regs` 参数完成降级封装的次数。 |

`raw_runs.csv` 仍保留调试字段:

- `run`: 第几轮。
- `status`: `ok` 或 `fail`。
- `workload_units`: workload 自身完成的单位数，IO 为 loops，nginx/redis 为 requests。
- `throughput_per_sec`: 每秒吞吐。
- `throughput_metric`: 吞吐单位，当前为 `loops/sec` 或 `requests/sec`。
- `success`: runner 内部字段，等价于正式口径里的 `userspace_success`。
- `success_gap`: `driver_seen - userspace_success`。
- `gap_rate`: `success_gap / driver_seen`。
- `dropped_ring_full`: ring/full 类 drop。
- `dropped_not_ready`: not-ready 类 drop。
- `error`: 失败原因。

重要: `dropped_total` 不一定等于 `driver_seen - userspace_success`。

对于 hybrid-full，最终 eBPF 统计应满足:

```text
seen = emitted + dropped + skipped + isolated
loss_total = seen - emitted
loss_total = dropped + skipped + isolated
```

其中:

- `dropped`: 采集侧明确 drop，当前进一步拆成 `drop_build_fail`、`drop_submit_enospc`、`drop_submit_not_ready`、`drop_output_full`。
- `skipped`: filler/事件策略明确跳过的事件，不应混同为 buffer drop。
- `isolated`: isolated 计数。

阅读 benchmark 表时必须同时看:

```text
success_gap = driver_seen - userspace_success
gap_rate = success_gap / driver_seen
```

脚本已经补充 `success_gap` 和 `gap_rate` 两列，避免只看 `dropped_total` 造成误读。hybrid-full 的精确解释优先看 `hybrid_final_metrics.csv`。

## 7. 当前已知结果样例

最近一次结果目录:

```bash
/root/nodrop_bpf/bench/kfunc_sysdig_compare_20260424_231936/
```

汇总:

| mode | ok_runs | throughput_avg | throughput_median | seen_avg | success_avg | dropped_avg | capture_ratio_avg |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig-kmod | 3 | 611.11 | 651.17 | 4413371.67 | 4279649.67 | 0.00 | 0.969573 |
| sysdig-bpf | 0 | N/A | N/A | N/A | N/A | N/A | N/A |
| hybrid-full | 3 | 688.67 | 687.33 | 1732390.00 | 1721379.67 | 1.00 | 0.993651 |

解释:

- `hybrid-full` 不是全部丢失；本轮成功率约 `99.3651%`。
- `dropped_avg=1` 只是明确 drop counter 的均值。
- `seen_avg - success_avg` 约为 `11010`，这是当前需要继续归因的 success gap。
- 上表来自旧的系统包 sysdig 尝试，其中 `sysdig-bpf` 环境不可运行，不进入成功均值。
- 当前 `/root/sysdig` 环境已跑通短烟测，`sysdig-kmod` 和 `sysdig-bpf` 都能进入成功均值。

`/root/sysdig` 环境短烟测结果:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 2 \
  --capture-sec 4 \
  --out-dir /root/nodrop_bpf/bench/kfunc_sysdig_env_smoke_20260424_2340
```

| mode | ok_runs | throughput_avg | seen_avg | success_avg | success_gap_avg | gap_rate_avg | dropped_avg | capture_ratio_avg |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig-kmod | 1 | 522.00 | 1263105.00 | 1261875.00 | 1230.00 | 0.000974 | 0.00 | 0.999026 |
| sysdig-bpf | 1 | 549.00 | 1268013.00 | 1267047.00 | 966.00 | 0.000762 | 0.00 | 0.999238 |
| hybrid-full | 1 | 697.00 | 662033.00 | 657793.00 | 4240.00 | 0.006405 | 1.00 | 0.993595 |

三 workload 短烟测结果:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 2 \
  --capture-sec 4 \
  --redis-requests 10000 \
  --nginx-wrk-connections 20 \
  --nginx-wrk-threads 2 \
  --workloads io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k \
  --out-dir /root/nodrop_bpf/bench/kfunc_sysdig_three_workloads_smoke_20260424_235837
```

| mode | workload | ok_runs | throughput_avg | throughput_metric | seen_avg | success_avg | success_gap_avg | gap_rate_avg | dropped_avg | capture_ratio_avg |
| --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig-kmod | io_super_producer_6s | 1 | 378.00 | loops/sec | 912747.00 | 911501.00 | 1246.00 | 0.001365 | 0.00 | 0.998635 |
| sysdig-bpf | io_super_producer_6s | 1 | 560.50 | loops/sec | 1299686.00 | 1298620.00 | 1066.00 | 0.000820 | 0.00 | 0.999180 |
| hybrid-full | io_super_producer_6s | 1 | 693.00 | loops/sec | 660412.00 | 656196.00 | 4216.00 | 0.006384 | 1.00 | 0.993616 |
| sysdig-kmod | nginx_wrk_6s | 1 | 25932.13 | requests/sec | 2458216.00 | 2457759.00 | 457.00 | 0.000186 | 0.00 | 0.999814 |
| sysdig-bpf | nginx_wrk_6s | 1 | 22045.08 | requests/sec | 2154776.00 | 2154289.00 | 487.00 | 0.000226 | 0.00 | 0.999774 |
| hybrid-full | nginx_wrk_6s | 1 | 26216.52 | requests/sec | 1361245.00 | 1361190.00 | 55.00 | 0.000040 | 1.00 | 0.999960 |
| sysdig-kmod | redis_benchmark_300k | 1 | 128734.11 | requests/sec | 255685.00 | 255258.00 | 427.00 | 0.001670 | 0.00 | 0.998330 |
| sysdig-bpf | redis_benchmark_300k | 1 | 102631.58 | requests/sec | 214503.00 | 214209.00 | 294.00 | 0.001371 | 0.00 | 0.998629 |
| hybrid-full | redis_benchmark_300k | 1 | 92167.85 | requests/sec | 213701.00 | 213651.00 | 50.00 | 0.000234 | 1.00 | 0.999766 |

hybrid 指标专项检查:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 1 \
  --capture-sec 3 \
  --workloads redis_benchmark_300k \
  --redis-requests 1000 \
  --redis-clients 10 \
  --hybrid-status-settle-sec 1 \
  --out-dir /root/nodrop_bpf/bench/hybrid_metric_check_20260425_000807
```

`compact_metrics.csv` 中 hybrid 行:

| tool | mode | workload | ebpf_seen | driver_seen | userspace_success | success_gap | gap_rate | dropped_total | capture_success_ratio |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 57832.00 | 58175.00 | 57764.00 | 411.00 | 0.007065 | 8.00 | 0.992935 |

三 workload 一轮 benchmark 结果:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 6 \
  --capture-sec 8 \
  --workloads io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k \
  --redis-requests 300000 \
  --redis-clients 100 \
  --nginx-wrk-threads 4 \
  --nginx-wrk-connections 200 \
  --hybrid-status-settle-sec 2 \
  --out-dir /root/nodrop_bpf/bench/kfunc_sysdig_1round_20260425_001106
```

`compact_metrics.csv`:

| tool | mode | workload | ebpf_seen | driver_seen | userspace_success | success_gap | gap_rate | dropped_total | capture_success_ratio |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig | kmod | io_super_producer_6s |  | 4193807.00 | 4191804.00 | 2003.00 | 0.000478 | 0.00 | 0.999522 |
| sysdig | bpf | io_super_producer_6s |  | 3888907.00 | 3887844.00 | 1063.00 | 0.000273 | 1.00 | 0.999727 |
| nodrop_ebpf | hybrid_full | io_super_producer_6s | 1874821.00 | 1863455.00 | 1863084.00 | 371.00 | 0.000199 | 14.00 | 0.999801 |
| sysdig | kmod | nginx_wrk_6s |  | 6919906.00 | 6919432.00 | 474.00 | 0.000068 | 0.00 | 0.999932 |
| sysdig | bpf | nginx_wrk_6s |  | 6036520.00 | 6036144.00 | 376.00 | 0.000062 | 0.00 | 0.999938 |
| nodrop_ebpf | hybrid_full | nginx_wrk_6s | 5157626.00 | 5157672.00 | 5157512.00 | 160.00 | 0.000031 | 15.00 | 0.999969 |
| sysdig | kmod | redis_benchmark_300k |  | 5662564.00 | 5662323.00 | 241.00 | 0.000043 | 0.00 | 0.999957 |
| sysdig | bpf | redis_benchmark_300k |  | 5726245.00 | 5725950.00 | 295.00 | 0.000052 | 0.00 | 0.999948 |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 5614556.00 | 5614563.00 | 5614476.00 | 87.00 | 0.000015 | 17.00 | 0.999985 |

三 workload 大压力一轮 benchmark 结果:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 12 \
  --capture-sec 16 \
  --workloads io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k \
  --producer-workers 32 \
  --producer-block-size 4096 \
  --producer-block-count 1 \
  --nginx-wrk-threads 8 \
  --nginx-wrk-connections 800 \
  --redis-requests 1000000 \
  --redis-clients 300 \
  --hybrid-status-settle-sec 2 \
  --out-dir /root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841
```

`compact_metrics.csv`:

| tool | mode | workload | ebpf_seen | driver_seen | userspace_success | success_gap | gap_rate | dropped_total | capture_success_ratio |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig | kmod | io_super_producer_6s |  | 8695686.00 | 6539195.00 | 2156491.00 | 0.247996 | 2145433.00 | 0.752004 |
| sysdig | bpf | io_super_producer_6s |  | 8414948.00 | 5929582.00 | 2485366.00 | 0.295351 | 2484259.00 | 0.704649 |
| nodrop_ebpf | hybrid_full | io_super_producer_6s | 3616018.00 | 3594233.00 | 3593681.00 | 552.00 | 0.000154 | 19.00 | 0.999846 |
| sysdig | kmod | nginx_wrk_6s |  | 11912390.00 | 11912087.00 | 303.00 | 0.000025 | 0.00 | 0.999975 |
| sysdig | bpf | nginx_wrk_6s |  | 11139598.00 | 11137409.00 | 2189.00 | 0.000197 | 0.00 | 0.999803 |
| nodrop_ebpf | hybrid_full | nginx_wrk_6s | 8768668.00 | 8769291.00 | 8768528.00 | 763.00 | 0.000087 | 20.00 | 0.999913 |
| sysdig | kmod | redis_benchmark_300k |  | 18655941.00 | 18655879.00 | 62.00 | 0.000003 | 0.00 | 0.999997 |
| sysdig | bpf | redis_benchmark_300k |  | 18884194.00 | 18883676.00 | 518.00 | 0.000027 | 0.00 | 0.999973 |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 18716498.00 | 18716485.00 | 18716243.00 | 242.00 | 0.000013 | 99.00 | 0.999987 |

注意: 上面这份 `compact_metrics.csv` 是本轮运行时生成的原始 compact 表，其中 hybrid-full 行混用了 stop 前 `status --json` 快照和 final stats，不能用于做 hybrid 守恒校验。已补充修正版:

```bash
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_metrics_corrected.csv
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_metrics_corrected.md
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/final_metrics_full.csv
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/final_metrics_full.md
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/hybrid_final_metrics.csv
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/hybrid_final_metrics.md
```

`hybrid_final_metrics.md`:

| tool | mode | workload | run | seen | emitted | dropped | skipped | isolated | loss_total | emit_ratio | drop_build_fail | drop_submit_enospc | drop_submit_not_ready | drop_output_full |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| nodrop_ebpf | hybrid_full | io_super_producer_6s | 1 | 3616670 | 3594310 | 40 | 22320 | 0 | 22360 | 0.993818 | 26 | 0 | 14 | 0 |
| nodrop_ebpf | hybrid_full | nginx_wrk_6s | 1 | 8769532 | 8769368 | 42 | 122 | 0 | 164 | 0.999981 | 28 | 0 | 14 | 0 |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 1 | 18716842 | 18716565 | 119 | 158 | 0 | 277 | 0.999985 | 106 | 0 | 13 | 0 |

本轮观察:

- IO producer 压力下 sysdig drop 被明显放大: `sysdig-kmod dropped_total=2145433`，`sysdig-bpf dropped_total=2484259`。
- 同一 IO 压力下 hybrid-full final stats 为 `dropped=40`，`emit_ratio=0.993818`。其中 `skipped=22320` 是明确 skip，不是 kfunc/kmod buffer drop。
- 本轮 hybrid-full 没有 kfunc ENOSPC 和输出 buffer full: 三个 workload 的 `drop_submit_enospc=0`、`drop_output_full=0`。
- nginx/Redis workload 下 sysdig 自报 drop 仍接近 0，但仍应同时看 `success_gap/gap_rate`。
- 本轮日志已按每个小项落盘到 `logs/<workload>/<mode>_run1/`，且未保留 `.scap/.buf` 大文件。

nginx/Redis 增压一轮 benchmark 结果:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 20 \
  --capture-sec 26 \
  --workloads nginx_wrk_6s,redis_benchmark_300k \
  --nginx-wrk-threads 16 \
  --nginx-wrk-connections 2000 \
  --redis-requests 2000000 \
  --redis-clients 800 \
  --hybrid-status-settle-sec 2 \
  --out-dir /root/nodrop_bpf/bench/kfunc_sysdig_nginx_redis_pressure2_20260425_015008
```

结果文件:

```bash
/root/nodrop_bpf/bench/kfunc_sysdig_nginx_redis_pressure2_20260425_015008/final_metrics_full.csv
/root/nodrop_bpf/bench/kfunc_sysdig_nginx_redis_pressure2_20260425_015008/final_metrics_full.md
```

`final_metrics_full.md` 摘要:

| tool | mode | workload | throughput_per_sec | throughput_metric | driver_seen | userspace_success | dropped_total | capture_success_ratio | success_gap | gap_rate | hybrid_skipped | drop_build_fail | drop_submit_enospc | drop_submit_not_ready | drop_output_full |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig | kmod | nginx_wrk_6s | 19908.30 | requests/sec | 18560313 | 18560046 | 0 | 0.999986 | 267 | 0.000014 |  |  |  |  |  |
| sysdig | bpf | nginx_wrk_6s | 18762.69 | requests/sec | 17355302 | 17354813 | 0 | 0.999972 | 489 | 0.000028 |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | nginx_wrk_6s | 17327.41 | requests/sec | 15100486 | 15100320 | 48 | 0.999989 | 166 | 0.000011 | 118 | 35 | 0 | 13 | 0 |
| sysdig | kmod | redis_benchmark_300k | 84235.41 | requests/sec | 37979049 | 37979002 | 0 | 0.999999 | 47 | 0.000001 |  |  |  |  |  |
| sysdig | bpf | redis_benchmark_300k | 69639.39 | requests/sec | 38294757 | 38293651 | 0 | 0.999971 | 1106 | 0.000029 |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 60437.64 | requests/sec | 37774909 | 37774494 | 161 | 0.999989 | 415 | 0.000011 | 254 | 148 | 0 | 13 | 0 |

说明:

- 这轮 nginx/Redis 事件量已经达到千万级到三千万级，但 sysdig 在这两类 workload 下自报 `dropped_total` 仍为 0。
- 已检查原始 `scap-open.stdout.log`: nginx/Redis 的 sysdig kmod/bpf 行中 `[1] n_drops`、`n_drops_buffer_total`、各 per-cpu/per-device `n_drops_*` 均为 0；所以 `dropped_total=0` 不是 runner 解析错误。
- 但 `dropped_total=0` 仍只是 sysdig driver drop 口径。比如 Redis bpf 有 `driver_seen=38294757`、`userspace_success=38293651`、`success_gap=1106`，这部分不由 `[1] n_drops` 表达。
- sysdig-bpf Redis 的 `success_gap=1106`，但比例只有 `0.000029`，仍不是严重 drop。
- hybrid-full 仍无 kfunc ENOSPC 或输出 buffer full: `drop_submit_enospc=0`、`drop_output_full=0`。
- 继续盲目提高连接数会先撞到 workload/服务上限。尝试过 nginx `wrk -t64 -c8000` 和 Redis `-n 5000000 -c2000`，其中 Redis 超过脚本 120 秒 workload timeout，nginx/hybrid 也出现 workload 失败；该轮不纳入正式对比。

接近 `compact_seen_compare.csv` 格式的表格:

```bash
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_seen_compare_like.csv
/root/nodrop_bpf/bench/kfunc_sysdig_pressure_1round_20260425_010841/compact_seen_compare_like.md
```

字段:

```text
tool,mode,workload,ebpf_seen,relay_seen,driver_seen,userspace_success,dropped_total,capture_success_ratio,throughput_metric,throughput_value,success_gap,gap_rate
```

## 8. benchmark 后清理

公平可比一轮 benchmark:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 12 \
  --capture-sec 16 \
  --workloads io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k \
  --producer-workers 32 \
  --producer-block-size 4096 \
  --producer-block-count 1 \
  --nginx-wrk-threads 8 \
  --nginx-wrk-connections 800 \
  --redis-requests 1000000 \
  --redis-clients 300 \
  --hybrid-status-settle-sec 2 \
  --out-dir /root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041
```

结果文件:

```bash
/root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041/comparable_metrics.csv
/root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041/comparable_metrics.md
/root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041/final_metrics_full.csv
/root/nodrop_bpf/bench/fair_comparable_valid_1round_20260425_022041/hybrid_final_metrics.csv
```

`comparable_metrics.md`:

| tool | mode | workload | throughput_per_sec | throughput_metric | seen | success | reported_drop | delivery_gap | delivery_gap_rate | delivery_ratio | hybrid_skipped | drop_build_fail | drop_submit_enospc | drop_submit_not_ready | drop_output_full |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig | kmod | io_super_producer_6s | 594.00 | loops/sec | 8503673 | 7017685 | 1485869 | 1485988 | 0.174747 | 0.825253 |  |  |  |  |  |
| sysdig | bpf | io_super_producer_6s | 571.33 | loops/sec | 8114594 | 6684612 | 1346693 | 1429982 | 0.176223 | 0.823777 |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | io_super_producer_6s | 627.33 | loops/sec | 3645190 | 3622683 | 40 | 22507 | 0.006174 | 0.993826 | 22467 | 27 | 0 | 13 | 0 |
| sysdig | kmod | nginx_wrk_6s | 22686.79 | requests/sec | 12419245 | 12417871 | 0 | 1374 | 0.000111 | 0.999889 |  |  |  |  |  |
| sysdig | bpf | nginx_wrk_6s | 19963.51 | requests/sec | 11023523 | 11020786 | 0 | 2737 | 0.000248 | 0.999752 |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | nginx_wrk_6s | 18570.97 | requests/sec | 9673694 | 9673554 | 40 | 140 | 0.000014 | 0.999986 | 100 | 27 | 0 | 13 | 0 |
| sysdig | kmod | redis_benchmark_300k | 109849.76 | requests/sec | 19696054 | 19694282 | 0 | 1772 | 0.000090 | 0.999910 |  |  |  |  |  |
| sysdig | bpf | redis_benchmark_300k | 92374.87 | requests/sec | 18925091 | 18924732 | 1 | 359 | 0.000019 | 0.999981 |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 76920.15 | requests/sec | 18779632 | 18779427 | 55 | 205 | 0.000011 | 0.999989 | 150 | 42 | 0 | 13 | 0 |

本轮 9 个组合均为 `ok`，无 `.scap/.buf` 大文件残留。可比主指标为 `seen/success/reported_drop/delivery_gap/delivery_ratio`。

hybrid IO `hybrid_skipped=22467` 说明:

- 本轮 IO hybrid final stats 为 `seen=3645190 emitted=3622683 dropped=40 skipped=22467 isolated=0`，满足 `seen = emitted + dropped + skipped + isolated`。
- 这不是 kfunc/kmod buffer 满；本轮 `drop_submit_enospc=0`、`drop_output_full=0`。
- 当前 eBPF 侧 `skipped` 主要来自 exit 侧已经命中 syscall dispatch 并计入 `seen`，但 filler 在 inflight map 中找不到对应 enter 参数，例如 `nod_bpf_emit_rw_event()` 查不到 `inflight_rw` 后调用 `nod_bpf_count_skipped()`。
- “找不到 enter 参数”不是指 kfunc/kmod 输出空间不足，也不是事件持续时间太短。syscall enter tracepoint 才能拿到 fd/buf/count/path 等入参，syscall exit tracepoint 通常只有返回值；因此 enter 侧会先把参数保存到 `inflight_*` BPF hash map，exit 侧再按 tid 取出并构造完整事件。若 exit 侧 lookup 失败，就只能记为 `skipped`。
- 可能原因包括采集窗口从已有 syscall 中途开始/结束、enter 侧 map update 失败、enter/exit dispatch 覆盖不一致、共享 inflight map 的 event type 不匹配，或高 churn workload 下短生命周期进程制造大量配对压力。当前只有全局 `skipped`，还不能把 22467 精确拆到这些原因。
- IO workload 使用 `bpf_super_producer.sh`，会高频循环启动 `dd` 和 `head`，产生大量 read/write/open/close/exec/exit 事件；在短生命周期进程和高频 enter/exit 配对场景下，少量 exit 找不到 enter-side inflight 参数，会形成 `skipped`。
- 因此 `skipped` 是当前实现的“未能构造完整事件但已纳入 seen 的策略性跳过/配对缺失”计数，不表示 kfunc submit 丢失。下一步若要精确归因，应新增 `skip_no_inflight_rw`、`skip_no_inflight_open` 等 per-reason/per-event counters。
- 2026-04-25 已实现当前路线下的 exit-regs fallback: `tp_btf/sys_exit` 侧填充 6 个 syscall 参数；`open/close/read/write` 以及 `clone/fork/vfork/clone3` 在 `inflight_*` lookup 失败时可直接用 exit regs 构造降级事件，并计入 `fallback_exit_regs`。
- 短烟测 `/root/nodrop_bpf/bench/hybrid_exit_regs_fallback_smoke3_20260425_024653/` 显示: `seen=707029 emitted=706927 dropped=41 skipped=61 fallback_exit_regs=4186 emit_ratio=0.999856`。对比同参数改造前烟测 `skipped=4164 fallback_exit_regs=0`，主要 skipped 已被 fallback 接住。
- 曾尝试在 exit 侧通用调用 `dispatch_enter()` 补种所有 inflight map，但 6.8 verifier 拒绝加载，报 `combined stack size ... 608`；因此后续应继续按事件类型做小栈 fallback，避免把完整 enter 路径叠到 exit filler 上。

脚本会尽量自动卸载相关模块。必要时手动清理:

```bash
rmmod nodrop_hybrid 2>/dev/null || true
rmmod sysdig_probe 2>/dev/null || true
rmmod scap 2>/dev/null || true
pkill -x nodrop 2>/dev/null || true
pkill -x sysdig 2>/dev/null || true
pkill -x redis-server 2>/dev/null || true
/root/nodrop_bpf/benchmark/nginx/nginx_/sbin/nginx -s quit 2>/dev/null || true
find /tmp/nodrop_bpf -maxdepth 1 -name '*.buf' -delete 2>/dev/null || true
```

检查:

```bash
lsmod | rg 'nodrop|scap|sysdig' || true
ps aux | rg 'sysdig|nodrop --live|bpf_super_producer|nginx|redis-server' || true
```

## 9. 后续改进项

2026-04-25 exit-regs fallback 后公平可比一轮:

```bash
./scripts/tests/kfunc_sysdig_compare_bench.py \
  --repeats 1 \
  --workload-sec 12 \
  --capture-sec 16 \
  --workloads io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k \
  --producer-workers 32 \
  --producer-block-size 4096 \
  --producer-block-count 1 \
  --nginx-wrk-threads 8 \
  --nginx-wrk-connections 800 \
  --redis-requests 1000000 \
  --redis-clients 300 \
  --hybrid-status-settle-sec 2 \
  --out-dir /root/nodrop_bpf/bench/fair_comparable_exit_regs_fallback_1round_20260425_152206
```

主要结果:

| tool | mode | workload | throughput_per_sec | throughput_metric | seen | success | reported_drop | delivery_gap | delivery_gap_rate | delivery_ratio | hybrid_skipped | drop_build_fail | drop_submit_enospc | drop_submit_not_ready | drop_output_full | fallback_exit_regs |
| --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| sysdig | kmod | io_super_producer_6s | 575.83 | loops/sec | 8421064 | 7688888 | 701493 | 732176 | 0.086946 | 0.913054 |  |  |  |  |  |  |
| sysdig | bpf | io_super_producer_6s | 605.58 | loops/sec | 8487749 | 5344081 | 3055057 | 3143668 | 0.370377 | 0.629623 |  |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | io_super_producer_6s | 650.75 | loops/sec | 3784965 | 3784875 | 39 | 90 | 0.000024 | 0.999976 | 51 | 26 | 0 | 13 | 0 | 23559 |
| sysdig | kmod | nginx_wrk_6s | 22942.47 | requests/sec | 12636382 | 12635364 | 0 | 1018 | 0.000081 | 0.999919 |  |  |  |  |  |  |
| sysdig | bpf | nginx_wrk_6s | 22181.12 | requests/sec | 12086714 | 12085698 | 0 | 1016 | 0.000084 | 0.999916 |  |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | nginx_wrk_6s | 19270.75 | requests/sec | 9973895 | 9973796 | 41 | 99 | 0.000010 | 0.999990 | 58 | 28 | 0 | 13 | 0 | 38 |
| sysdig | kmod | redis_benchmark_300k | 144502.70 | requests/sec | 18655350 | 18655299 | 0 | 51 | 0.000003 | 0.999997 |  |  |  |  |  |  |
| sysdig | bpf | redis_benchmark_300k | 112059.10 | requests/sec | 18740667 | 18740370 | 0 | 297 | 0.000016 | 0.999984 |  |  |  |  |  |  |
| nodrop_ebpf | hybrid_full | redis_benchmark_300k | 88895.64 | requests/sec | 18644980 | 18644469 | 434 | 511 | 0.000027 | 0.999973 | 77 | 421 | 0 | 13 | 0 | 80 |

hybrid 的 `delivery_gap = seen - success = dropped + skipped + isolated`。这轮 `drop_submit_enospc=0`、`drop_output_full=0`，因此 gap 不是 kfunc/kmod buffer 满，而是少量构造失败/submit not-ready/剩余 skipped。IO 的 `fallback_exit_regs=23559` 说明 exit-regs fallback 已接住原先大量 enter inflight 缺失事件。

1. 继续收敛 hybrid-full 的 `skipped` 来源，尤其是 IO producer 大压力下剩余无法 fallback 的事件；优先补小栈事件，谨慎处理 `exec` 这类带 pathname 大缓冲的事件。
2. 根据三类 workload 的短烟测结果，固定正式三轮 benchmark 的机器空闲状态、CPU 频率和后台进程约束。
3. 如需扩展 Redis 压力模型，可增加 `/root/nodrop_bpf/benchmark/redis/memtier_/memtier_benchmark` workload。

## Related Development Record

- [DR-20260713-005-history-event-coverage-restructure](../development-records/DR-20260713-005-history-event-coverage-restructure.md)
