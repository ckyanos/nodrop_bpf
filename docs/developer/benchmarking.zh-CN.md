[English](benchmarking.md) | 简体中文

# 性能测试

## 目的与边界

Benchmark 套件衡量选定 NoDrop 和对比模式下的采集行为及 workload 影响，目标是以明确的采集/丢弃语义生成可复现的回归证据。默认 2-vCPU/4-GiB 调试 Guest 的结果适合发现功能和性能回归，不适合作为论文或正式发布级性能结论。

被测 NoDrop 链路为：

```text
eBPF 事件构建器
  -> typed kfunc
  -> nodrop_bpf.ko 每线程数据面
  -> monitor
  -> 磁盘输出
```

## 运行入口

在临时 Guest 中执行短时、仅 NoDrop 的 I/O 用例：

```bash
make bench-smoke VM=kmod-noble-68
```

在准备好的专用性能 VM 中执行统一套件：

```bash
make bench VM=performance-vm
```

为每次运行选择唯一输出路径：

```bash
make bench VM=performance-vm \
  BENCH_OUT=/path/to/results/run-001
```

Guest 内短测目标接受 `BENCH_SMOKE_OUT`。VM runner 的常规日志目录仍是编排过程的持久化证据。

## 运行前准备

1. 对同一 commit 通过确定性检查、构建和严格运行时 smoke。
2. 使用稳定的 VM 定义、快照、vCPU/内存配置、存储、governor 和 workload 工具链。
3. 检查可用磁盘空间和对比工具产物。
4. 在查看结果前预先定义模式、workload、重复次数、warm-up、时长、过滤范围和验收阈值。
5. 记录每个模式是 `global` 还是 `targeted`，以及属于 primary 还是 extended 对比。
6. 使用唯一 marker 和输出目录，不得向旧运行追加含义不明的数据行。

## 可比性

不得把全局 Sysdig 采集和定向 NoDrop 采集表述为等价。原始数据、汇总、表格和结论都必须保留 benchmark 的 comparability 标签。只有 workload、时长、CPU/内存、采集范围、输出位置、warm-up 和运行次数一致时，才可直接比较 workload throughput。

过滤更少事件可以是合法产品模式，但不能在不说明的情况下被当作相对全局采集的性能优势。同样，事件成功提交和实际写入字节数是不同指标；条件允许时应同时报告。

## 必需测量项

每个 mode/workload/run 应保留：

- commit、dirty 状态、内核/config、CPU/内存、工具链和 run index；
- tool/mode、对比范围、filter、workload 命令和 throughput metric；
- driver/event seen、用户态 success、drop 及其分类；
- 适用时的 attach 成功/失败、skipped/filtered、timeout 和 active thread；
- capture-success ratio 和输出字节数；
- stdout/stderr、状态、dmesg delta 和 invariant violation；
- 清理结果和最终模块状态。

完整 runner 会生成 raw runs、primary/extended summary、iteration delta、merged CSV 和 invariant violation。派生图表应以原始表为事实来源。

## 运行纪律

- 每个选定模式在记录重复前先 warm up。
- 保持模式顺序和 cooldown 策略稳定；如随机化则明确记录。
- 每个 case 前后记录可用磁盘空间。
- 只停止 benchmark 自己拥有的进程和模块。
- 重试必须在数据中可见，不得静默替换失败运行。
- 保留小型日志和元数据；除非明确要求保留，否则删除大型 `.buf`、`.scap` 和完整事件流。
- 不得在物理宿主机执行模块生命周期操作。

## 验收与报告

当每个选定 case 均完成或具有明确失败原因、必需输出能够解析、invariant 检查通过、dmesg 中没有意外 oops/panic/BUG/verifier 拒绝，并且清理达到声明的最终状态时，benchmark 才可验收。

应报告多次重复的中位数和离散程度，而不是挑选最好的一次。采集正确性和 workload throughput 分开陈述，每个结果旁都标注对比范围，并把调试 VM 数字标记为回归证据。如果基线的内核、工具链、workload 或采集范围不同，应作为新系列报告，而不是直接计算 delta。

<!-- Development record: DR-20260713-012-bilingual-documentation-structure-reorganization -->
