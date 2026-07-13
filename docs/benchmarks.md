# NoDrop BPF Benchmarks

## Scope

The unified benchmark compares active NoDrop BPF with configured Sysdig kernel/BPF modes under I/O, Nginx, and Redis workloads. The short benchmark runs only the NoDrop BPF I/O path inside a disposable Guest. Results from the 2-vCPU/4-GiB debug Guest are regression evidence, not publication-quality performance data.

NoDrop BPF path:

```text
eBPF event builder
  -> typed kfunc
  -> nodrop_bpf.ko per-thread data plane
  -> monitor
  -> .buf output
```

## Entry Points

```bash
make bench-smoke VM=kmod-noble-68
make bench VM=<dedicated-performance-vm>
```

Override the output directory with `BENCH_OUT` for the full benchmark or `BENCH_SMOKE_OUT` for the short benchmark.

## Required Evidence

Record:

- commit, kernel, CPU, toolchain, workload, mode, and run index;
- driver seen, userspace success, dropped outcomes, filtering, and attach results;
- workload throughput;
- output bytes and capture-success ratio;
- dmesg delta and invariant violations;
- comparison scope (`global` or `targeted`).

Do not present global Sysdig capture and targeted NoDrop capture as directly equivalent without preserving the comparability label.

## Run Discipline

1. Pass deterministic checks and strict smoke before long runs.
2. Record disk availability before and after each case.
3. Use a unique output directory and marker for every run.
4. Save stdout, stderr, status, workload output, and dmesg delta.
5. Keep small samples; remove large `.buf`, `.scap`, and complete event logs unless explicitly requested.
6. Report module state after cleanup.

Module unload/reload is allowed and is part of existing benchmark setup. Cleanup must affect only benchmark-owned processes, modules, and artifacts.

## Acceptance

- Every selected mode either completes or records a concrete failure reason.
- Required output artifacts exist and parse successfully.
- No unexpected kernel oops, panic, BUG, verifier rejection, or invariant violation appears.
- Drop and comparison semantics are reported explicitly.
- Large capture artifacts are removed unless retention was enabled.

## Related Development Record

- [DR-20260713-001-development-workflow-closure](development-records/DR-20260713-001-development-workflow-closure.md)
