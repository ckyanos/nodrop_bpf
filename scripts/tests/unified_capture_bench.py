#!/usr/bin/env python3
"""Single command-line entry point for supported NoDrop benchmark suites."""

from __future__ import annotations

import argparse
import datetime as dt
import faulthandler
import os
import sys
from pathlib import Path

from lua_overhead_suite import run_lua_overhead_suite
from sysdig_comparison_suite import run_sysdig_comparison_suite
from controlled_targeted_comparison import (
    ORACLE_PROFILES as CONTROLLED_ORACLE_PROFILES,
    run_controlled_targeted_comparison,
)


def parse_args() -> argparse.Namespace:
    repo_root = str(Path(__file__).resolve().parents[2])
    build_dir = f"{repo_root}/build"
    out_dir = (
        f"{repo_root}/bench/unified_capture_"
        f"{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"
    )

    parser = argparse.ArgumentParser(description="Unified capture benchmark runner")
    parser.add_argument(
        "--suite",
        choices=("lua-overhead", "sysdig-comparison", "controlled-targeted"),
        default="lua-overhead",
        help="supported reproducible benchmark suite",
    )
    parser.add_argument("--repo-root", default=repo_root)
    parser.add_argument("--build-dir", default=build_dir)
    parser.add_argument("--out-dir", default=out_dir)
    parser.add_argument(
        "--repeats",
        type=int,
        default=None,
        help="recorded repetitions (default 10; formal runs require at least 10)",
    )
    parser.add_argument("--cooldown-sec", type=float, default=1.0)
    parser.add_argument("--seed", type=int, default=20260713)
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument(
        "--noise-restore-mode",
        choices=("live", "host-clean-snapshot"),
        default="live",
        help=(
            "Guest maintenance-unit restore mode; host-clean-snapshot is "
            "formal-runner-only and requires explicit ownership environment"
        ),
    )
    parser.add_argument("--case-retries", type=int, default=0)
    parser.add_argument("--strict-invariants", action="store_true")
    parser.add_argument("--min-free-gb", type=float, default=0.2)
    parser.add_argument("--thread-ring-size-mb", type=int, default=8)
    parser.add_argument(
        "--modes",
        default="",
        help="comma-separated mode subset; subsets are smoke/debug only",
    )
    parser.add_argument(
        "--workloads",
        default="",
        help="comma-separated workload subset; subsets are smoke/debug only",
    )

    parser.add_argument("--nodrop-ebpf-bin", default="")
    parser.add_argument(
        "--nodrop-bpf-ctl",
        dest="nodrop_bpf_ctl",
        default="",
    )
    parser.add_argument(
        "--nodrop-bpf-ko",
        dest="nodrop_bpf_ko",
        default="",
    )
    parser.add_argument("--sysdig-bin", default="/usr/bin/sysdig")
    parser.add_argument(
        "--sysdig-kmod-ko",
        default="/opt/nodrop-bench/sysdig/0.41.4/scap.ko",
    )
    parser.add_argument(
        "--sysdig-artifact-manifest",
        default="/opt/nodrop-bench/sysdig/0.41.4/manifest.json",
    )

    parser.add_argument(
        "--io-producer",
        default="",
        help="Lua overhead I/O harness (defaults to the built C target)",
    )
    parser.add_argument(
        "--pwrite-bench-bin",
        default="",
    )
    parser.add_argument(
        "--common-event-oracle-bin",
        default="",
    )
    parser.add_argument("--oracle-threads", type=int, default=0)
    parser.add_argument("--oracle-events-per-thread", type=int, default=0)
    parser.add_argument(
        "--oracle-profile",
        choices=CONTROLLED_ORACLE_PROFILES,
        default="burst",
        help="controlled-targeted oracle pacing contract",
    )
    parser.add_argument(
        "--oracle-interval-us",
        type=int,
        default=0,
        help="minimum interval between oracle events; zero keeps burst behavior",
    )
    parser.add_argument(
        "--nginx-bin",
        default=f"{repo_root}/benchmark/nginx/nginx_/sbin/nginx",
    )
    parser.add_argument(
        "--nginx-html",
        default=f"{repo_root}/benchmark/nginx/nginx_/html",
    )
    parser.add_argument(
        "--wrk-bin", default=f"{repo_root}/benchmark/nginx/wrk_/wrk"
    )
    parser.add_argument(
        "--redis-server",
        default=f"{repo_root}/benchmark/redis/redis_/src/redis-server",
    )
    parser.add_argument(
        "--redis-benchmark",
        default=f"{repo_root}/benchmark/redis/redis_/src/redis-benchmark",
    )
    parser.add_argument(
        "--lua-count-script", default=f"{repo_root}/scripts/lua/syscall_count.lua"
    )
    parser.add_argument(
        "--lua-selective-script",
        default=f"{repo_root}/scripts/lua/bench_selective.lua",
    )
    parser.add_argument(
        "--latency-isolation-source",
        default=f"{repo_root}/scripts/tests/latency_isolation.c",
    )
    parser.add_argument(
        "--latency-isolation-bin", default=""
    )
    parser.add_argument("--nodrop-monitor-dir", default="/tmp/nodrop")
    parser.add_argument("--workload-sec", type=int, default=6)
    parser.add_argument("--smoke-workload-sec", type=int, default=2)
    parser.add_argument("--producer-workers", type=int, default=4)
    parser.add_argument("--producer-block-size", default="4096")
    parser.add_argument("--producer-block-count", default="1")
    parser.add_argument("--latency-samples", type=int, default=20000)
    parser.add_argument("--smoke-latency-samples", type=int, default=1000)
    parser.add_argument("--latency-interval-us", type=int, default=1000)
    parser.add_argument("--latency-cpu", type=int, default=1)
    parser.add_argument("--producer-cpu", type=int, default=0)
    parser.add_argument("--producer-error-every", type=int, default=0)
    parser.add_argument("--nodrop-ready-timeout-sec", type=float, default=15.0)
    parser.add_argument("--nodrop-stop-timeout-sec", type=float, default=180.0)
    parser.add_argument("--allow-missing-cgroup-v2", action="store_true")
    parser.add_argument("--allow-existing-artifacts", action="store_true")
    parser.add_argument("--retain-raw-captures", action="store_true")
    parser.add_argument("--accepted-baseline", default="")
    parser.add_argument("--write-accepted-baseline", default="")
    parser.add_argument("--vm-name", default="")
    parser.add_argument("--host-environment", default="")
    parser.add_argument("--performance-vm-name", default="")
    parser.add_argument("--min-performance-cpus", type=int, default=4)
    parser.add_argument("--min-performance-memory-gib", type=float, default=7.5)
    parser.add_argument("--source-commit", default="")
    parser.add_argument(
        "--source-snapshot-sha256",
        default="",
        help="SHA256 of the immutable Host source snapshot used for this Guest run",
    )
    parser.add_argument(
        "--source-dirty",
        choices=("0", "1"),
        default="",
        help="Host source worktree dirty state when the Guest copy has no .git",
    )
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--python-executable", default=sys.executable)

    args = parser.parse_args()
    if args.repeats is None:
        args.repeats = 1 if args.suite == "controlled-targeted" and args.smoke else 10
    if (
        args.suite == "sysdig-comparison"
        and not args.smoke
        and ((args.modes or "").strip() or (args.workloads or "").strip())
        ):
        parser.error(
            "formal sysdig-comparison forbids --modes/--workloads overrides"
        )
    if not args.nodrop_ebpf_bin:
        args.nodrop_ebpf_bin = f"{args.build_dir}/nodrop"
    if not args.nodrop_bpf_ctl:
        args.nodrop_bpf_ctl = f"{args.build_dir}/nodrop_bpf_ctl"
    if not args.nodrop_bpf_ko:
        args.nodrop_bpf_ko = f"{args.build_dir}/nodrop_bpf.ko"
    if not args.io_producer:
        args.io_producer = f"{args.build_dir}/scripts/tests/nodrop_io_bench"
    if not args.pwrite_bench_bin:
        args.pwrite_bench_bin = (
            f"{args.build_dir}/scripts/tests/nodrop_pwrite_bench"
        )
    if not args.common_event_oracle_bin:
        args.common_event_oracle_bin = (
            f"{args.build_dir}/scripts/tests/nodrop_common_event_oracle"
        )
    if not args.latency_isolation_bin:
        args.latency_isolation_bin = f"{args.build_dir}/latency_isolation"
    if not args.performance_vm_name:
        args.performance_vm_name = (
            "nodrop-compare-68"
            if args.suite in ("sysdig-comparison", "controlled-targeted")
            else "nodrop-perf-68"
        )
    return args


def main() -> int:
    faulthandler.enable(all_threads=True)
    args = parse_args()
    try:
        if args.suite == "lua-overhead":
            run_lua_overhead_suite(args)
        elif args.suite == "sysdig-comparison":
            run_sysdig_comparison_suite(args)
        else:
            run_controlled_targeted_comparison(args)
        return 0
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
