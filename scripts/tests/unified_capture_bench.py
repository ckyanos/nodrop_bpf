#!/usr/bin/env python3
"""Unified benchmark for nodrop eBPF/kmod and sysdig kmod/bpf.

Outputs:
  - raw_runs.tsv
  - summary_primary.tsv
  - summary_extended.tsv
  - iteration_delta.tsv
  - unified_merged.csv
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import math
import os
import re
import shlex
import shutil
import signal
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from lua_overhead_suite import run_lua_overhead_suite


RAW_COLUMNS = [
    "run_ts",
    "iteration",
    "tool",
    "mode",
    "workload",
    "run_idx",
    "comparability",
    "driver_seen",
    "userspace_success",
    "dropped_total",
    "dropped_ring_full",
    "dropped_not_ready",
    "capture_success_ratio",
    "throughput_metric",
    "throughput_value",
    "ebpf_seen",
    "threadlet_seen",
    "skipped",
    "filtered",
    "attach_ok",
    "attach_fail",
    "active_threads",
    "timeouts",
    "next_calls",
    "bytes",
    "notes",
]

SUMMARY_COLUMNS = [
    "tool",
    "mode",
    "workload",
    "comparability",
    "throughput_metric",
    "runs",
    "driver_seen_median",
    "driver_seen_p95",
    "driver_seen_min",
    "driver_seen_max",
    "driver_seen_cv",
    "userspace_success_median",
    "userspace_success_p95",
    "userspace_success_min",
    "userspace_success_max",
    "userspace_success_cv",
    "dropped_total_median",
    "dropped_total_p95",
    "dropped_total_min",
    "dropped_total_max",
    "dropped_total_cv",
    "capture_success_ratio_median",
    "capture_success_ratio_p95",
    "capture_success_ratio_min",
    "capture_success_ratio_max",
    "capture_success_ratio_cv",
    "throughput_value_median",
    "throughput_value_p95",
    "throughput_value_min",
    "throughput_value_max",
    "throughput_value_cv",
]

ITERATION_DELTA_COLUMNS = [
    "iteration",
    "tool",
    "mode",
    "workload",
    "comparability",
    "metric",
    "baseline_median",
    "current_median",
    "delta",
    "delta_ratio",
]


@dataclass(frozen=True)
class Mode:
    tool: str
    mode: str
    comparability: str


@dataclass(frozen=True)
class Workload:
    name: str
    throughput_metric: str


def run_cmd(
    cmd: List[str],
    timeout: Optional[int] = None,
    check: bool = True,
    env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(shlex.quote(c) for c in cmd)}\n"
            f"stdout:\n{proc.stdout}\n"
            f"stderr:\n{proc.stderr}"
        )
    return proc


def p95(values: List[float]) -> float:
    if not values:
        return float("nan")
    if len(values) == 1:
        return values[0]
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return ordered[idx]


def cv(values: List[float]) -> float:
    if not values:
        return float("nan")
    m = statistics.mean(values)
    if m == 0:
        return 0.0
    if len(values) == 1:
        return 0.0
    return statistics.pstdev(values) / m


class UnifiedBench:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.repo = Path(args.repo_root).resolve()
        self.out_dir = Path(args.out_dir).resolve()
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.build_dir = Path(args.build_dir).resolve()
        self.nodrop_ebpf_bin = Path(args.nodrop_ebpf_bin).resolve()
        self.nodrop_bpf_ctl = Path(args.nodrop_bpf_ctl).resolve()
        self.nodrop_bpf_ko = Path(args.nodrop_bpf_ko).resolve()
        self.sysdig_bin = Path(args.sysdig_bin).resolve()
        self.io_producer = Path(args.io_producer).resolve()
        self.nginx_bin = Path(args.nginx_bin).resolve()
        self.wrk_bin = Path(args.wrk_bin).resolve()
        self.redis_server = Path(args.redis_server).resolve()
        self.redis_benchmark = Path(args.redis_benchmark).resolve()
        self.raw_rows: List[Dict[str, str]] = []

        if args.suite == "lua-overhead":
            self.modes = []
            self.workloads = []
            return

        self.modes = [
            Mode("sysdig", "kmod", "global"),
            Mode("sysdig", "bpf", "global"),
            Mode("nodrop_ebpf", "global", "global"),
            Mode("nodrop_ebpf", "strict", "targeted"),
            Mode("nodrop_ebpf", "targeted", "targeted"),
        ]
        if args.modes:
            selected = set()
            for item in args.modes.split(","):
                item = item.strip()
                if not item:
                    continue
                parts = item.split(":", 1)
                if len(parts) != 2 or not parts[0] or not parts[1]:
                    raise RuntimeError(f"invalid --modes entry: {item} (expected tool:mode)")
                selected.add((parts[0], parts[1]))
            self.modes = [m for m in self.modes if (m.tool, m.mode) in selected]
            if not self.modes:
                raise RuntimeError("no valid modes selected after applying --modes filter")
        self.workloads = [
            Workload("io_super_producer_6s", "io_ops_per_sec"),
            Workload("nginx_wrk_6s", "wrk_rps"),
            Workload("redis_benchmark_300k", "redis_avg_rps"),
        ]
        if args.workloads:
            selected_workloads = {w.strip() for w in args.workloads.split(",") if w.strip()}
            self.workloads = [w for w in self.workloads if w.name in selected_workloads]
            if not self.workloads:
                raise RuntimeError("no valid workloads selected after applying --workloads filter")

    def preflight(self) -> None:
        required = [
            self.nodrop_ebpf_bin,
            self.nodrop_bpf_ctl,
            self.nodrop_bpf_ko,
            self.sysdig_bin,
            self.io_producer,
            self.nginx_bin,
            self.wrk_bin,
            self.redis_server,
            self.redis_benchmark,
        ]
        missing = [str(p) for p in required if not p.exists()]
        if missing:
            raise RuntimeError("missing required paths:\n" + "\n".join(missing))

        run_cmd(["cmake", "-S", str(self.repo), "-B", str(self.build_dir), "-DCMAKE_BUILD_TYPE=Release"])
        run_cmd(["cmake", "--build", str(self.build_dir), "--target", "bpf", "-j2"])
        run_cmd(["cmake", "--build", str(self.build_dir), "--target", "nodrop_bpf_kmodule", "-j2"])
        run_cmd(["cmake", "--build", str(self.build_dir), "--target", "nodrop_bpf_ctl", "-j2"])
        self.ensure_disk_guard("preflight")

    def cleanup(self) -> None:
        try:
            run_cmd([str(self.nginx_bin), "-s", "quit"], check=False)
        except Exception:
            pass
        run_cmd([str(self.nodrop_bpf_ctl), "stop"], check=False)
        run_cmd(["pkill", "-x", "redis-server"], check=False)
        run_cmd(["pkill", "-x", "nodrop"], check=False)
        run_cmd(["pkill", "-f", "scap-open"], check=False)
        run_cmd(["rmmod", "nodrop_bpf"], check=False)
        run_cmd(["rmmod", "nodrop"], check=False)
        run_cmd(["rmmod", "scap"], check=False)
        self.cleanup_capture_artifacts()

    def cleanup_capture_artifacts(self) -> None:
        patterns = ["*.buf", "*.scap", "nodrop_bpf_*.state", "nodrop_bpf_*.env", "nodrop_bpf_*.log"]
        for p in patterns:
            for f in self.out_dir.rglob(p):
                try:
                    f.unlink()
                except OSError:
                    pass
        tmp_root = Path("/tmp/nodrop_bpf")
        if tmp_root.exists():
            for p in ["nodrop_bpf_*", "*.buf", "*.scap"]:
                for f in tmp_root.rglob(p):
                    try:
                        f.unlink()
                    except OSError:
                        pass
        for f in self.repo.glob("*.scap"):
            try:
                f.unlink()
            except OSError:
                pass

    def ensure_disk_guard(self, stage: str) -> None:
        min_free_bytes = int(self.args.min_free_gb * 1024 * 1024 * 1024)
        checks = [self.out_dir, Path("/tmp")]
        low = []
        for p in checks:
            usage = shutil.disk_usage(str(p))
            if usage.free < min_free_bytes:
                low.append(f"{p} free={usage.free} bytes < threshold={min_free_bytes}")
        if low:
            raise RuntimeError(f"disk guard failed at {stage}: " + "; ".join(low))

    def run_workload_sync(self, workload: Workload) -> float:
        if workload.name == "io_super_producer_6s":
            proc = run_cmd(
                [str(self.io_producer), "6", "4", "4096", "1"],
                timeout=20,
                check=True,
            )
            loops = 0
            m = re.search(r"producer_loops=(\d+)", proc.stdout)
            if m:
                loops = int(m.group(1))
            return loops / 6.0

        if workload.name == "nginx_wrk_6s":
            run_cmd([str(self.nginx_bin)], check=False)
            time.sleep(1.0)
            try:
                proc = run_cmd(
                    [str(self.wrk_bin), "-t", "4", "-c", "200", "-d", "6s", "http://127.0.0.1:8089/test.html"],
                    timeout=20,
                    check=True,
                )
            finally:
                run_cmd([str(self.nginx_bin), "-s", "quit"], check=False)
            m = re.search(r"Requests/sec:\s*([0-9.]+)", proc.stdout)
            if not m:
                raise RuntimeError(f"failed to parse wrk rps:\n{proc.stdout}\n{proc.stderr}")
            return float(m.group(1))

        if workload.name == "redis_benchmark_300k":
            run_cmd(
                [
                    str(self.redis_server),
                    "--port",
                    "6379",
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--daemonize",
                    "yes",
                ],
                check=False,
            )
            time.sleep(1.0)
            try:
                proc = run_cmd(
                    [
                        str(self.redis_benchmark),
                        "-h",
                        "127.0.0.1",
                        "-p",
                        "6379",
                        "-q",
                        "-n",
                        "300000",
                        "-c",
                        "100",
                        "-t",
                        "get,set",
                    ],
                    timeout=600,
                    check=True,
                )
            finally:
                run_cmd(["pkill", "-x", "redis-server"], check=False)

            vals = []
            for line in proc.stdout.splitlines():
                m = re.search(r":\s*([0-9.]+)\s+requests per second", line)
                if m:
                    vals.append(float(m.group(1)))
            if not vals:
                raise RuntimeError(f"failed to parse redis-benchmark rps:\n{proc.stdout}\n{proc.stderr}")
            return statistics.mean(vals)

        raise RuntimeError(f"unsupported workload: {workload.name}")

    def _start_nodrop_ebpf_collector(
        self,
        mode: str,
        target_pid: Optional[int],
        stats_path: Optional[Path] = None,
    ) -> subprocess.Popen:
        cmd = [
            str(self.nodrop_ebpf_bin),
            "--live",
            "--data-snaplen",
            "80",
            "--duration-sec",
            "0",
            "--thread-ring-size-mb",
            str(self.args.thread_ring_size_mb),
        ]
        if stats_path is not None:
            cmd += [
                "--stats-interval-sec",
                "1",
                "--stats-file",
                str(stats_path),
            ]
        if mode == "strict":
            if target_pid is None:
                raise RuntimeError("strict mode requires target pid")
            cmd += [
                "--pid",
                str(target_pid),
            ]
        else:
            raise RuntimeError(f"unsupported nodrop eBPF mode: {mode}")

        return subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def _stop_proc_sigint(self, proc: subprocess.Popen, timeout_sec: int = 20) -> Tuple[str, str]:
        if proc.poll() is None:
            proc.send_signal(signal.SIGINT)
        try:
            out, err = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
        return out, err

    def _parse_nodrop_stats(self, stderr_text: str) -> Dict[str, Optional[float]]:
        m = re.search(
            r"nodrop-final stats seen=(\d+) emitted=(\d+) dropped=(\d+) dropped_ring_full=(\d+) dropped_not_ready=(\d+) skipped=(\d+) filtered=(\d+) attach_ok=(\d+) attach_fail=(\d+) active_threads=(\d+)",
            stderr_text,
        )
        if not m:
            raise RuntimeError(f"missing nodrop-final stats line:\n{stderr_text}")
        seen = int(m.group(1))
        emitted = int(m.group(2))
        dropped = int(m.group(3))
        dropped_ring_full = int(m.group(4))
        dropped_not_ready = int(m.group(5))
        skipped = int(m.group(6))
        filtered = int(m.group(7))
        attach_ok = int(m.group(8))
        attach_fail = int(m.group(9))
        active_threads = int(m.group(10))
        ratio = (float(emitted) / float(seen)) if seen > 0 else 0.0
        return {
            "driver_seen": float(seen),
            "userspace_success": float(emitted),
            "dropped_total": float(dropped),
            "dropped_ring_full": float(dropped_ring_full),
            "dropped_not_ready": float(dropped_not_ready),
            "capture_success_ratio": ratio,
            "skipped": float(skipped),
            "filtered": float(filtered),
            "attach_ok": float(attach_ok),
            "attach_fail": float(attach_fail),
            "active_threads": float(active_threads),
            "timeouts": None,
            "next_calls": None,
            "bytes": None,
        }

    def _parse_nodrop_stats_with_fallback(
        self,
        stderr_text: str,
        stats_path: Optional[Path],
    ) -> Dict[str, Optional[float]]:
        try:
            return self._parse_nodrop_stats(stderr_text)
        except RuntimeError:
            pass

        if stats_path is None:
            raise RuntimeError(f"missing nodrop-final stats line:\n{stderr_text}")

        raw = self._read_stats_env_file(stats_path)
        if not raw:
            raise RuntimeError(f"missing nodrop-final stats line and empty stats file: {stats_path}\n{stderr_text}")

        seen = float(raw.get("seen", 0.0))
        emitted = float(raw.get("emitted", 0.0))
        dropped = float(raw.get("dropped", 0.0))
        ratio = (emitted / seen) if seen > 0 else 0.0
        return {
            "driver_seen": seen,
            "userspace_success": emitted,
            "dropped_total": dropped,
            "dropped_ring_full": float(raw.get("dropped_ring_full", 0.0)),
            "dropped_not_ready": float(raw.get("dropped_not_ready", 0.0)),
            "capture_success_ratio": ratio,
            "skipped": float(raw.get("skipped", 0.0)),
            "filtered": float(raw.get("filtered", 0.0)),
            "attach_ok": float(raw.get("attach_ok", 0.0)),
            "attach_fail": float(raw.get("attach_fail", 0.0)),
            "active_threads": float(raw.get("active_threads", 0.0)),
            "timeouts": None,
            "next_calls": None,
            "bytes": None,
        }

    def _parse_io_loops(self, output_text: str) -> float:
        m = re.search(r"producer_loops=(\d+)", output_text)
        if not m:
            raise RuntimeError(f"failed to parse io producer loops:\n{output_text}")
        loops = int(m.group(1))
        return loops / 6.0

    def _parse_wrk_rps(self, output_text: str) -> float:
        m = re.search(r"Requests/sec:\s*([0-9.]+)", output_text)
        if not m:
            raise RuntimeError(f"failed to parse wrk rps:\n{output_text}")
        return float(m.group(1))

    def _parse_redis_avg_rps(self, output_text: str) -> float:
        vals = []
        for line in output_text.splitlines():
            m = re.search(r":\s*([0-9.]+)\s+requests per second", line)
            if m:
                vals.append(float(m.group(1)))
        if not vals:
            raise RuntimeError(f"failed to parse redis-benchmark rps:\n{output_text}")
        return statistics.mean(vals)

    def run_nodrop_ebpf(self, mode: str, workload: Workload) -> Dict[str, Optional[float]]:
        if mode != "strict":
            stats_path = self.out_dir / f"nodrop_{mode}_{workload.name}_{int(time.time() * 1000000)}.env"
            collector = self._start_nodrop_ebpf_collector(mode, None, stats_path)
            time.sleep(1.0)
            throughput = self.run_workload_sync(workload)
            _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            stats = self._parse_nodrop_stats_with_fallback(err, stats_path)
            stats["throughput_value"] = throughput
            return stats

        if workload.name == "io_super_producer_6s":
            wp = subprocess.Popen(
                [str(self.io_producer), "6", "4", "4096", "1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.2)
            stats_path = self.out_dir / f"nodrop_strict_{workload.name}_{int(time.time() * 1000000)}.env"
            collector = self._start_nodrop_ebpf_collector("strict", wp.pid, stats_path)
            wout, _ = wp.communicate(timeout=25)
            _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            throughput = self._parse_io_loops(wout)
            stats = self._parse_nodrop_stats_with_fallback(err, stats_path)
            stats["throughput_value"] = throughput
            return stats

        if workload.name == "nginx_wrk_6s":
            run_cmd([str(self.nginx_bin)], check=False)
            time.sleep(1.0)
            try:
                wp = subprocess.Popen(
                    [str(self.wrk_bin), "-t", "4", "-c", "200", "-d", "6s", "http://127.0.0.1:8089/test.html"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                time.sleep(0.2)
                stats_path = self.out_dir / f"nodrop_strict_{workload.name}_{int(time.time() * 1000000)}.env"
                collector = self._start_nodrop_ebpf_collector("strict", wp.pid, stats_path)
                wout, _ = wp.communicate(timeout=25)
                _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            finally:
                run_cmd([str(self.nginx_bin), "-s", "quit"], check=False)
            throughput = self._parse_wrk_rps(wout)
            stats = self._parse_nodrop_stats_with_fallback(err, stats_path)
            stats["throughput_value"] = throughput
            return stats

        if workload.name == "redis_benchmark_300k":
            run_cmd(
                [
                    str(self.redis_server),
                    "--port",
                    "6379",
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--daemonize",
                    "yes",
                ],
                check=False,
            )
            time.sleep(1.0)
            try:
                wp = subprocess.Popen(
                    [
                        str(self.redis_benchmark),
                        "-h",
                        "127.0.0.1",
                        "-p",
                        "6379",
                        "-q",
                        "-n",
                        "300000",
                        "-c",
                        "100",
                        "-t",
                        "get,set",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                time.sleep(0.2)
                stats_path = self.out_dir / f"nodrop_strict_{workload.name}_{int(time.time() * 1000000)}.env"
                collector = self._start_nodrop_ebpf_collector("strict", wp.pid, stats_path)
                wout, _ = wp.communicate(timeout=35)
                _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            finally:
                run_cmd(["pkill", "-x", "redis-server"], check=False)
            throughput = self._parse_redis_avg_rps(wout)
            stats = self._parse_nodrop_stats_with_fallback(err, stats_path)
            stats["throughput_value"] = throughput
            return stats

        raise RuntimeError(f"unsupported strict workload: {workload.name}")

    def _read_stats_env_file(self, path: Path) -> Dict[str, float]:
        out: Dict[str, float] = {}
        if not path.exists():
            return out
        for line in path.read_text().splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if not key or key == "tag":
                continue
            try:
                out[key] = float(value)
            except ValueError:
                continue
        return out

    def _parse_nodrop_bpf_status_line(self, text: str) -> Dict[str, float]:
        out: Dict[str, float] = {}
        needed = {
            "seen",
            "emitted",
            "dropped",
            "dropped_ring_full",
            "dropped_not_ready",
            "skipped",
            "filtered",
            "attach_ok",
            "attach_fail",
            "active_threads",
        }
        for key, val in re.findall(r"([a-z_]+)=([0-9]+)", text):
            if key in needed:
                out[key] = float(val)
        if not needed.issubset(set(out.keys())):
            return {}
        if "ebpf_seen" not in out:
            out["ebpf_seen"] = out["seen"]
        if "threadlet_seen" not in out:
            out["threadlet_seen"] = out["seen"]
        return out

    def _parse_nodrop_bpf_status_json(self, text: str) -> Dict[str, float]:
        text = text.strip()
        if not text:
            return {}
        obj = None
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    break
                except json.JSONDecodeError:
                    continue
        if obj is None:
            return {}
        out: Dict[str, float] = {}
        for key in (
            "seen",
            "emitted",
            "dropped",
            "ebpf_seen",
            "ebpf_emitted",
            "ebpf_dropped",
            "threadlet_seen",
            "threadlet_emitted",
            "threadlet_dropped",
            "dropped_ring_full",
            "dropped_not_ready",
            "skipped",
            "filtered",
            "attach_ok",
            "attach_fail",
            "active_threads",
            "collector_alive",
            "threadlet_active_threads",
            "nodrop_bpf_gate",
            "kfunc_ready",
            "threadlet_ready",
        ):
            if key in obj:
                try:
                    out[key] = float(obj[key])
                except Exception:
                    continue
        return out

    def _finalize_nodrop_bpf_metrics(
        self,
        stats_path: Path,
        status_text: str,
        throughput: float,
    ) -> Dict[str, Optional[float]]:
        stats = self._parse_nodrop_bpf_status_json(status_text)
        if not stats:
            stats = self._read_stats_env_file(stats_path)
        if not stats:
            stats = self._parse_nodrop_bpf_status_line(status_text)
        if not stats:
            raise RuntimeError(f"failed to parse nodrop_bpf stats from {stats_path} and status output")

        seen = stats.get("seen", 0.0)
        emitted = stats.get("emitted", 0.0)
        dropped = stats.get("dropped", 0.0)
        ebpf_seen = stats.get("ebpf_seen", seen)
        threadlet_seen = stats.get("threadlet_seen", seen)
        ratio = (emitted / seen) if seen > 0 else 0.0
        return {
            "driver_seen": seen,
            "userspace_success": emitted,
            "dropped_total": dropped,
            "dropped_ring_full": stats.get("dropped_ring_full"),
            "dropped_not_ready": stats.get("dropped_not_ready"),
            "capture_success_ratio": ratio,
            "ebpf_seen": ebpf_seen,
            "threadlet_seen": threadlet_seen,
            "skipped": stats.get("skipped"),
            "filtered": stats.get("filtered"),
            "attach_ok": stats.get("attach_ok"),
            "attach_fail": stats.get("attach_fail"),
            "active_threads": stats.get("active_threads"),
            "timeouts": None,
            "next_calls": None,
            "bytes": None,
            "throughput_value": throughput,
        }

    def _nodrop_bpf_start(
        self,
        mode: str,
        target_pid: Optional[int],
        state_path: Path,
        stats_path: Path,
        log_path: Path,
        output_dir: Path,
    ) -> None:
        cmd = [
            str(self.nodrop_bpf_ctl),
            "start",
            "--mode",
            "global" if mode == "global" else "targeted",
            "--ring-size-mb",
            str(self.args.thread_ring_size_mb),
            "--state-file",
            str(state_path),
            "--stats-file",
            str(stats_path),
            "--log-file",
            str(log_path),
            "--output-dir",
            str(output_dir),
            "--nodrop-bin",
            str(self.nodrop_ebpf_bin),
        ]
        if mode == "targeted":
            if not target_pid:
                raise RuntimeError("targeted mode requires a target pid")
            cmd += ["--pid", str(target_pid)]
        run_cmd(cmd, check=True)
        gate: Dict[str, float] = {}
        ok = False
        for _ in range(6):
            time.sleep(1.0)
            status_proc = run_cmd(
                [str(self.nodrop_bpf_ctl), "status", "--state-file", str(state_path), "--json"],
                check=False,
            )
            gate = self._parse_nodrop_bpf_status_json(status_proc.stdout or "")
            if not gate:
                gate = self._parse_nodrop_bpf_status_json((status_proc.stdout or "") + "\n" + (status_proc.stderr or ""))
            if int(gate.get("nodrop_bpf_gate", 0.0)) == 1 and int(gate.get("collector_alive", 0.0)) == 1:
                ok = True
                break
        if not ok:
            if int(gate.get("nodrop_bpf_gate", 0.0)) != 1:
                raise RuntimeError(
                    f"nodrop_bpf_gate check failed: "
                    f"kfunc_ready={int(gate.get('kfunc_ready', 0.0))} "
                    f"threadlet_ready={int(gate.get('threadlet_ready', 0.0))} "
                    f"nodrop_bpf_gate={int(gate.get('nodrop_bpf_gate', 0.0))}"
                )
            raise RuntimeError(
                f"nodrop_bpf collector gate failed: collector_alive={int(gate.get('collector_alive', 0.0))}"
            )

    def _nodrop_bpf_stop_and_status(self, state_path: Path) -> str:
        status_proc = run_cmd(
            [str(self.nodrop_bpf_ctl), "status", "--state-file", str(state_path), "--json"],
            check=False,
        )
        run_cmd([str(self.nodrop_bpf_ctl), "stop", "--state-file", str(state_path)], check=False)
        return (status_proc.stdout or "") + "\n" + (status_proc.stderr or "")

    def run_nodrop_bpf(self, mode: str, workload: Workload) -> Dict[str, Optional[float]]:
        tag = f"{mode}_{workload.name}_{int(time.time() * 1000000)}"
        state_path = self.out_dir / f"nodrop_bpf_{tag}.state"
        stats_path = self.out_dir / f"nodrop_bpf_{tag}.env"
        log_path = self.out_dir / f"nodrop_bpf_{tag}.log"

        run_cmd(["insmod", str(self.nodrop_bpf_ko)], check=False)

        if mode == "global":
            self._nodrop_bpf_start(mode, None, state_path, stats_path, log_path, self.out_dir)
            throughput = self.run_workload_sync(workload)
            status_text = self._nodrop_bpf_stop_and_status(state_path)
            run_cmd(["rmmod", "nodrop_bpf"], check=False)
            return self._finalize_nodrop_bpf_metrics(stats_path, status_text, throughput)

        if mode != "targeted":
            raise RuntimeError(f"unsupported nodrop_bpf mode: {mode}")

        if workload.name == "io_super_producer_6s":
            wp = subprocess.Popen(
                [str(self.io_producer), "6", "4", "4096", "1"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            time.sleep(0.2)
            self._nodrop_bpf_start(mode, wp.pid, state_path, stats_path, log_path, self.out_dir)
            wout, _ = wp.communicate(timeout=25)
            status_text = self._nodrop_bpf_stop_and_status(state_path)
            throughput = self._parse_io_loops(wout)
            run_cmd(["rmmod", "nodrop_bpf"], check=False)
            return self._finalize_nodrop_bpf_metrics(stats_path, status_text, throughput)

        if workload.name == "nginx_wrk_6s":
            run_cmd([str(self.nginx_bin)], check=False)
            time.sleep(1.0)
            try:
                wp = subprocess.Popen(
                    [str(self.wrk_bin), "-t", "4", "-c", "200", "-d", "6s", "http://127.0.0.1:8089/test.html"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                time.sleep(0.2)
                self._nodrop_bpf_start(mode, wp.pid, state_path, stats_path, log_path, self.out_dir)
                wout, _ = wp.communicate(timeout=25)
                status_text = self._nodrop_bpf_stop_and_status(state_path)
            finally:
                run_cmd([str(self.nginx_bin), "-s", "quit"], check=False)
            throughput = self._parse_wrk_rps(wout)
            run_cmd(["rmmod", "nodrop_bpf"], check=False)
            return self._finalize_nodrop_bpf_metrics(stats_path, status_text, throughput)

        if workload.name == "redis_benchmark_300k":
            run_cmd(
                [
                    str(self.redis_server),
                    "--port",
                    "6379",
                    "--save",
                    "",
                    "--appendonly",
                    "no",
                    "--daemonize",
                    "yes",
                ],
                check=False,
            )
            time.sleep(1.0)
            try:
                wp = subprocess.Popen(
                    [
                        str(self.redis_benchmark),
                        "-h",
                        "127.0.0.1",
                        "-p",
                        "6379",
                        "-q",
                        "-n",
                        "300000",
                        "-c",
                        "100",
                        "-t",
                        "get,set",
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                time.sleep(0.2)
                self._nodrop_bpf_start(mode, wp.pid, state_path, stats_path, log_path, self.out_dir)
                wout, _ = wp.communicate(timeout=35)
                status_text = self._nodrop_bpf_stop_and_status(state_path)
            finally:
                run_cmd(["pkill", "-x", "redis-server"], check=False)
            throughput = self._parse_redis_avg_rps(wout)
            run_cmd(["rmmod", "nodrop_bpf"], check=False)
            return self._finalize_nodrop_bpf_metrics(stats_path, status_text, throughput)

        raise RuntimeError(f"unsupported nodrop_bpf workload: {workload.name}")

    def run_sysdig(self, mode: str, workload: Workload) -> Dict[str, Optional[float]]:
        scap_path = self.out_dir / f"sysdig_{mode}_{workload.name}_{int(time.time() * 1000000)}.scap"
        if mode == "kmod":
            cmd = [str(self.sysdig_bin), "-v", "-M", str(self.args.sysdig_capture_sec), "-w", str(scap_path)]
        elif mode == "bpf":
            cmd = [str(self.sysdig_bin), "--bpf", "-v", "-M", str(self.args.sysdig_capture_sec), "-w", str(scap_path)]
        else:
            raise RuntimeError(f"unsupported sysdig mode: {mode}")

        env = os.environ.copy()
        env.pop("DEBUG", None)
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        time.sleep(1.0)
        throughput = self.run_workload_sync(workload)
        out, err = self._stop_proc_sigint(proc, timeout_sec=self.args.sysdig_capture_sec + 10)
        if mode == "kmod":
            run_cmd(["rmmod", "scap"], check=False)

        text = out + "\n" + err
        if "error writing to file" in text.lower():
            raise RuntimeError(f"sysdig_write_error: {text}")
        m_seen = re.search(r"Driver Events:\s*([0-9]+)", text)
        m_drops = re.search(r"Driver Drops:\s*([0-9]+)", text)
        m_success = re.search(r"Captured Events:\s*([0-9]+)", text)

        if not m_success or not m_seen:
            raise RuntimeError(f"failed to parse sysdig stats:\n{text}")

        seen = int(m_seen.group(1))
        success = int(m_success.group(1))
        drops = int(m_drops.group(1)) if m_drops else max(0, seen - success)
        ratio = (float(success) / float(seen)) if seen > 0 else 0.0
        scap_bytes = float(scap_path.stat().st_size) if scap_path.exists() else None
        try:
            if scap_path.exists():
                scap_path.unlink()
        except OSError:
            pass
        return {
            "driver_seen": float(seen),
            "userspace_success": float(success),
            "dropped_total": float(drops),
            "dropped_ring_full": None,
            "dropped_not_ready": None,
            "capture_success_ratio": ratio,
            "skipped": None,
            "filtered": None,
            "attach_ok": None,
            "attach_fail": None,
            "active_threads": None,
            "timeouts": None,
            "next_calls": None,
            "bytes": scap_bytes,
            "throughput_value": throughput,
        }

    def warmup(self, mode: Mode, workload: Workload) -> None:
        print(f"[warmup] {mode.tool}:{mode.mode} x {workload.name}", flush=True)
        self.ensure_disk_guard("warmup")
        self.run_once(mode, workload, run_idx=0, record=False)
        time.sleep(self.args.cooldown_sec)

    def run_once(self, mode: Mode, workload: Workload, run_idx: int, record: bool = True) -> None:
        print(f"[run] {mode.tool}:{mode.mode} x {workload.name} (#{run_idx})", flush=True)
        self.ensure_disk_guard("run-start")
        self.cleanup()
        start_ts = dt.datetime.utcnow().isoformat(timespec="seconds") + "Z"

        attempt = 0
        while True:
            attempt += 1
            try:
                if mode.tool == "nodrop_ebpf":
                    if mode.mode in ("global", "targeted"):
                        metrics = self.run_nodrop_bpf(mode.mode, workload)
                    else:
                        metrics = self.run_nodrop_ebpf(mode.mode, workload)
                elif mode.tool == "sysdig":
                    metrics = self.run_sysdig(mode.mode, workload)
                else:
                    raise RuntimeError(f"unsupported mode tool: {mode.tool}")
                break
            except RuntimeError as e:
                emsg = str(e)
                if mode.tool == "sysdig" and "sysdig_write_error" in emsg and attempt <= self.args.sysdig_retry:
                    print(
                        f"[warn] transient sysdig write error on {mode.mode}/{workload.name}, retry {attempt}/{self.args.sysdig_retry}",
                        flush=True,
                    )
                    self.cleanup()
                    self.ensure_disk_guard("run-retry")
                    time.sleep(1.0)
                    continue
                raise

        if not record:
            if mode.tool == "nodrop_ebpf":
                for p in self.out_dir.glob("*.buf"):
                    try:
                        p.unlink()
                    except OSError:
                        pass
            return

        row: Dict[str, str] = {
            "run_ts": start_ts,
            "iteration": self.args.iteration_name,
            "tool": mode.tool,
            "mode": mode.mode,
            "workload": workload.name,
            "run_idx": str(run_idx),
            "comparability": mode.comparability,
            "throughput_metric": workload.throughput_metric,
            "notes": "",
        }
        for col in [
            "driver_seen",
            "userspace_success",
            "dropped_total",
            "dropped_ring_full",
            "dropped_not_ready",
            "capture_success_ratio",
            "throughput_value",
            "ebpf_seen",
            "threadlet_seen",
            "skipped",
            "filtered",
            "attach_ok",
            "attach_fail",
            "active_threads",
            "timeouts",
            "next_calls",
            "bytes",
        ]:
            val = metrics.get(col)
            row[col] = "" if val is None else f"{val:.6f}"
        self.raw_rows.append(row)

        if mode.tool == "nodrop_ebpf":
            for p in self.out_dir.glob("*.buf"):
                try:
                    p.unlink()
                except OSError:
                    pass
        self.cleanup_capture_artifacts()
        self.ensure_disk_guard("run-end")

    def validate_primary(self, rows: List[Dict[str, str]]) -> None:
        for r in rows:
            if r["comparability"] != "global":
                continue
            for key in ["driver_seen", "userspace_success", "dropped_total", "throughput_value"]:
                if r.get(key, "") == "":
                    raise RuntimeError(f"primary row missing required metric {key}: {r}")
            seen = float(r["driver_seen"])
            success = float(r["userspace_success"])
            dropped = float(r["dropped_total"])
            ratio = float(r["capture_success_ratio"])
            if success > seen + 1e-9:
                raise RuntimeError(f"userspace_success > driver_seen: {r}")
            if dropped > seen + 1e-9:
                raise RuntimeError(f"dropped_total > driver_seen: {r}")
            if dropped < -1e-9:
                raise RuntimeError(f"dropped_total < 0: {r}")
            if ratio < -1e-9 or ratio > 1.0 + 1e-9:
                raise RuntimeError(f"capture_success_ratio out of [0,1]: {r}")
            if r.get("dropped_ring_full", "") != "" and r.get("dropped_not_ready", "") != "":
                dropped_breakdown = float(r["dropped_ring_full"]) + float(r["dropped_not_ready"])
                if abs(dropped - dropped_breakdown) > 1e-6:
                    raise RuntimeError(f"dropped_total != dropped breakdown: {r}")

    def collect_invariant_violations(self, rows: List[Dict[str, str]]) -> List[Dict[str, str]]:
        out = []
        for r in rows:
            seen = float(r["driver_seen"]) if r.get("driver_seen") else 0.0
            success = float(r["userspace_success"]) if r.get("userspace_success") else 0.0
            dropped = float(r["dropped_total"]) if r.get("dropped_total") else 0.0
            ratio = float(r["capture_success_ratio"]) if r.get("capture_success_ratio") else 0.0
            if success > seen + 1e-9:
                out.append({"rule": "userspace_success<=driver_seen", **r})
            if dropped > seen + 1e-9:
                out.append({"rule": "dropped_total<=driver_seen", **r})
            if dropped < -1e-9:
                out.append({"rule": "dropped_total>=0", **r})
            if ratio < -1e-9 or ratio > 1.0 + 1e-9:
                out.append({"rule": "capture_success_ratio in [0,1]", **r})
            if r.get("dropped_ring_full", "") != "" and r.get("dropped_not_ready", "") != "":
                dropped_breakdown = float(r["dropped_ring_full"]) + float(r["dropped_not_ready"])
                if abs(dropped - dropped_breakdown) > 1e-6:
                    out.append({"rule": "dropped_total==dropped_ring_full+dropped_not_ready", **r})
        return out

    def write_tsv(self, path: Path, columns: List[str], rows: List[Dict[str, str]]) -> None:
        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=columns, delimiter="\t", extrasaction="ignore")
            w.writeheader()
            for r in rows:
                w.writerow(r)

    def build_summary(self, rows: List[Dict[str, str]]) -> List[Dict[str, str]]:
        grouped: Dict[Tuple[str, str, str, str, str], List[Dict[str, str]]] = {}
        for r in rows:
            k = (r["tool"], r["mode"], r["workload"], r["comparability"], r["throughput_metric"])
            grouped.setdefault(k, []).append(r)

        out: List[Dict[str, str]] = []
        for (tool, mode, workload, comparability, throughput_metric), grp in sorted(grouped.items()):
            rec: Dict[str, str] = {
                "tool": tool,
                "mode": mode,
                "workload": workload,
                "comparability": comparability,
                "throughput_metric": throughput_metric,
                "runs": str(len(grp)),
            }
            for metric in [
                "driver_seen",
                "userspace_success",
                "dropped_total",
                "capture_success_ratio",
                "throughput_value",
            ]:
                vals = [float(r[metric]) for r in grp if r.get(metric, "") != ""]
                if not vals:
                    rec[f"{metric}_median"] = ""
                    rec[f"{metric}_p95"] = ""
                    rec[f"{metric}_min"] = ""
                    rec[f"{metric}_max"] = ""
                    rec[f"{metric}_cv"] = ""
                    continue
                rec[f"{metric}_median"] = f"{statistics.median(vals):.6f}"
                rec[f"{metric}_p95"] = f"{p95(vals):.6f}"
                rec[f"{metric}_min"] = f"{min(vals):.6f}"
                rec[f"{metric}_max"] = f"{max(vals):.6f}"
                rec[f"{metric}_cv"] = f"{cv(vals):.6f}"
            out.append(rec)
        return out

    def build_iteration_delta(self, summary_rows: List[Dict[str, str]]) -> List[Dict[str, str]]:
        baseline_path = Path(self.args.baseline_summary).resolve() if self.args.baseline_summary else None
        baseline_rows: Dict[Tuple[str, str, str, str, str], Dict[str, str]] = {}
        if baseline_path and baseline_path.exists():
            with baseline_path.open("r", newline="") as f:
                reader = csv.DictReader(f, delimiter="\t")
                for row in reader:
                    key = (
                        row.get("tool", ""),
                        row.get("mode", ""),
                        row.get("workload", ""),
                        row.get("comparability", ""),
                        row.get("throughput_metric", ""),
                    )
                    baseline_rows[key] = row

        metrics = [
            "driver_seen_median",
            "userspace_success_median",
            "dropped_total_median",
            "capture_success_ratio_median",
            "throughput_value_median",
        ]
        out: List[Dict[str, str]] = []
        for row in summary_rows:
            key = (
                row.get("tool", ""),
                row.get("mode", ""),
                row.get("workload", ""),
                row.get("comparability", ""),
                row.get("throughput_metric", ""),
            )
            base = baseline_rows.get(key, {})
            for metric in metrics:
                cur_s = row.get(metric, "")
                base_s = base.get(metric, "") if base else ""
                if cur_s == "":
                    continue
                cur_v = float(cur_s)
                base_v = float(base_s) if base_s not in ("", None) else None
                delta = cur_v - base_v if base_v is not None else None
                delta_ratio = (delta / base_v) if (base_v is not None and base_v != 0.0) else None
                out.append(
                    {
                        "iteration": self.args.iteration_name,
                        "tool": row.get("tool", ""),
                        "mode": row.get("mode", ""),
                        "workload": row.get("workload", ""),
                        "comparability": row.get("comparability", ""),
                        "metric": metric.replace("_median", ""),
                        "baseline_median": "" if base_v is None else f"{base_v:.6f}",
                        "current_median": f"{cur_v:.6f}",
                        "delta": "" if delta is None else f"{delta:.6f}",
                        "delta_ratio": "" if delta_ratio is None else f"{delta_ratio:.6f}",
                    }
                )
        return out

    def write_merged_csv(
        self,
        path: Path,
        raw_rows: List[Dict[str, str]],
        primary_rows: List[Dict[str, str]],
        extended_rows: List[Dict[str, str]],
    ) -> None:
        all_keys = set(["table_type"])
        for coll in (raw_rows, primary_rows, extended_rows):
            for r in coll:
                all_keys.update(r.keys())
        columns = ["table_type"] + sorted(k for k in all_keys if k != "table_type")

        with path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=columns)
            w.writeheader()
            for r in raw_rows:
                rr = {"table_type": "raw"}
                rr.update(r)
                w.writerow(rr)
            for r in primary_rows:
                rr = {"table_type": "summary_primary"}
                rr.update(r)
                w.writerow(rr)
            for r in extended_rows:
                rr = {"table_type": "summary_extended"}
                rr.update(r)
                w.writerow(rr)

    def run_legacy_suite(self) -> None:
        self.preflight()
        try:
            total = len(self.modes) * len(self.workloads) * self.args.repeats
            done = 0
            for mode in self.modes:
                for workload in self.workloads:
                    self.warmup(mode, workload)
                    for run_idx in range(1, self.args.repeats + 1):
                        self.run_once(mode, workload, run_idx=run_idx, record=True)
                        done += 1
                        print(f"[progress] {done}/{total}", flush=True)
                        time.sleep(self.args.cooldown_sec)
        finally:
            self.cleanup()

        invariant_violations = self.collect_invariant_violations(self.raw_rows)
        violations_path = self.out_dir / "invariant_violations.tsv"
        self.write_tsv(
            violations_path,
            ["rule"] + RAW_COLUMNS,
            invariant_violations,
        )
        if self.args.strict_invariants:
            self.validate_primary(self.raw_rows)

        raw_path = self.out_dir / "raw_runs.tsv"
        primary_path = self.out_dir / "summary_primary.tsv"
        extended_path = self.out_dir / "summary_extended.tsv"
        delta_path = self.out_dir / "iteration_delta.tsv"
        merged_path = self.out_dir / "unified_merged.csv"

        self.write_tsv(raw_path, RAW_COLUMNS, self.raw_rows)

        primary_raw = [r for r in self.raw_rows if r["comparability"] == "global"]
        extended_raw = list(self.raw_rows)
        primary_summary = self.build_summary(primary_raw)
        extended_summary = self.build_summary(extended_raw)

        self.write_tsv(primary_path, SUMMARY_COLUMNS, primary_summary)
        self.write_tsv(extended_path, SUMMARY_COLUMNS, extended_summary)
        iteration_delta = self.build_iteration_delta(extended_summary)
        self.write_tsv(delta_path, ITERATION_DELTA_COLUMNS, iteration_delta)
        self.write_merged_csv(merged_path, self.raw_rows, primary_summary, extended_summary)

        # Per request: remove nodrop .buf artifacts after benchmark completes.
        for p in self.out_dir.rglob("*.buf"):
            try:
                p.unlink()
            except OSError:
                pass

        print("PASS: unified benchmark completed")
        print(f"raw_runs={raw_path}")
        print(f"summary_primary={primary_path}")
        print(f"summary_extended={extended_path}")
        print(f"iteration_delta={delta_path}")
        print(f"merged_csv={merged_path}")
        print(f"invariant_violations={violations_path}")

    def run(self) -> None:
        if self.args.suite == "lua-overhead":
            run_lua_overhead_suite(self.args)
            return
        self.run_legacy_suite()


def default_path(*candidates: str) -> str:
    for c in candidates:
        if c and Path(c).exists():
            return c
    return candidates[0]


def parse_args() -> argparse.Namespace:
    repo_root = str(Path(__file__).resolve().parents[2])
    build_dir = f"{repo_root}/build"
    legacy_io_default = default_path(
        "/tmp/bpf_super_producer.sh",
        f"{repo_root}/scripts/tests/bpf_super_producer.sh",
    )
    out_dir = f"{repo_root}/bench/unified_capture_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"

    p = argparse.ArgumentParser(description="Unified capture benchmark runner")
    p.add_argument(
        "--suite",
        choices=("legacy", "lua-overhead"),
        default="legacy",
        help="benchmark suite; legacy preserves the existing NoDrop/Sysdig matrix",
    )
    p.add_argument("--repo-root", default=repo_root)
    p.add_argument("--build-dir", default=build_dir)
    p.add_argument("--out-dir", default=out_dir)
    p.add_argument(
        "--repeats",
        type=int,
        default=None,
        help=(
            "recorded repetitions (default: legacy=1, lua-overhead=10); "
            "formal lua-overhead runs require at least 10"
        ),
    )
    p.add_argument("--cooldown-sec", type=float, default=1.0)
    p.add_argument("--seed", type=int, default=20260713)
    p.add_argument("--smoke", action="store_true")
    p.add_argument(
        "--noise-restore-mode",
        choices=("live", "host-clean-snapshot"),
        default="live",
        help=(
            "Guest maintenance-unit restore mode; host-clean-snapshot is "
            "formal-runner-only and requires explicit ownership environment"
        ),
    )
    p.add_argument("--case-retries", type=int, default=0)
    p.add_argument("--sysdig-capture-sec", type=int, default=8)
    p.add_argument("--sysdig-retry", type=int, default=2)
    p.add_argument("--strict-invariants", action="store_true")
    p.add_argument("--iteration-name", default="single")
    p.add_argument("--baseline-summary", default="")
    p.add_argument("--min-free-gb", type=float, default=0.2)
    p.add_argument("--thread-ring-size-mb", type=int, default=8)
    p.add_argument(
        "--modes",
        default="",
        help=(
            "comma-separated selectors: legacy uses tool:mode; lua-overhead "
            "uses baseline,raw,lua-count,lua-selective (subsets require --smoke)"
        ),
    )
    p.add_argument(
        "--workloads",
        default="",
        help=(
            "comma-separated workload selectors; lua-overhead supports "
            "io_super_producer_6s,latency_isolation_off,latency_isolation_on "
            "(subsets require --smoke)"
        ),
    )

    p.add_argument("--nodrop-ebpf-bin", default=f"{build_dir}/nodrop")
    p.add_argument("--nodrop-bpf-ctl", dest="nodrop_bpf_ctl", default=f"{build_dir}/nodrop_bpf_ctl")
    p.add_argument("--nodrop-bpf-ko", dest="nodrop_bpf_ko", default=f"{build_dir}/nodrop_bpf.ko")
    p.add_argument("--sysdig-bin", default="/usr/bin/sysdig")

    p.add_argument(
        "--io-producer",
        default="",
        help="workload executable (lua-overhead defaults to the built C harness)",
    )
    p.add_argument("--nginx-bin", default=f"{repo_root}/benchmark/nginx/nginx_/sbin/nginx")
    p.add_argument("--wrk-bin", default=f"{repo_root}/benchmark/nginx/wrk_/wrk")
    p.add_argument("--redis-server", default=f"{repo_root}/benchmark/redis/redis_/src/redis-server")
    p.add_argument("--redis-benchmark", default=f"{repo_root}/benchmark/redis/redis_/src/redis-benchmark")
    p.add_argument(
        "--lua-count-script",
        default=f"{repo_root}/scripts/lua/syscall_count.lua",
    )
    p.add_argument(
        "--lua-selective-script",
        default=f"{repo_root}/scripts/lua/bench_selective.lua",
    )
    p.add_argument(
        "--latency-isolation-source",
        default=f"{repo_root}/scripts/tests/latency_isolation.c",
    )
    p.add_argument(
        "--latency-isolation-bin",
        default=f"{build_dir}/latency_isolation",
    )
    p.add_argument("--nodrop-monitor-dir", default="/tmp/nodrop")
    p.add_argument("--workload-sec", type=int, default=6)
    p.add_argument("--smoke-workload-sec", type=int, default=2)
    p.add_argument("--producer-workers", type=int, default=4)
    p.add_argument("--producer-block-size", default="4096")
    p.add_argument("--producer-block-count", default="1")
    p.add_argument("--latency-samples", type=int, default=20000)
    p.add_argument("--smoke-latency-samples", type=int, default=1000)
    p.add_argument("--latency-interval-us", type=int, default=1000)
    p.add_argument("--latency-cpu", type=int, default=1)
    p.add_argument("--producer-cpu", type=int, default=0)
    p.add_argument(
        "--producer-error-every",
        type=int,
        default=0,
        help="inject one intentional failing open per N producer loops (0 disables)",
    )
    p.add_argument("--nodrop-ready-timeout-sec", type=float, default=15.0)
    p.add_argument("--nodrop-stop-timeout-sec", type=float, default=180.0)
    p.add_argument("--allow-missing-cgroup-v2", action="store_true")
    p.add_argument("--allow-existing-artifacts", action="store_true")
    p.add_argument("--retain-raw-captures", action="store_true")
    p.add_argument("--accepted-baseline", default="")
    p.add_argument("--write-accepted-baseline", default="")
    p.add_argument("--vm-name", default="")
    p.add_argument("--host-environment", default="")
    p.add_argument("--performance-vm-name", default="nodrop-perf-68")
    p.add_argument("--min-performance-cpus", type=int, default=4)
    p.add_argument("--min-performance-memory-gib", type=float, default=7.5)
    p.add_argument("--source-commit", default="")
    p.add_argument(
        "--source-dirty",
        choices=("0", "1"),
        default="",
        help="host source worktree dirty state; required when Guest copy has no .git",
    )
    p.add_argument("--cc", default=os.environ.get("CC", "cc"))
    p.add_argument("--python-executable", default=sys.executable)
    args = p.parse_args()
    if args.repeats is None:
        args.repeats = 10 if args.suite == "lua-overhead" else 1
    if not args.io_producer:
        args.io_producer = (
            f"{build_dir}/scripts/tests/nodrop_io_bench"
            if args.suite == "lua-overhead"
            else legacy_io_default
        )
    return args


def main() -> int:
    args = parse_args()
    bench = UnifiedBench(args)
    try:
        bench.run()
        return 0
    except Exception as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
