#!/usr/bin/env python3
"""Unified benchmark for nodrop eBPF/kmod and sysdig kmod/bpf.

Outputs:
  - raw_runs.tsv
  - summary_primary.tsv
  - summary_extended.tsv
  - unified_merged.csv
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import math
import os
import re
import shlex
import signal
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


RAW_COLUMNS = [
    "run_ts",
    "tool",
    "mode",
    "workload",
    "run_idx",
    "comparability",
    "driver_seen",
    "userspace_success",
    "dropped_total",
    "capture_success_ratio",
    "throughput_metric",
    "throughput_value",
    "skipped",
    "isolated",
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
        self.nodrop_ko = Path(args.nodrop_ko).resolve()
        self.nodrop_ctrl = Path(args.nodrop_ctrl).resolve()
        self.sysdig_bin = Path(args.sysdig_bin).resolve()
        self.io_producer = Path(args.io_producer).resolve()
        self.nginx_bin = Path(args.nginx_bin).resolve()
        self.wrk_bin = Path(args.wrk_bin).resolve()
        self.redis_server = Path(args.redis_server).resolve()
        self.redis_benchmark = Path(args.redis_benchmark).resolve()
        self.raw_rows: List[Dict[str, str]] = []

        self.modes = [
            Mode("sysdig", "kmod", "global"),
            Mode("sysdig", "bpf", "global"),
            Mode("nodrop_kmodule", "kmod", "global"),
            Mode("nodrop_ebpf", "noiso", "global"),
            Mode("nodrop_ebpf", "iso", "global"),
            Mode("nodrop_ebpf", "strict", "targeted"),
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

    def preflight(self) -> None:
        required = [
            self.nodrop_ebpf_bin,
            self.nodrop_ko,
            self.nodrop_ctrl,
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

    def cleanup(self) -> None:
        try:
            run_cmd([str(self.nginx_bin), "-s", "quit"], check=False)
        except Exception:
            pass
        run_cmd(["pkill", "-x", "redis-server"], check=False)
        run_cmd(["pkill", "-x", "nodrop"], check=False)
        run_cmd(["pkill", "-f", "scap-open"], check=False)
        run_cmd(["rmmod", "nodrop"], check=False)
        run_cmd(["rmmod", "scap"], check=False)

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
                    timeout=30,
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

    def _start_nodrop_ebpf_collector(self, mode: str, target_pid: Optional[int]) -> subprocess.Popen:
        cmd = [
            str(self.nodrop_ebpf_bin),
            "--live",
            "--drop-policy",
            "prefer-detail",
            "--data-snaplen",
            "80",
            "--output",
            str(self.out_dir),
            "--duration-sec",
            "0",
        ]
        if mode == "noiso":
            cmd += ["--thread-isolation-enable", "0", "--strict-thread-isolation-enable", "0"]
        elif mode == "iso":
            cmd += ["--thread-isolation-enable", "1", "--strict-thread-isolation-enable", "0"]
        elif mode == "strict":
            if target_pid is None:
                raise RuntimeError("strict mode requires target pid")
            cmd += [
                "--pid",
                str(target_pid),
                "--thread-isolation-enable",
                "1",
                "--strict-thread-isolation-enable",
                "1",
                "--isolation-channels",
                "8",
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
            r"nodrop-final stats seen=(\d+) emitted=(\d+) dropped=(\d+) skipped=(\d+) isolated=(\d+)",
            stderr_text,
        )
        if not m:
            raise RuntimeError(f"missing nodrop-final stats line:\n{stderr_text}")
        seen = int(m.group(1))
        emitted = int(m.group(2))
        dropped = int(m.group(3))
        skipped = int(m.group(4))
        isolated = int(m.group(5))
        ratio = (float(emitted) / float(seen)) if seen > 0 else 0.0
        return {
            "driver_seen": float(seen),
            "userspace_success": float(emitted),
            "dropped_total": float(dropped),
            "capture_success_ratio": ratio,
            "skipped": float(skipped),
            "isolated": float(isolated),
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
            collector = self._start_nodrop_ebpf_collector(mode, None)
            time.sleep(1.0)
            throughput = self.run_workload_sync(workload)
            _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            stats = self._parse_nodrop_stats(err)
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
            collector = self._start_nodrop_ebpf_collector("strict", wp.pid)
            wout, _ = wp.communicate(timeout=25)
            _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            throughput = self._parse_io_loops(wout)
            stats = self._parse_nodrop_stats(err)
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
                collector = self._start_nodrop_ebpf_collector("strict", wp.pid)
                wout, _ = wp.communicate(timeout=25)
                _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            finally:
                run_cmd([str(self.nginx_bin), "-s", "quit"], check=False)
            throughput = self._parse_wrk_rps(wout)
            stats = self._parse_nodrop_stats(err)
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
                collector = self._start_nodrop_ebpf_collector("strict", wp.pid)
                wout, _ = wp.communicate(timeout=35)
                _, err = self._stop_proc_sigint(collector, timeout_sec=20)
            finally:
                run_cmd(["pkill", "-x", "redis-server"], check=False)
            throughput = self._parse_redis_avg_rps(wout)
            stats = self._parse_nodrop_stats(err)
            stats["throughput_value"] = throughput
            return stats

        raise RuntimeError(f"unsupported strict workload: {workload.name}")

    def run_nodrop_kmodule(self, workload: Workload) -> Dict[str, Optional[float]]:
        run_cmd(["insmod", str(self.nodrop_ko)], check=False)
        run_cmd([str(self.nodrop_ctrl), "clear-stat"], check=False)
        run_cmd([str(self.nodrop_ctrl), "start"], check=True)
        throughput = self.run_workload_sync(workload)
        run_cmd([str(self.nodrop_ctrl), "stop"], check=False)
        stat = run_cmd([str(self.nodrop_ctrl), "stat"], check=True)
        run_cmd(["rmmod", "nodrop"], check=False)

        m = re.search(r"(\d+)\s+(\d+)\s+(\d+)\s*$", stat.stdout, flags=re.MULTILINE)
        if not m:
            raise RuntimeError(f"failed to parse nodrop ctrl stat:\n{stat.stdout}\n{stat.stderr}")
        n_evts = int(m.group(1))
        drop_evts = int(m.group(2))
        drop_unsolved = int(m.group(3))
        solved = max(0, n_evts - drop_unsolved)
        ratio = (float(solved) / float(n_evts)) if n_evts > 0 else 0.0
        return {
            "driver_seen": float(n_evts),
            "userspace_success": float(solved),
            "dropped_total": float(drop_evts),
            "capture_success_ratio": ratio,
            "skipped": float(drop_unsolved),
            "isolated": None,
            "timeouts": None,
            "next_calls": None,
            "bytes": None,
            "throughput_value": throughput,
        }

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
            "capture_success_ratio": ratio,
            "skipped": None,
            "isolated": None,
            "timeouts": None,
            "next_calls": None,
            "bytes": scap_bytes,
            "throughput_value": throughput,
        }

    def warmup(self, mode: Mode, workload: Workload) -> None:
        print(f"[warmup] {mode.tool}:{mode.mode} x {workload.name}", flush=True)
        self.run_once(mode, workload, run_idx=0, record=False)
        time.sleep(self.args.cooldown_sec)

    def run_once(self, mode: Mode, workload: Workload, run_idx: int, record: bool = True) -> None:
        print(f"[run] {mode.tool}:{mode.mode} x {workload.name} (#{run_idx})", flush=True)
        self.cleanup()
        start_ts = dt.datetime.utcnow().isoformat(timespec="seconds") + "Z"

        attempt = 0
        while True:
            attempt += 1
            try:
                if mode.tool == "nodrop_ebpf":
                    metrics = self.run_nodrop_ebpf(mode.mode, workload)
                elif mode.tool == "nodrop_kmodule":
                    metrics = self.run_nodrop_kmodule(workload)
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
            "tool": mode.tool,
            "mode": mode.mode,
            "workload": workload.name,
            "run_idx": str(run_idx),
            "comparability": mode.comparability,
            "throughput_metric": workload.throughput_metric,
            "notes": "",
        }
        for col in ["driver_seen", "userspace_success", "dropped_total", "capture_success_ratio", "throughput_value", "skipped", "isolated", "timeouts", "next_calls", "bytes"]:
            val = metrics.get(col)
            row[col] = "" if val is None else f"{val:.6f}"
        self.raw_rows.append(row)

        if mode.tool == "nodrop_ebpf":
            for p in self.out_dir.glob("*.buf"):
                try:
                    p.unlink()
                except OSError:
                    pass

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

    def run(self) -> None:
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
        merged_path = self.out_dir / "unified_merged.csv"

        self.write_tsv(raw_path, RAW_COLUMNS, self.raw_rows)

        primary_raw = [r for r in self.raw_rows if r["comparability"] == "global"]
        extended_raw = list(self.raw_rows)
        primary_summary = self.build_summary(primary_raw)
        extended_summary = self.build_summary(extended_raw)

        self.write_tsv(primary_path, SUMMARY_COLUMNS, primary_summary)
        self.write_tsv(extended_path, SUMMARY_COLUMNS, extended_summary)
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
        print(f"merged_csv={merged_path}")
        print(f"invariant_violations={violations_path}")


def default_path(*candidates: str) -> str:
    for c in candidates:
        if c and Path(c).exists():
            return c
    return candidates[0]


def parse_args() -> argparse.Namespace:
    repo_root = "/root/bpf2/nodrop_bpf"
    build_dir = "/root/bpf2/nodrop_bpf/build"
    io_default = default_path("/tmp/bpf_super_producer.sh", f"{repo_root}/scripts/tests/bpf_super_producer.sh")
    out_dir = f"/root/bpf2/bench/unified_capture_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"

    p = argparse.ArgumentParser(description="Unified capture benchmark runner")
    p.add_argument("--repo-root", default=repo_root)
    p.add_argument("--build-dir", default=build_dir)
    p.add_argument("--out-dir", default=out_dir)
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--cooldown-sec", type=float, default=1.0)
    p.add_argument("--sysdig-capture-sec", type=int, default=8)
    p.add_argument("--sysdig-retry", type=int, default=2)
    p.add_argument("--strict-invariants", action="store_true")
    p.add_argument(
        "--modes",
        default="",
        help="comma-separated mode selectors in tool:mode format, e.g. nodrop_ebpf:strict,sysdig:kmod",
    )

    p.add_argument("--nodrop-ebpf-bin", default=f"{build_dir}/bpf_framework/nodrop")
    p.add_argument("--nodrop-ko", default=f"{build_dir}/nodrop.ko")
    p.add_argument("--nodrop-ctrl", default=f"{build_dir}/scripts/ctrl/ctrl")

    p.add_argument("--sysdig-bin", default="/usr/bin/sysdig")

    p.add_argument("--io-producer", default=io_default)
    p.add_argument("--nginx-bin", default=f"{repo_root}/benchmark/nginx/nginx_/sbin/nginx")
    p.add_argument("--wrk-bin", default=f"{repo_root}/benchmark/nginx/wrk_/wrk")
    p.add_argument("--redis-server", default=f"{repo_root}/benchmark/redis/redis_/src/redis-server")
    p.add_argument("--redis-benchmark", default=f"{repo_root}/benchmark/redis/redis_/src/redis-benchmark")
    return p.parse_args()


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
