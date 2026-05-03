#!/usr/bin/env python3
"""Disk-output benchmark for sysdig .scap and nodrop formatted .buf."""

import argparse
import csv
import glob
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path
from statistics import mean


def run(cmd, *, timeout=None, check=False):
    proc = subprocess.run(
        [str(c) for c in cmd],
        timeout=timeout,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(str(c) for c in cmd)}\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    return proc


def stop_proc(proc, timeout=10):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate(timeout=5)
    return out or "", err or "", proc.returncode


def write_log(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or "")


def safe_name(name):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name))


def cleanup_path(path):
    path = Path(path)
    if path.is_dir():
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            path.unlink()
        except OSError:
            pass


def cleanup_glob(pattern):
    for path in glob.glob(str(pattern)):
        cleanup_path(path)


def dir_size(path):
    path = Path(path)
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    total = 0
    for item in path.rglob("*"):
        if item.is_file():
            total += item.stat().st_size
    return total


def glob_size(pattern):
    total = 0
    for path in glob.glob(str(pattern)):
        total += dir_size(path)
    return total


def stop_nginx(args):
    run([args.nginx_bin, "-s", "quit"], timeout=5)


def stop_redis():
    run(["pkill", "-x", "redis-server"], timeout=5)


def parse_producer_loops(text):
    match = re.search(r"producer_loops=([0-9]+)", text)
    if not match:
        raise RuntimeError(f"failed to parse producer loops:\n{text}")
    return int(match.group(1))


def parse_wrk_rate(text):
    match = re.search(r"Requests/sec:\s*([0-9.]+)", text)
    if not match:
        raise RuntimeError(f"failed to parse wrk rate:\n{text}")
    return float(match.group(1))


def parse_redis_rate(text):
    rates = [float(v) for v in re.findall(r":\s*([0-9.]+)\s+requests per second", text)]
    if not rates:
        raise RuntimeError(f"failed to parse redis rate:\n{text}")
    return mean(rates)


def parse_storm_rate(text):
    total = re.search(r"storm_syscalls=([0-9]+)", text)
    rate = re.search(r"storm_syscalls_per_sec=([0-9.]+)", text)
    if not total or not rate:
        raise RuntimeError(f"failed to parse syscall storm output:\n{text}")
    return int(total.group(1)), float(rate.group(1))


def run_io(args):
    proc = run(
        [
            args.producer,
            args.workload_sec,
            args.producer_workers,
            args.producer_block_size,
            args.producer_block_count,
        ],
        timeout=args.workload_sec + 30,
    )
    text = proc.stdout + "\n" + proc.stderr
    if proc.returncode != 0:
        raise RuntimeError(f"io workload failed:\n{text}")
    loops = parse_producer_loops(text)
    return loops, loops / float(args.workload_sec), "loops/sec"


def run_syscall_storm(args):
    proc = run(
        [
            args.syscall_storm_bin,
            args.workload_sec,
            args.syscall_storm_workers,
        ],
        timeout=args.workload_sec + 30,
    )
    text = proc.stdout + "\n" + proc.stderr
    if proc.returncode != 0:
        raise RuntimeError(f"syscall storm failed:\n{text}")
    total, rate = parse_storm_rate(text)
    return total, rate, "syscalls/sec"


def run_nginx(args):
    stop_nginx(args)
    try:
        proc = run([args.nginx_bin, "-g", "user root;"], timeout=5)
        if proc.returncode != 0:
            raise RuntimeError(f"nginx start failed:\n{proc.stdout}\n{proc.stderr}")
        time.sleep(1.0)
        proc = run(
            [
                args.wrk_bin,
                "-t",
                args.nginx_wrk_threads,
                "-c",
                args.nginx_wrk_connections,
                "-d",
                f"{args.workload_sec}s",
                args.nginx_url,
            ],
            timeout=args.workload_sec + 30,
        )
        text = proc.stdout + "\n" + proc.stderr
        if proc.returncode != 0:
            raise RuntimeError(f"wrk failed:\n{text}")
        rate = parse_wrk_rate(text)
        return rate * args.workload_sec, rate, "requests/sec"
    finally:
        stop_nginx(args)


def run_redis(args):
    stop_redis()
    try:
        proc = run(
            [
                args.redis_server,
                "--port",
                args.redis_port,
                "--save",
                "",
                "--appendonly",
                "no",
                "--daemonize",
                "yes",
            ],
            timeout=10,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"redis-server start failed:\n{proc.stdout}\n{proc.stderr}")
        time.sleep(1.0)
        proc = run(
            [
                args.redis_benchmark,
                "-h",
                "127.0.0.1",
                "-p",
                args.redis_port,
                "-q",
                "-n",
                args.redis_requests,
                "-c",
                args.redis_clients,
                "-t",
                args.redis_tests,
            ],
            timeout=180,
        )
        text = proc.stdout + "\n" + proc.stderr
        if proc.returncode != 0:
            raise RuntimeError(f"redis-benchmark failed:\n{text}")
        rate = parse_redis_rate(text)
        tests = len([t for t in str(args.redis_tests).split(",") if t.strip()])
        return int(args.redis_requests) * tests, rate, "requests/sec"
    finally:
        stop_redis()


def run_workload(args, workload):
    if workload == "syscall_storm":
        return run_syscall_storm(args)
    if workload == "io":
        return run_io(args)
    if workload == "nginx":
        return run_nginx(args)
    if workload == "redis":
        return run_redis(args)
    raise RuntimeError(f"unknown workload: {workload}")


def parse_sysdig_stats(text):
    seen = re.search(r"Driver Events:\s*([0-9]+)", text)
    success = re.search(r"Captured Events:\s*([0-9]+)", text)
    drops = re.search(r"Driver Drops:\s*([0-9]+)", text)
    if not seen or not success:
        raise RuntimeError(f"failed to parse sysdig stats:\n{text}")
    seen_i = int(seen.group(1))
    success_i = int(success.group(1))
    drops_i = int(drops.group(1)) if drops else max(0, seen_i - success_i)
    return seen_i, success_i, drops_i, success_i / float(seen_i) if seen_i else 0.0


def parse_scap_open_stats(text):
    seen = re.search(r"Seen by driver \(kernel side events\):\s*([0-9]+)", text)
    success = re.search(r"Number of `SCAP_SUCCESS` \(events correctly captured\):\s*([0-9]+)", text)
    drops = re.search(r"^\[1\]\s+n_drops:\s*([0-9]+)", text, flags=re.MULTILINE)
    if not seen or not success:
        raise RuntimeError(f"failed to parse scap-open stats:\n{text}")
    seen_i = int(seen.group(1))
    success_i = int(success.group(1))
    drops_i = int(drops.group(1)) if drops else max(0, seen_i - success_i)
    return seen_i, success_i, drops_i, success_i / float(seen_i) if seen_i else 0.0


def parse_nodrop_stats(text):
    match = re.search(
        r"nodrop-final stats seen=([0-9]+) emitted=([0-9]+) dropped=([0-9]+) "
        r"dropped_ring_full=([0-9]+) dropped_not_ready=([0-9]+) skipped=([0-9]+) "
        r"isolated=([0-9]+).*drop_output_full=([0-9]+)",
        text,
    )
    if not match:
        raise RuntimeError(f"failed to parse nodrop stats:\n{text}")
    seen, emitted, dropped, ring_full, not_ready, skipped, isolated, output_full = map(
        int, match.groups()
    )
    return seen, emitted, dropped, ring_full, not_ready, skipped, isolated, output_full


def parse_nodrop_hybrid_status(text):
    match = re.search(
        r"nodrop-hybrid-status-final seen=([0-9]+) emitted=([0-9]+) dropped=([0-9]+) "
        r"dropped_ring_full=([0-9]+) dropped_not_ready=([0-9]+)",
        text,
    )
    if not match:
        return None
    return tuple(map(int, match.groups()))


def run_sysdig(args, mode, workload, run_idx):
    log_dir = args.out_dir / "logs" / safe_name(workload) / f"sysdig_{mode}_run{run_idx}"
    log_dir.mkdir(parents=True, exist_ok=True)
    scap = args.out_dir / f"tmp_sysdig_{mode}_{workload}_{run_idx}.scap"
    cleanup_path(scap)
    cleanup_glob(str(scap) + "*")

    cmd = [args.sysdig_bin]
    if mode == "bpf":
        if args.sysdig_bpf_probe:
            cmd.append(f"-B{args.sysdig_bpf_probe}")
        else:
            cmd.append("--bpf")
    cmd += ["-q", "-v", "-M", args.capture_sec]
    if int(args.sysdig_file_size_mb) > 0:
        cmd += ["-C", args.sysdig_file_size_mb, "-W", args.sysdig_file_count]
    cmd += ["-w", scap]

    proc = subprocess.Popen(
        [str(c) for c in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={k: v for k, v in os.environ.items() if k != "DEBUG"},
    )
    time.sleep(1.0)
    try:
        units, throughput, metric = run_workload(args, workload)
        out, err, rc = stop_proc(proc, timeout=int(args.capture_sec) + 20)
        text = out + "\n" + err
        write_log(log_dir / "sysdig.stdout.log", out)
        write_log(log_dir / "sysdig.stderr.log", err)
        output_bytes = glob_size(str(scap) + "*")
        if rc not in (0, -signal.SIGINT):
            raise RuntimeError(text.strip() or f"sysdig exited with rc={rc}")
        seen, success, drops, ratio = parse_sysdig_stats(text)
        return {
            "workload_units": units,
            "throughput_per_sec": throughput,
            "throughput_metric": metric,
            "seen": seen,
            "success": success,
            "dropped": drops,
            "loss_gap": max(0, seen - success),
            "delivery_ratio": ratio,
            "output_bytes": output_bytes,
        }
    finally:
        cleanup_glob(str(scap) + "*")
        run(["rmmod", "scap"])
        run(["rmmod", "sysdig_probe"])


def run_scap_open_bpf(args, workload, run_idx):
    log_dir = args.out_dir / "logs" / safe_name(workload) / f"sysdig_bpf_run{run_idx}"
    log_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        args.scap_open,
        "--bpf",
        args.scap_bpf_probe,
        "--buffer_dim",
        args.sysdig_bpf_buffer_dim,
    ]
    proc = subprocess.Popen(
        [str(c) for c in cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={k: v for k, v in os.environ.items() if k != "DEBUG"},
    )
    time.sleep(1.0)
    try:
        units, throughput, metric = run_workload(args, workload)
        out, err, rc = stop_proc(proc, timeout=int(args.capture_sec) + 20)
        text = out + "\n" + err
        write_log(log_dir / "scap-open.stdout.log", out)
        write_log(log_dir / "scap-open.stderr.log", err)
        if rc not in (0, -signal.SIGINT):
            raise RuntimeError(text.strip() or f"scap-open exited with rc={rc}")
        seen, success, drops, ratio = parse_scap_open_stats(text)
        return {
            "workload_units": units,
            "throughput_per_sec": throughput,
            "throughput_metric": metric,
            "seen": seen,
            "success": success,
            "dropped": drops,
            "loss_gap": max(0, seen - success),
            "delivery_ratio": ratio,
            "output_bytes": 0,
        }
    finally:
        run(["pkill", "-f", "scap-open"])


def run_nodrop(args, workload, run_idx, mode_label="nodrop-hybrid-full-buf"):
    safe_mode = safe_name(mode_label)
    log_dir = args.out_dir / "logs" / safe_name(workload) / f"{safe_mode}_run{run_idx}"
    log_dir.mkdir(parents=True, exist_ok=True)
    output_dir = args.out_dir / f"tmp_{safe_mode}_{workload}_{run_idx}"
    monitor_dir = Path(args.nodrop_monitor_dir)
    stats_file = log_dir / "nodrop_stats.env"
    cleanup_path(output_dir)
    cleanup_path(monitor_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    monitor_dir.mkdir(parents=True, exist_ok=True)
    run(["rmmod", "nodrop_hybrid"])
    run(["insmod", args.nodrop_hybrid_ko], check=True)

    cmd = [
        args.nodrop_bin,
        "--live",
        "--duration-sec",
        args.capture_sec,
        "--hybrid-threadlet-full-enable",
        "1",
        "--thread-ring-size-mb",
        args.nodrop_thread_ring_size_mb,
        "--output",
        output_dir,
        "--format",
        "text",
        "--data-format",
        "text-plain",
        "--stats-file",
        stats_file,
    ]
    proc = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    try:
        units, throughput, metric = run_workload(args, workload)
        out, err, rc = stop_proc(proc, timeout=int(args.capture_sec) + args.nodrop_stop_timeout_sec)
        text = out + "\n" + err
        write_log(log_dir / "nodrop.stdout.log", out)
        write_log(log_dir / "nodrop.stderr.log", err)
        output_bytes = dir_size(output_dir) + dir_size(monitor_dir)
        if rc not in (0, -signal.SIGINT):
            raise RuntimeError(text.strip() or f"nodrop exited with rc={rc}")
        seen, emitted, dropped, ring_full, not_ready, skipped, isolated, output_full = parse_nodrop_stats(text)
        hybrid_status = parse_nodrop_hybrid_status(text)
        drain_match = re.search(r"nodrop-hybrid-drain-final events=([0-9]+)(?: lost=([0-9]+))?", text)
        success = int(drain_match.group(1)) if drain_match else emitted
        drain_lost = int(drain_match.group(2) or 0) if drain_match else 0
        if hybrid_status:
            _status_seen, _status_emitted, status_dropped, status_ring_full, status_not_ready = hybrid_status
            dropped_total = dropped + status_dropped + drain_lost
            ring_full_total = ring_full + status_ring_full + drain_lost
            not_ready_total = not_ready + status_not_ready
        else:
            dropped_total = dropped + drain_lost
            ring_full_total = ring_full + drain_lost
            not_ready_total = not_ready
        return {
            "workload_units": units,
            "throughput_per_sec": throughput,
            "throughput_metric": metric,
            "seen": seen,
            "success": success,
            "dropped": dropped_total,
            "loss_gap": max(0, seen - success),
            "delivery_ratio": success / float(seen) if seen else 0.0,
            "output_bytes": output_bytes,
            "dropped_ring_full": ring_full_total,
            "dropped_not_ready": not_ready_total,
            "skipped": skipped,
            "isolated": isolated,
            "drop_output_full": output_full,
        }
    finally:
        cleanup_path(output_dir)
        cleanup_path(monitor_dir)
        run(["rmmod", "nodrop_hybrid"])
        for path in Path("/tmp/nodrop_bpf").glob("*.buf"):
            cleanup_path(path)


def error_row(exc):
    return {
        "workload_units": "",
        "throughput_per_sec": "",
        "throughput_metric": "",
        "seen": "",
        "success": "",
        "dropped": "",
        "loss_gap": "",
        "delivery_ratio": "",
        "output_bytes": "",
        "dropped_ring_full": "",
        "dropped_not_ready": "",
        "skipped": "",
        "isolated": "",
        "drop_output_full": "",
        "error": str(exc).replace("\n", " ")[:700],
    }


def write_csv(path, rows, fields):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def write_markdown(path, rows, fields):
    with path.open("w") as f:
        f.write("| " + " | ".join(fields) + " |\n")
        f.write("| " + " | ".join(["---"] * len(fields)) + " |\n")
        for row in rows:
            values = []
            for field in fields:
                value = row.get(field, "")
                if isinstance(value, float):
                    if field == "delivery_ratio":
                        values.append(f"{value:.6f}")
                    else:
                        values.append(f"{value:.2f}")
                else:
                    values.append(str(value))
            f.write("| " + " | ".join(values) + " |\n")


def main():
    repo = Path(__file__).resolve().parents[2]
    default_out = repo / "bench" / f"disk_output_{time.strftime('%Y%m%d_%H%M%S')}"
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=default_out)
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--workloads", default="io,nginx,redis")
    parser.add_argument("--modes", default="sysdig-kmod,sysdig-bpf,nodrop-hybrid-full-buf")
    parser.add_argument("--workload-sec", type=int, default=6)
    parser.add_argument("--capture-sec", type=int, default=8)
    parser.add_argument("--producer", type=Path, default=repo / "scripts/tests/bpf_super_producer.sh")
    parser.add_argument("--producer-workers", type=int, default=4)
    parser.add_argument("--producer-block-size", default="4096")
    parser.add_argument("--producer-block-count", default="1")
    parser.add_argument("--syscall-storm-bin", type=Path, default=repo / "build/syscall_storm")
    parser.add_argument("--syscall-storm-workers", type=int, default=4)
    parser.add_argument("--nginx-bin", type=Path, default=repo / "benchmark/nginx/nginx_/sbin/nginx")
    parser.add_argument("--wrk-bin", type=Path, default=repo / "benchmark/nginx/wrk_/wrk")
    parser.add_argument("--nginx-url", default="http://127.0.0.1:8089/test.html")
    parser.add_argument("--nginx-wrk-threads", type=int, default=4)
    parser.add_argument("--nginx-wrk-connections", type=int, default=200)
    parser.add_argument("--redis-server", type=Path, default=repo / "benchmark/redis/redis_/src/redis-server")
    parser.add_argument("--redis-benchmark", type=Path, default=repo / "benchmark/redis/redis_/src/redis-benchmark")
    parser.add_argument("--redis-port", type=int, default=6379)
    parser.add_argument("--redis-requests", type=int, default=300000)
    parser.add_argument("--redis-clients", type=int, default=100)
    parser.add_argument("--redis-tests", default="get,set")
    parser.add_argument("--sysdig-bin", type=Path, default=Path("/usr/bin/sysdig"))
    parser.add_argument("--sysdig-file-size-mb", default="512")
    parser.add_argument("--sysdig-file-count", default="2")
    parser.add_argument(
        "--sysdig-bpf-probe",
        type=Path,
        default=Path("/root/sysdig/build-nodrop-bench/driver/bpf/probe.o"),
    )
    parser.add_argument(
        "--scap-open",
        type=Path,
        default=Path("/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open"),
    )
    parser.add_argument(
        "--scap-bpf-probe",
        type=Path,
        default=Path("/root/sysdig/build-nodrop-bench/driver/bpf/probe.o"),
    )
    parser.add_argument("--sysdig-bpf-buffer-dim", default="8388608")
    parser.add_argument("--nodrop-bin", type=Path, default=repo / "build/bpf_framework/nodrop")
    parser.add_argument(
        "--nodrop-hybrid-ko",
        type=Path,
        default=repo / "build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko",
    )
    parser.add_argument("--nodrop-thread-ring-size-mb", default="8")
    parser.add_argument("--nodrop-stop-timeout-sec", type=int, default=180)
    parser.add_argument("--nodrop-monitor-dir", default="/tmp/nodrop")
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    if "syscall_storm" in args.workloads.split(","):
        src = repo / "scripts/tests/syscall_storm.c"
        if not args.syscall_storm_bin.exists() or src.stat().st_mtime > args.syscall_storm_bin.stat().st_mtime:
            args.syscall_storm_bin.parent.mkdir(parents=True, exist_ok=True)
            run(["gcc", "-O2", "-Wall", "-Wextra", str(src), "-o", str(args.syscall_storm_bin)], check=True)
    workloads = [w.strip() for w in args.workloads.split(",") if w.strip()]
    mode_aliases = {
        "nodrop-bpf": "nodrop-bpf",
        "nodrop-hybrid-full-buf": "nodrop-bpf",
    }
    modes = [mode_aliases.get(m.strip(), m.strip()) for m in args.modes.split(",") if m.strip()]

    run(["rmmod", "nodrop_hybrid"])
    run(["rmmod", "scap"])
    run(["rmmod", "sysdig_probe"])
    stop_nginx(args)
    stop_redis()
    cleanup_path(args.nodrop_monitor_dir)

    rows = []
    for workload in workloads:
        for mode in modes:
            for run_idx in range(1, args.repeats + 1):
                print(f"[run] workload={workload} mode={mode} run={run_idx}", flush=True)
                row = {
                    "workload": workload,
                    "mode": mode,
                    "run": run_idx,
                    "status": "ok",
                    "error": "",
                }
                try:
                    if mode == "sysdig-kmod":
                        metrics = run_sysdig(args, "kmod", workload, run_idx)
                    elif mode == "sysdig-bpf":
                        if args.scap_open and args.scap_open.exists() and args.scap_bpf_probe.exists():
                            metrics = run_scap_open_bpf(args, workload, run_idx)
                        else:
                            metrics = run_sysdig(args, "bpf", workload, run_idx)
                    elif mode == "nodrop-bpf":
                        metrics = run_nodrop(args, workload, run_idx, mode)
                    else:
                        raise RuntimeError(f"unknown mode: {mode}")
                    row.update(metrics)
                except Exception as exc:
                    row["status"] = "fail"
                    row.update(error_row(exc))
                rows.append(row)
                time.sleep(1.0)

    fields = [
        "workload",
        "mode",
        "run",
        "status",
        "workload_units",
        "throughput_per_sec",
        "throughput_metric",
        "seen",
        "success",
        "dropped",
        "loss_gap",
        "delivery_ratio",
        "output_bytes",
        "dropped_ring_full",
        "dropped_not_ready",
        "skipped",
        "isolated",
        "drop_output_full",
        "error",
    ]
    write_csv(args.out_dir / "raw_results.csv", rows, fields)
    write_markdown(args.out_dir / "raw_results.md", rows, fields)
    print(f"[done] {args.out_dir}")

    run(["rmmod", "nodrop_hybrid"])
    run(["rmmod", "scap"])
    run(["rmmod", "sysdig_probe"])
    stop_nginx(args)
    stop_redis()


if __name__ == "__main__":
    main()
