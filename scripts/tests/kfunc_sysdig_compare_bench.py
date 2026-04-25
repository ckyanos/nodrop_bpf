#!/usr/bin/env python3
"""Small 3-run comparison for sysdig kmod, sysdig bpf, and nodrop hybrid-full."""

import argparse
import csv
import datetime as dt
import json
import os
import re
import signal
import shutil
import subprocess
import time
from pathlib import Path
from statistics import mean, median


def run(cmd, *, cwd=None, timeout=None, check=False):
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        timeout=timeout,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}"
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


def parse_producer_loops(text):
    match = re.search(r"producer_loops=([0-9]+)", text)
    if not match:
        raise RuntimeError(f"failed to parse producer loops:\n{text}")
    return int(match.group(1))


def parse_wrk_requests_per_sec(text):
    match = re.search(r"Requests/sec:\s*([0-9.]+)", text)
    if not match:
        raise RuntimeError(f"failed to parse wrk requests/sec:\n{text}")
    return float(match.group(1))


def parse_redis_requests_per_sec(text):
    rates = [float(v) for v in re.findall(r":\s*([0-9.]+)\s+requests per second", text)]
    if not rates:
        raise RuntimeError(f"failed to parse redis-benchmark requests/sec:\n{text}")
    return mean(rates)


def stop_nginx(nginx_bin):
    run([str(nginx_bin), "-s", "quit"], timeout=5)


def stop_redis():
    run(["pkill", "-x", "redis-server"], timeout=5)


def safe_name(name):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name))


def run_log_dir(args, workload, mode, run_idx):
    path = args.out_dir / "logs" / safe_name(workload) / f"{safe_name(mode)}_run{run_idx}"
    path.mkdir(parents=True, exist_ok=True)
    return path


def write_text_log(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or "")


def read_env_stats(path):
    stats = {}
    if not path.exists():
        return stats
    for line in path.read_text().splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        stats[key.strip()] = value.strip()
    return stats


def int_stat(stats, key, default=0):
    try:
        return int(stats.get(key, default))
    except (TypeError, ValueError):
        return default


def cleanup_large_event_logs(*paths):
    for path in paths:
        if not path:
            continue
        path = Path(path)
        if path.is_dir():
            shutil.rmtree(path, ignore_errors=True)
        else:
            try:
                path.unlink()
            except OSError:
                pass


def cleanup_global_runtime_logs():
    for path in Path("/tmp/nodrop_bpf").glob("*.buf"):
        cleanup_large_event_logs(path)


def run_io_super_producer(args):
    duration_sec = args.workload_sec
    producer = args.producer
    proc = run(
        [
            str(producer),
            str(duration_sec),
            str(args.producer_workers),
            str(args.producer_block_size),
            str(args.producer_block_count),
        ],
        timeout=duration_sec + 20,
    )
    text = proc.stdout + "\n" + proc.stderr
    if proc.returncode != 0:
        raise RuntimeError(f"workload failed:\n{text}")
    loops = parse_producer_loops(text)
    return loops, loops / float(duration_sec), "loops/sec"


def run_nginx_wrk(args):
    stop_nginx(args.nginx_bin)
    proc = None
    try:
        proc = run([str(args.nginx_bin), "-g", "user root;"], timeout=5)
        if proc.returncode != 0:
            raise RuntimeError(f"nginx start failed:\n{proc.stdout}\n{proc.stderr}")
        time.sleep(1.0)
        cmd = [
            str(args.wrk_bin),
            "-t",
            str(args.nginx_wrk_threads),
            "-c",
            str(args.nginx_wrk_connections),
            "-d",
            f"{args.workload_sec}s",
            args.nginx_url,
        ]
        proc = run(cmd, timeout=args.workload_sec + 20)
        text = proc.stdout + "\n" + proc.stderr
        if proc.returncode != 0:
            raise RuntimeError(f"wrk failed:\n{text}")
        rate = parse_wrk_requests_per_sec(text)
        return rate * args.workload_sec, rate, "requests/sec"
    finally:
        stop_nginx(args.nginx_bin)


def run_redis_benchmark(args):
    stop_redis()
    try:
        proc = run(
            [
                str(args.redis_server),
                "--port",
                str(args.redis_port),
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
                str(args.redis_benchmark),
                "-h",
                "127.0.0.1",
                "-p",
                str(args.redis_port),
                "-q",
                "-n",
                str(args.redis_requests),
                "-c",
                str(args.redis_clients),
                "-t",
                args.redis_tests,
            ],
            timeout=120,
        )
        text = proc.stdout + "\n" + proc.stderr
        if proc.returncode != 0:
            raise RuntimeError(f"redis-benchmark failed:\n{text}")
        rate = parse_redis_requests_per_sec(text)
        test_count = len([t for t in args.redis_tests.split(",") if t.strip()])
        return args.redis_requests * test_count, rate, "requests/sec"
    finally:
        stop_redis()


def run_workload(args, workload):
    if workload == "io_super_producer_6s":
        return run_io_super_producer(args)
    if workload == "nginx_wrk_6s":
        return run_nginx_wrk(args)
    if workload == "redis_benchmark_300k":
        return run_redis_benchmark(args)
    raise RuntimeError(f"unknown workload: {workload}")


def parse_sysdig_stats(text):
    seen = re.search(r"Driver Events:\s*([0-9]+)", text)
    drops = re.search(r"Driver Drops:\s*([0-9]+)", text)
    success = re.search(r"Captured Events:\s*([0-9]+)", text)
    if not seen or not success:
        raise RuntimeError(f"failed to parse sysdig stats:\n{text}")
    seen_i = int(seen.group(1))
    success_i = int(success.group(1))
    drops_i = int(drops.group(1)) if drops else max(0, seen_i - success_i)
    ratio = success_i / float(seen_i) if seen_i else 0.0
    return seen_i, success_i, drops_i, ratio


def parse_scap_open_stats(text):
    seen = re.search(r"Seen by driver \(kernel side events\):\s*([0-9]+)", text)
    success = re.search(r"Number of `SCAP_SUCCESS` \(events correctly captured\):\s*([0-9]+)", text)
    drops = re.search(r"^\[1\]\s+n_drops:\s*([0-9]+)", text, flags=re.MULTILINE)
    if not seen or not success:
        raise RuntimeError(f"failed to parse scap-open stats:\n{text}")
    seen_i = int(seen.group(1))
    success_i = int(success.group(1))
    drops_i = int(drops.group(1)) if drops else max(0, seen_i - success_i)
    ratio = success_i / float(seen_i) if seen_i else 0.0
    return seen_i, success_i, drops_i, ratio


def run_scap_open(mode, args, workload):
    log_dir = run_log_dir(args, workload, f"sysdig-{mode}", args.current_run_idx)
    cmd = [str(args.scap_open)]
    if mode == "kmod":
        run(["rmmod", "scap"])
        run(["insmod", str(args.scap_ko)], check=True)
        cmd.append("--kmod")
    elif mode == "bpf":
        cmd += ["--bpf", str(args.scap_bpf_probe)]
    else:
        raise RuntimeError(f"unsupported scap-open mode: {mode}")

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={k: v for k, v in os.environ.items() if k != "DEBUG"},
    )
    time.sleep(1.0)
    units, throughput, throughput_metric = run_workload(args, workload)
    out, err, rc = stop_proc(proc, timeout=args.capture_sec + 10)
    text = out + "\n" + err
    write_text_log(log_dir / "scap-open.stdout.log", out)
    write_text_log(log_dir / "scap-open.stderr.log", err)
    if mode == "kmod":
        run(["rmmod", "scap"])
    if rc not in (0, -signal.SIGINT):
        raise RuntimeError(text.strip() or f"scap-open exited with rc={rc}")
    seen, success, drops, ratio = parse_scap_open_stats(text)
    gap = max(0, seen - success)
    return {
        "workload_units": units,
        "throughput_per_sec": throughput,
        "throughput_metric": throughput_metric,
        "ebpf_seen": "",
        "driver_seen": seen,
        "success": success,
        "success_gap": gap,
        "gap_rate": gap / float(seen) if seen else 0.0,
        "dropped_total": drops,
        "capture_success_ratio": ratio,
    }


def run_sysdig(mode, args, run_idx, workload):
    if args.scap_open:
        return run_scap_open(mode, args, workload)

    log_dir = run_log_dir(args, workload, f"sysdig-{mode}", run_idx)
    scap = args.out_dir / f"sysdig_{mode}_{run_idx}.scap"
    cmd = [str(args.sysdig_bin)]
    if mode == "bpf":
        cmd.append("--bpf")
    cmd += ["-v", "-M", str(args.capture_sec), "-w", str(scap)]

    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={k: v for k, v in os.environ.items() if k != "DEBUG"},
    )
    time.sleep(1.0)
    units, throughput, throughput_metric = run_workload(args, workload)
    out, err, rc = stop_proc(proc, timeout=args.capture_sec + 10)
    text = out + "\n" + err
    write_text_log(log_dir / "sysdig.stdout.log", out)
    write_text_log(log_dir / "sysdig.stderr.log", err)
    if mode == "kmod":
        run(["rmmod", "scap"])
        run(["rmmod", "sysdig_probe"])
    if args.keep_event_logs:
        if scap.exists():
            shutil.move(str(scap), str(log_dir / scap.name))
    else:
        cleanup_large_event_logs(scap)
    if rc not in (0, -signal.SIGINT):
        raise RuntimeError(text.strip() or f"sysdig exited with rc={rc}")
    seen, success, drops, ratio = parse_sysdig_stats(text)
    gap = max(0, seen - success)
    return {
        "workload_units": units,
        "throughput_per_sec": throughput,
        "throughput_metric": throughput_metric,
        "ebpf_seen": "",
        "driver_seen": seen,
        "success": success,
        "success_gap": gap,
        "gap_rate": gap / float(seen) if seen else 0.0,
        "dropped_total": drops,
        "capture_success_ratio": ratio,
    }


def parse_nodrop_final(text):
    match = re.search(
        r"nodrop-final stats seen=([0-9]+) emitted=([0-9]+) dropped=([0-9]+) "
        r"dropped_ring_full=([0-9]+) dropped_not_ready=([0-9]+)",
        text,
    )
    if not match:
        raise RuntimeError(f"failed to parse nodrop final stats:\n{text}")
    seen, emitted, dropped, dropped_ring_full, dropped_not_ready = map(int, match.groups())
    ratio = emitted / float(seen) if seen else 0.0
    return seen, emitted, dropped, dropped_ring_full, dropped_not_ready, ratio


def query_hybrid_status(args):
    proc = run([str(args.nodrop_hybrid_ctl), "status", "--json"], timeout=5)
    text = proc.stdout.strip()
    if proc.returncode != 0 or not text:
        raise RuntimeError(f"hybrid status failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads(text)


def run_hybrid(args, run_idx, workload):
    log_dir = run_log_dir(args, workload, "hybrid-full", run_idx)
    stats_file = log_dir / "hybrid_stats.env"
    collector_log = log_dir / "hybrid_collector.log"
    output_dir = log_dir / "hybrid_output"
    cleanup_large_event_logs(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    cleanup_global_runtime_logs()
    run(["rmmod", "nodrop_hybrid"])
    run(["insmod", str(args.nodrop_hybrid_ko)], check=True)
    start_cmd = [
        str(args.nodrop_hybrid_ctl),
        "start",
        "--mode",
        "global",
        "--hybrid-threadlet-full",
        "1",
        "--nodrop-bin",
        str(args.nodrop_bin),
        "--stats-file",
        str(stats_file),
        "--log-file",
        str(collector_log),
        "--output-dir",
        str(output_dir),
    ]
    run(start_cmd, timeout=15, check=True)
    time.sleep(1.0)
    units, throughput, throughput_metric = run_workload(args, workload)
    time.sleep(args.hybrid_status_settle_sec)
    pre_stop_status = query_hybrid_status(args)
    run([str(args.nodrop_hybrid_ctl), "stop"], timeout=10, check=True)
    final_stats = read_env_stats(stats_file)
    run(["rmmod", "nodrop_hybrid"])
    if not args.keep_event_logs:
        cleanup_large_event_logs(output_dir)
        cleanup_global_runtime_logs()

    ebpf_seen = int_stat(final_stats, "seen", int_stat(pre_stop_status, "ebpf_seen", 0))
    ebpf_emitted = int_stat(final_stats, "emitted", int_stat(pre_stop_status, "ebpf_emitted", 0))
    dropped = int_stat(final_stats, "dropped", int_stat(pre_stop_status, "ebpf_dropped", 0))
    skipped = int_stat(final_stats, "skipped", 0)
    isolated = int_stat(final_stats, "isolated", 0)
    dropped_ring_full = int_stat(final_stats, "dropped_ring_full", int_stat(pre_stop_status, "dropped_ring_full", 0))
    dropped_not_ready = int_stat(final_stats, "dropped_not_ready", int_stat(pre_stop_status, "dropped_not_ready", 0))
    drop_build_fail = int_stat(final_stats, "drop_build_fail", 0)
    drop_submit_enospc = int_stat(final_stats, "drop_submit_enospc", 0)
    drop_submit_not_ready = int_stat(final_stats, "drop_submit_not_ready", 0)
    drop_output_full = int_stat(final_stats, "drop_output_full", 0)
    fallback_exit_regs = int_stat(final_stats, "fallback_exit_regs", 0)

    # For compact comparison, hybrid uses final eBPF accounting as the closed
    # source of truth: seen = emitted + dropped + skipped + isolated.
    driver_seen = ebpf_seen
    success = ebpf_emitted
    loss_total = max(0, ebpf_seen - success)
    ratio = success / float(ebpf_seen) if ebpf_seen else 0.0
    return {
        "workload_units": units,
        "throughput_per_sec": throughput,
        "throughput_metric": throughput_metric,
        "ebpf_seen": ebpf_seen,
        "driver_seen": driver_seen,
        "success": success,
        "success_gap": loss_total,
        "gap_rate": loss_total / float(ebpf_seen) if ebpf_seen else 0.0,
        "dropped_total": dropped,
        "dropped_ring_full": dropped_ring_full,
        "dropped_not_ready": dropped_not_ready,
        "skipped": skipped,
        "isolated": isolated,
        "drop_build_fail": drop_build_fail,
        "drop_submit_enospc": drop_submit_enospc,
        "drop_submit_not_ready": drop_submit_not_ready,
        "drop_output_full": drop_output_full,
        "fallback_exit_regs": fallback_exit_regs,
        "capture_success_ratio": ratio,
    }


def run_hybrid_direct(args, run_idx, workload):
    run(["rmmod", "nodrop_hybrid"])
    run(["insmod", str(args.nodrop_hybrid_ko)], check=True)
    cmd = [
        str(args.nodrop_bin),
        "--live",
        "--duration-sec",
        str(args.capture_sec),
        "--format",
        "text",
        "--hybrid-threadlet-full-enable",
        "1",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    units, throughput, throughput_metric = run_workload(args, workload)
    out, err = proc.communicate(timeout=args.capture_sec + 20)
    text = out + "\n" + err
    run(["rmmod", "nodrop_hybrid"])
    if proc.returncode != 0:
        raise RuntimeError(text.strip() or f"nodrop exited with rc={proc.returncode}")
    seen, emitted, dropped, ring_full, not_ready, ratio = parse_nodrop_final(text)
    gap = max(0, seen - emitted)
    return {
        "workload_units": units,
        "throughput_per_sec": throughput,
        "throughput_metric": throughput_metric,
        "ebpf_seen": seen,
        "driver_seen": seen,
        "success": emitted,
        "success_gap": gap,
        "gap_rate": gap / float(seen) if seen else 0.0,
        "dropped_total": dropped,
        "dropped_ring_full": ring_full,
        "dropped_not_ready": not_ready,
        "skipped": "",
        "isolated": "",
        "drop_build_fail": "",
        "drop_submit_enospc": "",
        "drop_submit_not_ready": "",
        "drop_output_full": "",
        "capture_success_ratio": ratio,
    }


def row_for_error(error):
    return {
        "workload_units": "",
        "throughput_per_sec": "",
        "throughput_metric": "",
        "ebpf_seen": "",
        "driver_seen": "",
        "success": "",
        "success_gap": "",
        "gap_rate": "",
        "dropped_total": "",
        "dropped_ring_full": "",
        "dropped_not_ready": "",
        "skipped": "",
        "isolated": "",
        "drop_build_fail": "",
        "drop_submit_enospc": "",
        "drop_submit_not_ready": "",
        "drop_output_full": "",
        "capture_success_ratio": "",
        "error": str(error).replace("\n", " ")[:500],
    }


def summarize(rows):
    groups = {}
    for row in rows:
        groups.setdefault((row["mode"], row["workload"]), []).append(row)
    out = []
    for (mode, workload), mode_rows in groups.items():
        ok = [r for r in mode_rows if r["status"] == "ok"]
        if not ok:
            out.append({
                "mode": mode,
                "workload": workload,
                "ok_runs": 0,
                "throughput_avg": "",
                "throughput_median": "",
                "throughput_metric": "",
                "ebpf_seen_avg": "",
                "seen_avg": "",
                "success_avg": "",
                "success_gap_avg": "",
                "gap_rate_avg": "",
                "dropped_avg": "",
                "capture_ratio_avg": "",
                "errors": "; ".join(r["error"] for r in mode_rows if r["error"]),
            })
            continue
        out.append({
            "mode": mode,
            "workload": workload,
            "ok_runs": len(ok),
            "throughput_avg": mean(float(r["throughput_per_sec"]) for r in ok),
            "throughput_median": median(float(r["throughput_per_sec"]) for r in ok),
            "throughput_metric": ok[0]["throughput_metric"],
            "ebpf_seen_avg": mean(float(r["ebpf_seen"]) for r in ok if r["ebpf_seen"] != "")
            if any(r["ebpf_seen"] != "" for r in ok)
            else "",
            "seen_avg": mean(float(r["driver_seen"]) for r in ok),
            "success_avg": mean(float(r["success"]) for r in ok),
            "success_gap_avg": mean(float(r["success_gap"]) for r in ok),
            "gap_rate_avg": mean(float(r["gap_rate"]) for r in ok),
            "dropped_avg": mean(float(r["dropped_total"]) for r in ok),
            "capture_ratio_avg": mean(float(r["capture_success_ratio"]) for r in ok),
            "errors": "",
        })
    return out


def write_csv(path, rows, fields):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def write_markdown(path, summary_rows):
    headers = [
        "mode",
        "workload",
        "ok_runs",
        "throughput_avg",
        "throughput_median",
        "throughput_metric",
        "ebpf_seen_avg",
        "seen_avg",
        "success_avg",
        "success_gap_avg",
        "gap_rate_avg",
        "dropped_avg",
        "capture_ratio_avg",
        "errors",
    ]
    with path.open("w") as f:
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("| " + " | ".join(["---"] * len(headers)) + " |\n")
        for row in summary_rows:
            vals = []
            for h in headers:
                v = row[h]
                if isinstance(v, float):
                    if h in ("capture_ratio_avg", "gap_rate_avg"):
                        vals.append(f"{v:.6f}")
                    else:
                        vals.append(f"{v:.2f}")
                else:
                    vals.append(str(v))
            f.write("| " + " | ".join(vals) + " |\n")


def split_tool_mode(mode):
    if mode == "sysdig-kmod":
        return "sysdig", "kmod"
    if mode == "sysdig-bpf":
        return "sysdig", "bpf"
    if mode == "hybrid-full":
        return "nodrop_ebpf", "hybrid_full"
    return mode, ""


def compact_rows(summary_rows):
    rows = []
    for row in summary_rows:
        tool, mode = split_tool_mode(row["mode"])
        if not row["ok_runs"]:
            rows.append({
                "tool": tool,
                "mode": mode,
                "workload": row["workload"],
                "ebpf_seen": "",
                "driver_seen": "",
                "userspace_success": "",
                "success_gap": "",
                "gap_rate": "",
                "dropped_total": "",
                "capture_success_ratio": "",
            })
            continue
        driver_seen = row["seen_avg"]
        userspace_success = row["success_avg"]
        rows.append({
            "tool": tool,
            "mode": mode,
            "workload": row["workload"],
            "ebpf_seen": row["ebpf_seen_avg"] if tool == "nodrop_ebpf" else "",
            "driver_seen": driver_seen,
            "userspace_success": userspace_success,
            "success_gap": row["success_gap_avg"],
            "gap_rate": row["gap_rate_avg"],
            "dropped_total": row["dropped_avg"],
            "capture_success_ratio": row["capture_ratio_avg"],
        })
    return rows


def write_compact_markdown(path, rows):
    headers = [
        "tool",
        "mode",
        "workload",
        "ebpf_seen",
        "driver_seen",
        "userspace_success",
        "success_gap",
        "gap_rate",
        "dropped_total",
        "capture_success_ratio",
    ]
    with path.open("w") as f:
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("| " + " | ".join(["---"] * len(headers)) + " |\n")
        for row in rows:
            vals = []
            for h in headers:
                v = row[h]
                if isinstance(v, float):
                    vals.append(f"{v:.6f}" if h == "capture_success_ratio" else f"{v:.2f}")
                else:
                    vals.append(str(v))
            f.write("| " + " | ".join(vals) + " |\n")


def hybrid_final_rows(raw_rows):
    rows = []
    for row in raw_rows:
        if row["mode"] != "hybrid-full" or row["status"] != "ok":
            continue
        seen = int(float(row["ebpf_seen"]))
        emitted = int(float(row["success"]))
        dropped = int(float(row["dropped_total"]))
        skipped = int(float(row.get("skipped") or 0))
        isolated = int(float(row.get("isolated") or 0))
        loss_total = max(0, seen - emitted)
        rows.append({
            "tool": "nodrop_ebpf",
            "mode": "hybrid_full",
            "workload": row["workload"],
            "run": row["run"],
            "seen": seen,
            "emitted": emitted,
            "dropped": dropped,
            "skipped": skipped,
            "isolated": isolated,
            "loss_total": loss_total,
            "emit_ratio": emitted / float(seen) if seen else 0.0,
            "drop_build_fail": row.get("drop_build_fail", ""),
            "drop_submit_enospc": row.get("drop_submit_enospc", ""),
            "drop_submit_not_ready": row.get("drop_submit_not_ready", ""),
            "drop_output_full": row.get("drop_output_full", ""),
            "fallback_exit_regs": row.get("fallback_exit_regs", ""),
        })
    return rows


def final_metric_rows(raw_rows):
    rows = []
    for row in raw_rows:
        if row["status"] != "ok":
            continue
        tool, mode = split_tool_mode(row["mode"])
        is_hybrid = row["mode"] == "hybrid-full"
        ebpf_seen = row["ebpf_seen"] if is_hybrid else ""
        driver_seen = row["driver_seen"]
        userspace_success = row["success"]
        dropped = row["dropped_total"]
        skipped = row.get("skipped", "") if is_hybrid else ""
        isolated = row.get("isolated", "") if is_hybrid else ""
        loss_total = row["success_gap"]
        rows.append({
            "tool": tool,
            "mode": mode,
            "workload": row["workload"],
            "run": row["run"],
            "throughput_per_sec": row["throughput_per_sec"],
            "throughput_metric": row["throughput_metric"],
            "ebpf_seen": ebpf_seen,
            "driver_seen": driver_seen,
            "userspace_success": userspace_success,
            "dropped_total": dropped,
            "capture_success_ratio": row["capture_success_ratio"],
            "success_gap": row["success_gap"],
            "gap_rate": row["gap_rate"],
            "hybrid_seen": row["ebpf_seen"] if is_hybrid else "",
            "hybrid_emitted": row["success"] if is_hybrid else "",
            "hybrid_dropped": dropped if is_hybrid else "",
            "hybrid_skipped": skipped,
            "hybrid_isolated": isolated,
            "hybrid_loss_total": loss_total if is_hybrid else "",
            "drop_build_fail": row.get("drop_build_fail", "") if is_hybrid else "",
            "drop_submit_enospc": row.get("drop_submit_enospc", "") if is_hybrid else "",
            "drop_submit_not_ready": row.get("drop_submit_not_ready", "") if is_hybrid else "",
            "drop_output_full": row.get("drop_output_full", "") if is_hybrid else "",
            "fallback_exit_regs": row.get("fallback_exit_regs", "") if is_hybrid else "",
        })
    return rows


def write_final_metric_markdown(path, rows):
    headers = final_metric_fields()
    with path.open("w") as f:
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("| " + " | ".join(["---"] * len(headers)) + " |\n")
        for row in rows:
            vals = []
            for h in headers:
                v = row[h]
                if isinstance(v, float):
                    vals.append(f"{v:.6f}" if h in ("capture_success_ratio", "gap_rate") else f"{v:.2f}")
                else:
                    vals.append(str(v))
            f.write("| " + " | ".join(vals) + " |\n")


def final_metric_fields():
    return [
        "tool",
        "mode",
        "workload",
        "run",
        "throughput_per_sec",
        "throughput_metric",
        "ebpf_seen",
        "driver_seen",
        "userspace_success",
        "dropped_total",
        "capture_success_ratio",
        "success_gap",
        "gap_rate",
        "hybrid_seen",
        "hybrid_emitted",
        "hybrid_dropped",
        "hybrid_skipped",
        "hybrid_isolated",
        "hybrid_loss_total",
        "drop_build_fail",
        "drop_submit_enospc",
        "drop_submit_not_ready",
        "drop_output_full",
        "fallback_exit_regs",
    ]


def comparable_metric_rows(raw_rows):
    rows = []
    for row in raw_rows:
        if row["status"] != "ok":
            continue
        tool, mode = split_tool_mode(row["mode"])
        seen = row["driver_seen"]
        success = row["success"]
        delivery_gap = row["success_gap"]
        rows.append({
            "tool": tool,
            "mode": mode,
            "workload": row["workload"],
            "run": row["run"],
            "throughput_per_sec": row["throughput_per_sec"],
            "throughput_metric": row["throughput_metric"],
            "seen": seen,
            "success": success,
            "reported_drop": row["dropped_total"],
            "delivery_gap": delivery_gap,
            "delivery_gap_rate": row["gap_rate"],
            "delivery_ratio": row["capture_success_ratio"],
            "hybrid_skipped": row.get("skipped", "") if row["mode"] == "hybrid-full" else "",
            "hybrid_isolated": row.get("isolated", "") if row["mode"] == "hybrid-full" else "",
            "drop_build_fail": row.get("drop_build_fail", "") if row["mode"] == "hybrid-full" else "",
            "drop_submit_enospc": row.get("drop_submit_enospc", "") if row["mode"] == "hybrid-full" else "",
            "drop_submit_not_ready": row.get("drop_submit_not_ready", "") if row["mode"] == "hybrid-full" else "",
            "drop_output_full": row.get("drop_output_full", "") if row["mode"] == "hybrid-full" else "",
            "fallback_exit_regs": row.get("fallback_exit_regs", "") if row["mode"] == "hybrid-full" else "",
        })
    return rows


def comparable_metric_fields():
    return [
        "tool",
        "mode",
        "workload",
        "run",
        "throughput_per_sec",
        "throughput_metric",
        "seen",
        "success",
        "reported_drop",
        "delivery_gap",
        "delivery_gap_rate",
        "delivery_ratio",
        "hybrid_skipped",
        "hybrid_isolated",
        "drop_build_fail",
        "drop_submit_enospc",
        "drop_submit_not_ready",
        "drop_output_full",
        "fallback_exit_regs",
    ]


def write_comparable_markdown(path, rows):
    headers = comparable_metric_fields()
    with path.open("w") as f:
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("| " + " | ".join(["---"] * len(headers)) + " |\n")
        for row in rows:
            vals = []
            for h in headers:
                v = row[h]
                if isinstance(v, float):
                    vals.append(f"{v:.6f}" if h in ("delivery_ratio", "delivery_gap_rate") else f"{v:.2f}")
                else:
                    vals.append(str(v))
            f.write("| " + " | ".join(vals) + " |\n")


def write_hybrid_final_markdown(path, rows):
    headers = [
        "tool",
        "mode",
        "workload",
        "run",
        "seen",
        "emitted",
        "dropped",
        "skipped",
        "isolated",
        "loss_total",
        "emit_ratio",
        "drop_build_fail",
        "drop_submit_enospc",
        "drop_submit_not_ready",
        "drop_output_full",
        "fallback_exit_regs",
    ]
    with path.open("w") as f:
        f.write("| " + " | ".join(headers) + " |\n")
        f.write("| " + " | ".join(["---"] * len(headers)) + " |\n")
        for row in rows:
            vals = []
            for h in headers:
                v = row[h]
                if isinstance(v, float):
                    vals.append(f"{v:.6f}")
                else:
                    vals.append(str(v))
            f.write("| " + " | ".join(vals) + " |\n")


def main():
    repo = Path(__file__).resolve().parents[2]
    default_out = repo / "bench" / f"kfunc_sysdig_compare_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path, default=default_out)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--workload-sec", type=int, default=6)
    parser.add_argument("--capture-sec", type=int, default=8)
    parser.add_argument(
        "--workloads",
        default="io_super_producer_6s,nginx_wrk_6s,redis_benchmark_300k",
        help="Comma-separated workload list.",
    )
    parser.add_argument("--producer", type=Path, default=repo / "scripts/tests/bpf_super_producer.sh")
    parser.add_argument("--producer-workers", type=int, default=4)
    parser.add_argument("--producer-block-size", default="4096")
    parser.add_argument("--producer-block-count", default="1")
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
    parser.add_argument(
        "--scap-open",
        type=Path,
        default=Path("/root/sysdig/build-nodrop-bench/libscap/examples/01-open/scap-open"),
        help="Use scap-open from /root/sysdig instead of the sysdig CLI when this path exists.",
    )
    parser.add_argument(
        "--scap-ko",
        type=Path,
        default=Path("/root/sysdig/build-nodrop-bench/driver/scap.ko"),
    )
    parser.add_argument(
        "--scap-bpf-probe",
        type=Path,
        default=Path("/root/sysdig/build-nodrop-bench/driver/bpf/probe.o"),
    )
    parser.add_argument("--nodrop-bin", type=Path, default=repo / "build/bpf_framework/nodrop")
    parser.add_argument("--nodrop-hybrid-ctl", type=Path, default=repo / "build/bpf_framework/nodrop_hybrid_ctl")
    parser.add_argument(
        "--nodrop-hybrid-ko",
        type=Path,
        default=repo / "build/bpf_framework/lkm_kmodule/src/nodrop_hybrid.ko",
    )
    parser.add_argument("--hybrid-status-settle-sec", type=float, default=2.0)
    parser.add_argument(
        "--keep-event-logs",
        action="store_true",
        help="Keep large event logs such as .scap or nodrop .buf files. Default deletes them per run.",
    )
    args = parser.parse_args()
    args.workloads = [w.strip() for w in args.workloads.split(",") if w.strip()]
    if args.scap_open and not args.scap_open.exists():
        args.scap_open = None
    args.out_dir.mkdir(parents=True, exist_ok=True)

    run(["rmmod", "nodrop_hybrid"])
    run(["rmmod", "scap"])
    run(["rmmod", "sysdig_probe"])
    stop_nginx(args.nginx_bin)
    stop_redis()
    if not args.keep_event_logs:
        cleanup_global_runtime_logs()

    raw_rows = []
    for workload in args.workloads:
        for mode in ("sysdig-kmod", "sysdig-bpf", "hybrid-full"):
            for i in range(1, args.repeats + 1):
                print(f"[run] {workload} {mode} #{i}", flush=True)
                base = {"mode": mode, "workload": workload, "run": i, "status": "ok", "error": ""}
                args.current_run_idx = i
                try:
                    if mode == "sysdig-kmod":
                        metrics = run_sysdig("kmod", args, i, workload)
                    elif mode == "sysdig-bpf":
                        metrics = run_sysdig("bpf", args, i, workload)
                    else:
                        metrics = run_hybrid(args, i, workload)
                    base.update(metrics)
                except Exception as exc:
                    base["status"] = "fail"
                    base.update(row_for_error(exc))
                raw_rows.append(base)
                time.sleep(1.0)

    raw_fields = [
        "mode",
        "workload",
        "run",
        "status",
        "workload_units",
        "throughput_per_sec",
        "throughput_metric",
        "ebpf_seen",
        "driver_seen",
        "success",
        "success_gap",
        "gap_rate",
        "dropped_total",
        "dropped_ring_full",
        "dropped_not_ready",
        "skipped",
        "isolated",
        "drop_build_fail",
        "drop_submit_enospc",
        "drop_submit_not_ready",
        "drop_output_full",
        "fallback_exit_regs",
        "capture_success_ratio",
        "error",
    ]
    summary_rows = summarize(raw_rows)
    summary_fields = [
        "mode",
        "workload",
        "ok_runs",
        "throughput_avg",
        "throughput_median",
        "throughput_metric",
        "ebpf_seen_avg",
        "seen_avg",
        "success_avg",
        "success_gap_avg",
        "gap_rate_avg",
        "dropped_avg",
        "capture_ratio_avg",
        "errors",
    ]

    write_csv(args.out_dir / "raw_runs.csv", raw_rows, raw_fields)
    write_csv(args.out_dir / "summary.csv", summary_rows, summary_fields)
    write_markdown(args.out_dir / "summary.md", summary_rows)
    compact = compact_rows(summary_rows)
    compact_fields = [
        "tool",
        "mode",
        "workload",
        "ebpf_seen",
        "driver_seen",
        "userspace_success",
        "success_gap",
        "gap_rate",
        "dropped_total",
        "capture_success_ratio",
    ]
    write_csv(args.out_dir / "compact_metrics.csv", compact, compact_fields)
    write_compact_markdown(args.out_dir / "compact_metrics.md", compact)
    hybrid_rows = hybrid_final_rows(raw_rows)
    hybrid_fields = [
        "tool",
        "mode",
        "workload",
        "run",
        "seen",
        "emitted",
        "dropped",
        "skipped",
        "isolated",
        "loss_total",
        "emit_ratio",
        "drop_build_fail",
        "drop_submit_enospc",
        "drop_submit_not_ready",
        "drop_output_full",
        "fallback_exit_regs",
    ]
    write_csv(args.out_dir / "hybrid_final_metrics.csv", hybrid_rows, hybrid_fields)
    write_hybrid_final_markdown(args.out_dir / "hybrid_final_metrics.md", hybrid_rows)
    final_rows = final_metric_rows(raw_rows)
    write_csv(args.out_dir / "final_metrics_full.csv", final_rows, final_metric_fields())
    write_final_metric_markdown(args.out_dir / "final_metrics_full.md", final_rows)
    comparable_rows = comparable_metric_rows(raw_rows)
    write_csv(args.out_dir / "comparable_metrics.csv", comparable_rows, comparable_metric_fields())
    write_comparable_markdown(args.out_dir / "comparable_metrics.md", comparable_rows)
    run(["rmmod", "nodrop_hybrid"])
    run(["rmmod", "scap"])
    run(["rmmod", "sysdig_probe"])
    stop_nginx(args.nginx_bin)
    stop_redis()
    print(f"raw={args.out_dir / 'raw_runs.csv'}")
    print(f"summary={args.out_dir / 'summary.csv'}")
    print(f"markdown={args.out_dir / 'summary.md'}")
    print(f"compact={args.out_dir / 'compact_metrics.csv'}")
    print(f"hybrid_final={args.out_dir / 'hybrid_final_metrics.csv'}")
    print(f"final_full={args.out_dir / 'final_metrics_full.csv'}")
    print(f"comparable={args.out_dir / 'comparable_metrics.csv'}")


if __name__ == "__main__":
    main()
