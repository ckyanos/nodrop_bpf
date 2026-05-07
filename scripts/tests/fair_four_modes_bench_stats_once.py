#!/usr/bin/env python3
import csv
import datetime as dt
import os
import re
import shutil
import signal
import subprocess
import time
from pathlib import Path


ROOT = Path("/root/nodrop_bpf")
SYSDIG = Path("/root/sysdig/build-nodrop-bench/libsinsp/examples/sinsp-example")
SCAP_KO = Path("/root/sysdig/build-nodrop-bench/driver/scap.ko")
PROBE_O = Path("/root/sysdig/build-nodrop-bench/driver/bpf/probe.o")
NODROP = ROOT / "build/bpf_framework/nodrop"
NODROP_CTL = ROOT / "build/bpf_framework/nodrop_hybrid_ctl"
TMP_IO_BENCH = Path("/tmp/nodrop-io-bench")
TMP_BIN_DIR = Path("/tmp/nodrop_bench_bin")
TMP_REDIS_SERVER = TMP_BIN_DIR / "redis-server"
TMP_REDIS_BENCH = TMP_BIN_DIR / "redis-benchmark"
NODROP_BUF_DIR = Path("/tmp/nodrop")
TARGET_UID = "1000"
# Keep the comparable landing stream scoped to the benchmark workload identity.
# Sysdig process-name filters are sinsp/userspace filters; driver-global stats
# are retained separately and are not used as fair target counters.
WORKLOAD_FILTERS = {
    "io": {
        "sysdig": "proc.name=nodrop-io-bench and evt.type!=page_fault",
        "nodrop": f"uid={TARGET_UID}; workload_comm=nodrop-io-bench",
        "scope_sysdig": "sinsp_proc_filter",
        "scope_nodrop": "ebpf_uid_filter_workload_isolated",
    },
    "redis": {
        "sysdig": "(proc.name=redis-server or proc.name=redis-benchmark) and evt.type!=page_fault",
        "nodrop": f"uid={TARGET_UID}; workload_comm=redis-server|redis-benchmark",
        "scope_sysdig": "sinsp_proc_filter",
        "scope_nodrop": "ebpf_uid_filter_workload_isolated",
    },
}
SYSDIG_OUTPUT_FIELDS = "*%evt.num %evt.time %evt.type %proc.name %evt.args"
BAD_DMESG = re.compile(
    r"BUG|Oops|panic|general protection|KASAN|invalid opcode|WARNING|Call Trace|segfault|verifier",
    re.I,
)


def run(cmd, **kwargs):
    return subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)


def sudo_ubuntu_cmd(args):
    return ["runuser", "-u", "ubuntu", "--"] + [str(a) for a in args]


def prepare_tmp_tools():
    TMP_BIN_DIR.mkdir(parents=True, exist_ok=True)
    shutil.chown(TMP_BIN_DIR, user="ubuntu", group="ubuntu")
    copies = [
        (ROOT / "benchmark/redis/redis_/src/redis-server", TMP_REDIS_SERVER),
        (ROOT / "benchmark/redis/redis_/src/redis-benchmark", TMP_REDIS_BENCH),
    ]
    for src, dst in copies:
        try:
            dst.unlink()
        except FileNotFoundError:
            pass
        shutil.copy2(src, dst)
        dst.chmod(0o755)
        shutil.chown(dst, user="ubuntu", group="ubuntu")
    build = run(["cc", "-O2", "-Wall", "-Wextra", "-pthread", str(ROOT / "scripts/tests/nodrop_io_bench.c"), "-o", str(TMP_IO_BENCH)], timeout=30)
    if build.returncode != 0:
        raise RuntimeError(f"failed to build nodrop-io-bench: {build.stderr or build.stdout}")
    TMP_IO_BENCH.chmod(0o755)
    shutil.chown(TMP_IO_BENCH, user="ubuntu", group="ubuntu")


def clean_runtime():
    NODROP_BUF_DIR.mkdir(parents=True, exist_ok=True)
    for path in NODROP_BUF_DIR.glob("*.buf"):
        try:
            path.unlink()
        except OSError:
            pass
    run([str(NODROP_CTL), "stop"], timeout=10)
    run(["rmmod", "scap"], timeout=10)
    run(["rmmod", "sysdig_probe"], timeout=10)
    run(["pkill", "-u", "ubuntu", "-f", str(TMP_REDIS_SERVER)], timeout=5)
    run(["pkill", "-u", "ubuntu", "-x", "nodrop-io-bench"], timeout=5)


def dmesg_lines():
    proc = run(["dmesg", "--ctime"], timeout=10)
    return proc.stdout.splitlines()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or "")


def stop_proc(proc, timeout=15):
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_io(log_dir):
    proc = run(
        sudo_ubuntu_cmd([TMP_IO_BENCH, "30", "1", "4096", "40000", "/tmp/nodrop_io_bench"]),
        timeout=600,
    )
    write(log_dir / "workload.stdout.log", proc.stdout)
    write(log_dir / "workload.stderr.log", proc.stderr)
    if proc.returncode != 0:
        raise RuntimeError(f"io workload failed: {proc.stderr or proc.stdout}")
    match = re.search(r"producer_loops=([0-9]+)", proc.stdout + proc.stderr)
    if not match:
        raise RuntimeError("io workload did not report producer_loops")
    return match.group(1), "producer_loops"


def wait_redis_ready(port):
    deadline = time.time() + 10
    while time.time() < deadline:
        probe = run(sudo_ubuntu_cmd([TMP_REDIS_BENCH, "-h", "127.0.0.1", "-p", str(port), "-n", "1", "-c", "1", "-t", "ping"]), timeout=3)
        if probe.returncode == 0:
            return
        time.sleep(0.2)
    raise RuntimeError("redis did not become ready")


def run_redis(log_dir):
    port = 6380
    server_out = open(log_dir / "redis-server.stdout.log", "w")
    server_err = open(log_dir / "redis-server.stderr.log", "w")
    server = subprocess.Popen(
        sudo_ubuntu_cmd([TMP_REDIS_SERVER, "--port", str(port), "--save", "", "--appendonly", "no", "--dir", "/tmp"]),
        stdout=server_out,
        stderr=server_err,
        text=True,
    )
    try:
        wait_redis_ready(port)
        proc = run(
            sudo_ubuntu_cmd([TMP_REDIS_BENCH, "-h", "127.0.0.1", "-p", str(port), "-q", "-n", "20000", "-c", "20", "-t", "get,set"]),
            timeout=120,
        )
        write(log_dir / "workload.stdout.log", proc.stdout)
        write(log_dir / "workload.stderr.log", proc.stderr)
        if proc.returncode != 0:
            raise RuntimeError(f"redis-benchmark failed: {proc.stderr or proc.stdout}")
        rates = re.findall(r"([A-Z]+):\s*([0-9.]+)\s+requests per second", proc.stdout + proc.stderr)
        if not rates:
            raise RuntimeError("redis-benchmark did not report requests/sec")
        value = "/".join(rate for _, rate in rates)
        return value, "redis req/s " + "/".join(name for name, _ in rates)
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
        server_out.close()
        server_err.close()


def run_workload(workload, log_dir):
    if workload == "io":
        return run_io(log_dir)
    if workload == "redis":
        return run_redis(log_dir)
    raise RuntimeError(workload)


def parse_keyvals(text):
    out = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("--"):
            key, value = line.strip().split("=", 1)
            out[key] = value
    return out


def count_sysdig_events(path):
    lines = path.read_text(errors="replace").splitlines()
    skip_prefixes = ("--", "Retrieved events:", "Time spent:", "Events/ms:", "Max throughput", "Average CPU", "Min/Max")
    events = [line for line in lines if line and not line.startswith(skip_prefixes)]
    return len(events), sum(len(line) + 1 for line in events), events[:80], events[-160:]


def save_samples(log_dir, events, tail):
    write(log_dir / "sample.events.log", "\n".join(events) + ("\n" if events else ""))
    write(log_dir / "tail.events.log", "\n".join(tail) + ("\n" if tail else ""))


def run_sysdig_mode(mode, workload, log_dir):
    stdout_path = log_dir / "collector.stdout.log"
    stderr_path = log_dir / "collector.stderr.log"
    cmd = [str(SYSDIG)]
    env = os.environ.copy()
    if mode == "sysdig-kmod":
        env["KERNEL_MODULE"] = str(SCAP_KO)
        cmd += ["-k"]
    elif mode == "sysdig-bpf":
        cmd += ["-b", str(PROBE_O)]
    elif mode == "sysdig-modern-bpf":
        cmd += ["-m"]
    else:
        raise RuntimeError(mode)
    cmd += [
        "--bench-stats",
        "-a",
        "-f",
        WORKLOAD_FILTERS[workload]["sysdig"],
        "-o",
        SYSDIG_OUTPUT_FIELDS,
    ]
    with open(stdout_path, "w") as out, open(stderr_path, "w") as err:
        proc = subprocess.Popen(cmd, stdout=out, stderr=err, text=True, env=env)
        try:
            time.sleep(1.0)
            throughput, throughput_metric = run_workload(workload, log_dir)
        finally:
            stop_proc(proc, timeout=20)
    stderr = stderr_path.read_text(errors="replace")
    stats = parse_keyvals(stderr)
    event_lines, event_bytes, sample, tail = count_sysdig_events(stdout_path)
    save_samples(log_dir, sample, tail)
    stdout_path.unlink(missing_ok=True)
    bench_seen = stats.get("bench_seen", stats.get("bench_retrieved_events", ""))
    bench_emitted = stats.get("bench_emitted", str(event_lines))
    bench_dropped = "" if stats.get("bench_dropped") == "NA" else stats.get("bench_dropped", "")
    bench_skipped = "" if stats.get("bench_skipped") == "NA" else stats.get("bench_skipped", "")
    return {
        "status": "ok" if proc.returncode in (0, -signal.SIGINT, 130) else f"rc={proc.returncode}",
        "target_uid": TARGET_UID,
        "target_filter": WORKLOAD_FILTERS[workload]["sysdig"],
        "filter_scope": WORKLOAD_FILTERS[workload]["scope_sysdig"],
        "seen": bench_seen,
        "emitted": bench_emitted,
        "dropped": bench_dropped,
        "skipped": bench_skipped,
        "seen_source": "sysdig_bench_seen",
        "emitted_source": "sysdig_bench_emitted",
        "dropped_source": "sysdig_bench_dropped_unavailable",
        "skipped_source": "sysdig_bench_skipped_unavailable",
        "target_event_lines": event_lines,
        "target_output_bytes": event_bytes,
        "nodrop_buf_count": "",
        "nodrop_buf_bytes": "",
        "nodrop_target_seen": "",
        "nodrop_target_emitted": "",
        "nodrop_target_dropped": "",
        "nodrop_target_skipped": "",
        "nodrop_drop_build_fail": "",
        "nodrop_drop_submit_enospc": "",
        "nodrop_drop_submit_not_ready": "",
        "nodrop_drop_output_full": "",
        "sysdig_driver_seen_global": stats.get("sysdig_global_n_evts", stats.get("n_evts", "")),
        "sysdig_driver_dropped_global": stats.get("sysdig_global_n_drops", stats.get("n_drops", "")),
        "sysdig_driver_dropped_buffer_global": stats.get("sysdig_global_n_drops_buffer", stats.get("n_drops_buffer", "")),
        "sysdig_driver_dropped_pf_global": stats.get("sysdig_global_n_drops_pf", stats.get("n_drops_pf", "")),
        "sysdig_driver_dropped_bug_global": stats.get("sysdig_global_n_drops_bug", stats.get("n_drops_bug", "")),
        "sysdig_filtered_retrieved": stats.get("bench_retrieved_events", bench_seen),
        "throughput": throughput,
        "throughput_metric": throughput_metric,
    }


def parse_nodrop_final(text):
    match = re.search(r"nodrop-final stats (.+)", text)
    if not match:
        return {}
    return dict(re.findall(r"([A-Za-z0-9_]+)=([0-9]+)", match.group(1)))


def run_nodrop(workload, log_dir):
    clean_runtime()
    stdout_path = log_dir / "collector.stdout.log"
    stderr_path = log_dir / "collector.stderr.log"
    cmd = [
        str(NODROP),
        "--live",
        "--uid",
        TARGET_UID,
        "--duration-sec",
        "0",
        "--hybrid-threadlet-full-enable",
        "1",
    ]
    with open(stdout_path, "w") as out, open(stderr_path, "w") as err:
        proc = subprocess.Popen(cmd, stdout=out, stderr=err, text=True)
        try:
            time.sleep(1.0)
            throughput, throughput_metric = run_workload(workload, log_dir)
        finally:
            stop_proc(proc, timeout=20)
    run([str(NODROP_CTL), "stop"], timeout=10)
    stderr = stderr_path.read_text(errors="replace")
    stats = parse_nodrop_final(stderr)
    bufs = sorted(NODROP_BUF_DIR.glob("*.buf"))
    buf_count = len(bufs)
    buf_bytes = sum(p.stat().st_size for p in bufs)
    event_lines = 0
    sample = []
    tail = []
    for path in bufs:
        lines = path.read_text(errors="replace").splitlines()
        event_lines += len([line for line in lines if line])
        if len(sample) < 80:
            sample.extend(lines[: 80 - len(sample)])
        tail.extend(lines[-160:])
        tail = tail[-160:]
    save_samples(log_dir, sample, tail)
    write(log_dir / "buf.files", "\n".join(str(p) for p in bufs) + ("\n" if bufs else ""))
    for path in bufs:
        path.unlink(missing_ok=True)
    return {
        "status": "ok" if proc.returncode in (0, -signal.SIGINT, 130) else f"rc={proc.returncode}",
        "target_uid": TARGET_UID,
        "target_filter": WORKLOAD_FILTERS[workload]["nodrop"],
        "filter_scope": WORKLOAD_FILTERS[workload]["scope_nodrop"],
        "seen": stats.get("seen", ""),
        "emitted": stats.get("emitted", ""),
        "dropped": stats.get("dropped", ""),
        "skipped": stats.get("skipped", ""),
        "seen_source": "nodrop_target_seen",
        "emitted_source": "nodrop_target_emitted",
        "dropped_source": "nodrop_target_dropped",
        "skipped_source": "nodrop_target_skipped",
        "target_event_lines": event_lines,
        "target_output_bytes": buf_bytes,
        "nodrop_buf_count": buf_count,
        "nodrop_buf_bytes": buf_bytes,
        "nodrop_target_seen": stats.get("seen", ""),
        "nodrop_target_emitted": stats.get("emitted", ""),
        "nodrop_target_dropped": stats.get("dropped", ""),
        "nodrop_target_skipped": stats.get("skipped", ""),
        "nodrop_drop_build_fail": stats.get("drop_build_fail", ""),
        "nodrop_drop_submit_enospc": stats.get("drop_submit_enospc", ""),
        "nodrop_drop_submit_not_ready": stats.get("drop_submit_not_ready", ""),
        "nodrop_drop_output_full": stats.get("drop_output_full", ""),
        "sysdig_driver_seen_global": "",
        "sysdig_driver_dropped_global": "",
        "sysdig_driver_dropped_buffer_global": "",
        "sysdig_driver_dropped_pf_global": "",
        "sysdig_driver_dropped_bug_global": "",
        "sysdig_filtered_retrieved": "",
        "throughput": throughput,
        "throughput_metric": throughput_metric,
    }


def main():
    prepare_tmp_tools()
    clean_runtime()
    run_root = ROOT / "bench" / f"fair_four_modes_bench_stats_{dt.datetime.now().strftime('%Y%m%d_%H%M%S')}"
    run_root.mkdir(parents=True, exist_ok=True)
    before = dmesg_lines()
    rows = []
    modes = ["nodrop-bpf", "sysdig-kmod", "sysdig-bpf", "sysdig-modern-bpf"]
    for workload in ["io", "redis"]:
        for mode in modes:
            print(f"[run] workload={workload} mode={mode}", flush=True)
            log_dir = run_root / workload / mode
            log_dir.mkdir(parents=True, exist_ok=True)
            try:
                if mode == "nodrop-bpf":
                    row = run_nodrop(workload, log_dir)
                else:
                    row = run_sysdig_mode(mode, workload, log_dir)
            except Exception as exc:
                row = {"status": "fail", "error": str(exc)}
            row.update({"workload": workload, "mode": mode})
            rows.append(row)
            run(["rmmod", "scap"], timeout=10)
            run(["rmmod", "sysdig_probe"], timeout=10)
            time.sleep(1.0)
    run([str(NODROP_CTL), "stop"], timeout=10)
    after = dmesg_lines()
    delta = after[len(before):] if len(after) >= len(before) else after
    bad = [line for line in delta if BAD_DMESG.search(line)]
    write(run_root / "dmesg.delta.log", "\n".join(delta) + ("\n" if delta else ""))
    write(run_root / "dmesg.bad.log", "\n".join(bad) + ("\n" if bad else ""))
    for row in rows:
        row["dmesg_bad"] = "yes" if bad else "no"
        row.setdefault("error", "")
    fields = [
        "workload",
        "mode",
        "status",
        "target_uid",
        "target_filter",
        "filter_scope",
        "seen",
        "emitted",
        "dropped",
        "skipped",
        "target_event_lines",
        "target_output_bytes",
        "seen_source",
        "emitted_source",
        "dropped_source",
        "skipped_source",
        "nodrop_buf_count",
        "nodrop_buf_bytes",
        "nodrop_target_seen",
        "nodrop_target_emitted",
        "nodrop_target_dropped",
        "nodrop_target_skipped",
        "nodrop_drop_build_fail",
        "nodrop_drop_submit_enospc",
        "nodrop_drop_submit_not_ready",
        "nodrop_drop_output_full",
        "sysdig_driver_seen_global",
        "sysdig_driver_dropped_global",
        "sysdig_driver_dropped_buffer_global",
        "sysdig_driver_dropped_pf_global",
        "sysdig_driver_dropped_bug_global",
        "sysdig_filtered_retrieved",
        "throughput",
        "throughput_metric",
        "dmesg_bad",
        "error",
    ]
    with open(run_root / "summary.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    with open(run_root / "SUMMARY.md", "w") as f:
        f.write(f"# Fair Four Modes Bench Stats\n\nRun directory: `{run_root}`\n\n")
        f.write("| " + " | ".join(fields) + " |\n")
        f.write("| " + " | ".join(["---"] * len(fields)) + " |\n")
        for row in rows:
            f.write("| " + " | ".join(str(row.get(field, "")) for field in fields) + " |\n")
        f.write("\nNotes:\n")
        f.write(f"- Target user is fixed to uid {TARGET_UID} for workload isolation. NoDrop uses `--uid {TARGET_UID}` before kfunc/threadlet.\n")
        f.write("- Sysdig uses workload process-name filters: I/O `proc.name=nodrop-io-bench`, Redis `proc.name=redis-server or proc.name=redis-benchmark`.\n")
        f.write("- Main comparison columns are `seen/emitted/dropped/skipped`.\n")
        f.write("- For sysdig, main `seen/emitted` come from filtered `sinsp-example --bench-stats`; filtered drop/skip are unavailable and left empty.\n")
        f.write("- For NoDrop, main `seen/emitted/dropped/skipped` come from target uid final stats; workload is isolated by running benchmark processes as uid 1000.\n")
        f.write("- Shared `target_*` columns are filtered landing-output metrics. They are the only cross-mode event-volume columns.\n")
        f.write("- `nodrop_target_*` columns are NoDrop eBPF target-path counters after uid filtering.\n")
        f.write("- `sysdig_driver_*_global` columns are sysdig driver global counters before sinsp filter; do not compare them with NoDrop target counters.\n")
        f.write("- Sysdig modes use `sinsp-example --bench-stats` for same-run text landing and driver stats.\n")
        f.write("- Large event logs are reduced to `sample.events.log` and `tail.events.log` per mode.\n")
    print(f"summary={run_root / 'SUMMARY.md'}")
    print(f"csv={run_root / 'summary.csv'}")
    print(f"dmesg_bad={run_root / 'dmesg.bad.log'}")


if __name__ == "__main__":
    main()
