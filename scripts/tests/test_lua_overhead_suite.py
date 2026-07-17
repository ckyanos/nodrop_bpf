import errno
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lua_overhead_suite import (
    CGROUP_CONTROLLERS,
    CGROUP_METRIC_COLUMNS,
    CaseCgroups,
    FILESYSTEM_QUIET_MAX_KIB,
    FILESYSTEM_QUIET_REQUIRED_SAMPLES,
    FINAL_STATS_KEYS,
    FORMAL_DISK_AUXILIARY_BYTES,
    FORMAL_DISK_MARGIN_PERCENT,
    FORMAL_DISK_RESERVE_BYTES,
    FORMAL_IO_OPERATIONS_PER_WORKER,
    FORMAL_RAW_BYTES_PER_EVENT,
    FORMAL_RAW_FIXED_EVENTS_PER_CASE,
    GIB_BYTES,
    GUEST_NOISE_REQUIRED_IDLE_SAMPLES,
    GUEST_NOISE_WAIT_TIMEOUT_SEC,
    GUEST_BENIGN_PACKAGE_HELPER_CGROUP,
    GUEST_BENIGN_PACKAGE_HELPER_FLAG,
    GUEST_BENIGN_PACKAGE_HELPER_ROLE,
    GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
    GUEST_BLOCKING_PACKAGE_PROCESS_ROLE,
    GUEST_PACKAGE_PROCESS_READ_ERROR_ROLE,
    GuestNoiseControl,
    LATENCY_PRODUCER_INTERVAL_US,
    LUA_COMPARABILITY,
    LUA_MODES,
    LUA_WORKLOADS,
    NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
    NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
    NOISE_RESTORE_MODE_LIVE,
    SMOKE_IO_OPERATIONS_PER_WORKER,
    SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES,
    SUITE_FILESYSTEM_QUIET_TIMEOUT_SEC,
    SETTLED_STATUS_KEYS,
    BenchmarkInterrupted,
    LuaOverheadSuite,
    SUMMARY_COLUMNS,
    balanced_mode_orders,
    cgroup_v2_probe,
    environment_fingerprint,
    line_delta,
    move_artifact_atomic,
    parse_cpu_stat,
    parse_dirty_writeback_kib,
    parse_io_stat,
    parse_systemctl_properties,
    percentile,
    resolve_source_metadata,
    raw_case_estimate_bytes,
    run_command,
    write_tsv,
)
from unified_capture_bench import parse_args as parse_unified_args


def suite_args(root: Path, **overrides):
    values = {
        "repo_root": str(root),
        "out_dir": str(root / "out"),
        "build_dir": str(root / "build"),
        "nodrop_ebpf_bin": str(root / "build/nodrop"),
        "nodrop_bpf_ctl": str(root / "build/nodrop_bpf_ctl"),
        "nodrop_bpf_ko": str(root / "build/nodrop_bpf.ko"),
        "io_producer": str(root / "scripts/tests/bpf_super_producer.sh"),
        "latency_isolation_source": str(root / "scripts/tests/latency_isolation.c"),
        "latency_isolation_bin": str(root / "build/latency_isolation"),
        "lua_count_script": str(root / "scripts/lua/syscall_count.lua"),
        "lua_selective_script": str(root / "scripts/lua/bench_selective.lua"),
        "nodrop_monitor_dir": str(root / "monitor-output"),
        "modes": "",
        "workloads": "",
        "repeats": 4,
        "seed": 7,
        "smoke": True,
        "noise_restore_mode": NOISE_RESTORE_MODE_LIVE,
        "cooldown_sec": 0.0,
        "workload_sec": 6,
        "smoke_workload_sec": 2,
        "producer_workers": 4,
        "producer_block_size": "4096",
        "producer_block_count": "1",
        "latency_samples": 20000,
        "smoke_latency_samples": 10,
        "latency_interval_us": 1000,
        "latency_cpu": 1,
        "producer_cpu": 0,
        "producer_error_every": 0,
        "thread_ring_size_mb": 6,
        "performance_vm_name": "nodrop-perf-68",
        "min_performance_cpus": 4,
        "min_performance_memory_gib": 7.5,
        "allow_missing_cgroup_v2": False,
        "min_free_gb": 0.0,
        "accepted_baseline": "",
        "write_accepted_baseline": "",
        "host_environment": "",
        "case_retries": 0,
        "allow_existing_artifacts": False,
        "retain_raw_captures": False,
        "strict_invariants": True,
        "nodrop_ready_timeout_sec": 1.0,
        "nodrop_stop_timeout_sec": 1.0,
        "vm_name": "",
        "source_commit": "abcdef0",
        "source_dirty": "0",
        "cc": os.environ.get("CC", "cc"),
        "python_executable": sys.executable,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def deferred_restore_env(**overrides):
    values = {
        "NODROP_BPF_NOISE_RESTORE_MODE": "host-clean-snapshot",
        "NODROP_BPF_RUN_ID": "20260715T120000Z-f0ff224",
        "NODROP_BPF_NOISE_RESTORE_OWNER": "20260715T120000Z-f0ff224",
        "NODROP_BPF_VM_NAME": "nodrop-perf-68",
        "NODROP_BPF_VM_SNAPSHOT": "clean",
        "NODROP_BPF_GUEST_MARKER": "/run/nodrop-bpf-lab-guest",
    }
    values.update(overrides)
    return values


def write_deferred_marker(root: Path, run_id: str = "20260715T120000Z-f0ff224"):
    marker = root / "nodrop-bpf-lab-guest"
    marker.write_text(f"nodrop-bpf-lab:{run_id}\n", encoding="utf-8")
    return marker


def write_proc_process(
    proc_root: Path,
    pid: int,
    *,
    comm: str,
    argv,
    write_bytes: int = 0,
    cgroup: str = GUEST_BENIGN_PACKAGE_HELPER_CGROUP,
):
    process = proc_root / str(pid)
    process.mkdir(parents=True)
    (process / "comm").write_text(comm + "\n", encoding="utf-8")
    (process / "io").write_text(
        f"rchar: 0\nwrite_bytes: {write_bytes}\n", encoding="utf-8"
    )
    (process / "cmdline").write_bytes(
        b"\0".join(str(value).encode("utf-8") for value in argv) + b"\0"
    )
    (process / "cgroup").write_text(cgroup + "\n", encoding="utf-8")
    return process


def valid_row(mode: str = "lua-count"):
    row = {
        "phase": "measured",
        "suite": "lua-overhead",
        "workload": "io_super_producer_6s",
        "mode": mode,
        "run_idx": 1,
        "attempt": 1,
        "status": "ok",
        "error": "",
        "comparability": LUA_COMPARABILITY,
        "throughput_metric": "io_ops_per_sec",
        "throughput_value": 1000.0,
        "seen": 100,
        "emitted": 100,
        "dropped": 0,
        "ebpf_seen": 100,
        "ebpf_emitted": 100,
        "ebpf_dropped": 0,
        "threadlet_seen": 100,
        "threadlet_emitted": 100,
        "threadlet_dropped": 0,
        "dropped_ring_full": 0,
        "dropped_not_ready": 0,
        "drop_build_fail": 0,
        "drop_submit_enospc": 0,
        "drop_submit_not_ready": 0,
        "drop_output_full": 0,
        "skipped": 0,
        "skip_tail_call_miss": 0,
        "skip_filler_internal": 0,
        "filtered": 0,
        "attach_fail": 0,
        "invariant_violation": 0,
        "capture_success_ratio": 1.0,
        "gate_ready": 1,
        "filesystem_settle_status": "settled",
        "filesystem_settle_evidence": (
            "cases/example/filesystem-settle.json"
        ),
        "settled_snapshot_attempts": 2,
        "settled_snapshot_evidence": "cases/example/status.settled.json",
        "lua_status_available": 1,
        "lua_state": "ready",
        "lua_ready": 1,
        "lua_loads_ok": 1,
        "lua_load_errors": 0,
        "lua_init_errors": 0,
        "lua_events_seen": 100,
        "lua_events_processed": 100,
        "lua_runtime_errors": 0,
        "lua_unknown_fields": 0,
        "lua_results_emitted": 1,
        "lua_result_errors": 0,
        "raw_bytes": 4096,
        "raw_event_lines": 100,
        "analysis_bytes": 128,
        "workload_cpu_usec": 10,
        "workload_user_usec": 6,
        "workload_system_usec": 4,
        "workload_memory_peak_bytes": 1024,
        "workload_io_rbytes": 4096,
        "workload_io_wbytes": 4096,
        "workload_io_rios": 1,
        "workload_io_wios": 1,
        "collector_cpu_usec": 5,
        "collector_user_usec": 3,
        "collector_system_usec": 2,
        "collector_memory_peak_bytes": 2048,
        "collector_io_rbytes": 0,
        "collector_io_wbytes": 4096,
        "collector_io_rios": 0,
        "collector_io_wios": 1,
        "cgroup_status": "available",
        "dmesg_bad_count": 0,
        "cleanup_status": "ok",
        "module_loaded_after": 0,
        "case_dir": "/tmp/case",
    }
    if mode == "raw":
        row.update(
            {
                "lua_status_available": 1,
                "lua_state": "disabled",
                "lua_ready": 0,
                "lua_loads_ok": 0,
                "lua_events_seen": 0,
                "lua_events_processed": 0,
                "lua_results_emitted": 0,
                "analysis_bytes": 0,
            }
        )
    if mode == "baseline":
        for key in (
            "seen",
            "emitted",
            "dropped",
            "ebpf_dropped",
            "ebpf_seen",
            "ebpf_emitted",
            "threadlet_seen",
            "threadlet_emitted",
            "threadlet_dropped",
            "dropped_ring_full",
            "dropped_not_ready",
            "drop_build_fail",
            "drop_submit_enospc",
            "drop_submit_not_ready",
            "drop_output_full",
            "skipped",
            "skip_tail_call_miss",
            "skip_filler_internal",
            "filtered",
            "attach_fail",
            "invariant_violation",
            "capture_success_ratio",
            "gate_ready",
            "lua_status_available",
            "lua_state",
            "lua_ready",
            "lua_loads_ok",
            "lua_load_errors",
            "lua_init_errors",
            "lua_events_seen",
            "lua_events_processed",
            "lua_runtime_errors",
            "lua_unknown_fields",
            "lua_results_emitted",
            "lua_result_errors",
        ):
            row[key] = ""
        row["raw_bytes"] = 0
        row["raw_event_lines"] = 0
        row["analysis_bytes"] = 0
        row["settled_snapshot_attempts"] = ""
        row["settled_snapshot_evidence"] = ""
    return row


def settled_status(mode: str = "lua-count"):
    row = valid_row(mode)
    status = {
        "enabled": 1,
        "seen": row.get("threadlet_seen", 0),
        "emitted": row.get("threadlet_emitted", 0),
        "dropped": row.get("threadlet_dropped", 0),
        "ebpf_seen": row.get("ebpf_seen", 0),
        "ebpf_emitted": row.get("ebpf_emitted", 0),
        "ebpf_dropped": row.get("ebpf_dropped", 0),
        "threadlet_seen": row.get("threadlet_seen", 0),
        "threadlet_emitted": row.get("threadlet_emitted", 0),
        "threadlet_dropped": row.get("threadlet_dropped", 0),
        "active_threads": 0,
        "threadlet_active_threads": 0,
        "collector_alive": 1,
        "nodrop_bpf_gate": 1,
        "invariant_violation": row.get("invariant_violation", 0),
        "lua_status_available": row.get("lua_status_available", 0),
        "lua_state": row.get("lua_state", "disabled"),
        "lua_ready": row.get("lua_ready", 0),
        "lua_loads_ok": row.get("lua_loads_ok", 0),
        "lua_load_errors": row.get("lua_load_errors", 0),
        "lua_init_errors": row.get("lua_init_errors", 0),
        "lua_events_seen": row.get("lua_events_seen", 0),
        "lua_events_processed": row.get("lua_events_processed", 0),
        "lua_runtime_errors": row.get("lua_runtime_errors", 0),
        "lua_unknown_fields": row.get("lua_unknown_fields", 0),
        "lua_results_emitted": row.get("lua_results_emitted", 0),
        "lua_result_errors": row.get("lua_result_errors", 0),
    }
    assert set(SETTLED_STATUS_KEYS).issubset(status)
    return status


def settled_stats(**overrides):
    values = {key: "0" for key in FINAL_STATS_KEYS}
    values.update(
        {
            "tag": "nodrop",
            "seen": "100",
            "emitted": "100",
            "active_threads": "0",
        }
    )
    values.update({key: str(value) for key, value in overrides.items()})
    return values


def noise_unit_state(
    name: str,
    *,
    active_state: str = "inactive",
    sub_state: str = "dead",
    unit_file_state: str = "enabled",
    triggers=(),
    kill_mode: str = "control-group",
    present: bool = True,
    runtime_mask=None,
    job: str = "",
    job_type: str = "",
    need_daemon_reload: str = "no",
    active_enter_timestamp_monotonic: str = "0",
    inactive_enter_timestamp_monotonic: str = "0",
    last_trigger_usec: str = "",
    next_elapse_usec_realtime: str = "",
):
    return {
        "name": name,
        "present": present,
        "load_state": "loaded" if present else "not-found",
        "active_state": active_state,
        "sub_state": sub_state,
        "unit_file_state": unit_file_state,
        "fragment_path": f"/usr/lib/systemd/system/{name}" if present else "",
        "triggers": list(triggers),
        "kill_mode": kill_mode,
        "job": job,
        "job_type": job_type,
        "need_daemon_reload": need_daemon_reload,
        "active_enter_timestamp_monotonic": active_enter_timestamp_monotonic,
        "inactive_enter_timestamp_monotonic": inactive_enter_timestamp_monotonic,
        "last_trigger_usec": last_trigger_usec,
        "next_elapse_usec_realtime": next_elapse_usec_realtime,
        "runtime_mask": runtime_mask
        if runtime_mask is not None
        else {"exists": False, "target": "", "mode": ""},
    }


def masked_noise_unit_state(name: str, **overrides):
    values = {
        "unit_file_state": "masked-runtime",
        "runtime_mask": {"exists": True, "target": "/dev/null", "mode": 0},
    }
    values.update(overrides)
    return noise_unit_state(name, **values)


def systemctl_state_output(state, *, omit=()):
    values = {
        "LoadState": state["load_state"],
        "ActiveState": state["active_state"],
        "SubState": state["sub_state"],
        "UnitFileState": state["unit_file_state"],
        "FragmentPath": state["fragment_path"],
        "Triggers": " ".join(state["triggers"]),
        "Job": state["job"],
        "NeedDaemonReload": state["need_daemon_reload"],
        "ActiveEnterTimestampMonotonic": state[
            "active_enter_timestamp_monotonic"
        ],
        "InactiveEnterTimestampMonotonic": state[
            "inactive_enter_timestamp_monotonic"
        ],
    }
    if state["name"].endswith(".timer"):
        values.update(
            {
                "LastTriggerUSec": state["last_trigger_usec"],
                "NextElapseUSecRealtime": state[
                    "next_elapse_usec_realtime"
                ],
            }
        )
    if state["name"].endswith(".service"):
        values["KillMode"] = state["kill_mode"]
    if state["job_type"]:
        values["JobType"] = state["job_type"]
    omitted = set(omit)
    return "".join(
        f"{name}={value}\n" for name, value in values.items() if name not in omitted
    )


class FakeClock:
    def __init__(self, current=0.0):
        self.current = float(current)

    def monotonic(self):
        return self.current

    def sleep(self, seconds):
        self.current += float(seconds)


class StatisticsTests(unittest.TestCase):
    def test_nearest_rank_percentiles(self):
        values = list(range(1, 101))
        self.assertEqual(percentile(values, 0.50), 50)
        self.assertEqual(percentile(values, 0.95), 95)
        self.assertEqual(percentile(values, 0.99), 99)

    def test_balanced_seeded_order(self):
        modes = ["baseline", "raw", "lua-count", "lua-selective"]
        orders = balanced_mode_orders(modes, 10, 42, "io")
        self.assertEqual(orders, balanced_mode_orders(modes, 10, 42, "io"))
        for order in orders:
            self.assertEqual(set(order), set(modes))
        for position in range(len(modes)):
            counts = {
                mode: sum(order[position] == mode for order in orders)
                for mode in modes
            }
            self.assertLessEqual(max(counts.values()) - min(counts.values()), 1)

    def test_cgroup_stat_parsers(self):
        self.assertEqual(
            parse_cpu_stat("usage_usec 30\nuser_usec 20\nsystem_usec 10\n"),
            {"cpu_usec": 30, "user_usec": 20, "system_usec": 10},
        )
        self.assertEqual(
            parse_io_stat(
                "8:0 rbytes=10 wbytes=20 rios=1 wios=2\n"
                "8:1 rbytes=30 wbytes=40 rios=3 wios=4\n"
            ),
            {"io_rbytes": 40, "io_wbytes": 60, "io_rios": 4, "io_wios": 6},
        )

    def test_dirty_writeback_parser_requires_complete_unique_fields(self):
        self.assertEqual(
            parse_dirty_writeback_kib(
                "MemTotal:       8192000 kB\n"
                "Dirty:              64 kB\n"
                "Writeback:          16 kB\n"
            ),
            {
                "dirty_kib": 64,
                "writeback_kib": 16,
                "dirty_writeback_kib": 80,
            },
        )
        for text, expected in (
            ("Dirty: 1 kB\n", "missing writeback fields"),
            (
                "Dirty: 1 kB\nDirty: 2 kB\nWriteback: 0 kB\n",
                "repeats Dirty",
            ),
            ("Dirty: nope kB\nWriteback: 0 kB\n", "missing writeback fields"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(
                RuntimeError, expected
            ):
                parse_dirty_writeback_kib(text)

    def test_systemctl_property_parser_preserves_empty_values(self):
        self.assertEqual(
            parse_systemctl_properties(
                "LoadState=loaded\nActiveState=active\nTriggers=\ninvalid\n"
            ),
            {
                "LoadState": "loaded",
                "ActiveState": "active",
                "Triggers": "",
            },
        )

    def test_strict_cpu_stat_rejects_missing_duplicate_and_invalid_values(self):
        valid = "usage_usec 30\nuser_usec 20\nsystem_usec 10\nnr_periods 1\n"
        self.assertEqual(
            parse_cpu_stat(valid, strict=True),
            {"cpu_usec": 30, "user_usec": 20, "system_usec": 10},
        )
        for text, expected in (
            ("usage_usec 30\nuser_usec 20\n", "missing required keys"),
            (
                "usage_usec 30\nusage_usec 31\nuser_usec 20\nsystem_usec 10\n",
                "duplicate key",
            ),
            (
                "usage_usec -1\nuser_usec 20\nsystem_usec 10\n",
                "non-integer values",
            ),
            (
                "usage_usec nope\nuser_usec 20\nsystem_usec 10\n",
                "non-integer values",
            ),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(
                RuntimeError, expected
            ):
                parse_cpu_stat(text, strict=True)

    def test_strict_io_stat_accepts_empty_and_device_only_lines(self):
        zeros = {"io_rbytes": 0, "io_wbytes": 0, "io_rios": 0, "io_wios": 0}
        self.assertEqual(parse_io_stat("", strict=True), zeros)
        self.assertEqual(parse_io_stat("7:7 \n", strict=True), zeros)

    def test_strict_io_stat_rejects_malformed_partial_and_invalid_values(self):
        for text, expected in (
            ("bad rbytes=1 wbytes=2 rios=3 wios=4\n", "invalid device"),
            ("8:0 rbytes=1 wbytes=2 rios=3\n", "missing required keys"),
            (
                "8:0 rbytes=1 rbytes=2 wbytes=3 rios=4 wios=5\n",
                "repeats key",
            ),
            (
                "8:0 rbytes=-1 wbytes=2 rios=3 wios=4\n",
                "invalid token",
            ),
            (
                "8:0 rbytes=1 wbytes=nope rios=3 wios=4\n",
                "invalid token",
            ),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(
                RuntimeError, expected
            ):
                parse_io_stat(text, strict=True)

    def test_strict_case_metrics_rejects_invalid_memory_peak_with_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "workload"
            path.mkdir()
            (path / "cpu.stat").write_text(
                "usage_usec 3\nuser_usec 2\nsystem_usec 1\n",
                encoding="utf-8",
            )
            (path / "memory.peak").write_text("max\n", encoding="utf-8")
            (path / "io.stat").write_text("", encoding="utf-8")
            instance = CaseCgroups.__new__(CaseCgroups)
            instance.enabled = True
            instance.paths = {"workload": path}

            with self.assertRaisesRegex(
                RuntimeError, rf"{re.escape(str(path / 'memory.peak'))}.*non-negative"
            ):
                instance.metrics("workload", strict=True)

    def test_cgroup_probe_rejects_case_cleanup_failure_and_validates_roles(self):
        probe = mock.Mock()
        probe.controller_chain = [{"level": "mount"}]
        probe.forced_kills = []
        probe.cleanup.return_value = False
        probe.metrics.return_value = {
            metric: 0 for metric in (
                "cpu_usec",
                "user_usec",
                "system_usec",
                "memory_peak_bytes",
                "io_rbytes",
                "io_wbytes",
                "io_rios",
                "io_wios",
            )
        }
        with mock.patch(
            "lua_overhead_suite.CaseCgroups", return_value=probe
        ), mock.patch(
            "lua_overhead_suite.cleanup_cgroup_root", return_value=True
        ):
            result = cgroup_v2_probe()

        self.assertFalse(result["available"])
        self.assertIn("probe leaf/case cleanup failed", result["reason"])
        self.assertEqual(result["controller_chain"], probe.controller_chain)
        probe.metrics.assert_has_calls(
            [mock.call("workload", strict=True), mock.call("collector", strict=True)]
        )

    def test_cgroup_probe_rejects_root_cleanup_failure_and_forced_kill(self):
        probe = mock.Mock()
        probe.controller_chain = [{"level": "mount"}]
        probe.forced_kills = [{"cgroup": "/test", "pids": [123]}]
        probe.cleanup.return_value = True
        probe.metrics.return_value = {}
        with mock.patch(
            "lua_overhead_suite.CaseCgroups", return_value=probe
        ), mock.patch(
            "lua_overhead_suite.cleanup_cgroup_root", return_value=False
        ):
            result = cgroup_v2_probe()

        self.assertFalse(result["available"])
        self.assertIn("project cgroup root cleanup failed", result["reason"])
        self.assertIn("required cgroup.kill", result["reason"])

    def test_cgroup_hierarchy_activates_mount_before_project_and_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            mount = Path(tmp) / "cgroup"
            mount.mkdir()
            calls = []

            def activate(path, level):
                calls.append((path, level))
                return {
                    "level": level,
                    "available": sorted(CGROUP_CONTROLLERS),
                    "enabled": sorted(CGROUP_CONTROLLERS),
                }

            with mock.patch.object(
                CaseCgroups, "_enable_controllers", side_effect=activate
            ), mock.patch.object(Path, "exists", return_value=True):
                instance = CaseCgroups("case", required=True, mount=mount)

            self.assertTrue(instance.enabled)
            self.assertEqual(
                calls,
                [
                    (mount, "mount"),
                    (mount / "nodrop-bench", "project"),
                    (mount / "nodrop-bench/case", "case"),
                ],
            )
            self.assertEqual(
                [item["level"] for item in instance.controller_chain],
                ["mount", "project", "case"],
            )
            self.assertTrue(instance.cleanup())

    def test_cgroup_parent_adds_only_missing_io_controller(self):
        path = Path("/sys/fs/cgroup/nodrop-bench")
        all_controllers = {"cpu", "memory", "io"}
        with mock.patch.object(
            CaseCgroups,
            "_read_controller_names",
            side_effect=[all_controllers, {"cpu", "memory"}, all_controllers],
        ), mock.patch.object(
            CaseCgroups, "_write_controller_additions"
        ) as writer:
            evidence = CaseCgroups._enable_controllers(path, "project")

        writer.assert_called_once_with(
            path / "cgroup.subtree_control", ("io",)
        )
        self.assertEqual(evidence["enabled"], ["cpu", "io", "memory"])

    def test_cgroup_controller_writer_is_additive_only(self):
        path = Path("/sys/fs/cgroup/cgroup.subtree_control")
        with mock.patch("lua_overhead_suite.os.open", return_value=17), mock.patch(
            "lua_overhead_suite.os.write", return_value=3
        ) as writer, mock.patch("lua_overhead_suite.os.close"):
            CaseCgroups._write_controller_additions(path, ("io",))

        writer.assert_called_once_with(17, b"+io")
        self.assertNotIn(b"-", writer.call_args.args[1])

    def test_cgroup_controller_activation_is_idempotent(self):
        path = Path("/sys/fs/cgroup")
        all_controllers = {"cpu", "memory", "io"}
        with mock.patch.object(
            CaseCgroups,
            "_read_controller_names",
            side_effect=[all_controllers, all_controllers, all_controllers],
        ), mock.patch.object(
            CaseCgroups, "_write_controller_additions"
        ) as writer:
            evidence = CaseCgroups._enable_controllers(path, "mount")

        writer.assert_not_called()
        self.assertEqual(evidence["enabled"], ["cpu", "io", "memory"])

    def test_cgroup_controller_error_reports_missing_controller_state(self):
        path = Path("/sys/fs/cgroup")
        with mock.patch.object(
            CaseCgroups,
            "_read_controller_names",
            side_effect=[{"cpu", "memory"}, {"cpu"}],
        ), mock.patch.object(
            CaseCgroups, "_write_controller_additions"
        ) as writer:
            with self.assertRaises(RuntimeError) as caught:
                CaseCgroups._enable_controllers(path, "mount")

        writer.assert_not_called()
        message = str(caught.exception)
        for expected in (
            f"path={path}",
            "available=[cpu,memory]",
            "before=[cpu]",
            "after=[cpu]",
            "errno=none",
            "required controllers unavailable: io",
        ):
            self.assertIn(expected, message)

    def test_cgroup_controller_error_reports_write_failure_state(self):
        path = Path("/sys/fs/cgroup")
        all_controllers = {"cpu", "memory", "io"}
        before = {"cpu", "memory"}
        with mock.patch.object(
            CaseCgroups,
            "_read_controller_names",
            side_effect=[all_controllers, before, before],
        ), mock.patch.object(
            CaseCgroups,
            "_write_controller_additions",
            side_effect=OSError(errno.EPERM, "denied"),
        ):
            with self.assertRaises(RuntimeError) as caught:
                CaseCgroups._enable_controllers(path, "mount")

        message = str(caught.exception)
        for expected in (
            f"path={path}",
            "available=[cpu,io,memory]",
            "before=[cpu,memory]",
            "after=[cpu,memory]",
            f"errno={errno.EPERM}",
            "controller enable write failed",
        ):
            self.assertIn(expected, message)

    def test_cgroup_controller_error_preserves_write_and_verify_failures(self):
        path = Path("/sys/fs/cgroup")
        all_controllers = {"cpu", "memory", "io"}
        before = {"cpu", "memory"}
        with mock.patch.object(
            CaseCgroups,
            "_read_controller_names",
            side_effect=[
                all_controllers,
                before,
                OSError(errno.EIO, "verify failed"),
            ],
        ), mock.patch.object(
            CaseCgroups,
            "_write_controller_additions",
            side_effect=OSError(errno.EPERM, "write failed"),
        ):
            with self.assertRaises(RuntimeError) as caught:
                CaseCgroups._enable_controllers(path, "mount")

        message = str(caught.exception)
        self.assertIn(f"path={path}", message)
        self.assertIn("available=[cpu,io,memory]", message)
        self.assertIn("before=[cpu,memory]", message)
        self.assertIn("after=[]", message)
        self.assertIn(
            f"errno=write:{errno.EPERM},verify:{errno.EIO}", message
        )
        self.assertIn("write and verification read failed", message)

    def test_cgroup_controller_error_reports_write_not_effective(self):
        path = Path("/sys/fs/cgroup")
        all_controllers = {"cpu", "memory", "io"}
        before = {"cpu", "memory"}
        with mock.patch.object(
            CaseCgroups,
            "_read_controller_names",
            side_effect=[all_controllers, before, before],
        ), mock.patch.object(
            CaseCgroups, "_write_controller_additions"
        ):
            with self.assertRaises(RuntimeError) as caught:
                CaseCgroups._enable_controllers(path, "mount")

        message = str(caught.exception)
        for expected in (
            f"path={path}",
            "available=[cpu,io,memory]",
            "before=[cpu,memory]",
            "after=[cpu,memory]",
            "errno=none",
            "controller enable did not take effect: io",
        ):
            self.assertIn(expected, message)

    def test_cgroup_cleanup_removes_case_once_and_keeps_root(self):
        instance = CaseCgroups.__new__(CaseCgroups)
        instance.root = Path("/fake/nodrop-bench")
        instance.case = instance.root / "case"
        instance.paths = {
            "workload": instance.case / "workload",
            "collector": instance.case / "collector",
        }
        removed = []
        instance._remove_group = (
            lambda path, *, allow_kill: removed.append((path, allow_kill)) or True
        )
        self.assertTrue(instance._remove_best_effort())
        self.assertEqual(
            removed,
            [
                (instance.paths["collector"], True),
                (instance.paths["workload"], True),
                (instance.case, False),
            ],
        )
        self.assertNotIn(instance.root, [path for path, _ in removed])

    def test_cgroup_kill_records_residual_pids(self):
        with tempfile.TemporaryDirectory() as tmp:
            group = Path(tmp) / "workload"
            group.mkdir()
            (group / "cgroup.procs").write_text("123\n456\n", encoding="utf-8")
            (group / "cgroup.kill").write_text("", encoding="utf-8")
            instance = CaseCgroups.__new__(CaseCgroups)
            instance.forced_kills = []
            instance._forced_kill_paths = set()
            with mock.patch("lua_overhead_suite.time.sleep", return_value=None):
                self.assertFalse(instance._remove_group(group))
            self.assertEqual(
                instance.forced_kills,
                [{"cgroup": str(group), "pids": [123, 456]}],
            )

    def test_cgroup_parent_cleanup_never_uses_cgroup_kill(self):
        with tempfile.TemporaryDirectory() as tmp:
            group = Path(tmp) / "case"
            group.mkdir()
            (group / "cgroup.procs").write_text("123\n", encoding="utf-8")
            kill_path = group / "cgroup.kill"
            kill_path.write_text("", encoding="utf-8")
            instance = CaseCgroups.__new__(CaseCgroups)
            instance.forced_kills = []
            instance._forced_kill_paths = set()

            with mock.patch("lua_overhead_suite.time.sleep", return_value=None):
                self.assertFalse(instance._remove_group(group, allow_kill=False))

            self.assertEqual(kill_path.read_text(encoding="utf-8"), "")
            self.assertEqual(instance.forced_kills, [])


class GuestNoiseControlTests(unittest.TestCase):
    def test_smoke_discovery_never_calls_systemctl(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=False
            )
            with mock.patch.object(
                control,
                "_systemctl",
                side_effect=AssertionError("smoke queried systemd"),
            ):
                control.discover()
            self.assertEqual(control.evidence["status"], "skipped-smoke")
            self.assertEqual(
                control.evidence["schema"],
                "nodrop.benchmark.guest-noise-control/v2",
            )
            self.assertEqual(
                control.evidence["configured_restore_mode"],
                NOISE_RESTORE_MODE_LIVE,
            )

    def test_deferred_contract_fails_before_first_systemctl_mutation(self):
        cases = {
            "missing-mode": ({}, "explicit.*ownership"),
            "missing-marker": (
                {
                    key: value
                    for key, value in deferred_restore_env().items()
                    if key != "NODROP_BPF_GUEST_MARKER"
                },
                "GUEST_MARKER ownership",
            ),
            "invalid-run-id": (
                deferred_restore_env(NODROP_BPF_RUN_ID="run-1"),
                "YYYYMMDDTHHMMSSZ-7hex",
            ),
            "owner-mismatch": (
                deferred_restore_env(
                    NODROP_BPF_NOISE_RESTORE_OWNER=(
                        "20260715T120001Z-f0ff224"
                    )
                ),
                "exactly match RUN_ID",
            ),
            "missing-owner": (
                deferred_restore_env(NODROP_BPF_NOISE_RESTORE_OWNER=""),
                "must exist and exactly match RUN_ID",
            ),
            "wrong-vm": (
                deferred_restore_env(NODROP_BPF_VM_NAME="debug-vm"),
                "VM_NAME=nodrop-perf-68",
            ),
            "wrong-snapshot": (
                deferred_restore_env(NODROP_BPF_VM_SNAPSHOT="dirty"),
                "VM_SNAPSHOT=clean",
            ),
        }
        for label, (environment, message) in cases.items():
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                control = GuestNoiseControl(
                    Path(tmp) / "guest-noise-control.json",
                    required=True,
                    restore_mode=NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
                )
                with mock.patch.dict(
                    os.environ, environment, clear=True
                ), mock.patch.object(
                    control,
                    "_systemctl",
                    side_effect=AssertionError("defer contract queried systemd"),
                ) as systemctl, self.assertRaisesRegex(RuntimeError, message):
                    control.activate()
                systemctl.assert_not_called()
                self.assertEqual(control.evidence["status"], "failed-prepare")

    def test_deferred_contract_rejects_missing_stale_and_nonregular_markers(self):
        for label in ("missing", "stale", "mismatch", "symlink", "directory"):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                marker = root / "marker"
                if label == "stale":
                    marker.write_text(
                        "nodrop-bpf-lab:20260715T115959Z-f0ff224\n",
                        encoding="utf-8",
                    )
                elif label == "mismatch":
                    marker.write_text("nodrop-bpf-lab:wrong\n", encoding="utf-8")
                elif label == "symlink":
                    target = write_deferred_marker(root)
                    marker.symlink_to(target)
                elif label == "directory":
                    marker.mkdir()
                control = GuestNoiseControl(
                    root / "guest-noise-control.json",
                    required=True,
                    restore_mode=NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
                )
                environment = deferred_restore_env(
                    NODROP_BPF_GUEST_MARKER=str(marker)
                )
                with mock.patch.dict(
                    os.environ, environment, clear=True
                ), mock.patch.object(
                    control,
                    "_systemctl",
                    side_effect=AssertionError("invalid marker queried systemd"),
                ) as systemctl, self.assertRaisesRegex(
                    RuntimeError,
                    "marker|non-symlink|regular file|exactly match",
                ):
                    control.activate()
                systemctl.assert_not_called()

    def test_deferred_contract_accepts_suite_specific_vm_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            marker = write_deferred_marker(root)
            control = GuestNoiseControl(
                root / "guest-noise-control.json",
                required=True,
                restore_mode=NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
                deferred_vm_name="nodrop-compare-68",
            )
            environment = deferred_restore_env(
                NODROP_BPF_VM_NAME="nodrop-compare-68",
                NODROP_BPF_GUEST_MARKER=str(marker),
            )
            with mock.patch.dict(os.environ, environment, clear=True):
                identity = control.validate_deferred_contract()

            self.assertEqual(identity["vm"], "nodrop-compare-68")
            self.assertEqual(identity["snapshot"], "clean")

    def test_unit_state_rejects_nonzero_systemctl_with_complete_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            state = noise_unit_state("custom.timer")
            failed = subprocess.CompletedProcess(
                [], 1, systemctl_state_output(state), "manager unavailable"
            )
            with mock.patch.object(
                control, "_systemctl", return_value=failed
            ), self.assertRaisesRegex(RuntimeError, r"rc=1"):
                control._unit_state("custom.timer")

    def test_unit_state_rejects_missing_and_partial_properties(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            state = noise_unit_state("custom.timer")
            cases = {
                "missing": systemctl_state_output(
                    state, omit={"NeedDaemonReload"}
                ),
                "partial": "LoadState=loaded\nActiveState=inactive\n",
            }
            for label, stdout in cases.items():
                with self.subTest(label=label), mock.patch.object(
                    control,
                    "_systemctl",
                    return_value=subprocess.CompletedProcess([], 0, stdout, ""),
                ), self.assertRaisesRegex(RuntimeError, "incomplete"):
                    control._unit_state("custom.timer")

    def test_unit_state_allows_only_complete_explicit_optional_not_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            state = noise_unit_state("optional.timer", present=False)
            complete = subprocess.CompletedProcess(
                [], 0, systemctl_state_output(state), ""
            )
            with mock.patch.object(control, "_systemctl", return_value=complete):
                observed = control._unit_state(
                    "optional.timer", allow_not_found=True
                )
                self.assertFalse(observed["present"])
                with self.assertRaisesRegex(RuntimeError, "required.*disappeared"):
                    control._unit_state("optional.timer")

            incomplete = subprocess.CompletedProcess(
                [],
                0,
                systemctl_state_output(state, omit={"Job"}),
                "",
            )
            with mock.patch.object(
                control, "_systemctl", return_value=incomplete
            ), self.assertRaisesRegex(RuntimeError, "incomplete"):
                control._unit_state("optional.timer", allow_not_found=True)

    def test_unit_state_rejects_success_returned_after_absolute_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            clock = FakeClock(9.0)
            timeouts = []
            complete = subprocess.CompletedProcess(
                [],
                0,
                systemctl_state_output(noise_unit_state("custom.timer")),
                "",
            )

            def slow_systemctl(*arguments, timeout=20.0):
                timeouts.append(timeout)
                clock.current = 10.1
                return complete

            with mock.patch.object(
                control, "_systemctl", side_effect=slow_systemctl
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), self.assertRaisesRegex(RuntimeError, "absolute deadline"):
                control._unit_state("custom.timer", deadline=10.0)

            self.assertEqual(len(timeouts), 1)
            self.assertAlmostEqual(timeouts[0], 1.0)

    def test_timer_discovery_records_templates_without_querying_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            unit_files = subprocess.CompletedProcess(
                [],
                0,
                "custom.timer enabled enabled\n"
                "mdadm-last-resort@.timer static -\n",
                "",
            )
            loaded = subprocess.CompletedProcess(
                [], 0, "custom.timer loaded active waiting Custom timer\n", ""
            )
            with mock.patch.object(
                control, "_systemctl", side_effect=[unit_files, loaded]
            ):
                timers = control._list_timer_units()

            self.assertIn("custom.timer", timers)
            self.assertNotIn("mdadm-last-resort@.timer", timers)
            self.assertEqual(
                control.timer_template_units, ["mdadm-last-resort@.timer"]
            )
            self.assertEqual(
                control.evidence["timer_discovery"]["status"], "complete"
            )
            self.assertEqual(
                control.evidence["timer_discovery"]["timer_template_units"],
                ["mdadm-last-resort@.timer"],
            )
            self.assertEqual(control.enumerated_timer_units, {"custom.timer"})
            self.assertEqual(
                control.fingerprint_contract()["timer_template_units"],
                ["mdadm-last-resort@.timer"],
            )
            self.assertEqual(
                control.manifest_summary()["timer_template_units"],
                ["mdadm-last-resort@.timer"],
            )

    def test_timer_discovery_includes_loaded_instances_and_transient_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            unit_files = subprocess.CompletedProcess(
                [], 0, "worker@.timer disabled -\n", ""
            )
            loaded = subprocess.CompletedProcess(
                [],
                0,
                "worker@alpha.timer loaded active waiting Worker instance\n"
                "run-transient.timer loaded inactive dead Transient timer\n",
                "",
            )
            with mock.patch.object(
                control, "_systemctl", side_effect=[unit_files, loaded]
            ):
                timers = control._list_timer_units()

            self.assertIn("worker@alpha.timer", timers)
            self.assertIn("run-transient.timer", timers)
            self.assertEqual(
                control.loaded_timer_units,
                ["run-transient.timer", "worker@alpha.timer"],
            )
            self.assertTrue(
                {"worker@alpha.timer", "run-transient.timer"}.issubset(
                    control.enumerated_timer_units
                )
            )

    def test_timer_discovery_command_failures_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            for phase in ("unit-files", "loaded"):
                with self.subTest(phase=phase):
                    control = GuestNoiseControl(
                        Path(tmp) / f"{phase}.json", required=True
                    )
                    failed = subprocess.CompletedProcess([], 1, "", "denied")
                    if phase == "unit-files":
                        results = [failed]
                        message = "timer unit files"
                    else:
                        results = [
                            subprocess.CompletedProcess(
                                [], 0, "custom.timer enabled enabled\n", ""
                            ),
                            failed,
                        ]
                        message = "loaded Guest"
                    with mock.patch.object(
                        control, "_systemctl", side_effect=results
                    ), self.assertRaisesRegex(RuntimeError, message):
                        control._list_timer_units()

    def test_timer_discovery_malformed_output_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = {
                "unit-files": [
                    subprocess.CompletedProcess(
                        [], 0, "broken.timer\n", ""
                    )
                ],
                "loaded": [
                    subprocess.CompletedProcess(
                        [], 0, "custom.timer enabled enabled\n", ""
                    ),
                    subprocess.CompletedProcess(
                        [], 0, "custom.timer loaded active\n", ""
                    ),
                ],
                "invalid-name": [
                    subprocess.CompletedProcess(
                        [], 0, "custom.timer enabled enabled\n", ""
                    ),
                    subprocess.CompletedProcess(
                        [], 0, "not/a.timer loaded active waiting invalid\n", ""
                    ),
                ],
            }
            for label, results in cases.items():
                with self.subTest(label=label):
                    control = GuestNoiseControl(
                        Path(tmp) / f"{label}.json", required=True
                    )
                    with mock.patch.object(
                        control, "_systemctl", side_effect=results
                    ), self.assertRaisesRegex(RuntimeError, "malformed|invalid"):
                        control._list_timer_units()

    def test_discovery_uses_dynamic_timer_triggers_and_optional_schedulers(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            states = {
                "custom.timer": noise_unit_state(
                    "custom.timer",
                    active_state="active",
                    sub_state="waiting",
                    triggers=("custom.service",),
                ),
                "custom.service": noise_unit_state("custom.service"),
                "cron.service": noise_unit_state(
                    "cron.service",
                    active_state="active",
                    sub_state="running",
                    kill_mode="process",
                ),
                "anacron.service": noise_unit_state(
                    "anacron.service", present=False
                ),
            }
            with mock.patch.object(
                control, "_list_timer_units", return_value=["custom.timer"]
            ), mock.patch.object(
                control,
                "_unit_state",
                side_effect=lambda unit, **kwargs: states[unit],
            ):
                control.discover()

            self.assertEqual(control.timer_units, ["custom.timer"])
            self.assertEqual(control.trigger_service_units, ["custom.service"])
            self.assertEqual(control.scheduler_units, ["cron.service"])
            self.assertEqual(
                control.fingerprint_contract()["timer_selection"],
                "all-system-manager-timers",
            )

    def test_discovery_requires_and_fingerprints_quiesce_services(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json",
                required=True,
                quiesce_service_units=(
                    "systemd-timesyncd.service",
                    "rsyslog.service",
                ),
            )
            states = {
                "custom.timer": noise_unit_state("custom.timer"),
                "custom.service": noise_unit_state("custom.service"),
                "cron.service": noise_unit_state(
                    "cron.service", present=False
                ),
                "anacron.service": noise_unit_state(
                    "anacron.service", present=False
                ),
                "systemd-timesyncd.service": noise_unit_state(
                    "systemd-timesyncd.service",
                    active_state="active",
                    sub_state="running",
                ),
                "rsyslog.service": noise_unit_state(
                    "rsyslog.service",
                    active_state="active",
                    sub_state="running",
                ),
            }
            with mock.patch.object(
                control, "_list_timer_units", return_value=["custom.timer"]
            ), mock.patch.object(
                control,
                "_unit_state",
                side_effect=lambda unit, **kwargs: states[unit],
            ):
                control.discover()

            self.assertEqual(
                control.quiesce_service_units,
                ["rsyslog.service", "systemd-timesyncd.service"],
            )
            self.assertEqual(
                control.before["rsyslog.service"]["active_state"],
                "active",
            )
            self.assertEqual(
                control.before["systemd-timesyncd.service"]["active_state"],
                "active",
            )
            self.assertEqual(
                control.fingerprint_contract()["quiesce_service_units"],
                ["rsyslog.service", "systemd-timesyncd.service"],
            )
            fingerprint_states = control.fingerprint_contract()[
                "quiesce_service_states"
            ]
            self.assertEqual(
                set(fingerprint_states),
                {"rsyslog.service", "systemd-timesyncd.service"},
            )
            for fingerprint_state in fingerprint_states.values():
                self.assertEqual(fingerprint_state["active_state"], "active")
                self.assertNotIn(
                    "active_enter_timestamp_monotonic", fingerprint_state
                )
            self.assertEqual(
                control.evidence["policy"]["quiesce_service_units"],
                ["rsyslog.service", "systemd-timesyncd.service"],
            )

    def test_quiesce_service_overlap_with_timer_trigger_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json",
                required=True,
                quiesce_service_units=("custom.service",),
            )
            states = {
                "custom.timer": noise_unit_state(
                    "custom.timer", triggers=("custom.service",)
                ),
                "custom.service": noise_unit_state("custom.service"),
                "cron.service": noise_unit_state(
                    "cron.service", present=False
                ),
                "anacron.service": noise_unit_state(
                    "anacron.service", present=False
                ),
            }
            with mock.patch.object(
                control, "_list_timer_units", return_value=["custom.timer"]
            ), mock.patch.object(
                control,
                "_unit_state",
                side_effect=lambda unit, **kwargs: states[unit],
            ), self.assertRaisesRegex(RuntimeError, "overlaps"):
                control.discover()

            self.assertEqual(control.evidence["status"], "failed-discovery")

    def test_active_cron_with_unsafe_kill_mode_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            states = {
                "custom.timer": noise_unit_state("custom.timer"),
                "custom.service": noise_unit_state("custom.service"),
                "cron.service": noise_unit_state(
                    "cron.service",
                    active_state="active",
                    sub_state="running",
                    kill_mode="control-group",
                ),
                "anacron.service": noise_unit_state(
                    "anacron.service", present=False
                ),
            }
            with mock.patch.object(
                control, "_list_timer_units", return_value=["custom.timer"]
            ), mock.patch.object(
                control,
                "_unit_state",
                side_effect=lambda unit, **kwargs: states[unit],
            ), self.assertRaisesRegex(RuntimeError, "KillMode=process"):
                control.discover()

    def test_writer_inventory_is_sorted_and_never_needs_cmdline(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            for pid, comm, write_bytes in (
                (11, "small", 100),
                (12, "large", 900),
                (13, "equal", 900),
            ):
                process = proc_root / str(pid)
                process.mkdir()
                (process / "comm").write_text(comm + "\n", encoding="utf-8")
                (process / "io").write_text(
                    f"rchar: 0\nwrite_bytes: {write_bytes}\n",
                    encoding="utf-8",
                )
                (process / "cmdline").write_text("sensitive argument", encoding="utf-8")

            rows = GuestNoiseControl.process_writer_inventory(
                proc_root, limit=None
            )
            self.assertEqual([row["pid"] for row in rows], [12, 13, 11])
            self.assertEqual(
                set(rows[0]), {"pid", "comm", "write_bytes"}
            )

    def test_package_process_inventory_classifies_real_shutdown_waiter_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            write_proc_process(
                proc_root,
                800,
                comm="unattended-upgr",
                argv=(
                    "/usr/bin/python3",
                    GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
                    GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                ),
            )
            write_proc_process(
                proc_root,
                801,
                comm="unattended-upgr",
                argv=(
                    GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
                    GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                ),
            )

            inventory = GuestNoiseControl.package_process_inventory(
                proc_root, limit=None
            )

            self.assertEqual(inventory["blocking"], [])
            helpers = inventory["benign_persistent_helpers"]
            self.assertEqual([row["pid"] for row in helpers], [800, 801])
            self.assertTrue(
                all(
                    row["role"] == GUEST_BENIGN_PACKAGE_HELPER_ROLE
                    and set(row) == {"pid", "comm", "write_bytes", "role"}
                    for row in helpers
                )
            )
            serialized = json.dumps(inventory, sort_keys=True)
            self.assertNotIn(GUEST_BENIGN_PACKAGE_HELPER_SCRIPT, serialized)
            self.assertNotIn(GUEST_BENIGN_PACKAGE_HELPER_FLAG, serialized)

    def test_package_process_inventory_blocks_near_misses_and_real_workers(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            fixtures = {
                810: (
                    "unattended-upgr",
                    (
                        "/usr/bin/python3",
                        GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
                        GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                        "--extra",
                    ),
                    GUEST_BENIGN_PACKAGE_HELPER_CGROUP,
                ),
                811: (
                    "unattended-upgr",
                    (
                        "/usr/bin/python3",
                        "/tmp/unattended-upgrade-shutdown",
                        GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                    ),
                    GUEST_BENIGN_PACKAGE_HELPER_CGROUP,
                ),
                812: (
                    "unattended-upgr",
                    (
                        "/usr/bin/python3",
                        "/usr/share/unattended-upgrades/unattended-upgrade",
                    ),
                    GUEST_BENIGN_PACKAGE_HELPER_CGROUP,
                ),
                813: (
                    "unattended-upgr",
                    (
                        "/usr/bin/python3",
                        GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
                        GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                    ),
                    "0::/system.slice/other.service",
                ),
                814: (
                    "apt-get",
                    ("/usr/bin/apt-get", "update"),
                    "0::/system.slice/apt-daily.service",
                ),
            }
            for pid, (comm, argv, cgroup) in fixtures.items():
                write_proc_process(
                    proc_root,
                    pid,
                    comm=comm,
                    argv=argv,
                    write_bytes=0,
                    cgroup=cgroup,
                )

            inventory = GuestNoiseControl.package_process_inventory(
                proc_root, limit=None
            )

            self.assertEqual(inventory["benign_persistent_helpers"], [])
            blocking = inventory["blocking"]
            self.assertEqual([row["pid"] for row in blocking], sorted(fixtures))
            self.assertTrue(
                all(
                    row["role"] == GUEST_BLOCKING_PACKAGE_PROCESS_ROLE
                    and row["write_bytes"] == 0
                    for row in blocking
                )
            )
            serialized = json.dumps(inventory, sort_keys=True)
            self.assertNotIn("--extra", serialized)
            self.assertNotIn("/tmp/unattended", serialized)

    def test_package_process_inventory_read_failures_are_redacted_and_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc_root = Path(tmp)
            missing_comm_package = proc_root / "820"
            missing_comm_package.mkdir()
            (missing_comm_package / "io").write_text(
                "write_bytes: 0\n", encoding="utf-8"
            )
            (missing_comm_package / "cmdline").write_bytes(
                b"/usr/bin/apt-get\0update\0"
            )
            (missing_comm_package / "cgroup").write_text(
                "0::/system.slice/apt-daily.service\n", encoding="utf-8"
            )

            missing_cmdline = write_proc_process(
                proc_root,
                821,
                comm="unattended-upgr",
                argv=("placeholder",),
            )
            (missing_cmdline / "cmdline").unlink()

            missing_io = write_proc_process(
                proc_root,
                822,
                comm="apt-get",
                argv=("/usr/bin/apt-get", "update"),
            )
            (missing_io / "io").unlink()

            missing_cgroup = write_proc_process(
                proc_root,
                823,
                comm="unattended-upgr",
                argv=(
                    "/usr/bin/python3",
                    GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
                    GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                ),
            )
            (missing_cgroup / "cgroup").unlink()

            unrelated = proc_root / "824"
            unrelated.mkdir()
            (unrelated / "cmdline").write_bytes(b"/usr/bin/sleep\0" b"10\0")

            inventory = GuestNoiseControl.package_process_inventory(
                proc_root, limit=None
            )

            self.assertEqual(inventory["benign_persistent_helpers"], [])
            blocking = inventory["blocking"]
            self.assertEqual([row["pid"] for row in blocking], [820, 821, 822, 823])
            self.assertTrue(
                all(
                    row["role"] == GUEST_PACKAGE_PROCESS_READ_ERROR_ROLE
                    for row in blocking
                )
            )
            self.assertNotIn(824, [row["pid"] for row in blocking])
            self.assertTrue(
                all(set(row) == {"pid", "comm", "write_bytes", "role"} for row in blocking)
            )

    def test_package_activity_keeps_benign_helpers_out_of_blocking_wire_field(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_proc_process(
                root,
                830,
                comm="unattended-upgr",
                argv=(
                    "/usr/bin/python3",
                    GUEST_BENIGN_PACKAGE_HELPER_SCRIPT,
                    GUEST_BENIGN_PACKAGE_HELPER_FLAG,
                ),
            )
            control = GuestNoiseControl(
                root / "guest-noise-control.json",
                required=True,
                proc_root=root,
            )
            with mock.patch.object(
                control, "_lock_holders", return_value=[]
            ):
                activity = control._package_activity()

            self.assertEqual(activity["matching_processes"], [])
            self.assertEqual(
                activity["benign_persistent_helpers"],
                [
                    {
                        "pid": 830,
                        "comm": "unattended-upgr",
                        "write_bytes": 0,
                        "role": GUEST_BENIGN_PACKAGE_HELPER_ROLE,
                    }
                ],
            )

    def test_activation_waits_for_unmasked_trigger_then_masks_it_second(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.scheduler_units = ["cron.service"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                ),
                "custom.service": noise_unit_state(
                    "custom.service", active_state="active", sub_state="running"
                ),
                "cron.service": noise_unit_state(
                    "cron.service",
                    active_state="active",
                    sub_state="running",
                    kill_mode="process",
                ),
            }
            inactive = {
                unit: noise_unit_state(
                    unit,
                    unit_file_state="masked-runtime",
                    runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
                )
                for unit in control.before
            }
            busy = {
                "active_trigger_services": ["custom.service"],
                "trigger_service_states": [control.before["custom.service"]],
                "lock_holders": [],
                "matching_processes": [
                    {"pid": 42, "comm": "apt-helper", "write_bytes": 0}
                ],
            }
            idle_service = noise_unit_state("custom.service")
            idle = {
                "active_trigger_services": [],
                "trigger_service_states": [idle_service],
                "lock_holders": [],
                "matching_processes": [],
            }
            completed = subprocess.CompletedProcess([], 0, "", "")
            clock = FakeClock()
            activity_samples = [busy, idle, idle]
            quiescence_command_counts = []

            def package_activity(*, deadline=None):
                self.assertEqual(deadline, 180.0)
                commands = [call.args for call in systemctl.call_args_list]
                masked_units = [
                    args[-1] for args in commands if args[0] == "mask"
                ]
                self.assertNotIn("custom.service", masked_units)
                quiescence_command_counts.append(len(commands))
                return activity_samples.pop(0)

            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_wait_for_inactive_units", return_value=None
            ), mock.patch.object(
                control, "_package_activity", side_effect=package_activity
            ), mock.patch.object(
                control, "_capture_units", return_value=inactive
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ):
                control.activate()

            commands = [call.args for call in systemctl.call_args_list]
            stop_units = [args[-1] for args in commands if args[0] == "stop"]
            mask_units = [args[-1] for args in commands if args[0] == "mask"]
            self.assertEqual(stop_units, ["custom.timer", "cron.service"])
            self.assertNotIn("custom.service", stop_units)
            self.assertEqual(
                mask_units, ["cron.service", "custom.timer", "custom.service"]
            )
            self.assertTrue(quiescence_command_counts)
            self.assertTrue(
                all(count < len(commands) for count in quiescence_command_counts)
            )
            self.assertFalse(
                any(args[0] in ("kill", "reset-failed") for args in commands)
            )
            actions = control.evidence["actions"]
            trigger_mask_index = next(
                index
                for index, action in enumerate(actions)
                if action["action"] == "mask-runtime-trigger"
            )
            primary_mask_indexes = [
                index
                for index, action in enumerate(actions)
                if action["action"] == "mask-runtime-primary"
            ]
            self.assertGreater(trigger_mask_index, max(primary_mask_indexes))
            self.assertEqual(
                [
                    phase["name"]
                    for phase in control.evidence["activation_sequence"]["phases"]
                ],
                [
                    "primary-mask-started",
                    "primary-mask-complete",
                    "primary-inactive-settled",
                    "trigger-quiescence-started",
                    "trigger-quiescence-complete",
                    "trigger-mask-started",
                    "trigger-mask-complete",
                    "final-active-verified",
                ],
            )

    def test_trigger_services_refuse_stop_and_reset_failed_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.trigger_service_units = ["custom.service"]
            with mock.patch.object(control, "_systemctl") as systemctl:
                with self.assertRaisesRegex(RuntimeError, "quiesce naturally"):
                    control._stop("custom.service")
                with self.assertRaisesRegex(RuntimeError, "refusing to reset"):
                    control._reset_failed("custom.service")
            systemctl.assert_not_called()

    def test_quiescence_failure_never_masks_or_mutates_trigger_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.before = {
                "custom.timer": noise_unit_state("custom.timer"),
                "custom.service": noise_unit_state(
                    "custom.service", active_state="active", sub_state="running"
                ),
            }
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_wait_for_inactive_units", return_value=None
            ), mock.patch.object(
                control,
                "_wait_for_quiescence",
                side_effect=RuntimeError("quiescence failed"),
            ), self.assertRaisesRegex(RuntimeError, "quiescence failed"):
                control.activate()

            commands = [call.args for call in systemctl.call_args_list]
            trigger_mutations = [
                args
                for args in commands
                if args[-1] == "custom.service"
                and args[0] in ("mask", "stop", "kill", "reset-failed")
            ]
            self.assertEqual(trigger_mutations, [])
            sequence = control.evidence["activation_sequence"]
            self.assertEqual(sequence["status"], "failed")
            self.assertEqual(sequence["failed_phase"], "trigger-quiescence")

    def test_late_quiescence_result_never_reaches_trigger_mask_phase(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.before = {
                "custom.timer": noise_unit_state("custom.timer"),
                "custom.service": noise_unit_state("custom.service"),
            }
            completed = subprocess.CompletedProcess([], 0, "", "")
            clock = FakeClock()
            idle = {
                "active_trigger_services": [],
                "trigger_service_states": [control.before["custom.service"]],
                "lock_holders": [],
                "matching_processes": [],
            }

            def late_idle(*, deadline=None):
                self.assertEqual(deadline, 180.0)
                clock.current = 181.0
                return idle

            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_wait_for_inactive_units", return_value=None
            ), mock.patch.object(
                control, "_package_activity", side_effect=late_idle
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), self.assertRaisesRegex(RuntimeError, "late idle is not accepted"):
                control.activate()

            commands = [call.args for call in systemctl.call_args_list]
            self.assertNotIn(
                ("mask", "--runtime", "--", "custom.service"), commands
            )
            self.assertEqual(
                control.evidence["activation_sequence"]["failed_phase"],
                "trigger-quiescence",
            )

    def test_inactive_settle_retries_once_and_requires_consecutive_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                )
            }
            active = noise_unit_state(
                "custom.timer",
                active_state="active",
                sub_state="waiting",
                unit_file_state="masked-runtime",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            inactive = noise_unit_state(
                "custom.timer",
                unit_file_state="masked-runtime",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            pending = noise_unit_state(
                "custom.timer",
                unit_file_state="masked-runtime",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
                job="17 /org/freedesktop/systemd1/job/17",
                job_type="stop",
            )
            stale_mask = noise_unit_state("custom.timer")
            states = [
                active,
                pending,
                stale_mask,
                inactive,
                active,
                inactive,
                inactive,
            ]
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control,
                "_capture_named_units",
                side_effect=lambda units, **kwargs: {
                    "custom.timer": states.pop(0)
                },
            ), mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                control._wait_for_inactive_units()

            settle = control.evidence["inactive_settle"]
            self.assertEqual(settle["status"], "settled")
            self.assertTrue(settle["retry_attempted"])
            self.assertEqual(
                [sample["consecutive_settled_samples"] for sample in settle["samples"]],
                [0, 0, 0, 1, 0, 1, 2],
            )
            self.assertEqual(settle["samples"][1]["pending_jobs"], ["custom.timer"])
            self.assertEqual(settle["samples"][2]["mask_failures"], ["custom.timer"])
            commands = [call.args for call in systemctl.call_args_list]
            self.assertEqual(commands.count(("daemon-reload",)), 1)
            self.assertEqual(commands.count(("stop", "--", "custom.timer")), 1)
            persisted = json.loads(control.evidence_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["inactive_settle"], settle)

    def test_inactive_settle_resets_control_induced_failed_timer(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                ),
                "custom.service": noise_unit_state("custom.service"),
            }
            failed = noise_unit_state(
                "custom.timer",
                active_state="failed",
                sub_state="failed",
                unit_file_state="masked",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            inactive = noise_unit_state(
                "custom.timer",
                unit_file_state="masked",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            states = [failed, inactive, inactive]
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control,
                "_capture_named_units",
                side_effect=lambda units, **kwargs: {
                    "custom.timer": states.pop(0)
                },
            ), mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                control._wait_for_inactive_units()

            commands = [call.args for call in systemctl.call_args_list]
            self.assertIn(("reset-failed", "--", "custom.timer"), commands)
            self.assertNotIn(("reset-failed", "--", "custom.service"), commands)
            self.assertNotIn(("stop", "--", "custom.timer"), commands)
            settle = control.evidence["inactive_settle"]
            self.assertEqual(
                settle["retry_reset_failed_candidates"], ["custom.timer"]
            )
            self.assertEqual(settle["status"], "settled")

    def test_inactive_settle_resets_delayed_failed_state_after_stop_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                )
            }
            active = noise_unit_state(
                "custom.timer",
                active_state="deactivating",
                sub_state="stop",
                unit_file_state="masked",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            failed = noise_unit_state(
                "custom.timer",
                active_state="failed",
                sub_state="failed",
                unit_file_state="masked",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            inactive = noise_unit_state(
                "custom.timer",
                unit_file_state="masked",
                runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
            )
            states = [active, failed, inactive, inactive]
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control,
                "_capture_named_units",
                side_effect=lambda units, **kwargs: {
                    "custom.timer": states.pop(0)
                },
            ), mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                control._wait_for_inactive_units()

            commands = [call.args for call in systemctl.call_args_list]
            self.assertEqual(commands.count(("daemon-reload",)), 1)
            self.assertEqual(commands.count(("stop", "--", "custom.timer")), 1)
            self.assertEqual(
                commands.count(("reset-failed", "--", "custom.timer")), 1
            )
            settle = control.evidence["inactive_settle"]
            self.assertTrue(settle["manager_retry_attempted"])
            self.assertEqual(settle["reset_failed_attempted"], ["custom.timer"])

    def test_inactive_settle_does_not_repeat_reset_when_failed_persists(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                )
            }
            failed = {
                "custom.timer": noise_unit_state(
                    "custom.timer",
                    active_state="failed",
                    sub_state="failed",
                    unit_file_state="masked",
                    runtime_mask={
                        "exists": True,
                        "target": "/dev/null",
                        "mode": 0,
                    },
                )
            }
            clock = FakeClock()
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_capture_named_units", return_value=failed
            ), mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch(
                "lua_overhead_suite.GUEST_NOISE_INACTIVE_TIMEOUT_SEC", 1.0
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ), self.assertRaisesRegex(RuntimeError, "absolute 1s deadline"):
                control._wait_for_inactive_units()

            commands = [call.args for call in systemctl.call_args_list]
            self.assertEqual(
                commands.count(("reset-failed", "--", "custom.timer")), 1
            )
            self.assertEqual(
                control.evidence["inactive_settle"]["reset_failed_attempted"],
                ["custom.timer"],
            )

    def test_inactive_settle_does_not_reset_prefailed_timer(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state("custom.timer")
            }
            failed = {
                "custom.timer": noise_unit_state(
                    "custom.timer",
                    active_state="failed",
                    sub_state="failed",
                    unit_file_state="masked",
                    runtime_mask={
                        "exists": True,
                        "target": "/dev/null",
                        "mode": 0,
                    },
                )
            }
            clock = FakeClock()
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_capture_named_units", return_value=failed
            ), mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch(
                "lua_overhead_suite.GUEST_NOISE_INACTIVE_TIMEOUT_SEC", 1.0
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ), self.assertRaisesRegex(RuntimeError, "absolute 1s deadline"):
                control._wait_for_inactive_units()

            commands = [call.args for call in systemctl.call_args_list]
            self.assertFalse(any(args[0] == "reset-failed" for args in commands))
            self.assertFalse(any(args[0] == "stop" for args in commands))
            self.assertEqual(
                control.evidence["inactive_settle"][
                    "retry_preexisting_failed_candidates"
                ],
                ["custom.timer"],
            )

    def test_inactive_settle_reset_failed_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                )
            }
            failed_state = {
                "custom.timer": noise_unit_state(
                    "custom.timer",
                    active_state="failed",
                    sub_state="failed",
                    unit_file_state="masked",
                    runtime_mask={
                        "exists": True,
                        "target": "/dev/null",
                        "mode": 0,
                    },
                )
            }
            passed = subprocess.CompletedProcess([], 0, "", "")
            denied = subprocess.CompletedProcess([], 1, "", "denied")
            with mock.patch.object(
                control, "_capture_named_units", return_value=failed_state
            ), mock.patch.object(
                control, "_systemctl", side_effect=[passed, denied]
            ), self.assertRaisesRegex(RuntimeError, "cannot reset failed"):
                control._wait_for_inactive_units()

            actions = control.evidence["actions"]
            self.assertEqual(actions[-1]["action"], "reset-failed")
            self.assertEqual(actions[-1]["rc"], 1)

    def test_pending_job_without_job_type_is_valid_state_but_not_settled(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            state = noise_unit_state(
                "custom.service",
                job="41 /org/freedesktop/systemd1/job/41",
                job_type="",
            )
            complete = subprocess.CompletedProcess(
                [], 0, systemctl_state_output(state), ""
            )
            with mock.patch.object(control, "_systemctl", return_value=complete):
                observed = control._unit_state("custom.service")

            self.assertEqual(observed["job_type"], "")
            self.assertFalse(control._state_is_settled(observed))

    def test_activation_fails_if_runtime_mask_readback_is_not_active(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state("custom.timer")
            }
            completed = subprocess.CompletedProcess([], 0, "", "")
            unmasked = {
                "custom.timer": noise_unit_state("custom.timer")
            }
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ), mock.patch.object(
                control, "_wait_for_inactive_units", return_value=None
            ), mock.patch.object(
                control, "_wait_for_quiescence", return_value=None
            ), mock.patch.object(
                control, "_capture_units", return_value=unmasked
            ), self.assertRaisesRegex(RuntimeError, "active-state verification"):
                control.activate()
            self.assertEqual(control.evidence["status"], "failed-prepare")
            attempt = control.evidence["active_attempt"]
            self.assertFalse(attempt["all_quiet"])
            self.assertIn("active=inactive", attempt["mask_failures"][0])
            self.assertIn("sub=dead", attempt["mask_failures"][0])
            self.assertIn("load=loaded", attempt["mask_failures"][0])
            self.assertIn("mask=exists=false,target=", attempt["mask_failures"][0])
            persisted = json.loads(control.evidence_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["active_attempt"], attempt)

    def test_final_active_capture_rejects_late_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                )
            }
            inactive = {
                "custom.timer": noise_unit_state(
                    "custom.timer",
                    unit_file_state="masked-runtime",
                    runtime_mask={
                        "exists": True,
                        "target": "/dev/null",
                        "mode": 0,
                    },
                )
            }
            completed = subprocess.CompletedProcess([], 0, "", "")
            clock = FakeClock()
            deadlines = []

            def late_capture(*, deadline=None):
                deadlines.append(deadline)
                clock.current = 31.0
                return inactive

            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ), mock.patch.object(
                control, "_wait_for_inactive_units", return_value=None
            ), mock.patch.object(
                control, "_wait_for_quiescence", return_value=None
            ), mock.patch.object(
                control, "_capture_units", side_effect=late_capture
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), self.assertRaisesRegex(
                RuntimeError, "final active capture exceeded"
            ):
                control.activate()

            self.assertEqual(deadlines, [30.0])
            attempt = control.evidence["active_attempt"]
            self.assertEqual(attempt["status"], "failed-capture")
            self.assertEqual(attempt["elapsed_ms"], 31000.0)
            self.assertEqual(attempt["units"], [inactive["custom.timer"]])
            persisted = json.loads(control.evidence_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["active_attempt"], attempt)

    def test_inactive_settle_timeout_is_diagnostic_and_restore_is_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.scheduler_units = ["cron.service"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                ),
                "custom.service": noise_unit_state(
                    "custom.service", active_state="active", sub_state="running"
                ),
                "cron.service": noise_unit_state(
                    "cron.service",
                    active_state="active",
                    sub_state="running",
                    kill_mode="process",
                ),
            }
            stuck = {
                unit: noise_unit_state(
                    unit,
                    active_state="active",
                    sub_state="waiting" if unit.endswith(".timer") else "running",
                    unit_file_state="masked-runtime",
                    runtime_mask={
                        "exists": True,
                        "target": "/dev/null",
                        "mode": 0,
                    },
                )
                for unit in ("custom.timer", "cron.service")
            }
            completed = subprocess.CompletedProcess([], 0, "", "")
            clock = FakeClock()
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_capture_named_units", return_value=stuck
            ), mock.patch(
                "lua_overhead_suite.GUEST_NOISE_INACTIVE_TIMEOUT_SEC", 1.0
            ), mock.patch(
                "lua_overhead_suite.time.monotonic",
                side_effect=clock.monotonic,
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ), self.assertRaisesRegex(
                RuntimeError,
                r"absolute 1s deadline",
            ):
                control.activate()

            commands = [call.args for call in systemctl.call_args_list]
            stopped = [args[-1] for args in commands if args[0] == "stop"]
            self.assertEqual(stopped.count("custom.timer"), 2)
            self.assertEqual(stopped.count("cron.service"), 2)
            self.assertNotIn("custom.service", stopped)
            self.assertFalse(any(args[0] in ("kill", "cgroup.kill") for args in commands))
            settle = control.evidence["inactive_settle"]
            self.assertEqual(settle["status"], "failed")
            self.assertEqual(settle["candidates"], ["cron.service", "custom.timer"])
            self.assertGreaterEqual(len(settle["samples"]), 2)
            self.assertIn("active=active", settle["retry_candidates"][0])
            persisted = json.loads(control.evidence_path.read_text(encoding="utf-8"))
            self.assertEqual(persisted["inactive_settle"], settle)

            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as restore_systemctl, mock.patch.object(
                control,
                "_capture_units",
                return_value={
                    **control.before,
                    "custom.service": noise_unit_state("custom.service"),
                },
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                self.assertEqual(control.restore(), [])

            restore_commands = [
                call.args for call in restore_systemctl.call_args_list
            ]
            self.assertNotIn(("start", "--", "custom.service"), restore_commands)
            self.assertTrue(control.evidence["restore"]["exact_match"])

    def test_quiescence_waits_for_nonlocking_package_process_to_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            busy = {
                "active_trigger_services": [],
                "trigger_service_states": [],
                "lock_holders": [],
                "matching_processes": [
                    {"pid": 9, "comm": "unattended-upgr", "write_bytes": 0}
                ],
            }
            idle = {**busy, "matching_processes": []}
            clock = FakeClock()
            with mock.patch.object(
                control, "_package_activity", side_effect=[busy, idle, idle]
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ):
                control._wait_for_quiescence()
            self.assertEqual(
                control.evidence["package_quiesce"]["status"], "settled"
            )
            self.assertEqual(
                len(control.evidence["package_quiesce"]["samples"]),
                GUEST_NOISE_REQUIRED_IDLE_SAMPLES + 1,
            )
            self.assertFalse(
                control.evidence["package_quiesce"]["samples"][0]["idle"]
            )

    def test_quiescence_records_benign_helper_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            helper = {
                "pid": 800,
                "comm": "unattended-upgr",
                "write_bytes": 0,
                "role": GUEST_BENIGN_PACKAGE_HELPER_ROLE,
            }
            activity = {
                "active_trigger_services": [],
                "trigger_service_states": [],
                "lock_holders": [],
                "matching_processes": [],
                "benign_persistent_helpers": [helper],
            }
            clock = FakeClock()
            with mock.patch.object(
                control, "_package_activity", return_value=activity
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ):
                control._wait_for_quiescence()

            samples = control.evidence["package_quiesce"]["samples"]
            self.assertEqual(len(samples), GUEST_NOISE_REQUIRED_IDLE_SAMPLES)
            self.assertTrue(all(sample["idle"] for sample in samples))
            self.assertTrue(
                all(sample["benign_persistent_helpers"] == [helper] for sample in samples)
            )

    def test_quiescence_timeout_keeps_sanitized_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            activity = {
                "active_trigger_services": ["apt-daily.service"],
                "trigger_service_states": [
                    noise_unit_state(
                        "apt-daily.service",
                        active_state="active",
                        sub_state="running",
                    )
                ],
                "lock_holders": [{"path": "/var/lib/dpkg/lock", "pids": [44]}],
                "matching_processes": [
                    {"pid": 44, "comm": "apt-get", "write_bytes": 100}
                ],
            }
            clock = FakeClock()
            with mock.patch.object(
                control, "_package_activity", return_value=activity
            ), mock.patch.object(
                control, "unit_diagnostics"
            ) as unit_diagnostics, mock.patch(
                "lua_overhead_suite.GUEST_NOISE_WAIT_TIMEOUT_SEC", 1.0
            ), mock.patch(
                "lua_overhead_suite.time.monotonic",
                side_effect=clock.monotonic,
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ), self.assertRaisesRegex(RuntimeError, "absolute 1s deadline"):
                control._wait_for_quiescence()

            diagnostics = control.evidence["package_quiesce"]["diagnostics"]
            unit_diagnostics.assert_not_called()
            self.assertEqual(
                diagnostics["units"], activity["trigger_service_states"]
            )
            self.assertEqual(
                diagnostics["writers"],
                [{"pid": 44, "comm": "apt-get", "write_bytes": 100}],
            )

    def test_quiescence_rejects_late_idle(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            clock = FakeClock()
            idle = {
                "active_trigger_services": [],
                "trigger_service_states": [],
                "lock_holders": [],
                "matching_processes": [],
            }

            def slow_idle(*, deadline=None):
                self.assertEqual(deadline, 180.0)
                clock.current = 181.0
                return idle

            with mock.patch.object(
                control, "_package_activity", side_effect=slow_idle
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), self.assertRaisesRegex(RuntimeError, "late idle is not accepted"):
                control._wait_for_quiescence()

            sample = control.evidence["package_quiesce"]["samples"][0]
            self.assertTrue(sample["observed_idle"])
            self.assertFalse(sample["idle"])
            self.assertTrue(sample["deadline_exceeded"])

    def test_package_activity_requires_trigger_services_to_be_inactive(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.trigger_service_units = [
                "deactivating.service",
                "failed.service",
            ]
            states = {
                "deactivating.service": noise_unit_state(
                    "deactivating.service",
                    active_state="deactivating",
                    sub_state="stop",
                ),
                "failed.service": noise_unit_state(
                    "failed.service", active_state="failed", sub_state="failed"
                ),
            }
            deadlines = []

            def unit_state(unit, *, deadline=None, **kwargs):
                deadlines.append(deadline)
                return states[unit]

            with mock.patch.object(
                control, "_unit_state", side_effect=unit_state
            ), mock.patch.object(
                control, "_lock_holders", return_value=[]
            ), mock.patch.object(
                control,
                "package_process_inventory",
                return_value={"blocking": [], "benign_persistent_helpers": []},
            ):
                activity = control._package_activity(deadline=10.0)

            self.assertEqual(
                activity["active_trigger_services"],
                ["deactivating.service", "failed.service"],
            )
            self.assertEqual(deadlines, [10.0, 10.0])

    def test_package_lock_fuser_timeout_and_nonzero_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "lock"
            lock.touch()
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            for rc in (124, 2):
                with self.subTest(rc=rc), mock.patch(
                    "lua_overhead_suite.GUEST_PACKAGE_LOCK_PATHS", (str(lock),)
                ), mock.patch(
                    "lua_overhead_suite.run_command",
                    return_value=subprocess.CompletedProcess(
                        [], rc, "", "timeout" if rc == 124 else "denied"
                    ),
                ), self.assertRaisesRegex(RuntimeError, f"fuser rc={rc}"):
                    control._lock_holders()

    def test_package_lock_fuser_uses_remaining_deadline_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            lock = Path(tmp) / "lock"
            lock.touch()
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            clock = FakeClock(7.0)
            timeouts = []

            def no_holder(command, *, timeout=None, **kwargs):
                timeouts.append(timeout)
                return subprocess.CompletedProcess(command, 1, "", "")

            with mock.patch(
                "lua_overhead_suite.GUEST_PACKAGE_LOCK_PATHS", (str(lock),)
            ), mock.patch(
                "lua_overhead_suite.run_command", side_effect=no_holder
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ):
                self.assertEqual(control._lock_holders(deadline=10.0), [])

            self.assertEqual(timeouts, [3.0])

    def test_final_active_verification_rejects_noninactive_trigger_states(self):
        for active_state in ("deactivating", "failed"):
            with self.subTest(active_state=active_state), tempfile.TemporaryDirectory() as tmp:
                control = GuestNoiseControl(
                    Path(tmp) / "guest-noise-control.json", required=True
                )
                control.timer_units = ["custom.timer"]
                control.trigger_service_units = ["custom.service"]
                control.before = {
                    "custom.timer": noise_unit_state("custom.timer"),
                    "custom.service": noise_unit_state("custom.service"),
                }
                masked = {
                    "custom.timer": noise_unit_state(
                        "custom.timer",
                        unit_file_state="masked-runtime",
                        runtime_mask={
                            "exists": True,
                            "target": "/dev/null",
                            "mode": 0,
                        },
                    ),
                    "custom.service": noise_unit_state(
                        "custom.service",
                        active_state=active_state,
                        sub_state="stop" if active_state == "deactivating" else "failed",
                        unit_file_state="masked-runtime",
                        runtime_mask={
                            "exists": True,
                            "target": "/dev/null",
                            "mode": 0,
                        },
                    ),
                }
                completed = subprocess.CompletedProcess([], 0, "", "")
                with mock.patch.object(
                    control, "_systemctl", return_value=completed
                ) as systemctl, mock.patch.object(
                    control, "_wait_for_inactive_units", return_value=None
                ), mock.patch.object(
                    control, "_wait_for_quiescence", return_value=None
                ), mock.patch.object(
                    control, "_capture_units", return_value=masked
                ), self.assertRaisesRegex(RuntimeError, "active-state verification"):
                    control.activate()

                attempt = control.evidence["active_attempt"]
                self.assertEqual(attempt["status"], "failed-verification")
                self.assertIn(
                    f"active={active_state}", attempt["trigger_failures"][0]
                )
                commands = [call.args for call in systemctl.call_args_list]
                self.assertFalse(
                    any(
                        args[-1] == "custom.service"
                        and args[0] in ("stop", "kill", "reset-failed")
                        for args in commands
                    )
                )
                self.assertEqual(
                    control.evidence["activation_sequence"]["failed_phase"],
                    "final-active-verification",
                )

    def test_restore_removes_only_created_masks_and_restarts_prior_active_triggers(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.scheduler_units = ["cron.service"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                ),
                "custom.service": noise_unit_state("custom.service"),
                "cron.service": noise_unit_state(
                    "cron.service",
                    active_state="active",
                    sub_state="running",
                    kill_mode="process",
                ),
            }
            control.created_runtime_masks = [
                "cron.service",
                "custom.timer",
                "custom.service",
            ]
            control.activation_started = True
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_capture_units", return_value=control.before
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                self.assertEqual(control.restore(), [])
                self.assertEqual(control.restore(), [])

            commands = [call.args for call in systemctl.call_args_list]
            unmask_units = [
                args[-1] for args in commands if args[0] == "unmask"
            ]
            start_units = [args[-1] for args in commands if args[0] == "start"]
            self.assertEqual(
                unmask_units,
                ["custom.service", "custom.timer", "cron.service"],
            )
            self.assertEqual(start_units, ["custom.timer", "cron.service"])
            self.assertNotIn("custom.service", start_units)
            self.assertTrue(control.evidence["restore"]["exact_match"])
            self.assertEqual(
                control.evidence["restore"]["mode"],
                NOISE_RESTORE_MODE_LIVE,
            )
            self.assertTrue(
                control.evidence["restore"]["live_restore_attempted"]
            )
            self.assertFalse(
                control.evidence["restore"]["host_revert_required"]
            )
            self.assertEqual(
                control.evidence["restore_target"]["normalizations"], []
            )

    def test_restore_normalizes_real_apt_timer_trigger_transient(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            timer = "apt-daily-upgrade.timer"
            trigger = "apt-daily-upgrade.service"
            control.timer_units = [timer]
            control.trigger_service_units = [trigger]
            takeover = {
                timer: noise_unit_state(
                    timer,
                    active_state="active",
                    sub_state="running",
                    triggers=(trigger,),
                ),
                trigger: noise_unit_state(
                    trigger,
                    active_state="activating",
                    sub_state="start",
                    job="73 /org/freedesktop/systemd1/job/73",
                    job_type="start",
                ),
            }
            restored = {
                timer: noise_unit_state(
                    timer,
                    active_state="active",
                    sub_state="waiting",
                    triggers=(trigger,),
                ),
                trigger: noise_unit_state(trigger),
            }
            control.before = takeover
            control.activation_started = True
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_capture_units", side_effect=[restored, restored]
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                self.assertEqual(control.restore(), [])

            self.assertEqual(control.before, takeover)
            self.assertEqual(
                [call.args for call in systemctl.call_args_list],
                [("start", "--", timer)],
            )
            target = control.evidence["restore_target"]
            self.assertEqual(
                target["normalizations"],
                [
                    {
                        "unit": timer,
                        "original_state": {
                            "active_state": "active",
                            "sub_state": "running",
                        },
                        "expected_state": {
                            "active_state": "active",
                            "sub_state": "waiting",
                        },
                        "authenticated_triggers": [
                            {
                                "name": trigger,
                                "present": True,
                                "load_state": "loaded",
                                "active_state": "activating",
                                "sub_state": "start",
                            }
                        ],
                        "reason": (
                            "active-timer-running-with-active-or-activating-"
                            "trigger-restores-to-active-waiting"
                        ),
                    }
                ],
            )
            raw_projection = control._restore_projection(
                takeover, activity_units=control.timer_units
            )
            self.assertEqual(
                raw_projection[timer]["sub_state"], "running"
            )
            self.assertEqual(
                target["raw_takeover_projection_sha256"],
                control._projection_sha256(raw_projection),
            )
            self.assertNotEqual(
                target["raw_takeover_projection_sha256"],
                target["expected_projection_sha256"],
            )
            self.assertEqual(
                [sample["status"] for sample in control.evidence[
                    "restore_settle"
                ]["samples"]],
                ["exact", "exact"],
            )
            self.assertEqual(
                control.evidence["restore"]["normalized_before_sha256"],
                control.evidence["restore"]["normalized_after_sha256"],
            )
            self.assertTrue(control.evidence["restore"]["exact_match"])

    def test_restore_target_normalization_rejects_other_states_and_units(self):
        trigger = "custom.service"
        cases = {
            "missing-trigger": {
                "states": {
                    "custom.timer": noise_unit_state(
                        "custom.timer",
                        active_state="active",
                        sub_state="running",
                        triggers=(trigger,),
                    )
                },
                "activity_units": ["custom.timer"],
            },
            "inactive-trigger": {
                "states": {
                    "custom.timer": noise_unit_state(
                        "custom.timer",
                        active_state="active",
                        sub_state="running",
                        triggers=(trigger,),
                    ),
                    trigger: noise_unit_state(trigger),
                },
                "activity_units": ["custom.timer"],
            },
            "non-timer": {
                "states": {
                    "custom.service": noise_unit_state(
                        "custom.service",
                        active_state="active",
                        sub_state="running",
                        triggers=(trigger,),
                    ),
                    trigger: noise_unit_state(
                        trigger, active_state="active", sub_state="running"
                    ),
                },
                "activity_units": ["custom.service"],
            },
            "other-substate": {
                "states": {
                    "custom.timer": noise_unit_state(
                        "custom.timer",
                        active_state="active",
                        sub_state="elapsed",
                        triggers=(trigger,),
                    ),
                    trigger: noise_unit_state(
                        trigger, active_state="active", sub_state="running"
                    ),
                },
                "activity_units": ["custom.timer"],
            },
            "other-active-state": {
                "states": {
                    "custom.timer": noise_unit_state(
                        "custom.timer",
                        active_state="activating",
                        sub_state="running",
                        triggers=(trigger,),
                    ),
                    trigger: noise_unit_state(
                        trigger, active_state="active", sub_state="running"
                    ),
                },
                "activity_units": ["custom.timer"],
            },
        }
        for name, case in cases.items():
            with self.subTest(name=name):
                raw = GuestNoiseControl._restore_projection(
                    case["states"], activity_units=case["activity_units"]
                )
                target, normalizations = (
                    GuestNoiseControl._restore_target_projection(
                        case["states"],
                        activity_units=case["activity_units"],
                    )
                )
                self.assertEqual(target, raw)
                self.assertEqual(normalizations, [])

    def test_restore_settle_rejects_mismatched_normalized_timer_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            timer = "apt-daily-upgrade.timer"
            trigger = "apt-daily-upgrade.service"
            control.timer_units = [timer]
            control.trigger_service_units = [trigger]
            takeover = {
                timer: noise_unit_state(
                    timer,
                    active_state="active",
                    sub_state="running",
                    triggers=(trigger,),
                ),
                trigger: noise_unit_state(
                    trigger, active_state="active", sub_state="running"
                ),
            }
            expected, normalizations = control._restore_target_projection(
                takeover, activity_units=control.timer_units
            )
            self.assertEqual(len(normalizations), 1)
            mismatched = {
                timer: noise_unit_state(
                    timer,
                    active_state="active",
                    sub_state="running",
                    triggers=(trigger,),
                ),
                trigger: noise_unit_state(trigger),
            }
            clock = FakeClock()
            with mock.patch.object(
                control, "_capture_units", return_value=mismatched
            ), mock.patch(
                "lua_overhead_suite.GUEST_RESTORE_SETTLE_TIMEOUT_SEC", 1.0
            ), mock.patch(
                "lua_overhead_suite.GUEST_RESTORE_SETTLE_POLL_INTERVAL_SEC", 0.5
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ), mock.patch(
                "lua_overhead_suite.time.sleep", side_effect=clock.sleep
            ):
                after, projection, error = control._wait_for_restore_settle(
                    expected
                )

            self.assertEqual(after, mismatched)
            self.assertNotEqual(projection, expected)
            self.assertIn("absolute 1s deadline", error)
            settle = control.evidence["restore_settle"]
            self.assertEqual(settle["status"], "failed")
            self.assertEqual(
                [sample["status"] for sample in settle["samples"]],
                ["waiting", "waiting"],
            )
            for sample in settle["samples"]:
                self.assertFalse(sample["projection_exact"])
                self.assertEqual(sample["pending_jobs"], [])
                self.assertEqual(sample["noninactive_trigger_services"], [])
                self.assertEqual(sample["reload_needed"], [])

    def test_quiesce_service_is_stopped_before_capture_and_restored_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json",
                required=True,
                quiesce_service_units=(
                    "rsyslog.service",
                    "systemd-timesyncd.service",
                ),
            )
            before = {
                unit: noise_unit_state(
                    unit,
                    active_state="active",
                    sub_state="running",
                )
                for unit in control.quiesce_service_units
            }
            masked = {
                unit: masked_noise_unit_state(unit)
                for unit in control.quiesce_service_units
            }
            control.before = before
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control, "_wait_for_inactive_units", return_value=None
            ), mock.patch.object(
                control, "_wait_for_quiescence", return_value=None
            ), mock.patch.object(
                control,
                "_capture_units",
                side_effect=[
                    masked,
                    before,
                    before,
                ],
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                control.activate()
                self.assertEqual(control.restore(), [])

            commands = [call.args for call in systemctl.call_args_list]
            for unit in control.quiesce_service_units:
                self.assertIn(
                    ("mask", "--runtime", "--", unit), commands
                )
                self.assertIn(("stop", "--", unit), commands)
                self.assertIn(
                    ("unmask", "--runtime", "--", unit), commands
                )
                self.assertIn(("start", "--", unit), commands)
            self.assertTrue(control.evidence["restore"]["exact_match"])

    def test_restore_waits_through_query_error_and_pending_job_until_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.trigger_service_units = ["custom.service"]
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer", active_state="active", sub_state="waiting"
                ),
                "custom.service": noise_unit_state("custom.service"),
            }
            control.activation_started = True
            pending = {
                **control.before,
                "custom.service": noise_unit_state(
                    "custom.service",
                    active_state="activating",
                    sub_state="start",
                    job="51 /org/freedesktop/systemd1/job/51",
                    job_type="",
                ),
            }
            exact = dict(control.before)
            completed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_systemctl", return_value=completed
            ) as systemctl, mock.patch.object(
                control,
                "_capture_units",
                side_effect=[RuntimeError("transient read"), pending, exact, exact],
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                self.assertEqual(control.restore(), [])

            commands = [call.args for call in systemctl.call_args_list]
            self.assertNotIn(("stop", "--", "custom.service"), commands)
            self.assertNotIn(("reset-failed", "--", "custom.service"), commands)
            settle = control.evidence["restore_settle"]
            self.assertEqual(settle["status"], "settled")
            self.assertEqual(
                [sample["status"] for sample in settle["samples"]],
                ["query-error", "waiting", "exact", "exact"],
            )
            self.assertIn("transient read", settle["last_error"])
            self.assertTrue(control.evidence["restore"]["exact_match"])

    def test_restore_rejects_late_exact_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["custom.timer"]
            control.before = {"custom.timer": noise_unit_state("custom.timer")}
            expected = control._restore_projection(
                control.before, activity_units=control.timer_units
            )
            clock = FakeClock()

            def late_exact(*, deadline=None):
                self.assertEqual(deadline, 1.0)
                clock.current = 1.1
                return control.before

            with mock.patch.object(
                control, "_capture_units", side_effect=late_exact
            ), mock.patch(
                "lua_overhead_suite.GUEST_RESTORE_SETTLE_TIMEOUT_SEC", 1.0
            ), mock.patch(
                "lua_overhead_suite.time.monotonic", side_effect=clock.monotonic
            ):
                after, projection, error = control._wait_for_restore_settle(
                    expected
                )

            self.assertEqual(after, control.before)
            self.assertEqual(projection, expected)
            self.assertIn("late state", error)
            self.assertEqual(control.evidence["restore_settle"]["status"], "failed")

    def test_preexisting_runtime_mask_is_not_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.before = {
                "custom.timer": noise_unit_state(
                    "custom.timer",
                    unit_file_state="masked-runtime",
                    runtime_mask={"exists": True, "target": "/dev/null", "mode": 0},
                )
            }
            with mock.patch.object(control, "_systemctl") as systemctl:
                control._mask("custom.timer")
            systemctl.assert_not_called()
            self.assertEqual(control.created_runtime_masks, [])

    def test_partial_activation_failure_restores_already_created_masks(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = GuestNoiseControl(
                Path(tmp) / "guest-noise-control.json", required=True
            )
            control.timer_units = ["a.timer", "b.timer"]
            control.before = {
                "a.timer": noise_unit_state("a.timer"),
                "b.timer": noise_unit_state("b.timer"),
            }
            failed = subprocess.CompletedProcess([], 1, "", "denied")
            passed = subprocess.CompletedProcess([], 0, "", "")
            with mock.patch.object(
                control, "_systemctl", side_effect=[passed, failed]
            ), self.assertRaisesRegex(RuntimeError, "b.timer"):
                control.activate()
            self.assertEqual(control.created_runtime_masks, ["a.timer"])

            with mock.patch.object(
                control, "_systemctl", return_value=passed
            ) as systemctl, mock.patch.object(
                control, "_capture_units", return_value=control.before
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                self.assertEqual(control.restore(), [])
            self.assertEqual(
                [call.args for call in systemctl.call_args_list],
                [("unmask", "--runtime", "--", "a.timer")],
            )

    @staticmethod
    def _ready_deferred_control(root: Path):
        control = GuestNoiseControl(
            root / "guest-noise-control.json",
            required=True,
            restore_mode=NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
        )
        control.timer_units = ["custom.timer"]
        control.trigger_service_units = ["custom.service"]
        control.scheduler_units = ["cron.service"]
        control.before = {
            "custom.timer": noise_unit_state(
                "custom.timer", active_state="active", sub_state="waiting"
            ),
            "custom.service": noise_unit_state("custom.service"),
            "cron.service": noise_unit_state(
                "cron.service",
                active_state="active",
                sub_state="running",
                kill_mode="process",
            ),
        }
        control.created_runtime_masks = [
            "cron.service",
            "custom.timer",
            "custom.service",
        ]
        control.activation_started = True
        control.evidence["status"] = "active"
        states = {
            unit: masked_noise_unit_state(unit)
            for unit in (
                "cron.service",
                "custom.service",
                "custom.timer",
            )
        }
        activity = {
            "active_trigger_services": [],
            "trigger_service_states": [states["custom.service"]],
            "lock_holders": [],
            "matching_processes": [],
            "benign_persistent_helpers": [
                {
                    "pid": 800,
                    "comm": "unattended-upgr",
                    "write_bytes": 0,
                    "role": GUEST_BENIGN_PACKAGE_HELPER_ROLE,
                }
            ],
        }
        return control, states, activity

    def test_deferred_handoff_seals_projection_and_restore_never_mutates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, states, activity = self._ready_deferred_control(root)
            marker = write_deferred_marker(root)
            with mock.patch.dict(
                os.environ,
                deferred_restore_env(NODROP_BPF_GUEST_MARKER=str(marker)),
                clear=True,
            ), mock.patch.object(
                control, "_capture_units", return_value=states
            ), mock.patch.object(
                control, "_package_activity", return_value=activity
            ), mock.patch.object(
                control,
                "_systemctl",
                side_effect=AssertionError("sealed handoff mutated systemd"),
            ) as systemctl:
                self.assertEqual(control.defer_restore(), [])
                self.assertEqual(control.restore(), [])

            systemctl.assert_not_called()
            self.assertTrue(control.handoff_sealed)
            self.assertEqual(control.evidence["status"], "handoff-ready")
            restore = control.evidence["restore"]
            self.assertEqual(
                restore["mode"], NOISE_RESTORE_EVIDENCE_MODE_DEFERRED
            )
            self.assertEqual(restore["status"], "awaiting-host-revert")
            self.assertFalse(restore["live_restore_attempted"])
            self.assertTrue(restore["host_revert_required"])
            self.assertEqual(restore["units_unmasked"], [])
            self.assertEqual(restore["units_restarted"], [])
            self.assertEqual(restore["errors"], [])

            handoff = control.evidence["handoff"]
            self.assertEqual(
                set(handoff["package_activity"]),
                {
                    "active_trigger_services",
                    "trigger_service_states",
                    "lock_holders",
                    "matching_processes",
                },
            )
            self.assertEqual(
                handoff["selected_units"]["all"],
                ["cron.service", "custom.service", "custom.timer"],
            )
            self.assertEqual(
                handoff["created_runtime_masks"],
                ["cron.service", "custom.service", "custom.timer"],
            )
            self.assertEqual(
                control.created_runtime_masks,
                ["cron.service", "custom.timer", "custom.service"],
            )
            self.assertEqual(handoff["guest_marker"], str(marker))
            self.assertEqual(
                handoff["quiesced_full_projection_sha256"],
                control._projection_sha256(
                    handoff["quiesced_full_projection"]
                ),
            )
            seal_payload = {
                key: value
                for key, value in handoff.items()
                if key != "seal_sha256"
            }
            self.assertEqual(
                handoff["seal_sha256"],
                control._projection_sha256(seal_payload),
            )
            summary = control.manifest_summary()
            self.assertEqual(summary["status"], "handoff-ready")
            self.assertEqual(
                summary["mode"], NOISE_RESTORE_EVIDENCE_MODE_DEFERRED
            )
            self.assertFalse(summary["restore_exact"])
            self.assertTrue(summary["handoff_ready"])
            self.assertTrue(summary["handoff"]["seal_valid"])
            self.assertTrue(summary["handoff"]["identity_valid"])
            self.assertEqual(summary["handoff"]["guest_marker"], str(marker))
            self.assertTrue(summary["handoff"]["selected_units_valid"])
            self.assertTrue(summary["handoff"]["projection_valid"])
            self.assertTrue(summary["handoff"]["projection_gates_valid"])
            self.assertTrue(summary["handoff"]["package_activity_valid"])
            self.assertTrue(summary["handoff"]["gates_valid"])
            self.assertTrue(summary["handoff"]["gates"]["package_processes"])
            self.assertTrue(all(summary["handoff"]["gates"].values()))

            handoff["gates"].pop("package_locks")
            handoff["seal_sha256"] = control._projection_sha256(
                {
                    key: value
                    for key, value in handoff.items()
                    if key != "seal_sha256"
                }
            )
            tampered = control.manifest_summary()
            self.assertTrue(tampered["handoff"]["seal_valid"])
            self.assertFalse(tampered["handoff"]["gates_valid"])
            self.assertFalse(tampered["handoff_ready"])

    def test_deferred_handoff_fails_closed_when_any_gate_is_missing(self):
        cases = (
            "selected_units",
            "inactive",
            "masked",
            "jobs",
            "reload",
            "package_triggers",
            "package_locks",
            "package_processes",
        )
        for failed_gate in cases:
            with self.subTest(gate=failed_gate), tempfile.TemporaryDirectory() as tmp:
                control, states, activity = self._ready_deferred_control(
                    Path(tmp)
                )
                marker = write_deferred_marker(Path(tmp))
                states = dict(states)
                activity = dict(activity)
                if failed_gate == "selected_units":
                    states.pop("custom.service")
                elif failed_gate == "inactive":
                    states["custom.timer"] = masked_noise_unit_state(
                        "custom.timer", active_state="active", sub_state="waiting"
                    )
                elif failed_gate == "masked":
                    states["custom.timer"] = noise_unit_state("custom.timer")
                elif failed_gate == "jobs":
                    states["custom.timer"] = masked_noise_unit_state(
                        "custom.timer",
                        job="17 /org/freedesktop/systemd1/job/17",
                    )
                elif failed_gate == "reload":
                    states["custom.timer"] = masked_noise_unit_state(
                        "custom.timer", need_daemon_reload="yes"
                    )
                elif failed_gate == "package_triggers":
                    activity["active_trigger_services"] = ["custom.service"]
                elif failed_gate == "package_locks":
                    activity["lock_holders"] = [
                        {"path": "/var/lib/dpkg/lock", "pids": [42]}
                    ]
                elif failed_gate == "package_processes":
                    activity["matching_processes"] = [
                        {"pid": 42, "comm": "apt-helper", "write_bytes": 0}
                    ]

                with mock.patch.dict(
                    os.environ,
                    deferred_restore_env(
                        NODROP_BPF_GUEST_MARKER=str(marker)
                    ),
                    clear=True,
                ), mock.patch.object(
                    control, "_capture_units", return_value=states
                ), mock.patch.object(
                    control, "_package_activity", return_value=activity
                ), mock.patch.object(
                    control,
                    "_systemctl",
                    side_effect=AssertionError("failed handoff mutated systemd"),
                ) as systemctl:
                    errors = control.defer_restore()

                systemctl.assert_not_called()
                self.assertEqual(control.evidence["status"], "failed-handoff")
                self.assertTrue(errors)
                self.assertIn(failed_gate, errors[0])
                self.assertFalse(control.evidence["handoff"]["sealed"])
                self.assertFalse(
                    control.evidence["handoff"]["gates"][failed_gate]["passed"]
                )

    def test_deferred_handoff_records_optional_quiesce_service_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, states, activity = self._ready_deferred_control(root)
            control.quiesce_service_units = [
                "rsyslog.service",
                "systemd-timesyncd.service",
            ]
            for unit in control.quiesce_service_units:
                control.before[unit] = noise_unit_state(
                    unit,
                    active_state="active",
                    sub_state="running",
                )
                control.created_runtime_masks.append(unit)
                states[unit] = masked_noise_unit_state(unit)
            marker = write_deferred_marker(root)
            with mock.patch.dict(
                os.environ,
                deferred_restore_env(NODROP_BPF_GUEST_MARKER=str(marker)),
                clear=True,
            ), mock.patch.object(
                control, "_capture_units", return_value=states
            ), mock.patch.object(
                control, "_package_activity", return_value=activity
            ):
                self.assertEqual(control.defer_restore(), [])

            selected = control.evidence["handoff"]["selected_units"]
            self.assertEqual(
                selected["quiesce_services"],
                ["rsyslog.service", "systemd-timesyncd.service"],
            )
            for unit in control.quiesce_service_units:
                self.assertIn(unit, selected["all"])
            summary = control.manifest_summary()
            self.assertTrue(summary["handoff"]["selected_units_valid"])
            self.assertTrue(summary["handoff_ready"])

    def test_deferred_handoff_catches_baseexception_without_live_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            control, _states, _activity = self._ready_deferred_control(root)
            marker = write_deferred_marker(root)
            with mock.patch.dict(
                os.environ,
                deferred_restore_env(NODROP_BPF_GUEST_MARKER=str(marker)),
                clear=True,
            ), mock.patch.object(
                control, "_capture_units", side_effect=KeyboardInterrupt()
            ), mock.patch.object(
                control,
                "_systemctl",
                side_effect=AssertionError("failed handoff mutated systemd"),
            ) as systemctl:
                errors = control.defer_restore()
                self.assertEqual(control.restore(), errors)

            systemctl.assert_not_called()
            self.assertIn("KeyboardInterrupt", errors[0])
            self.assertEqual(control.evidence["status"], "failed-handoff")
            self.assertFalse(
                control.evidence["restore"]["live_restore_attempted"]
            )

    def test_signal_handler_converts_term_and_preserves_interrupt(self):
        with self.assertRaises(BenchmarkInterrupted):
            LuaOverheadSuite._benchmark_signal_handler(signal.SIGTERM, None)
        with self.assertRaises(KeyboardInterrupt):
            LuaOverheadSuite._benchmark_signal_handler(signal.SIGINT, None)


class RunContractTests(unittest.TestCase):
    def test_unified_parser_selects_built_io_harness_for_lua_suite(self):
        with mock.patch.object(
            sys, "argv", ["unified_capture_bench.py", "--suite", "lua-overhead"]
        ):
            args = parse_unified_args()
        self.assertEqual(args.repeats, 10)
        self.assertTrue(args.io_producer.endswith("/scripts/tests/nodrop_io_bench"))
        self.assertEqual(args.noise_restore_mode, NOISE_RESTORE_MODE_LIVE)

        with mock.patch.object(
            sys,
            "argv",
            [
                "unified_capture_bench.py",
                "--suite",
                "lua-overhead",
                "--noise-restore-mode",
                "host-clean-snapshot",
            ],
        ):
            deferred = parse_unified_args()
        self.assertEqual(
            deferred.noise_restore_mode,
            NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT,
        )

    def test_bench_lua_only_forwards_explicit_deferred_restore_env(self):
        source = (
            Path(__file__).parents[1] / "dev/bench-lua.sh"
        ).read_text(encoding="utf-8")
        self.assertIn(
            'case "${NODROP_BPF_NOISE_RESTORE_MODE:-}" in', source
        )
        self.assertEqual(
            source.count("args+=(--noise-restore-mode host-clean-snapshot)"),
            1,
        )
        self.assertIn('unsupported NODROP_BPF_NOISE_RESTORE_MODE=', source)

    def test_formal_requires_ten_repeats_and_full_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zero = LuaOverheadSuite(suite_args(root, repeats=0))
            with self.assertRaisesRegex(RuntimeError, "must be positive"):
                zero._validate_run_contract()

            too_short = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=9)
            )
            with self.assertRaisesRegex(RuntimeError, "repeats >= 10"):
                too_short._validate_run_contract()

            partial_modes = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10, modes="baseline,raw")
            )
            with self.assertRaisesRegex(RuntimeError, "all four modes"):
                partial_modes._validate_run_contract()

            partial_workloads = LuaOverheadSuite(
                suite_args(
                    root,
                    smoke=False,
                    repeats=10,
                    workloads="io_super_producer_6s",
                )
            )
            with self.assertRaisesRegex(RuntimeError, "all three workloads"):
                partial_workloads._validate_run_contract()

            complete = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            complete._validate_run_contract()
            self.assertEqual(set(complete.modes), set(LUA_MODES))
            self.assertEqual(set(complete.workloads), set(LUA_WORKLOADS))
            self.assertTrue(complete._formal_contract_complete())

    def test_io_budget_is_long_for_formal_and_short_for_smoke(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            smoke = LuaOverheadSuite(suite_args(root, smoke=True))
            formal = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            self.assertEqual(
                smoke.effective_io_operations_per_worker,
                SMOKE_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(
                formal.effective_io_operations_per_worker,
                FORMAL_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(SMOKE_IO_OPERATIONS_PER_WORKER, 10000)
            self.assertEqual(FORMAL_IO_OPERATIONS_PER_WORKER, 400000)

    def test_formal_schedule_finishes_latency_before_high_volume_io(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), smoke=False, repeats=10)
            )
            schedule = suite._execution_schedule()
            io_start = next(
                index
                for index, (_, _, workload, _) in enumerate(schedule)
                if workload == "io_super_producer_6s"
            )

            self.assertEqual(
                suite._execution_workload_groups(),
                [
                    ["latency_isolation_off", "latency_isolation_on"],
                    ["io_super_producer_6s"],
                ],
            )
            self.assertTrue(
                all(
                    workload
                    in ("latency_isolation_off", "latency_isolation_on")
                    for _, _, workload, _ in schedule[:io_start]
                )
            )
            self.assertTrue(
                all(
                    workload == "io_super_producer_6s"
                    for _, _, workload, _ in schedule[io_start:]
                )
            )

            measured_latency = [
                (run_idx, workload, order)
                for phase, run_idx, workload, order in schedule[:io_start]
                if phase == "measured"
            ]
            by_repeat = {}
            for run_idx, workload, order in measured_latency:
                by_repeat.setdefault(run_idx, []).append(workload)
                self.assertEqual(order, suite.orders[workload][run_idx - 1])
            self.assertEqual(set(by_repeat), set(range(1, 11)))
            self.assertTrue(
                all(
                    set(workloads)
                    == {"latency_isolation_off", "latency_isolation_on"}
                    for workloads in by_repeat.values()
                )
            )

            measured_io = [
                (run_idx, order)
                for phase, run_idx, workload, order in schedule[io_start:]
                if phase == "measured"
            ]
            self.assertEqual(
                measured_io,
                list(enumerate(suite.orders["io_super_producer_6s"], start=1)),
            )
            io_mode_counts = {
                mode: sum(mode in order for _, order in measured_io)
                for mode in LUA_MODES
            }
            self.assertEqual(io_mode_counts, {mode: 10 for mode in LUA_MODES})
            self.assertEqual(suite.effective_io_operations_per_worker, 400000)

    def test_formal_rejects_missing_cgroup_bypass(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    smoke=False,
                    repeats=10,
                    allow_missing_cgroup_v2=True,
                )
            )
            self.assertTrue(suite.require_cgroup)
            self.assertFalse(suite._formal_contract_complete())
            with self.assertRaisesRegex(
                RuntimeError, "cannot use --allow-missing-cgroup-v2"
            ):
                suite._validate_run_contract()

    def test_smoke_cannot_use_accepted_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), accepted_baseline="/tmp/accepted")
            )
            with self.assertRaisesRegex(RuntimeError, "cannot read or write"):
                suite._validate_run_contract()

    def test_smoke_cannot_request_deferred_snapshot_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    noise_restore_mode=(
                        NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                    ),
                )
            )
            with self.assertRaisesRegex(RuntimeError, "require live"):
                suite._validate_run_contract()

    def test_smoke_cannot_write_accepted_baseline_defensively(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(root, write_accepted_baseline=str(root / "accepted"))
            )
            suite.manifest = {
                "status": "completed",
                "accepted_baseline_eligible": False,
            }
            with self.assertRaisesRegex(RuntimeError, "smoke/debug"):
                suite._write_accepted_baseline([])

    def test_latency_producer_states_are_balanced_within_repeats(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    repeats=10,
                    workloads="latency_isolation_off,latency_isolation_on",
                )
            )
            schedule = suite._measured_schedule()
            by_repeat = {}
            for run_idx, workload, _ in schedule:
                by_repeat.setdefault(run_idx, []).append(workload)
            self.assertEqual(set(by_repeat), set(range(1, 11)))
            self.assertTrue(
                all(
                    set(order)
                    == {"latency_isolation_off", "latency_isolation_on"}
                    for order in by_repeat.values()
                )
            )
            for position in (0, 1):
                counts = {
                    workload: sum(
                        order[position] == workload for order in by_repeat.values()
                    )
                    for workload in (
                        "latency_isolation_off",
                        "latency_isolation_on",
                    )
                }
                self.assertEqual(counts["latency_isolation_off"], 5)
                self.assertEqual(counts["latency_isolation_on"], 5)

    def test_workload_target_comm_is_executable_basename_truncated(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(suite_args(Path(tmp)))
            self.assertEqual(
                suite._target_comm_for_workload("io_super_producer_6s"),
                "bpf_super_produ",
            )
            self.assertEqual(
                suite._target_comm_for_workload("latency_isolation_on"),
                "latency_isolati",
            )

    def test_capture_start_is_targeted_to_workload_comm(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root))
            case_dir = root / "case"
            case_dir.mkdir()
            cgroups = mock.Mock()
            cgroups.preexec.return_value = None
            completed = subprocess.CompletedProcess([], 0, "ok\n", "")
            with mock.patch(
                "lua_overhead_suite.run_command", side_effect=[completed, completed]
            ) as runner, mock.patch.object(
                suite,
                "_wait_ready",
                return_value={"nodrop_bpf_gate": 1, "collector_alive": 1},
            ):
                suite._start_nodrop(
                    "raw", "latency_isolation_on", case_dir, cgroups
                )
            command = runner.call_args_list[1].args[0]
            self.assertEqual(command[command.index("--mode") + 1], "targeted")
            self.assertEqual(command[command.index("--name") + 1], "latency_isolati")


class GuestDiskBudgetTests(unittest.TestCase):
    def test_default_formal_budget_is_derived_from_complete_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), smoke=False, repeats=10)
            )
            io_case = suite._raw_case_estimate_bytes(
                "io_super_producer_6s", "raw"
            )
            latency_off_case = suite._raw_case_estimate_bytes(
                "latency_isolation_off", "raw"
            )
            latency_on_case = suite._raw_case_estimate_bytes(
                "latency_isolation_on", "raw"
            )
            cases_per_workload = 3 * 11
            expected_raw = cases_per_workload * (
                io_case + latency_off_case + latency_on_case
            )
            expected_margin = (expected_raw + 9) // 10
            expected_required = (
                expected_raw
                + expected_margin
                + io_case
                + FORMAL_DISK_AUXILIARY_BYTES
                + FORMAL_DISK_RESERVE_BYTES
            )

            budget = suite._initial_disk_budget
            self.assertEqual(
                io_case,
                (
                    4 * FORMAL_IO_OPERATIONS_PER_WORKER * 2
                    + FORMAL_RAW_FIXED_EVENTS_PER_CASE
                )
                * FORMAL_RAW_BYTES_PER_EVENT,
            )
            self.assertEqual(
                budget["remaining_raw_estimate_bytes"], expected_raw
            )
            self.assertEqual(budget["margin_bytes"], expected_margin)
            self.assertEqual(
                budget["largest_remaining_case_bytes"], io_case
            )
            self.assertEqual(budget["required_bytes"], expected_required)
            self.assertEqual(expected_required, 25123841536)
            self.assertGreater(expected_required, 23 * GIB_BYTES)
            self.assertLess(expected_required, 24 * GIB_BYTES)

    def test_budget_inputs_scale_with_workers_operations_samples_and_retries(self):
        io_small = raw_case_estimate_bytes(
            "io_super_producer_6s",
            "raw",
            producer_workers=2,
            io_operations_per_worker=100,
            latency_samples=1000,
            latency_interval_us=1000,
        )
        io_large = raw_case_estimate_bytes(
            "io_super_producer_6s",
            "raw",
            producer_workers=4,
            io_operations_per_worker=200,
            latency_samples=1000,
            latency_interval_us=1000,
        )
        latency_small = raw_case_estimate_bytes(
            "latency_isolation_on",
            "raw",
            producer_workers=1,
            io_operations_per_worker=1,
            latency_samples=1000,
            latency_interval_us=1000,
        )
        latency_large = raw_case_estimate_bytes(
            "latency_isolation_on",
            "raw",
            producer_workers=1,
            io_operations_per_worker=1,
            latency_samples=2000,
            latency_interval_us=2000,
        )
        self.assertGreater(io_large, io_small)
        self.assertGreater(latency_large, latency_small)

        with tempfile.TemporaryDirectory() as tmp:
            base = LuaOverheadSuite(
                suite_args(Path(tmp), smoke=False, repeats=10)
            )
            expanded = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    smoke=False,
                    repeats=12,
                    case_retries=1,
                    producer_workers=8,
                    latency_samples=40000,
                )
            )
            inputs = expanded._disk_budget_inputs()
            self.assertEqual(inputs["maximum_attempts_per_workload_mode"], 25)
            self.assertEqual(inputs["planned_raw_case_attempts"], 225)
            self.assertGreater(
                expanded._initial_disk_budget["remaining_raw_estimate_bytes"],
                base._initial_disk_budget["remaining_raw_estimate_bytes"],
            )

    def test_user_minimum_can_raise_but_not_lower_formal_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calculated = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10, min_free_gb=1.0)
            )
            self.assertEqual(
                calculated._initial_disk_budget["required_bytes"],
                calculated._initial_disk_budget["calculated_required_bytes"],
            )

            raised = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10, min_free_gb=25.0)
            )
            self.assertEqual(
                raised._initial_disk_budget["required_bytes"], 25 * GIB_BYTES
            )
            self.assertGreater(
                raised._initial_disk_budget["required_bytes"],
                raised._initial_disk_budget["calculated_required_bytes"],
            )

    def test_remaining_budget_declines_after_planned_case_is_consumed(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), smoke=False, repeats=10)
            )
            before = suite._disk_budget_components()
            case_bytes = suite._raw_case_estimate_bytes(
                "io_super_producer_6s", "raw"
            )
            suite._release_case_disk_budget(
                "io_super_producer_6s", "raw"
            )
            after = suite._disk_budget_components()
            self.assertEqual(
                before["remaining_raw_estimate_bytes"]
                - after["remaining_raw_estimate_bytes"],
                case_bytes,
            )
            self.assertEqual(
                after["reserve_bytes"], FORMAL_DISK_RESERVE_BYTES
            )
            self.assertLess(after["required_bytes"], before["required_bytes"])

    def test_success_releases_unused_retry_budget_for_the_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    smoke=False,
                    repeats=10,
                    case_retries=2,
                )
            )
            key = ("io_super_producer_6s", "raw")
            before = suite._remaining_disk_case_counts[key]
            row = {"status": "ok", "case_dir": "cases/example"}
            with mock.patch.object(
                suite, "execute_case", return_value=row
            ) as execute, mock.patch.object(
                suite, "_record_case", return_value=None
            ):
                self.assertTrue(
                    suite._run_attempts(
                        phase="measured",
                        workload=key[0],
                        mode=key[1],
                        run_idx=1,
                        order_position=1,
                    )
                )
            execute.assert_called_once()
            self.assertEqual(
                suite._remaining_disk_case_counts[key], before - 3
            )

    def test_formal_disk_failure_reports_required_free_and_formula_parts(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), smoke=False, repeats=10)
            )
            required = int(suite._initial_disk_budget["required_bytes"])
            usage = SimpleNamespace(total=required, used=1, free=required - 1)
            with mock.patch(
                "lua_overhead_suite.shutil.disk_usage", return_value=usage
            ), self.assertRaisesRegex(
                RuntimeError,
                r"Guest disk budget failed: .*free_bytes=.*required_bytes=.*"
                r"remaining_raw_estimate_bytes=.*reserve_bytes=",
            ):
                suite._require_free_disk()
            check = suite.disk_budget_checks[-1]
            self.assertEqual(check["status"], "failed")
            self.assertEqual(check["required_bytes"], required)
            self.assertTrue(
                all(
                    item["free_bytes"] == required - 1
                    for item in check["filesystems"]
                )
            )

    def test_smoke_keeps_fixed_minimum_and_skips_dynamic_estimate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            smoke = LuaOverheadSuite(suite_args(root, smoke=True))
            budget = smoke._initial_disk_budget
            self.assertEqual(budget["policy"], "fixed-smoke-minimum")
            self.assertFalse(budget["dynamic_estimate_applied"])
            self.assertEqual(budget["remaining_raw_estimate_bytes"], 0)
            self.assertEqual(budget["required_bytes"], int(0.2 * GIB_BYTES))

            raised = LuaOverheadSuite(
                suite_args(root, smoke=True, min_free_gb=1.0)
            )
            self.assertEqual(
                raised._initial_disk_budget["required_bytes"], GIB_BYTES
            )


class ManifestTests(unittest.TestCase):
    def test_free_disk_and_output_path_do_not_change_fingerprint(self):
        base = {
            "kernel": "6.8.0",
            "machine": "x86_64",
            "cpu_model": "test",
            "logical_cpus": 4,
            "affinity_cpus": [0, 1, 2, 3],
            "mem_total_kib": 8192,
            "governors": {"cpu0": "performance"},
            "storage": {
                "path": "/results/run-a",
                "source": "/dev/vda1",
                "fstype": "ext4",
                "options": "rw",
                "total_bytes": 1000,
                "free_bytes": 900,
            },
            "toolchain": {"cc": "cc 1"},
            "vm": "perf",
        }
        changed = {
            **base,
            "storage": {
                **base["storage"],
                "path": "/results/run-b",
                "free_bytes": 100,
            },
        }
        self.assertEqual(environment_fingerprint(base), environment_fingerprint(changed))
        changed["storage"] = {**changed["storage"], "fstype": "xfs"}
        self.assertNotEqual(environment_fingerprint(base), environment_fingerprint(changed))

    def test_workload_configuration_changes_fingerprint(self):
        environment = {"kernel": "6.8.0", "storage": {"fstype": "ext4"}}
        first = {"workload_sec": 6, "latency_cpu": 1}
        second = {"workload_sec": 7, "latency_cpu": 1}
        self.assertNotEqual(
            environment_fingerprint(environment, first),
            environment_fingerprint(environment, second),
        )

    def test_cgroup_controller_chain_changes_environment_fingerprint(self):
        base = {
            "kernel": "6.8.0",
            "storage": {"fstype": "ext4"},
            "cgroup_v2": {
                "available": True,
                "required_controllers": ["cpu", "memory", "io"],
                "controller_chain": [
                    {
                        "level": level,
                        "available": ["cpu", "memory", "io"],
                        "enabled": ["cpu", "memory", "io"],
                    }
                    for level in ("mount", "project", "case")
                ],
            },
        }
        changed = json.loads(json.dumps(base))
        changed["cgroup_v2"]["controller_chain"][1]["enabled"] = [
            "cpu",
            "memory",
        ]
        self.assertNotEqual(
            environment_fingerprint(base), environment_fingerprint(changed)
        )

    def test_manifest_records_stable_cgroup_controller_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "scripts/tests"
            inputs.mkdir(parents=True)
            (inputs / "bpf_super_producer.sh").write_text("fixture\n")
            (inputs / "latency_isolation.c").write_text("fixture\n")
            (inputs / "unified_capture_bench.py").write_text("fixture\n")
            suite = LuaOverheadSuite(suite_args(root))
            suite.cgroup_v2 = {
                "available": True,
                "reason": "available",
                "required": False,
                "required_controllers": list(CGROUP_CONTROLLERS),
                "controller_chain": [
                    {
                        "level": level,
                        "available": sorted(CGROUP_CONTROLLERS),
                        "enabled": sorted(CGROUP_CONTROLLERS),
                    }
                    for level in ("mount", "project", "case")
                ],
            }
            suite.out_dir.mkdir()
            suite.monitor_dir.mkdir()

            with mock.patch.object(
                suite,
                "_storage_facts",
                return_value={"source": "/dev/vda", "fstype": "ext4"},
            ), mock.patch.object(suite, "_governors", return_value={}), mock.patch.object(
                suite, "_first_line", return_value="fixture"
            ):
                manifest = suite._environment_manifest()

            self.assertEqual(manifest["cgroup_v2"], suite.cgroup_v2)
            self.assertEqual(
                manifest["environment"]["cgroup_v2"]["controller_chain"],
                suite.cgroup_v2["controller_chain"],
            )
            self.assertRegex(manifest["environment_fingerprint"], r"^[0-9a-f]{64}$")

    def test_manifest_records_dynamic_guest_disk_budget_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "scripts/tests"
            inputs.mkdir(parents=True)
            (inputs / "bpf_super_producer.sh").write_text("fixture\n")
            (inputs / "latency_isolation.c").write_text("fixture\n")
            (inputs / "unified_capture_bench.py").write_text("fixture\n")
            suite = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            suite.out_dir.mkdir()
            suite.monitor_dir.mkdir()
            free_bytes = 26058117120
            total_bytes = 40 * GIB_BYTES
            usage = SimpleNamespace(
                total=total_bytes,
                used=total_bytes - free_bytes,
                free=free_bytes,
            )
            with mock.patch(
                "lua_overhead_suite.shutil.disk_usage", return_value=usage
            ):
                suite._require_free_disk()
            with mock.patch.object(
                suite,
                "_storage_facts",
                return_value={"source": "/dev/vda", "fstype": "ext4"},
            ), mock.patch.object(
                suite, "_governors", return_value={}
            ), mock.patch.object(
                suite, "_first_line", return_value="fixture"
            ):
                manifest = suite._environment_manifest()

            budget = manifest["guest_disk_budget"]
            self.assertEqual(
                manifest["required_free_bytes"],
                budget["initial"]["required_bytes"],
            )
            self.assertEqual(
                budget["inputs"]["fixed_events_per_case"],
                FORMAL_RAW_FIXED_EVENTS_PER_CASE,
            )
            self.assertEqual(
                budget["inputs"]["margin_percent"],
                FORMAL_DISK_MARGIN_PERCENT,
            )
            self.assertGreater(
                budget["initial"]["remaining_raw_estimate_bytes"], 0
            )
            self.assertEqual(
                budget["initial"]["required_bytes"], 25123841536
            )
            self.assertGreater(
                free_bytes, budget["initial"]["required_bytes"]
            )
            self.assertEqual(budget["checks"][0]["status"], "pass")
            self.assertTrue(
                all(
                    item["free_bytes"] == free_bytes
                    and item["required_bytes"]
                    == budget["initial"]["required_bytes"]
                    for item in budget["checks"][0]["filesystems"]
                )
            )

    def test_manifest_and_fingerprint_record_effective_io_and_settle_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "scripts/tests"
            inputs.mkdir(parents=True)
            (inputs / "bpf_super_producer.sh").write_text("fixture\n")
            (inputs / "latency_isolation.c").write_text("fixture\n")
            (inputs / "unified_capture_bench.py").write_text("fixture\n")

            manifests = []
            for smoke in (True, False):
                suite = LuaOverheadSuite(
                    suite_args(root, smoke=smoke, repeats=10)
                )
                suite.out_dir.mkdir(exist_ok=True)
                suite.monitor_dir.mkdir(exist_ok=True)
                with mock.patch.object(
                    suite,
                    "_storage_facts",
                    return_value={"source": "/dev/vda", "fstype": "ext4"},
                ), mock.patch.object(
                    suite, "_governors", return_value={}
                ), mock.patch.object(
                    suite, "_first_line", return_value="fixture"
                ):
                    manifests.append(suite._environment_manifest())

            smoke_manifest, formal_manifest = manifests
            self.assertEqual(
                smoke_manifest["configuration"]["io_operations_per_worker"],
                SMOKE_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(
                formal_manifest["configuration"]["io_operations_per_worker"],
                FORMAL_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(
                formal_manifest["configuration"]["execution_workload_groups"],
                [
                    ["latency_isolation_off", "latency_isolation_on"],
                    ["io_super_producer_6s"],
                ],
            )
            self.assertFalse(
                smoke_manifest["configuration"]["filesystem_quiet_state"][
                    "required"
                ]
            )
            self.assertTrue(
                formal_manifest["configuration"]["filesystem_quiet_state"][
                    "required"
                ]
            )
            self.assertEqual(
                formal_manifest["configuration"][
                    "suite_filesystem_quiet_state"
                ]["required_consecutive_samples"],
                SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES,
            )
            self.assertEqual(
                formal_manifest["configuration"]["guest_noise_control"][
                    "timer_selection"
                ],
                "all-system-manager-timers",
            )
            self.assertFalse(formal_manifest["accepted_baseline_eligible"])
            self.assertEqual(
                formal_manifest["environment_fingerprint"],
                environment_fingerprint(
                    formal_manifest["environment"],
                    formal_manifest["configuration"],
                ),
            )
            changed = json.loads(
                json.dumps(formal_manifest["configuration"])
            )
            changed["io_operations_per_worker"] -= 1
            self.assertNotEqual(
                formal_manifest["environment_fingerprint"],
                environment_fingerprint(
                    formal_manifest["environment"], changed
                ),
            )

    def test_guest_noise_unit_inventory_changes_environment_fingerprint(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inputs = root / "scripts/tests"
            inputs.mkdir(parents=True)
            (inputs / "bpf_super_producer.sh").write_text("fixture\n")
            (inputs / "latency_isolation.c").write_text("fixture\n")
            (inputs / "unified_capture_bench.py").write_text("fixture\n")
            suite = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            suite.out_dir.mkdir()
            suite.monitor_dir.mkdir()
            with mock.patch.object(
                suite,
                "_storage_facts",
                return_value={"source": "/dev/vda", "fstype": "ext4"},
            ), mock.patch.object(
                suite, "_governors", return_value={}
            ), mock.patch.object(
                suite, "_first_line", return_value="fixture"
            ):
                first = suite._environment_manifest()
                suite.guest_noise_control.timer_units = ["new.timer"]
                second = suite._environment_manifest()
            self.assertNotEqual(
                first["environment_fingerprint"],
                second["environment_fingerprint"],
            )

    def test_monitor_free_disk_and_path_do_not_change_fingerprint(self):
        base = {
            "kernel": "6.8.0",
            "storage": {"source": "/dev/vda", "fstype": "ext4"},
            "monitor_storage": {
                "path": "/tmp/nodrop-a",
                "source": "/dev/vda",
                "fstype": "ext4",
                "options": "rw",
                "total_bytes": 1000,
                "free_bytes": 900,
            },
        }
        changed = {
            **base,
            "monitor_storage": {
                **base["monitor_storage"],
                "path": "/tmp/nodrop-b",
                "free_bytes": 100,
            },
        }
        self.assertEqual(
            environment_fingerprint(base), environment_fingerprint(changed)
        )
        changed["monitor_storage"] = {
            **changed["monitor_storage"],
            "fstype": "tmpfs",
        }
        self.assertNotEqual(
            environment_fingerprint(base), environment_fingerprint(changed)
        )

    def test_explicit_source_metadata_works_without_git(self):
        commit, dirty = resolve_source_metadata(
            Path("/missing"),
            source_commit="abcdef0123456789",
            source_dirty="1",
            environ={},
        )
        self.assertEqual(commit, "abcdef0123456789")
        self.assertTrue(dirty)
        commit, dirty = resolve_source_metadata(
            Path("/missing"),
            environ={
                "NODROP_BPF_SOURCE_COMMIT": "1234567abcdef",
                "NODROP_BPF_SOURCE_DIRTY": "0",
            },
        )
        self.assertEqual(commit, "1234567abcdef")
        self.assertFalse(dirty)
        with self.assertRaisesRegex(RuntimeError, "source commit"):
            resolve_source_metadata(Path("/missing"), environ={})


class EvidenceTests(unittest.TestCase):
    def test_dmesg_evidence_uses_stable_kernel_relative_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(suite_args(Path(tmp)))
            completed = subprocess.CompletedProcess(
                ["dmesg"],
                0,
                "[    0.100000] boot\n[   10.000000] ready\n",
                "",
            )
            with mock.patch(
                "lua_overhead_suite.run_command", return_value=completed
            ) as runner:
                lines = suite._dmesg_lines()

            runner.assert_called_once_with(["dmesg"], timeout=15)
            self.assertEqual(
                lines,
                ["[    0.100000] boot", "[   10.000000] ready"],
            )
            self.assertEqual(
                line_delta(
                    lines,
                    lines + ["[   20.000000] nodrop_bpf: installed"],
                ),
                ["[   20.000000] nodrop_bpf: installed"],
            )

    def test_artifact_collection_counts_complete_raw_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    modes="raw",
                    workloads="io_super_producer_6s",
                )
            )
            suite.monitor_dir.mkdir(parents=True)
            raw = suite.monitor_dir / "101-1.buf"
            analysis = suite.monitor_dir / "101-1.analysis.jsonl"
            raw.write_text("one\ntwo\nthree\n", encoding="utf-8")
            analysis.write_text("{}\n", encoding="utf-8")
            raw_inode = raw.stat().st_ino
            analysis_inode = analysis.stat().st_ino
            case_dir = suite.out_dir / "cases" / "fixture"
            case_dir.mkdir(parents=True)

            with mock.patch(
                "lua_overhead_suite.shutil.copy2",
                side_effect=AssertionError("same-filesystem move copied data"),
            ):
                raw_bytes, raw_lines, analysis_bytes, errors = (
                    suite._collect_artifacts(set(), case_dir)
                )

            self.assertEqual(raw_bytes, len("one\ntwo\nthree\n"))
            self.assertEqual(raw_lines, 3)
            self.assertEqual(analysis_bytes, len("{}\n"))
            self.assertEqual(errors, [])
            moved_raw = case_dir / "raw" / raw.name
            moved_analysis = case_dir / "analysis" / analysis.name
            self.assertFalse(raw.exists())
            self.assertFalse(analysis.exists())
            self.assertEqual(moved_raw.stat().st_ino, raw_inode)
            self.assertEqual(moved_analysis.stat().st_ino, analysis_inode)
            artifact_rows = (case_dir / "artifacts.tsv").read_text(
                encoding="utf-8"
            )
            self.assertIn("\tlines\t", artifact_rows.splitlines()[0])
            self.assertEqual(artifact_rows.count("\trename\t"), 2)

    def test_retained_raw_inventory_reports_actual_case_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(suite_args(Path(tmp)))
            first = suite.out_dir / "cases/case-a/raw/one.buf"
            second = suite.out_dir / "cases/case-b/raw/two.buf"
            first.parent.mkdir(parents=True)
            second.parent.mkdir(parents=True)
            first.write_bytes(b"one\n")
            second.write_bytes(b"two\nthree\n")

            self.assertEqual(
                suite._retained_raw_capture_inventory(),
                {"files": 2, "bytes": len(b"one\ntwo\nthree\n")},
            )

    def test_cross_filesystem_artifact_fallback_verifies_then_publishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "monitor/event.buf"
            destination = root / "case/raw/event.buf"
            source.parent.mkdir()
            source.write_bytes(b"one\ntwo\n")
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            real_replace = os.replace

            def replace_with_exdev(src, dst):
                if Path(src) == source:
                    raise OSError(errno.EXDEV, "cross-device link")
                return real_replace(src, dst)

            with mock.patch(
                "lua_overhead_suite.os.replace", side_effect=replace_with_exdev
            ):
                relocation = move_artifact_atomic(
                    source,
                    destination,
                    expected_size=8,
                    expected_sha256=digest,
                )

            self.assertEqual(relocation, "copy-verify-rename")
            self.assertFalse(source.exists())
            self.assertEqual(destination.read_bytes(), b"one\ntwo\n")
            self.assertEqual(list(destination.parent.glob(".*.tmp-*")), [])

    def test_cross_filesystem_artifact_verification_failure_keeps_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "monitor/event.buf"
            destination = root / "case/raw/event.buf"
            source.parent.mkdir()
            source.write_bytes(b"expected\n")
            real_replace = os.replace

            def replace_with_exdev(src, dst):
                if Path(src) == source:
                    raise OSError(errno.EXDEV, "cross-device link")
                return real_replace(src, dst)

            def corrupt_copy(_source, target):
                Path(target).write_bytes(b"corrupt\n")

            with mock.patch(
                "lua_overhead_suite.os.replace", side_effect=replace_with_exdev
            ), mock.patch(
                "lua_overhead_suite.shutil.copy2", side_effect=corrupt_copy
            ), self.assertRaisesRegex(RuntimeError, "verification failed"):
                move_artifact_atomic(
                    source,
                    destination,
                    expected_size=source.stat().st_size,
                    expected_sha256="0" * 64,
                )

            self.assertEqual(source.read_bytes(), b"expected\n")
            self.assertFalse(destination.exists())
            self.assertEqual(list(destination.parent.glob(".*.tmp-*")), [])

    def test_formal_filesystem_settle_syncs_and_requires_two_quiet_samples(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            case_dir = root / "case"
            case_dir.mkdir()
            states = (
                {"dirty_kib": 4096, "writeback_kib": 512, "dirty_writeback_kib": 4608},
                {"dirty_kib": 2048, "writeback_kib": 0, "dirty_writeback_kib": 2048},
                {"dirty_kib": 512, "writeback_kib": 0, "dirty_writeback_kib": 512},
                {"dirty_kib": 256, "writeback_kib": 0, "dirty_writeback_kib": 256},
            )
            with mock.patch.object(
                suite, "_dirty_writeback_state", side_effect=states
            ), mock.patch("lua_overhead_suite.os.sync") as sync, mock.patch(
                "lua_overhead_suite.time.sleep"
            ) as sleep:
                evidence = suite._prepare_case_filesystem(case_dir)

            sync.assert_called_once_with()
            self.assertEqual(evidence["status"], "settled")
            self.assertTrue(evidence["sync_called"])
            self.assertEqual(len(evidence["samples"]), 3)
            self.assertEqual(
                evidence["final"]["consecutive_quiet_samples"],
                FILESYSTEM_QUIET_REQUIRED_SAMPLES,
            )
            self.assertLessEqual(
                evidence["final"]["dirty_writeback_kib"],
                FILESYSTEM_QUIET_MAX_KIB,
            )
            self.assertEqual(sleep.call_count, 2)
            persisted = json.loads(
                (case_dir / "filesystem-settle.json").read_text()
            )
            self.assertEqual(persisted["status"], "settled")

    def test_formal_filesystem_settle_timeout_is_failure_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            case_dir = root / "case"
            case_dir.mkdir()
            busy = {
                "dirty_kib": FILESYSTEM_QUIET_MAX_KIB + 1,
                "writeback_kib": 0,
                "dirty_writeback_kib": FILESYSTEM_QUIET_MAX_KIB + 1,
            }
            with mock.patch.object(
                suite, "_dirty_writeback_state", return_value=busy
            ), mock.patch("lua_overhead_suite.os.sync"), mock.patch(
                "lua_overhead_suite.FILESYSTEM_QUIET_TIMEOUT_SEC", 0.0
            ), mock.patch.object(
                suite.guest_noise_control, "unit_diagnostics", return_value=[]
            ), mock.patch.object(
                suite.guest_noise_control, "_lock_holders", return_value=[]
            ), mock.patch.object(
                GuestNoiseControl,
                "process_writer_inventory",
                return_value=[{"pid": 7, "comm": "writer", "write_bytes": 99}],
            ):
                evidence = suite._prepare_case_filesystem(case_dir)

            self.assertEqual(evidence["status"], "failed")
            self.assertIn("did not reach", evidence["error"])
            persisted = json.loads(
                (case_dir / "filesystem-settle.json").read_text()
            )
            self.assertEqual(persisted["status"], "failed")
            self.assertEqual(
                persisted["diagnostics"]["writers"][0]["comm"], "writer"
            )

    def test_formal_suite_filesystem_settle_uses_long_quiet_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            suite.out_dir.mkdir()
            before = {
                "dirty_kib": 4096,
                "writeback_kib": 0,
                "dirty_writeback_kib": 4096,
            }
            quiet = {
                "dirty_kib": 128,
                "writeback_kib": 0,
                "dirty_writeback_kib": 128,
            }
            with mock.patch.object(
                suite,
                "_dirty_writeback_state",
                side_effect=[before] + [quiet] * SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES,
            ), mock.patch("lua_overhead_suite.os.sync"), mock.patch(
                "lua_overhead_suite.time.sleep"
            ):
                evidence = suite._prepare_suite_filesystem()

            self.assertEqual(
                evidence["schema"],
                "nodrop.benchmark.suite-filesystem-settle/v1",
            )
            self.assertEqual(evidence["scope"], "suite")
            self.assertEqual(evidence["status"], "settled")
            self.assertEqual(
                evidence["required_consecutive_samples"],
                SUITE_FILESYSTEM_QUIET_REQUIRED_SAMPLES,
            )
            self.assertEqual(
                evidence["timeout_sec"], SUITE_FILESYSTEM_QUIET_TIMEOUT_SEC
            )

    def test_smoke_filesystem_settle_never_syncs_or_polls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root, smoke=True))
            case_dir = root / "case"
            case_dir.mkdir()
            with mock.patch("lua_overhead_suite.os.sync") as sync, mock.patch.object(
                suite,
                "_dirty_writeback_state",
                side_effect=AssertionError("smoke polled /proc/meminfo"),
            ):
                evidence = suite._prepare_case_filesystem(case_dir)

            sync.assert_not_called()
            self.assertEqual(evidence["status"], "skipped-smoke")
            self.assertFalse(evidence["required"])

    def test_runtime_stats_preserve_raw_seen_evidence(self):
        repo = Path(__file__).resolve().parents[2]
        source = (repo / "user/nodrop_stats.c").read_text(encoding="utf-8")
        self.assertNotIn("outcome_total", source)
        self.assertNotIn("out->seen =", source)

    def test_successful_warmup_is_retained_and_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="lua-count",
                    workloads="io_super_producer_6s",
                )
            )
            row = valid_row("lua-count")
            row["phase"] = "warmup"
            row["dmesg_bad_count"] = 1
            suite.rows = [row]
            violations = suite.build_violations([], [])
            self.assertIn(
                "dmesg_has_no_kernel_warning",
                {item["rule"] for item in violations},
            )

    def test_timeout_returns_visible_completed_process_evidence(self):
        proc = run_command(
            [
                sys.executable,
                "-c",
                "import time; print('started', flush=True); time.sleep(1)",
            ],
            timeout=0.05,
        )
        self.assertEqual(proc.returncode, 124)
        self.assertIn("started", proc.stdout)
        self.assertIn("TIMEOUT", proc.stderr)

    def test_settled_capture_requires_two_identical_complete_pairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root))
            case_dir = root / "out/cases/case"
            case_dir.mkdir(parents=True)
            first_status = settled_status()
            first_status["ebpf_seen"] = 99
            first_status["ebpf_emitted"] = 99
            first_stats = settled_stats(seen=99, emitted=99)
            final_status = settled_status()
            final_stats = settled_stats()
            status_results = [
                (first_status, "first status\n"),
                (final_status, "second status\n"),
                (final_status, "third status\n"),
            ]
            stats_results = [
                (first_stats, "tag=nodrop\nseen=99\nemitted=99\n"),
                (final_stats, "second stats\n"),
                (final_stats, "third stats\n"),
            ]
            with mock.patch.object(
                suite, "_status_json", side_effect=status_results
            ), mock.patch.object(
                suite, "_stats_snapshot", side_effect=stats_results
            ), mock.patch(
                "lua_overhead_suite.time.sleep", return_value=None
            ):
                status, stats, attempts = suite._wait_settled_capture(
                    root / "state", root / "stats", case_dir
                )
            self.assertEqual(attempts, 3)
            self.assertEqual(status, final_status)
            self.assertEqual(stats, final_stats)
            snapshots = sorted((case_dir / "settled").glob("snapshot-*.json"))
            self.assertEqual(len(snapshots), 3)
            evidence = [json.loads(path.read_text()) for path in snapshots]
            self.assertEqual(
                [item["consecutive_identical"] for item in evidence], [1, 1, 2]
            )

    def test_settled_row_uses_one_snapshot_pair_without_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(suite_args(Path(tmp)))
            row = {key: "" for key in ("gate_ready", "stats_source")}
            status = settled_status()
            stats = settled_stats()
            suite._row_from_status(
                row,
                {"nodrop_bpf_gate": 1, "collector_alive": 1},
                status,
            )
            suite._row_from_stats_evidence(row, stats, Path("stats.settled.env"))
            self.assertEqual(row["threadlet_seen"], 100)
            self.assertEqual(row["ebpf_seen"], 100)
            self.assertEqual(row["seen"], 100)
            self.assertEqual(row["stats_source"], "stats.settled.env")

    def test_final_stats_mismatch_fails_case_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root))
            case_dir = root / "case"
            case_dir.mkdir()
            final = settled_stats(tag="nodrop-final", seen=101, emitted=101)
            with mock.patch(
                "lua_overhead_suite.run_command",
                return_value=subprocess.CompletedProcess([], 0, "stopped\n", ""),
            ), mock.patch.object(
                suite, "_status_json", return_value=({}, "{}\n")
            ), mock.patch.object(
                suite, "_wait_final_stats", return_value=final
            ):
                errors = suite._stop_nodrop(
                    root / "state",
                    root / "stats",
                    settled_stats(),
                    case_dir,
                )
            self.assertTrue(errors)
            self.assertIn("seen=100->101", errors[0])

    def test_forced_cgroup_kill_is_recorded_and_fails_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root))
            case_dir = root / "case"
            case_dir.mkdir()
            cgroups = mock.Mock()
            cgroups.cleanup.return_value = True
            cgroups.forced_kills = [
                {"cgroup": "/sys/fs/cgroup/example", "pids": [31, 29]}
            ]
            row = {}
            errors = suite._cleanup_case_cgroups(cgroups, row, case_dir)
            self.assertEqual(row["cgroup_forced_kill_pids"], "29,31")
            self.assertEqual(len(errors), 1)
            self.assertIn("cgroup.kill", errors[0])
            self.assertTrue((case_dir / "cgroup.forced-kill.json").is_file())

    def test_io_workload_requires_fixed_per_worker_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for smoke in (True, False):
                with self.subTest(smoke=smoke):
                    suite = LuaOverheadSuite(
                        suite_args(root, smoke=smoke, repeats=10)
                    )
                    case_dir = root / f"case-{smoke}"
                    case_dir.mkdir()
                    expected_budget = (
                        suite.args.producer_workers
                        * suite.effective_io_operations_per_worker
                    )
                    output = "\n".join(
                        (
                            "producer_workers_requested="
                            f"{suite.args.producer_workers}",
                            f"producer_workers={suite.args.producer_workers}",
                            "producer_workers_completed="
                            f"{suite.args.producer_workers}",
                            "producer_workers_deadline_hit=0",
                            "producer_operations_per_worker_limit="
                            f"{suite.effective_io_operations_per_worker}",
                            f"producer_operations_budget={expected_budget}",
                            f"producer_loops={expected_budget}",
                            "producer_operations_completed=1",
                            "producer_elapsed_ns=1000000",
                            "producer_block_size="
                            f"{suite.args.producer_block_size}",
                            "producer_block_count="
                            f"{suite.args.producer_block_count}",
                        )
                    )
                    cgroups = mock.Mock()
                    cgroups.preexec.return_value = None
                    with mock.patch(
                        "lua_overhead_suite.run_command",
                        return_value=subprocess.CompletedProcess(
                            [], 0, output, ""
                        ),
                    ) as runner:
                        result = suite._run_workload(
                            "io_super_producer_6s", case_dir, cgroups
                        )
                    command = runner.call_args.args[0]
                    self.assertIn("--operations-per-worker", command)
                    self.assertEqual(
                        command[command.index("--operations-per-worker") + 1],
                        suite.effective_io_operations_per_worker,
                    )
                    self.assertEqual(
                        result.throughput_value, expected_budget * 1000.0
                    )

    def test_latency_workload_requires_fixed_interval_and_completion_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root))
            case_dir = root / "case"
            case_dir.mkdir()
            output = "\n".join(
                (
                    f"latency_samples={suite.effective_latency_samples}",
                    "latency_rounds=1",
                    "latency_rounds_requested=1",
                    f"latency_budget_samples={suite.effective_latency_samples}",
                    "latency_budget_completed=1",
                    "worker_ready_expected=2",
                    "worker_ready_observed=2",
                    "worker_ready_completed=1",
                    "latency_elapsed_ns=10000000",
                    "latency_p50_ns=10",
                    "latency_p95_ns=20",
                    "latency_p99_ns=30",
                    "latency_max_ns=40",
                    "producer_syscalls=10",
                    "producer_error_syscalls=0",
                    "producer_syscalls_per_sec=1000.0",
                    f"producer_interval_ns={LATENCY_PRODUCER_INTERVAL_US * 1000}",
                    "write_size=1",
                )
            )
            cgroups = mock.Mock()
            cgroups.preexec.return_value = None
            with mock.patch(
                "lua_overhead_suite.run_command",
                return_value=subprocess.CompletedProcess([], 0, output, ""),
            ) as runner:
                suite._run_workload("latency_isolation_on", case_dir, cgroups)
            command = runner.call_args.args[0]
            self.assertIn("--producer-interval-us", command)
            self.assertEqual(
                command[command.index("--producer-interval-us") + 1],
                LATENCY_PRODUCER_INTERVAL_US,
            )

    def test_failure_rows_are_retained_but_excluded_from_statistics(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), modes="baseline", workloads="io_super_producer_6s")
            )
            ok = valid_row("baseline")
            failed = {**ok, "attempt": 2, "status": "fail", "error": "boom"}
            suite.rows = [ok, failed]
            summary = suite.build_summary()
            self.assertEqual(len(summary), 1)
            self.assertEqual(summary[0]["attempts"], 2)
            self.assertEqual(summary[0]["runs_ok"], 1)
            self.assertEqual(summary[0]["runs_failed"], 1)
            self.assertEqual(summary[0]["throughput_value_p50"], 1000.0)

    def test_baseline_na_and_lossless_lua_rows_pass_invariants(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="baseline,lua-count",
                    workloads="io_super_producer_6s",
                )
            )
            suite.rows = [valid_row("baseline"), valid_row("lua-count")]
            summary = suite.build_summary()
            comparisons = suite.build_comparisons(summary)
            self.assertEqual(suite.build_violations(summary, comparisons), [])

    def test_formal_row_requires_available_cgroup_and_all_metrics(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    smoke=False,
                    repeats=10,
                    allow_missing_cgroup_v2=False,
                )
            )
            row = valid_row("lua-count")
            self.assertEqual(len(CGROUP_METRIC_COLUMNS), 16)
            row["cgroup_status"] = "unavailable: io missing"
            row["collector_io_wios"] = ""
            row["workload_cpu_usec"] = -1
            row["collector_memory_peak_bytes"] = "NaN"
            suite.rows = [row]

            violations = suite.build_violations([], [])
            rules = {item["rule"] for item in violations}
            self.assertIn("formal_cgroup_status_available", rules)
            self.assertIn("formal_cgroup_metrics_complete", rules)
            metric_violation = next(
                item
                for item in violations
                if item["rule"] == "formal_cgroup_metrics_complete"
            )
            self.assertIn("collector_io_wios", metric_violation["evidence"])
            self.assertIn("workload_cpu_usec", metric_violation["evidence"])
            self.assertIn(
                "collector_memory_peak_bytes", metric_violation["evidence"]
            )

    def test_formal_row_requires_filesystem_quiet_state_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(Path(tmp), smoke=False, repeats=10)
            )
            row = valid_row("lua-count")
            row["filesystem_settle_status"] = "failed"
            row["filesystem_settle_evidence"] = ""
            suite.rows = [row]

            violations = suite.build_violations([], [])
            quiet = [
                item
                for item in violations
                if item["rule"] == "formal_filesystem_quiet_state"
            ]
            self.assertEqual(len(quiet), 1)
            self.assertIn("status=failed", quiet[0]["evidence"])

    def test_smoke_row_allows_cgroup_accounting_degradation(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(suite_args(Path(tmp), smoke=True))
            row = valid_row("lua-count")
            row["cgroup_status"] = "unavailable: delegated hierarchy"
            for key in CGROUP_METRIC_COLUMNS:
                row[key] = ""
            suite.rows = [row]

            violations = suite.build_violations([], [])
            self.assertFalse(
                {
                    "formal_cgroup_status_available",
                    "formal_cgroup_metrics_complete",
                }
                & {item["rule"] for item in violations}
            )

    def test_analysis_filter_must_not_change_core_filtered_counter(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="lua-selective",
                    workloads="io_super_producer_6s",
                )
            )
            row = valid_row("lua-selective")
            row["filtered"] = 1
            suite.rows = [row]
            summary = suite.build_summary()
            violations = suite.build_violations(
                summary, suite.build_comparisons(summary)
            )
            self.assertIn("filtered_is_zero", {item["rule"] for item in violations})

    def test_lua_seen_must_match_threadlet_emitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="lua-count",
                    workloads="io_super_producer_6s",
                )
            )
            row = valid_row("lua-count")
            row["lua_events_seen"] = 99
            row["lua_events_processed"] = 99
            suite.rows = [row]
            violations = suite.build_violations(
                suite.build_summary(), suite.build_comparisons(suite.build_summary())
            )
            self.assertIn(
                "threadlet_emitted_equals_lua_seen",
                {item["rule"] for item in violations},
            )

    def test_raw_event_lines_must_match_threadlet_emitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="raw",
                    workloads="io_super_producer_6s",
                )
            )
            row = valid_row("raw")
            row["raw_event_lines"] = 99
            suite.rows = [row]
            violations = suite.build_violations(
                suite.build_summary(), suite.build_comparisons(suite.build_summary())
            )
            self.assertIn(
                "raw_event_lines_equal_threadlet_emitted",
                {item["rule"] for item in violations},
            )

    def test_tail_call_and_filler_skips_violate_lossless_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="raw",
                    workloads="io_super_producer_6s",
                )
            )
            row = valid_row("raw")
            row["skipped"] = 2
            row["skip_tail_call_miss"] = 1
            row["skip_filler_internal"] = 1
            suite.rows = [row]
            violations = suite.build_violations(
                suite.build_summary(), suite.build_comparisons(suite.build_summary())
            )
            rules = {item["rule"] for item in violations}
            self.assertIn("skipped_is_zero", rules)
            self.assertIn("skip_tail_call_miss_is_zero", rules)
            self.assertIn("skip_filler_internal_is_zero", rules)

    def test_accepted_baseline_threshold_and_environment_match(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_dir = root / "accepted"
            baseline_dir.mkdir()
            write_tsv(
                baseline_dir / "summary.tsv",
                SUMMARY_COLUMNS,
                [
                    {
                        "suite": "lua-overhead",
                        "workload": "io_super_producer_6s",
                        "mode": "raw",
                        "runs_requested": 10,
                        "runs_ok": 10,
                        "stability": "conclusive",
                        "throughput_value_p50": 100.0,
                    }
                ],
            )
            (baseline_dir / "manifest.json").write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "accepted_baseline_eligible": True,
                        "environment_fingerprint": "a" * 64,
                        "configuration": {
                            "modes": ["raw"],
                            "workloads": ["io_super_producer_6s"],
                        },
                    }
                )
            )
            for name in (
                "guest-noise-control.json",
                "suite-filesystem-settle.json",
            ):
                (baseline_dir / name).write_text("{}\n", encoding="utf-8")
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    modes="raw",
                    workloads="io_super_producer_6s",
                    accepted_baseline=str(baseline_dir),
                )
            )
            suite._validate_accepted_baseline = lambda _root: "a" * 64
            suite.manifest["environment_fingerprint"] = "a" * 64
            comparisons = suite.build_comparisons(
                [
                    {
                        "workload": "io_super_producer_6s",
                        "mode": "raw",
                        "throughput_value_p50": 89.0,
                    }
                ]
            )
            historical = [
                row
                for row in comparisons
                if row["comparison"] == "accepted-baseline"
                and row["metric"] == "throughput_value"
            ]
            self.assertEqual(historical[0]["result"], "fail")
            suite.manifest["environment_fingerprint"] = "b" * 64
            comparisons = suite.build_comparisons(
                [
                    {
                        "workload": "io_super_producer_6s",
                        "mode": "raw",
                        "throughput_value_p50": 89.0,
                    }
                ]
            )
            historical = [
                row
                for row in comparisons
                if row["comparison"] == "accepted-baseline"
                and row["metric"] == "throughput_value"
            ]
            self.assertEqual(historical[0]["result"], "new-series")

    def test_accepted_baseline_requires_repository_v2_attestation_validator(self):
        repo = Path(__file__).resolve().parents[2]
        for label, manifest_payload, add_attestation in (
            (
                "missing-attestation",
                json.dumps(
                    {
                        "schema": "nodrop.benchmark.manifest/v1",
                        "suite": "lua-overhead",
                        "status": "completed",
                        "accepted_baseline_eligible": True,
                        "environment_fingerprint": "a" * 64,
                    }
                ),
                False,
            ),
            ("forged-json", '{"status":"completed"}', True),
        ):
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                baseline = Path(tmp) / "accepted"
                baseline.mkdir()
                (baseline / "manifest.json").write_text(
                    manifest_payload + "\n", encoding="utf-8"
                )
                (baseline / "summary.tsv").write_text(
                    "suite\tworkload\tmode\n", encoding="utf-8"
                )
                (baseline / "guest-noise-control.json").write_text(
                    "{}\n", encoding="utf-8"
                )
                (baseline / "suite-filesystem-settle.json").write_text(
                    "{}\n", encoding="utf-8"
                )
                if add_attestation:
                    (baseline / "runner-attestation.json").write_text(
                        "{}\n", encoding="utf-8"
                    )
                suite = LuaOverheadSuite(
                    suite_args(
                        repo,
                        accepted_baseline=str(baseline),
                    )
                )
                suite.manifest["environment_fingerprint"] = "a" * 64
                with self.assertRaisesRegex(
                    RuntimeError, "accepted baseline validator rejected"
                ):
                    suite._load_accepted_baseline()

    def test_isolation_comparison_reports_producer_on_vs_off_p99(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    modes="baseline",
                    workloads="latency_isolation_off,latency_isolation_on",
                )
            )
            comparisons = suite.build_comparisons(
                [
                    {
                        "workload": "latency_isolation_off",
                        "mode": "baseline",
                        "latency_p99_ns_p50": 100.0,
                    },
                    {
                        "workload": "latency_isolation_on",
                        "mode": "baseline",
                        "latency_p99_ns_p50": 130.0,
                    },
                ]
            )
            isolation = [
                row
                for row in comparisons
                if row["comparison"] == "producer-isolation"
            ]
            self.assertEqual(len(isolation), 1)
            self.assertEqual(isolation[0]["reference_value"], 100.0)
            self.assertEqual(isolation[0]["current_value"], 130.0)

    def test_baseline_catalog_starts_a_new_environment_series(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            catalog = root / "catalog"
            old = catalog / "series" / ("c" * 64)
            old.mkdir(parents=True)
            current_run = (
                catalog
                / "accepted-runs"
                / ("f" * 40)
                / "20260715T000000Z-f0ff224"
            )
            current_run.mkdir(parents=True)
            (current_run / "not-a-regression-baseline.txt").write_text(
                "ignored by series selection\n", encoding="utf-8"
            )
            write_tsv(
                old / "summary.tsv",
                SUMMARY_COLUMNS,
                [
                    {
                        "suite": "lua-overhead",
                        "workload": "io_super_producer_6s",
                        "mode": "raw",
                        "runs_requested": 10,
                        "runs_ok": 10,
                        "stability": "conclusive",
                        "throughput_value_p50": 100.0,
                    }
                ],
            )
            (old / "manifest.json").write_text(
                json.dumps(
                    {
                        "status": "completed",
                        "accepted_baseline_eligible": True,
                        "environment_fingerprint": "c" * 64,
                        "configuration": {
                            "modes": ["raw"],
                            "workloads": ["io_super_producer_6s"],
                        },
                    }
                )
            )
            for name in (
                "guest-noise-control.json",
                "suite-filesystem-settle.json",
            ):
                (old / name).write_text("{}\n", encoding="utf-8")
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    modes="raw",
                    workloads="io_super_producer_6s",
                    accepted_baseline=str(catalog),
                )
            )
            validated_roots = []

            def validate_only_series(candidate):
                validated_roots.append(candidate)
                return "c" * 64

            suite._validate_accepted_baseline = validate_only_series
            suite.manifest["environment_fingerprint"] = "d" * 64
            comparisons = suite.build_comparisons(
                [
                    {
                        "workload": "io_super_producer_6s",
                        "mode": "raw",
                        "throughput_value_p50": 101.0,
                    }
                ]
            )
            rows = [
                row
                for row in comparisons
                if row["comparison"] == "accepted-baseline"
            ]
            self.assertTrue(rows)
            self.assertTrue(all(row["result"] == "new-series" for row in rows))
            self.assertEqual(set(validated_roots), {old})
            self.assertNotIn(current_run, validated_roots)

    def test_accepted_baseline_copies_guest_noise_and_suite_settle_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "accepted"
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    smoke=False,
                    repeats=10,
                    write_accepted_baseline=str(target),
                )
            )
            suite.out_dir.mkdir()
            suite.manifest = {
                "status": "completed",
                "accepted_baseline_eligible": True,
            }
            evidence = {
                "guest-noise-control.json": '{"status":"restored"}\n',
                "suite-filesystem-settle.json": '{"status":"settled"}\n',
            }
            for name, payload in evidence.items():
                (suite.out_dir / name).write_text(payload, encoding="utf-8")

            suite._write_accepted_baseline([])

            for name, payload in evidence.items():
                self.assertEqual(
                    (target / name).read_text(encoding="utf-8"), payload
                )

    def test_deferred_handoff_is_provisional_runtime_acceptance(self):
        with tempfile.TemporaryDirectory() as tmp:
            suite = LuaOverheadSuite(
                suite_args(
                    Path(tmp),
                    smoke=False,
                    repeats=10,
                    noise_restore_mode=(
                        NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                    ),
                )
            )
            suite.cgroup_v2["available"] = True
            suite.suite_filesystem_settle = {"status": "settled"}
            suite.guest_noise_control.manifest_summary = mock.Mock(
                return_value={
                    "evidence": "guest-noise-control.json",
                    "sha256": "a" * 64,
                    "status": "handoff-ready",
                    "mode": NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                    "restore_exact": False,
                    "handoff_ready": True,
                    "handoff": {
                        "status": "sealed",
                        "sealed": True,
                        "seal_valid": True,
                    },
                }
            )

            self.assertTrue(suite._runtime_evidence_accepted())
            self.assertEqual(
                suite._runtime_evidence_disposition(),
                "provisional-awaiting-host-revert",
            )
            summary = suite.guest_noise_control.manifest_summary()
            self.assertFalse(summary["restore_exact"])
            self.assertNotEqual(summary["status"], "restored")

    def test_formal_baseexception_restores_guest_noise_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(root, smoke=False, repeats=10)
            )
            suite.workloads = []
            suite.preflight = lambda: None
            suite._environment_manifest = lambda: {
                "environment_fingerprint": "a" * 64,
                "configuration": {},
            }
            suite._module_loaded = lambda: False
            suite._write_outputs = lambda: ([], [], [])
            suite._install_signal_handlers = lambda: None
            suite._restore_signal_handlers = lambda: None
            suite._prepare_suite_filesystem = mock.Mock(
                side_effect=BenchmarkInterrupted("term")
            )
            control = mock.Mock()
            control.activate.return_value = None
            control.restore.return_value = []
            control.manifest_summary.return_value = {
                "evidence": "guest-noise-control.json",
                "sha256": "",
                "status": "restored",
                "restore_exact": True,
            }
            suite.guest_noise_control = control

            with mock.patch(
                "lua_overhead_suite.cleanup_cgroup_root", return_value=True
            ), self.assertRaisesRegex(BenchmarkInterrupted, "term"):
                suite.run()

            control.restore.assert_called_once_with()
            manifest = json.loads(
                (suite.out_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["status"], "failed")

    def test_formal_deferred_baseexception_seals_handoff_in_finally(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    smoke=False,
                    repeats=10,
                    noise_restore_mode=(
                        NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                    ),
                )
            )
            suite.workloads = []
            suite.preflight = lambda: None
            suite._environment_manifest = lambda: {
                "environment_fingerprint": "a" * 64,
                "configuration": {},
            }
            suite._module_loaded = lambda: False
            suite._write_outputs = lambda: ([], [], [])
            suite._install_signal_handlers = lambda: None
            suite._restore_signal_handlers = lambda: None
            suite._prepare_suite_filesystem = mock.Mock(
                side_effect=BenchmarkInterrupted("term")
            )
            control = mock.Mock()
            control.activate.return_value = None
            control.defer_restore.return_value = []
            control.manifest_summary.return_value = {
                "evidence": "guest-noise-control.json",
                "sha256": "a" * 64,
                "status": "handoff-ready",
                "mode": NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                "restore_exact": False,
                "handoff_ready": True,
                "handoff": {"status": "sealed", "sealed": True},
            }
            suite.guest_noise_control = control

            with mock.patch(
                "lua_overhead_suite.cleanup_cgroup_root", return_value=True
            ), self.assertRaisesRegex(BenchmarkInterrupted, "term"):
                suite.run()

            control.defer_restore.assert_called_once_with()
            control.restore.assert_not_called()
            manifest = json.loads(
                (suite.out_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["status"], "failed")
            self.assertEqual(
                manifest["runtime_evidence_disposition"],
                "provisional-awaiting-host-revert",
            )

    def test_deferred_provisional_success_retains_raw_for_host_attestation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    smoke=False,
                    repeats=10,
                    noise_restore_mode=(
                        NOISE_RESTORE_MODE_HOST_CLEAN_SNAPSHOT
                    ),
                )
            )
            suite.preflight = lambda: None
            suite._environment_manifest = lambda: {
                "environment_fingerprint": "a" * 64,
                "configuration": {},
            }
            suite._module_loaded = lambda: False
            suite._write_outputs = lambda: ([], [], [])
            suite._execution_schedule = lambda: []
            suite._install_signal_handlers = lambda: None
            suite._restore_signal_handlers = lambda: None
            suite._prepare_suite_filesystem = lambda: {"status": "settled"}
            suite._retained_raw_capture_inventory = mock.Mock(
                return_value={"files": [], "total_bytes": 0}
            )
            suite._remove_accepted_raw_captures = mock.Mock()
            control = mock.Mock()
            control.activate.return_value = None
            control.defer_restore.return_value = []
            control.manifest_summary.return_value = {
                "evidence": "guest-noise-control.json",
                "sha256": "a" * 64,
                "status": "handoff-ready",
                "mode": NOISE_RESTORE_EVIDENCE_MODE_DEFERRED,
                "restore_exact": False,
                "handoff_ready": True,
                "handoff": {"status": "sealed", "sealed": True},
            }
            suite.guest_noise_control = control

            with mock.patch(
                "lua_overhead_suite.cleanup_cgroup_root", return_value=True
            ):
                suite.run()

            suite._remove_accepted_raw_captures.assert_not_called()
            manifest = json.loads(
                (suite.out_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["status"], "completed")
            self.assertEqual(
                manifest["raw_capture_cleanup"]["disposition"],
                "retained-awaiting-host-attestation",
            )

    def test_live_success_keeps_existing_raw_removal_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            suite = LuaOverheadSuite(suite_args(root, smoke=True))
            suite.preflight = lambda: None
            suite._environment_manifest = lambda: {
                "environment_fingerprint": "a" * 64,
                "configuration": {},
            }
            suite._module_loaded = lambda: False
            suite._write_outputs = lambda: ([], [], [])
            suite._execution_schedule = lambda: []
            suite._retained_raw_capture_inventory = mock.Mock(
                return_value={"files": [], "total_bytes": 0}
            )
            suite._remove_accepted_raw_captures = mock.Mock(
                return_value={"files_removed": [], "bytes_removed": 0}
            )
            control = mock.Mock()
            control.restore.return_value = []
            control.manifest_summary.return_value = {
                "evidence": "guest-noise-control.json",
                "sha256": "",
                "status": "skipped-smoke",
                "mode": NOISE_RESTORE_MODE_LIVE,
                "restore_exact": False,
                "handoff_ready": False,
                "handoff": {},
            }
            suite.guest_noise_control = control

            with mock.patch(
                "lua_overhead_suite.cleanup_cgroup_root", return_value=True
            ):
                suite.run()

            suite._remove_accepted_raw_captures.assert_called_once_with()
            manifest = json.loads(
                (suite.out_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                manifest["raw_capture_cleanup"]["disposition"],
                "removed_after_suite_acceptance",
            )

    def test_case_dmesg_baseline_precedes_filesystem_gate(self):
        source = (Path(__file__).parent / "lua_overhead_suite.py").read_text(
            encoding="utf-8"
        )
        execute = source[source.index("    def execute_case(") :]
        self.assertLess(
            execute.index("before_dmesg = self._dmesg_lines()"),
            execute.index("filesystem_settle = self._prepare_case_filesystem"),
        )

    def test_final_cleanup_error_fails_without_writing_accepted_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "accepted"
            suite = LuaOverheadSuite(
                suite_args(
                    root,
                    modes="baseline",
                    workloads="io_super_producer_6s",
                    write_accepted_baseline=str(target),
                    retain_raw_captures=False,
                    strict_invariants=True,
                )
            )
            suite.workloads = []
            suite.preflight = lambda: None
            suite._environment_manifest = lambda: {
                "environment_fingerprint": "a" * 64,
                "configuration": {},
            }
            suite._module_loaded = lambda: False
            suite._write_outputs = lambda: ([], [], [])
            with mock.patch(
                "lua_overhead_suite.cgroup_v2_probe"
            ) as cgroup_probe, mock.patch(
                "lua_overhead_suite.cleanup_cgroup_root", return_value=False
            ):
                with self.assertRaisesRegex(RuntimeError, "cleanup error"):
                    suite.run()
            cgroup_probe.assert_not_called()
            self.assertFalse(target.exists())
            manifest = json.loads(
                (suite.out_dir / "manifest.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["status"], "failed")


class HostPreflightTests(unittest.TestCase):
    def test_policy_governors_are_saved_changed_and_restored(self):
        repo = Path(__file__).resolve().parents[2]
        helper = repo / "scripts/lab/benchmark-host-governor.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "cpu"
            policy0 = root / "cpufreq/policy0"
            policy10 = root / "cpufreq/policy10"
            policy0.mkdir(parents=True)
            policy10.mkdir(parents=True)
            (policy0 / "scaling_governor").write_text("powersave\n")
            (policy10 / "scaling_governor").write_text("schedutil\n")
            (root / "cpu0").mkdir()
            (root / "cpu0/cpufreq").symlink_to("../cpufreq/policy0")
            before = Path(tmp) / "before.tsv"
            active = Path(tmp) / "active.tsv"
            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    """
set -euo pipefail
source "$1"
NODROP_BPF_CPU_SYSFS_ROOT="$2"
HOST_GOVERNORS_BEFORE="$3"
HOST_GOVERNORS_ACTIVE="$4"
host_governor_changed=0
set_host_governor performance
restore_host_governors
[[ "${host_governor_changed}" == 0 ]]
""",
                    "benchmark-governor-test",
                    str(helper),
                    str(root),
                    str(before),
                    str(active),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(
                (policy0 / "scaling_governor").read_text().strip(), "powersave"
            )
            self.assertEqual(
                (policy10 / "scaling_governor").read_text().strip(), "schedutil"
            )
            self.assertEqual(len(before.read_text().splitlines()), 2)
            self.assertTrue(
                all(line.endswith("\tperformance") for line in active.read_text().splitlines())
            )

    def test_host_rejects_failed_baseline_manifest(self):
        repo = Path(__file__).resolve().parents[2]
        validator = repo / "scripts/lab/validate-benchmark-baseline.py"
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "manifest.json"
            manifest.write_text(
                json.dumps(
                    {
                        "schema": "nodrop.benchmark.manifest/v1",
                        "suite": "lua-overhead",
                        "status": "failed",
                        "environment_fingerprint": "a" * 64,
                    }
                )
            )
            failed = subprocess.run(
                [sys.executable, str(validator), str(manifest)],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertNotEqual(failed.returncode, 0)
            self.assertIn("not completed", failed.stderr)


class LatencyHarnessTests(unittest.TestCase):
    def test_harness_producer_off_and_on(self):
        cpus = sorted(os.sched_getaffinity(0))
        if len(cpus) < 2:
            self.skipTest("latency harness requires two allowed CPUs")
        repo = Path(__file__).resolve().parents[2]
        source = repo / "scripts/tests/latency_isolation.c"
        source_text = source.read_text(encoding="utf-8")
        self.assertNotIn("pthread_barrier", source_text)
        self.assertNotIn("pthread_cancel", source_text)
        self.assertIn("atomic_int start_released", source_text)
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "latency-isolation"
            build = subprocess.run(
                [
                    os.environ.get("CC", "cc"),
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-std=c11",
                    "-pthread",
                    str(source),
                    "-o",
                    str(binary),
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            for producer in ("off", "on"):
                samples = Path(tmp) / f"{producer}.samples"
                proc = subprocess.run(
                    [
                        str(binary),
                        "--samples",
                        "25",
                        "--rounds",
                        "2",
                        "--interval-us",
                        "100",
                        "--latency-cpu",
                        str(cpus[1]),
                        "--producer-cpu",
                        str(cpus[0]),
                        "--producer",
                        producer,
                        "--producer-interval-us",
                        "1000",
                        "--latency-write",
                        "on",
                        "--write-size",
                        "7",
                        "--error-every",
                        "0" if producer == "off" else "2",
                        "--samples-file",
                        str(samples),
                    ],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                values = dict(
                    line.split("=", 1)
                    for line in proc.stdout.splitlines()
                    if "=" in line
                )
                self.assertEqual(int(values["latency_samples"]), 50)
                self.assertEqual(int(values["latency_samples_per_round"]), 25)
                self.assertEqual(int(values["latency_rounds"]), 2)
                self.assertEqual(int(values["latency_rounds_requested"]), 2)
                self.assertEqual(int(values["latency_budget_samples"]), 50)
                self.assertEqual(int(values["latency_budget_completed"]), 1)
                self.assertEqual(int(values["worker_ready_expected"]), 4)
                self.assertEqual(int(values["worker_ready_observed"]), 4)
                self.assertEqual(int(values["worker_ready_completed"]), 1)
                self.assertEqual(len(samples.read_text().splitlines()), 50)
                self.assertEqual(int(values["latency_write_enabled"]), 1)
                self.assertEqual(int(values["producer_interval_ns"]), 1_000_000)
                self.assertEqual(int(values["write_size"]), 7)
                if producer == "off":
                    self.assertEqual(int(values["producer_syscalls"]), 0)
                    self.assertEqual(int(values["producer_error_syscalls"]), 0)
                else:
                    self.assertGreater(int(values["producer_syscalls"]), 0)
                    self.assertGreater(int(values["producer_error_syscalls"]), 0)

            proc = subprocess.Popen(
                [
                    str(binary),
                    "--samples",
                    "200",
                    "--rounds",
                    "10",
                    "--interval-us",
                    "1000",
                    "--latency-cpu",
                    str(cpus[1]),
                    "--producer-cpu",
                    str(cpus[0]),
                    "--producer",
                    "off",
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                proc.communicate(timeout=0.25)
            proc.terminate()
            stdout, stderr = proc.communicate(timeout=5)
            self.assertEqual(proc.returncode, 0, stderr)
            values = dict(
                line.split("=", 1) for line in stdout.splitlines() if "=" in line
            )
            completed_rounds = int(values["latency_rounds"])
            self.assertGreaterEqual(completed_rounds, 1)
            self.assertLess(completed_rounds, 10)
            self.assertEqual(
                int(values["latency_samples"]), completed_rounds * 200
            )

            for invalid_size in ("0", "81"):
                proc = subprocess.run(
                    [str(binary), "--write-size", invalid_size],
                    text=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("--write-size", proc.stderr)

            proc = subprocess.run(
                [str(binary), "--rounds", "0"],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("--rounds", proc.stderr)

            proc = subprocess.run(
                [
                    str(binary),
                    "--samples",
                    str(2**64 - 1),
                    "--rounds",
                    "2",
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("samples multiplied by rounds overflows", proc.stderr)

            proc = subprocess.run(
                [
                    str(binary),
                    "--samples",
                    "1",
                    "--rounds",
                    "2",
                    "--latency-cpu",
                    "1023",
                    "--producer-cpu",
                    "1022",
                    "--producer",
                    "off",
                ],
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=2,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertIn("failed to pin", proc.stderr)

    def test_io_harness_uses_monotonic_elapsed_and_bounded_files(self):
        repo = Path(__file__).resolve().parents[2]
        source = repo / "scripts/tests/nodrop_io_bench.c"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary = root / "nodrop-io-bench"
            work = root / "work"
            build = subprocess.run(
                [
                    os.environ.get("CC", "cc"),
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-std=c11",
                    "-pthread",
                    str(source),
                    "-o",
                    str(binary),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)
            proc = subprocess.run(
                [
                    str(binary),
                    "5",
                    "2",
                    "512",
                    "1",
                    str(work),
                    "--operations-per-worker",
                    str(SMOKE_IO_OPERATIONS_PER_WORKER),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            values = dict(
                line.split("=", 1)
                for line in proc.stdout.splitlines()
                if "=" in line
            )
            elapsed_ns = int(values["producer_elapsed_ns"])
            self.assertGreater(elapsed_ns, 0)
            self.assertLess(elapsed_ns, 5_000_000_000)
            self.assertEqual(int(values["producer_workers_requested"]), 2)
            self.assertEqual(int(values["producer_workers"]), 2)
            self.assertEqual(int(values["producer_workers_completed"]), 2)
            self.assertEqual(int(values["producer_workers_deadline_hit"]), 0)
            self.assertEqual(
                int(values["producer_operations_per_worker_limit"]),
                SMOKE_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(
                int(values["producer_operations_budget"]),
                2 * SMOKE_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(
                int(values["producer_loops"]),
                2 * SMOKE_IO_OPERATIONS_PER_WORKER,
            )
            self.assertEqual(int(values["producer_operations_completed"]), 1)
            self.assertLessEqual(
                sum(path.stat().st_size for path in work.glob("payload_*.bin")),
                1024,
            )


if __name__ == "__main__":
    unittest.main()
