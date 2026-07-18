#!/usr/bin/env python3
"""Focused contract tests for the controlled targeted comparison runner."""

from __future__ import annotations

import inspect
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import controlled_targeted_comparison as suite


class ControlledTargetedContractTests(unittest.TestCase):
    def test_target_comm_is_linux_comm_width_limited(self) -> None:
        self.assertEqual(
            suite.derive_target_comm("/tmp/nodrop_common_event_oracle"),
            "nodrop_common_e",
        )
        self.assertEqual(suite.derive_target_comm("oracle"), "oracle")

    def test_nodrop_start_uses_targeted_comm_and_snaplen(self) -> None:
        command = suite.nodrop_start_argv(
            "/build/nodrop_bpf_ctl",
            target_comm="oracle",
            state_file="case/state",
            stats_file="case/stats",
            log_file="case/log",
            output_dir="case/output",
            nodrop_bin="/build/nodrop",
            ring_size_mb=8,
        )
        self.assertEqual(command[:6], [
            "/build/nodrop_bpf_ctl", "start", "--mode", "targeted", "--name", "oracle"
        ])
        self.assertEqual(command[command.index("--data-snaplen") + 1], "80")
        self.assertEqual(command.count("--name"), 1)
        self.assertNotIn("--uid", command)

    def test_sysdig_argv_has_one_positional_userspace_filter(self) -> None:
        for mode, prefix in (
            ("sysdig-kmod-filtered", []),
            ("sysdig-modern-bpf-filtered", ["--modern-bpf"]),
        ):
            command = suite.sysdig_capture_argv(
                "/opt/sysdig", mode, "/tmp/capture.scap", "nodrop_common_e"
            )
            self.assertEqual(command[: 1 + len(prefix)], ["/opt/sysdig", *prefix])
            self.assertEqual(command[command.index("-s") + 1], "80")
            self.assertEqual(command[-1], "proc.name=nodrop_common_e")
            self.assertEqual(
                sum(item == "proc.name=nodrop_common_e" for item in command), 1
            )

    def test_targeted_state_requires_mode_three_and_exact_comm(self) -> None:
        suite.validate_targeted_state({"mode": "3", "target_comm": "oracle"}, "oracle")
        with self.assertRaises(RuntimeError):
            suite.validate_targeted_state({"mode": "2", "target_comm": "oracle"}, "oracle")
        with self.assertRaises(RuntimeError):
            suite.validate_targeted_state({"mode": "3", "target_comm": "other"}, "oracle")

    def test_contract_smoke_is_one_repeat_and_formal_is_ten_or_more(self) -> None:
        common = dict(
            case_retries=0,
            modes=",".join(suite.MODES),
            workloads="common_event_oracle",
            oracle_threads=0,
        )
        suite.validate_contract(types.SimpleNamespace(smoke=True, repeats=1, **common))
        suite.validate_contract(types.SimpleNamespace(smoke=False, repeats=10, **common))
        with self.assertRaises(RuntimeError):
            suite.validate_contract(types.SimpleNamespace(smoke=True, repeats=2, **common))
        with self.assertRaises(RuntimeError):
            suite.validate_contract(types.SimpleNamespace(smoke=False, repeats=9, **common))
        with self.assertRaises(RuntimeError):
            suite.validate_contract(types.SimpleNamespace(smoke=True, repeats=1, case_retries=1, modes=",".join(suite.MODES), workloads="common_event_oracle", oracle_threads=0))

    def test_normal_profile_fixes_one_khz_pacing_contract(self) -> None:
        common = dict(
            case_retries=0,
            modes=",".join(suite.MODES),
            workloads="common_event_oracle",
            oracle_profile="normal-1k",
            oracle_threads=1,
            oracle_events_per_thread=10_000,
            oracle_interval_us=1_000,
        )
        suite.validate_contract(
            types.SimpleNamespace(smoke=False, repeats=10, **common)
        )
        common["oracle_threads"] = 2
        with self.assertRaises(RuntimeError):
            suite.validate_contract(
                types.SimpleNamespace(smoke=False, repeats=10, **common)
            )
        common["oracle_threads"] = 1
        with self.assertRaises(RuntimeError):
            suite.validate_contract(
                types.SimpleNamespace(smoke=False, repeats=11, **common)
            )

    def test_paired_overhead_uses_cpu_rate_difference(self) -> None:
        rows = []
        for mode, cpu, elapsed_ns in (
            ("baseline", 100, 1_000_000),
            ("nodrop-targeted", 300, 2_000_000),
            ("sysdig-kmod-filtered", 300, 2_000_000),
            ("sysdig-modern-bpf-filtered", 300, 2_000_000),
        ):
            rows.append({
                "phase": "measured",
                "status": "ok",
                "run_idx": 1,
                "workload": "common_event_oracle",
                "mode": mode,
                "oracle_profile": "normal-1k",
                "workload_window_cpu_usec": cpu,
                "collector_window_cpu_usec": 0,
                "total_window_cpu_usec": cpu,
                "workload_elapsed_ns": elapsed_ns,
                "oracle_success_ratio": 1.0,
                "driver_drops": 0,
            })
        paired = suite.build_paired_overhead(rows)
        self.assertEqual(len(paired), 3)
        self.assertAlmostEqual(float(paired[0]["relative_overhead_pct"]), 200.0)
        self.assertAlmostEqual(float(paired[0]["extra_single_core_pct"]), 5.0)

    def test_paired_overhead_rejects_incomplete_oracle_or_driver(self) -> None:
        rows = []
        for mode in suite.MODES:
            rows.append({
                "phase": "measured",
                "status": "ok",
                "run_idx": 1,
                "workload": "common_event_oracle",
                "mode": mode,
                "oracle_profile": "normal-1k",
                "workload_window_cpu_usec": 100,
                "collector_window_cpu_usec": 0,
                "total_window_cpu_usec": 100,
                "workload_elapsed_ns": 1_000_000,
                "oracle_success_ratio": 1.0,
                "oracle_missing": 0,
                "oracle_duplicates": 0,
                "oracle_unexpected": 0,
                "driver_drops": 0,
            })
        rows[1]["oracle_missing"] = 1
        rows[2]["driver_drops"] = 1
        paired = suite.build_paired_overhead(rows)
        self.assertEqual(len(paired), 3)
        self.assertFalse(suite.overhead_comparison_complete(paired, repeats=1))

    def test_overhead_summary_stability_helper_tracks_cv_result(self) -> None:
        summary = [
            {"mode": mode, "result": "conclusive"} for mode in suite.MODES[1:]
        ]
        self.assertTrue(suite.overhead_summary_stable(summary))
        summary[0]["result"] = "inconclusive-cv"
        self.assertFalse(suite.overhead_summary_stable(summary))

    def test_overhead_summary_marks_high_cv_inconclusive(self) -> None:
        paired = []
        for mode in suite.MODES[1:]:
            for run_idx in range(1, 11):
                value = 1.0 if run_idx % 2 else 10.0
                paired.append({
                    "oracle_profile": "normal-1k",
                    "workload": "common_event_oracle",
                    "mode": mode,
                    "result": "conclusive",
                    "delta_total_cpu_usec": value,
                    "relative_overhead_pct": value,
                    "extra_single_core_pct": value,
                })
        summary = suite.build_overhead_summary(paired, repeats=10)
        self.assertTrue(
            all(row["result"] == "inconclusive-cv" for row in summary)
        )

    def test_zero_mean_overhead_with_spread_is_not_stable(self) -> None:
        paired = []
        for mode in suite.MODES[1:]:
            for run_idx, value in enumerate((-1.0, 1.0) * 5, start=1):
                paired.append({
                    "oracle_profile": "normal-1k",
                    "workload": "common_event_oracle",
                    "mode": mode,
                    "result": "conclusive",
                    "delta_total_cpu_usec": value,
                    "relative_overhead_pct": value,
                    "extra_single_core_pct": value,
                })
        summary = suite.build_overhead_summary(paired, repeats=10)
        self.assertTrue(
            all(row["extra_single_core_pct_cv"] == "inf" for row in summary)
        )
        self.assertTrue(
            all(row["result"] == "inconclusive-cv" for row in summary)
        )

    def test_summary_balanced_rows_and_throughput_cv_gate(self) -> None:
        rows = []
        for run_idx in range(1, 11):
            for mode in suite.MODES:
                rows.append(
                    {
                        "phase": "measured",
                        "workload": "common_event_oracle",
                        "mode": mode,
                        "status": "ok",
                        "target_comm": "oracle",
                        "throughput_metric": "events_per_sec",
                        "throughput_value": 100.0 + (run_idx % 2) * 0.1,
                        "workload_cpu_usec": 10 + run_idx,
                        "collector_cpu_usec": 4 + run_idx,
                        "workload_window_cpu_usec": 10 + run_idx,
                        "collector_window_cpu_usec": 4 + run_idx,
                        "total_window_cpu_usec": 14 + 2 * run_idx,
                        "workload_elapsed_ns": 1_000_000,
                        "capture_bytes": 1000 + run_idx,
                        "oracle_success_ratio": 1.0,
                        "capture_drops": 0,
                    }
                )
        summary = suite.build_summary(rows, repeats=10, smoke=False)
        self.assertEqual(len(summary), 4)
        self.assertTrue(all(row["conclusion"] == "conclusive" for row in summary))
        self.assertEqual(
            len(suite.build_comparisons(summary)),
            15,  # three non-baseline modes x five reported comparison metrics
        )

    def test_summary_propagates_inconclusive_cv_to_comparisons(self) -> None:
        rows = []
        values = (50.0, 150.0) * 5
        for run_idx, throughput in enumerate(values, start=1):
            for mode in suite.MODES:
                rows.append({
                    "phase": "measured",
                    "workload": "common_event_oracle",
                    "mode": mode,
                    "status": "ok",
                    "target_comm": "oracle",
                    "throughput_metric": "events_per_sec",
                    "throughput_value": throughput,
                    "workload_cpu_usec": 10,
                    "total_cpu_usec": 14,
                    "collector_cpu_usec": 4,
                    "capture_bytes": 1000,
                    "oracle_success_ratio": 1.0,
                    "capture_drops": 0,
                })
        summary = suite.build_summary(rows, repeats=10, smoke=False)
        self.assertTrue(all(row["conclusion"] == "inconclusive" for row in summary))
        self.assertTrue(
            all(row["result"] == "inconclusive" for row in suite.build_comparisons(summary))
        )

    def test_nodrop_completion_requires_every_zero_category(self) -> None:
        receipt = {key: 0 for key in suite.NODROP_RECEIPT_ZERO_FIELDS}
        receipt.update({
            "ebpf_seen": 10,
            "ebpf_emitted": 10,
            "threadlet_seen": 10,
            "threadlet_emitted": 10,
            "threadlet_flush_stop": 1,
        })
        stats = {key: "0" for key in suite.FINAL_STATS_KEYS}
        stats.update({"tag": "nodrop-final", "seen": "10", "emitted": "10"})
        suite.validate_nodrop_completion(receipt, stats)
        receipt["ebpf_attach_fail"] = 1
        with self.assertRaises(RuntimeError):
            suite.validate_nodrop_completion(receipt, stats)

    def test_copied_result_validator_rejects_inconclusive_summary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rows = []
            for phase, run_idx in (("warmup", 0), ("measured", 1)):
                for position, mode in enumerate(suite.MODES):
                    row = {column: "" for column in suite.RAW_COLUMNS}
                    row.update({
                        "phase": phase,
                        "workload": "common_event_oracle",
                        "mode": mode,
                        "status": "ok",
                        "target_comm": "oracle",
                        "throughput_metric": "events_per_sec",
                        "throughput_value": 100,
                        "oracle_profile": "burst",
                        "oracle_interval_us": 0,
                        "oracle_target_events_per_sec": 0,
                        "oracle_elapsed_ns": 1_000_000,
                        "workload_cpu_usec": 10,
                        "total_cpu_usec": 14,
                        "collector_cpu_usec": 4,
                        "workload_elapsed_ns": 1_000_000,
                        "workload_window_cpu_usec": 10,
                        "collector_window_cpu_usec": 4,
                        "total_window_cpu_usec": 14,
                        "capture_bytes": 0,
                        "oracle_success_ratio": 1.0,
                        "capture_drops": 0,
                        "run_idx": run_idx,
                        "order_position": position,
                    })
                    rows.append(row)
            summary = suite.build_summary(rows, repeats=1, smoke=True)
            suite.write_tsv(root / "raw_runs.tsv", suite.RAW_COLUMNS, rows)
            suite.write_tsv(root / "summary.tsv", suite.SUMMARY_COLUMNS, summary)
            paired = suite.build_paired_overhead(rows)
            suite.write_tsv(root / "paired_overhead.tsv", suite.PAIRED_OVERHEAD_COLUMNS, paired)
            suite.write_tsv(
                root / "overhead_summary.tsv",
                suite.OVERHEAD_SUMMARY_COLUMNS,
                suite.build_overhead_summary(paired, repeats=1),
            )
            suite.write_tsv(root / "invariant_violations.tsv", suite.VIOLATION_COLUMNS, [])
            (root / "manifest.json").write_text(json.dumps({
                "schema": suite.SCHEMA,
                "status": "complete",
                "conclusion": "smoke",
                "repeats": 1,
                "modes": list(suite.MODES),
                "oracle_profile": "burst",
                "oracle": {
                    "threads": suite.SMOKE_ORACLE_THREADS,
                    "events_per_thread": suite.SMOKE_ORACLE_EVENTS_PER_THREAD,
                    "interval_us": 0,
                },
                "final_module_loaded": False,
                "sysdig_filter": {
                    "placement": "userspace-output-filter",
                    "driver_ingestion_scope": "global",
                },
            }), encoding="utf-8")
            suite.validate_completed_result(root, repeats=1, smoke=True)
            summary[0]["conclusion"] = "inconclusive"
            suite.write_tsv(root / "summary.tsv", suite.SUMMARY_COLUMNS, summary)
            with self.assertRaises(RuntimeError):
                suite.validate_completed_result(root, repeats=1, smoke=True)

    def test_runner_source_has_no_forbidden_global_stop_resolver(self) -> None:
        source = inspect.getsource(suite).lower()
        self.assertNotIn("bpftool", source)
        self.assertNotIn("_bpftool_json", source)
        self.assertNotIn("armed-map", source)


if __name__ == "__main__":
    unittest.main()
