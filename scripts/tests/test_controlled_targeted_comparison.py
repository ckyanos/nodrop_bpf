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
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import controlled_targeted_comparison as suite
import unified_capture_bench as unified


def oracle_evidence(
    *, expected: int = 1000, missing: int = 0,
    duplicates: int = 0, unexpected: int = 0,
) -> dict[str, object]:
    matched = expected - missing
    return {
        "oracle_expected": expected,
        "oracle_observed": matched + duplicates + unexpected,
        "oracle_matched": matched,
        "oracle_duplicates": duplicates,
        "oracle_missing": missing,
        "oracle_unexpected": unexpected,
        "oracle_success_ratio": matched / expected,
    }


def write_completed_normal_smoke_result(root: Path, profile: str) -> None:
    contract = suite.oracle_profile_contract(profile, smoke=True)
    expected = int(contract["total_events"])
    target_rate = float(contract["target_events_per_sec"])
    interval_us = int(contract["interval_us"])
    elapsed_ns = int(contract["events_per_thread"]) * interval_us * 1000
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
                "throughput_value": target_rate,
                "oracle_profile": profile,
                "oracle_interval_us": interval_us,
                "oracle_target_events_per_sec": target_rate,
                "oracle_elapsed_ns": elapsed_ns,
                "workload_elapsed_ns": elapsed_ns,
                "workload_window_cpu_usec": 10,
                "collector_window_cpu_usec": 4,
                "total_window_cpu_usec": 14,
                "workload_cpu_usec": 10,
                "collector_cpu_usec": 4,
                "capture_bytes": 0,
                "capture_drops": 0,
                "run_idx": run_idx,
                "order_position": position,
            })
            row.update(oracle_evidence(expected=expected))
            if mode == "nodrop-targeted":
                row["nodrop_loss_conservation"] = 1
            elif mode.startswith("sysdig-"):
                row["driver_drops"] = 0
            rows.append(row)
    summary = suite.build_summary(rows, repeats=1, smoke=True)
    paired = suite.build_paired_overhead(rows)
    overhead = suite.build_overhead_summary(paired, repeats=1)
    suite.write_tsv(root / "raw_runs.tsv", suite.RAW_COLUMNS, rows)
    suite.write_tsv(root / "summary.tsv", suite.SUMMARY_COLUMNS, summary)
    suite.write_tsv(
        root / "paired_overhead.tsv", suite.PAIRED_OVERHEAD_COLUMNS, paired
    )
    suite.write_tsv(
        root / "overhead_summary.tsv", suite.OVERHEAD_SUMMARY_COLUMNS, overhead
    )
    suite.write_tsv(
        root / "invariant_violations.tsv", suite.VIOLATION_COLUMNS, []
    )
    (root / "manifest.json").write_text(json.dumps({
        "schema": suite.SCHEMA,
        "status": "complete",
        "conclusion": "smoke",
        "repeats": 1,
        "modes": list(suite.MODES),
        "oracle_profile": profile,
        "oracle": {
            "threads": contract["threads"],
            "events_per_thread": contract["events_per_thread"],
            "interval_us": interval_us,
            "total_events": expected,
            "target_events_per_sec": target_rate,
        },
        "oracle_acceptance": suite.oracle_acceptance_contract(profile),
        "overhead_comparison": {
            "status": "complete",
            "stability": "conclusive",
            "cv_gate_metric": "extra_single_core_pct",
            "diagnostic_cv_metrics": [
                "delta_total_cpu_usec", "relative_overhead_pct"
            ],
        },
        "final_module_loaded": False,
        "sysdig_filter": {
            "placement": "userspace-output-filter",
            "driver_ingestion_scope": "global",
        },
    }), encoding="utf-8")


class ControlledTargetedContractTests(unittest.TestCase):
    def test_manifest_schema_and_normal_budgets_are_v4_contract(self) -> None:
        self.assertEqual(suite.SCHEMA, "nodrop.benchmark.controlled-targeted/v4")
        normal_1k = suite.oracle_profile_contract("normal-1k", smoke=False)
        self.assertEqual(normal_1k["threads"], 1)
        self.assertEqual(normal_1k["events_per_thread"], 60000)
        self.assertEqual(normal_1k["interval_us"], 1000)
        self.assertEqual(normal_1k["total_events"], 60000)
        self.assertEqual(normal_1k["target_events_per_sec"], 1000.0)
        normal_5k_smoke = suite.oracle_profile_contract("normal-5k", smoke=True)
        self.assertEqual(normal_5k_smoke["threads"], 1)
        self.assertEqual(normal_5k_smoke["events_per_thread"], 300)
        self.assertEqual(normal_5k_smoke["interval_us"], 200)
        self.assertEqual(normal_5k_smoke["total_events"], 300)
        self.assertEqual(normal_5k_smoke["target_events_per_sec"], 5000.0)
        normal_5k = suite.oracle_profile_contract("normal-5k", smoke=False)
        self.assertEqual(normal_5k["threads"], 1)
        self.assertEqual(normal_5k["events_per_thread"], 300000)
        self.assertEqual(normal_5k["interval_us"], 200)
        self.assertEqual(normal_5k["total_events"], 300000)
        self.assertEqual(normal_5k["target_events_per_sec"], 5000.0)

    def test_paced_oracle_timeout_has_headroom_for_sixty_second_case(self) -> None:
        self.assertEqual(
            suite.oracle_workload_timeout_sec(60000, 1000),
            240,
        )
        self.assertEqual(
            suite.oracle_workload_timeout_sec(300000, 200),
            240,
        )
        self.assertEqual(suite.oracle_workload_timeout_sec(100, 1000), 180)

    def test_unified_cli_accepts_normal_5k_profile(self) -> None:
        with mock.patch.object(sys, "argv", [
            "unified_capture_bench.py",
            "--suite", "controlled-targeted",
            "--smoke",
            "--oracle-profile", "normal-5k",
        ]):
            args = unified.parse_args()
        self.assertEqual(args.oracle_profile, "normal-5k")
        self.assertEqual(args.repeats, 1)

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

    def test_module_unload_waits_for_bounded_sysfs_disappearance(self) -> None:
        class FakeModulePath:
            def __init__(self):
                self.samples = [True, True, False]

            def exists(self) -> bool:
                return self.samples.pop(0) if self.samples else False

        module_path = FakeModulePath()
        clock = [0.0]

        def fake_path(value: str):
            self.assertEqual(value, "/sys/module/nodrop_bpf")
            return module_path

        def sleep(seconds: float) -> None:
            clock[0] += seconds

        runner = object.__new__(suite.ControlledTargetedComparison)
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(
            suite,
            "run_command",
            return_value=types.SimpleNamespace(
                returncode=0,
                stdout="",
                stderr="",
            ),
        ), mock.patch.object(suite, "Path", side_effect=fake_path), mock.patch.object(
            suite.time, "monotonic", side_effect=lambda: clock[0]
        ), mock.patch.object(suite.time, "sleep", side_effect=sleep):
            runner._unload("nodrop_bpf", Path(temporary))

        self.assertGreater(clock[0], 0.0)
        self.assertEqual(module_path.samples, [])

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
            oracle_events_per_thread=60_000,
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

    def test_normal_5k_profile_fixes_five_khz_pacing_contract(self) -> None:
        common = dict(
            case_retries=0,
            modes=",".join(suite.MODES),
            workloads="common_event_oracle",
            oracle_profile="normal-5k",
            oracle_threads=1,
            oracle_events_per_thread=300_000,
            oracle_interval_us=200,
        )
        suite.validate_contract(
            types.SimpleNamespace(smoke=False, repeats=10, **common)
        )
        common["oracle_events_per_thread"] = 60_000
        with self.assertRaisesRegex(RuntimeError, "events_per_thread=300000"):
            suite.validate_contract(
                types.SimpleNamespace(smoke=False, repeats=10, **common)
            )
        common["oracle_events_per_thread"] = 300_000
        common["oracle_interval_us"] = 1_000
        with self.assertRaisesRegex(RuntimeError, "interval_us=200"):
            suite.validate_contract(
                types.SimpleNamespace(smoke=False, repeats=10, **common)
            )
        common["oracle_interval_us"] = 200
        with self.assertRaisesRegex(RuntimeError, "exactly 10 repeats"):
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
            row = {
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
                "nodrop_loss_conservation": 1,
                **oracle_evidence(),
            }
            rows.append(row)
        paired = suite.build_paired_overhead(rows)
        self.assertEqual(len(paired), 3)
        self.assertAlmostEqual(float(paired[0]["relative_overhead_pct"]), 200.0)
        self.assertAlmostEqual(float(paired[0]["extra_single_core_pct"]), 5.0)

    def test_paired_overhead_rejects_incomplete_oracle_or_driver(self) -> None:
        rows = []
        for mode in suite.MODES:
            row = {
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
                "nodrop_loss_conservation": 1,
                **oracle_evidence(),
            }
            rows.append(row)
        rows[1]["oracle_missing"] = 1
        rows[1]["oracle_matched"] = 999
        rows[1]["oracle_observed"] = 999
        rows[1]["oracle_success_ratio"] = 0.999
        rows[2]["driver_drops"] = 1
        paired = suite.build_paired_overhead(rows)
        self.assertEqual(len(paired), 3)
        self.assertFalse(suite.overhead_comparison_complete(paired, repeats=1))

    def test_sysdig_threshold_allows_missing_but_uses_raw_counts(self) -> None:
        accepted = {
            "oracle_profile": "normal-1k",
            "driver_drops": 0,
            **oracle_evidence(expected=60000, missing=60),
        }
        result, _ = suite.controlled_oracle_acceptance(
            "sysdig-kmod-filtered", accepted
        )
        self.assertEqual(result, "conclusive")
        near_complete = {
            "oracle_profile": "normal-1k",
            "driver_drops": 0,
            **oracle_evidence(expected=60000, missing=1),
        }
        result, _ = suite.controlled_oracle_acceptance(
            "sysdig-kmod-filtered", near_complete
        )
        self.assertEqual(result, "conclusive")
        rejected = {
            "oracle_profile": "normal-1k",
            "driver_drops": 0,
            **oracle_evidence(expected=60000, missing=61),
        }
        result, reason = suite.controlled_oracle_acceptance(
            "sysdig-kmod-filtered", rejected
        )
        self.assertEqual(result, "incomplete-oracle")
        self.assertIn("0.999", reason)
        forged = {
            "oracle_profile": "normal-1k",
            "driver_drops": 0,
            **oracle_evidence(expected=60000, missing=61),
            "oracle_success_ratio": 0.999,
        }
        result, reason = suite.controlled_oracle_acceptance(
            "sysdig-kmod-filtered", forged
        )
        self.assertEqual(result, "incomplete-oracle")
        self.assertIn("ratio", reason)

    def test_normal_5k_shares_strict_sysdig_oracle_policy(self) -> None:
        accepted = {
            "oracle_profile": "normal-5k",
            "driver_drops": 0,
            **oracle_evidence(expected=300000, missing=300),
        }
        result, _ = suite.controlled_oracle_acceptance(
            "sysdig-modern-bpf-filtered", accepted
        )
        self.assertEqual(result, "conclusive")
        accepted["oracle_duplicates"] = 1
        accepted["oracle_observed"] = int(accepted["oracle_observed"]) + 1
        result, reason = suite.controlled_oracle_acceptance(
            "sysdig-modern-bpf-filtered", accepted
        )
        self.assertEqual(result, "incomplete-oracle")
        self.assertIn("duplicates", reason)

    def test_burst_sysdig_missing_and_driver_drop_remain_diagnostic(self) -> None:
        row = {
            "oracle_profile": "burst",
            "driver_drops": 7,
            **oracle_evidence(expected=100, missing=10, duplicates=1, unexpected=2),
        }
        result, reason = suite.controlled_oracle_acceptance(
            "sysdig-kmod-filtered", row
        )
        self.assertEqual(result, "incomplete-driver-drops")
        self.assertIn("diagnostic", reason)
        runtime_result, _ = suite.controlled_oracle_runtime_acceptance(
            "sysdig-kmod-filtered", row
        )
        self.assertEqual(runtime_result, "diagnostic")
        paired_rows = []
        for mode in suite.MODES:
            paired_row = {
                "phase": "measured",
                "status": "ok",
                "run_idx": 1,
                "workload": "common_event_oracle",
                "mode": mode,
                "oracle_profile": "burst",
                "workload_window_cpu_usec": 10,
                "collector_window_cpu_usec": 0,
                "total_window_cpu_usec": 10,
                "workload_elapsed_ns": 1_000_000,
                **oracle_evidence(expected=100),
            }
            if mode == "nodrop-targeted":
                paired_row["nodrop_loss_conservation"] = 1
            elif mode == "sysdig-kmod-filtered":
                paired_row.update(row)
            elif mode.startswith("sysdig-"):
                paired_row["driver_drops"] = 0
            paired_rows.append(paired_row)
        paired = suite.build_paired_overhead(paired_rows)
        self.assertEqual(
            next(item for item in paired if item["mode"] == "sysdig-kmod-filtered")["result"],
            "incomplete-driver-drops",
        )

    def test_paired_sysdig_ratio_round_trips_without_six_digit_truncation(self) -> None:
        rows = []
        for mode in suite.MODES:
            row = {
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
                **oracle_evidence(expected=60000, missing=1 if mode.startswith("sysdig-") else 0),
            }
            if mode == "nodrop-targeted":
                row["nodrop_loss_conservation"] = 1
            elif mode.startswith("sysdig-"):
                row["driver_drops"] = 0
            rows.append(row)
        paired = suite.build_paired_overhead(rows)
        sysdig_row = next(row for row in paired if row["mode"] == "sysdig-kmod-filtered")
        self.assertAlmostEqual(
            float(sysdig_row["oracle_success_ratio"]), 59999 / 60000
        )
        self.assertEqual(sysdig_row["oracle_missing"], "1")

    def test_normal_copied_result_requires_exact_ten_repeats(self) -> None:
        for profile in suite.NORMAL_PROFILES:
            with self.subTest(profile=profile):
                with tempfile.TemporaryDirectory() as temporary:
                    with self.assertRaisesRegex(RuntimeError, "exactly 10 repeats"):
                        suite.validate_completed_result(
                            Path(temporary), repeats=11, smoke=False,
                            oracle_profile=profile,
                        )

    def test_normal_validator_binds_each_row_to_manifest_target_rate(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_completed_normal_smoke_result(root, "normal-1k")
            suite.validate_completed_result(root, repeats=1, smoke=True, oracle_profile="normal-1k")
            raw_lines = (root / "raw_runs.tsv").read_text(encoding="utf-8").splitlines()
            header = raw_lines[0].split("\t")
            values = [line.split("\t") for line in raw_lines[1:]]
            target_index = header.index("oracle_target_events_per_sec")
            values[1][target_index] = "500"
            (root / "raw_runs.tsv").write_text(
                "\n".join([raw_lines[0], *["\t".join(value) for value in values]]) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "profile target rate"):
                suite.validate_completed_result(
                    root, repeats=1, smoke=True, oracle_profile="normal-1k"
                )

    def test_normal_5k_validator_binds_exact_event_budget(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            write_completed_normal_smoke_result(root, "normal-5k")
            suite.validate_completed_result(
                root, repeats=1, smoke=True, oracle_profile="normal-5k"
            )
            raw_lines = (root / "raw_runs.tsv").read_text(
                encoding="utf-8"
            ).splitlines()
            header = raw_lines[0].split("\t")
            values = [line.split("\t") for line in raw_lines[1:]]
            expected_index = header.index("oracle_expected")
            values[1][expected_index] = "100"
            (root / "raw_runs.tsv").write_text(
                "\n".join(
                    [raw_lines[0], *["\t".join(value) for value in values]]
                ) + "\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(RuntimeError, "profile event budget"):
                suite.validate_completed_result(
                    root, repeats=1, smoke=True, oracle_profile="normal-5k"
                )

    def test_normal_5k_validator_binds_manifest_rate_and_budget(self) -> None:
        for field, value, message in (
            ("target_events_per_sec", 1000.0, "oracle target rate"),
            ("total_events", 60000, "total event budget"),
        ):
            with self.subTest(field=field):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    write_completed_normal_smoke_result(root, "normal-5k")
                    manifest_path = root / "manifest.json"
                    manifest = json.loads(
                        manifest_path.read_text(encoding="utf-8")
                    )
                    manifest["oracle"][field] = value
                    manifest_path.write_text(
                        json.dumps(manifest), encoding="utf-8"
                    )
                    with self.assertRaisesRegex(RuntimeError, message):
                        suite.validate_completed_result(
                            root,
                            repeats=1,
                            smoke=True,
                            oracle_profile="normal-5k",
                        )

    def test_normal_5k_overhead_cv_uses_shared_twenty_percent_gate(self) -> None:
        paired = []
        for mode in suite.MODES[1:]:
            for run_idx, value in enumerate((1.0, 10.0) * 5, start=1):
                paired.append({
                    "oracle_profile": "normal-5k",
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

    def test_normal_overhead_cv_only_gates_extra_single_core_metric(self) -> None:
        paired = []
        for mode in suite.MODES[1:]:
            for run_idx in range(1, 11):
                paired.append({
                    "oracle_profile": "normal-1k",
                    "workload": "common_event_oracle",
                    "mode": mode,
                    "result": "conclusive",
                    "delta_total_cpu_usec": 1.0 if run_idx % 2 else 100.0,
                    "relative_overhead_pct": 1.0 if run_idx % 2 else 100.0,
                    "extra_single_core_pct": 5.0,
                })
        summary = suite.build_overhead_summary(paired, repeats=10)
        self.assertTrue(all(row["result"] == "conclusive" for row in summary))
        self.assertTrue(
            all(float(row["extra_single_core_pct_cv"]) == 0.0 for row in summary)
        )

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

    def test_normal_summary_uses_pacing_gate_instead_of_throughput_cv_gate(self) -> None:
        rows = []
        for run_idx, throughput in enumerate((800.0, 1200.0) * 5, start=1):
            for mode in suite.MODES:
                row = {
                    "phase": "measured",
                    "workload": "common_event_oracle",
                    "mode": mode,
                    "status": "ok",
                    "oracle_profile": "normal-1k",
                    "throughput_metric": "events_per_sec",
                    "throughput_value": throughput,
                    "oracle_target_events_per_sec": 1000,
                    "workload_cpu_usec": 10,
                    "collector_cpu_usec": 4,
                    "workload_window_cpu_usec": 10,
                    "collector_window_cpu_usec": 4,
                    "total_window_cpu_usec": 14,
                    "workload_elapsed_ns": 1_000_000,
                    "capture_bytes": 1000,
                    **oracle_evidence(expected=1000),
                }
                if mode == "nodrop-targeted":
                    row["nodrop_loss_conservation"] = 1
                else:
                    row["driver_drops"] = 0
                rows.append(row)
        summary = suite.build_summary(rows, repeats=10, smoke=False)
        self.assertTrue(all(row["conclusion"] == "conclusive" for row in summary))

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
                        "capture_drops": 0,
                        "run_idx": run_idx,
                        "order_position": position,
                    })
                    row.update(oracle_evidence(
                        expected=(
                            suite.SMOKE_ORACLE_THREADS
                            * suite.SMOKE_ORACLE_EVENTS_PER_THREAD
                        )
                    ))
                    if mode == "nodrop-targeted":
                        row["nodrop_loss_conservation"] = 1
                    elif mode.startswith("sysdig-"):
                        row["driver_drops"] = 0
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
                    "total_events": (
                        suite.SMOKE_ORACLE_THREADS
                        * suite.SMOKE_ORACLE_EVENTS_PER_THREAD
                    ),
                    "target_events_per_sec": 0.0,
                },
                "final_module_loaded": False,
                "sysdig_filter": {
                    "placement": "userspace-output-filter",
                    "driver_ingestion_scope": "global",
                },
                "oracle_acceptance": suite.oracle_acceptance_contract("burst"),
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
