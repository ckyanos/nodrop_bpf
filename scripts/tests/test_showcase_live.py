#!/usr/bin/env python3
"""Unit tests for the file-backed showcase live checker."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts/tests/check_showcase_live.py"
CHECKER_SPEC = importlib.util.spec_from_file_location("check_showcase_live", CHECKER_PATH)
assert CHECKER_SPEC is not None and CHECKER_SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(CHECKER_SPEC)
CHECKER_SPEC.loader.exec_module(CHECKER)


class ShowcaseLiveCheckerTests(unittest.TestCase):
    def _write_fixture(self, state_dir: Path, *, padding_bytes: int = 0) -> None:
        state_dir.mkdir(parents=True, exist_ok=True)
        status = {key: 0 for key in CHECKER.ZERO_STATUS_KEYS}
        status.update(
            {
                "seen": 100,
                "emitted": 100,
                "ebpf_seen": 100,
                "ebpf_emitted": 100,
                "threadlet_seen": 100,
                "threadlet_emitted": 100,
                "lua_events_seen": 100,
                "lua_events_processed": 100,
                "flush_event_exit": 8,
                "lua_results_emitted": 12,
            }
        )
        snapshot = {
            "schema": "nodrop.analysis.snapshot/v1",
            "status": "healthy",
            "config": {
                "high_rate_threshold": 1000,
                "active_window_grace_sec": 5.0,
            },
            "source": {"valid_records": 12},
            "summary": {"window_fresh": True, "window_start_ns": "3000000000"},
            "global": {
                "windows": [
                    {
                        "window_start_ns": "3000000000",
                        "high_rate": True,
                        "rate_per_sec": 1200.0,
                    }
                ]
            },
            "padding": "x" * padding_bytes,
        }
        (state_dir / "status.json").write_text(json.dumps(status), encoding="utf-8")
        (state_dir / "health.json").write_text(
            json.dumps({"status": "healthy"}), encoding="utf-8"
        )
        (state_dir / "snapshot.json").write_text(
            json.dumps(snapshot), encoding="utf-8"
        )
        (state_dir / "analysis.metrics").write_text(
            'nodrop_analysis_scope_recent_high_rate{scope="global"} 1\n',
            encoding="utf-8",
        )

    def _verify(self, state_dir: Path, **overrides: int) -> dict[str, int]:
        minimums = {
            "min_exit_flush": 8,
            "min_results_emitted": 12,
            "min_valid_records": 12,
            "min_window_start_ns": 3_000_000_000,
        }
        minimums.update(overrides)
        return CHECKER.verify_live_state(state_dir, **minimums)

    def test_snapshot_larger_than_340_kib_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir, padding_bytes=350 * 1024)

            self.assertGreater(
                (state_dir / "snapshot.json").stat().st_size, 340 * 1024
            )
            progress = self._verify(state_dir)

            self.assertEqual(progress["window_start_ns"], 3_000_000_000)

    def test_capture_baseline_must_advance(self) -> None:
        cases = (
            ("min_exit_flush", 9, "flush_event_exit"),
            ("min_results_emitted", 13, "lua_results_emitted"),
        )
        for argument, minimum, expected in cases:
            with self.subTest(argument=argument), tempfile.TemporaryDirectory() as temporary:
                state_dir = Path(temporary)
                self._write_fixture(state_dir)

                with self.assertRaisesRegex(AssertionError, expected):
                    self._verify(state_dir, **{argument: minimum})

    def test_sidecar_baseline_must_advance(self) -> None:
        cases = (
            ("min_valid_records", 13, "valid_records"),
            ("min_window_start_ns", 3_000_000_001, "window_start_ns"),
        )
        for argument, minimum, expected in cases:
            with self.subTest(argument=argument), tempfile.TemporaryDirectory() as temporary:
                state_dir = Path(temporary)
                self._write_fixture(state_dir)

                with self.assertRaisesRegex(AssertionError, expected):
                    self._verify(state_dir, **{argument: minimum})

    def test_new_window_with_all_progress_thresholds_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)

            progress = self._verify(
                state_dir,
                min_exit_flush=7,
                min_results_emitted=11,
                min_valid_records=11,
                min_window_start_ns=2_999_999_999,
            )

            self.assertEqual(
                progress,
                {
                    "flush_event_exit": 8,
                    "lua_results_emitted": 12,
                    "valid_records": 12,
                    "window_start_ns": 3_000_000_000,
                },
            )

    def test_single_snapshot_layer_gap_remains_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)
            status_path = state_dir / "status.json"
            status = json.loads(status_path.read_text(encoding="utf-8"))
            status["ebpf_seen"] = status["ebpf_emitted"] + 1
            status_path.write_text(json.dumps(status), encoding="utf-8")

            with self.assertRaisesRegex(
                AssertionError,
                r"live layer conservation failed: ebpf_seen=101 ebpf_emitted=100",
            ):
                self._verify(state_dir)

    def test_exit_batch_accepts_new_complete_high_rate_before_latest_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)
            snapshot_path = state_dir / "snapshot.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            snapshot["summary"]["window_start_ns"] = "4000000000"
            snapshot["global"]["windows"] = [
                {
                    "window_start_ns": "3000000000",
                    "high_rate": True,
                    "rate_per_sec": 1200.0,
                },
                {
                    "window_start_ns": "4000000000",
                    "high_rate": False,
                    "rate_per_sec": 800.0,
                },
            ]
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")

            progress = self._verify(
                state_dir,
                min_window_start_ns=3_000_000_000,
            )

            self.assertEqual(progress["window_start_ns"], 4_000_000_000)

    def test_high_rate_before_display_baseline_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)
            snapshot_path = state_dir / "snapshot.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            snapshot["summary"]["window_start_ns"] = "4000000000"
            snapshot["global"]["windows"] = [
                {
                    "window_start_ns": "3000000000",
                    "high_rate": True,
                    "rate_per_sec": 1200.0,
                },
                {
                    "window_start_ns": "4000000000",
                    "high_rate": False,
                    "rate_per_sec": 800.0,
                },
            ]
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")

            with self.assertRaisesRegex(AssertionError, "produced no high-rate"):
                self._verify(
                    state_dir,
                    min_window_start_ns=4_000_000_000,
                )

    def test_sparse_high_rate_outside_recent_event_time_cutoff_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)
            snapshot_path = state_dir / "snapshot.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            snapshot["summary"]["window_start_ns"] = "10000000000"
            snapshot["global"]["windows"] = [
                {
                    "window_start_ns": "3000000000",
                    "high_rate": True,
                    "rate_per_sec": 1200.0,
                },
                {
                    "window_start_ns": "10000000000",
                    "high_rate": False,
                    "rate_per_sec": 50.0,
                },
            ]
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")

            with self.assertRaisesRegex(AssertionError, "produced no high-rate"):
                self._verify(
                    state_dir,
                    min_window_start_ns=3_000_000_000,
                )

    def test_stale_or_missing_global_high_rate_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)
            snapshot_path = state_dir / "snapshot.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            snapshot["summary"]["window_fresh"] = False
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")

            with self.assertRaisesRegex(AssertionError, "window is stale"):
                self._verify(state_dir)

        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir)
            (state_dir / "analysis.metrics").write_text(
                'nodrop_analysis_scope_recent_high_rate{scope="global"} 0\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(AssertionError, "recent high-rate metric"):
                self._verify(state_dir)

    def test_fixed_cli_reads_state_files_and_prints_ok(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            state_dir = Path(temporary)
            self._write_fixture(state_dir, padding_bytes=350 * 1024)

            result = subprocess.run(
                [
                    sys.executable,
                    str(CHECKER_PATH),
                    "--state-dir",
                    str(state_dir),
                    "--min-exit-flush",
                    "8",
                    "--min-results-emitted",
                    "12",
                    "--min-valid-records",
                    "12",
                    "--min-window-start-ns",
                    "3000000000",
                ],
                check=False,
                capture_output=True,
                text=True,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex(result.stdout, r"^OK: live showcase advanced ")


if __name__ == "__main__":
    unittest.main()
