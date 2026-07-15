#!/usr/bin/env python3
"""Unit and static checks for the Lua analysis result contract."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECKER = ROOT / "scripts/tests/check_lua_analysis.py"
SHOWCASE = ROOT / "scripts/lua/showcase.lua"
LUA_OUTPUT = ROOT / "monitor/src/lua_output.c"
STRICT_TARGET = ROOT / "scripts/tests/nodrop_bpf_strict_helloworld_target.c"
LUA_SMOKE = ROOT / "scripts/dev/lua-smoke.sh"


def v2_row(**overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "schema": "nodrop.lua.result/v2",
        "policy": "showcase.lua",
        "type": "syscall_window",
        "timestamp_ns": "2500000000",
        "capture_generation": "42",
        "tgid": 1000,
        "process_start_ticks": "987654",
        "tid": 1001,
        "thread_start_us": "1234567",
        "fields": {
            "window_start_ns": "1000000000",
            "window_end_ns": "2000000000",
            "syscall": "read",
            "events": 600,
            "result_events": 590,
            "errors": 2,
        },
    }
    row.update(overrides)
    return row


class LuaAnalysisCheckerTests(unittest.TestCase):
    def run_checker(
        self, rows: list[dict[str, object]], *arguments: str
    ) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            analysis = root / "result.analysis.jsonl"
            files = root / "analysis.list"
            analysis.write_text(
                "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
                encoding="utf-8",
            )
            files.write_text(f"{analysis}\n", encoding="utf-8")
            return subprocess.run(
                [sys.executable, str(CHECKER), "--files-from", str(files), *arguments],
                check=False,
                text=True,
                capture_output=True,
            )

    def test_v1_remains_accepted(self) -> None:
        row = {
            "schema": "nodrop.lua.result/v1",
            "policy": "smoke.lua",
            "type": "lifecycle",
            "timestamp_ns": "1",
            "tid": 123,
            "fields": {"stage": "init"},
        }
        result = self.run_checker([row], "--expect-type", "lifecycle")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v2_showcase_contract(self) -> None:
        second = v2_row(
            fields={
                "window_start_ns": "1000000000",
                "window_end_ns": "2000000000",
                "syscall": "write",
                "events": 600,
                "result_events": 600,
                "errors": 1,
            }
        )
        result = self.run_checker(
            [v2_row(), second],
            "--expect-type",
            "syscall_window",
            "--policy-check",
            "showcase",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_showcase_min_errors_accepts_validated_error(self) -> None:
        result = self.run_checker(
            [v2_row()], "--policy-check", "showcase", "--min-errors", "2"
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_showcase_min_errors_rejects_zero(self) -> None:
        row = v2_row(
            fields={
                "window_start_ns": "1000000000",
                "window_end_ns": "2000000000",
                "syscall": "read",
                "events": 600,
                "result_events": 590,
                "errors": 0,
            }
        )
        result = self.run_checker(
            [row], "--policy-check", "showcase", "--min-errors", "1"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("validated policy errors, saw 0", result.stderr)

    def test_error_rate_min_errors_uses_validated_summary(self) -> None:
        summary = v2_row(
            policy="error_rate.lua",
            type="error_rate_summary",
            fields={"calls": 2, "errors": 1, "rate": 0.5},
        )
        detail = v2_row(
            policy="error_rate.lua",
            type="error_rate",
            fields={"syscall": "close", "calls": 2, "errors": 1, "rate": 0.5},
        )
        result = self.run_checker(
            [summary, detail], "--policy-check", "error_rate", "--min-errors", "1"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_checker(
            [summary, detail], "--policy-check", "error_rate", "--min-errors", "2"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("validated policy errors, saw 1", result.stderr)

    def test_min_errors_requires_error_capable_policy_check(self) -> None:
        result = self.run_checker([v2_row()], "--min-errors", "1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires --policy-check error_rate or showcase", result.stderr)

    def test_v2_allows_unknown_process_start_sentinel(self) -> None:
        row = v2_row(process_start_ticks="0")
        result = self.run_checker([row], "--policy-check", "showcase")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_v2_rejects_missing_generation(self) -> None:
        row = v2_row()
        del row["capture_generation"]
        result = self.run_checker([row])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("capture_generation", result.stderr)

    def test_showcase_rejects_duplicate_window_fact(self) -> None:
        row = v2_row()
        result = self.run_checker([row, row], "--policy-check", "showcase")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("duplicate showcase fact", result.stderr)

    def test_showcase_and_v2_emitter_static_contract(self) -> None:
        policy = SHOWCASE.read_text(encoding="utf-8")
        output = LUA_OUTPUT.read_text(encoding="utf-8")
        self.assertIn("local WINDOW_NS = 1000000000", policy)
        self.assertIn("timestamp // WINDOW_NS", policy)
        self.assertIn('output.emit("syscall_window"', policy)
        for field in (
            "window_start_ns",
            "window_end_ns",
            "syscall",
            "events",
            "result_events",
            "errors",
        ):
            self.assertIn(field, policy)
        self.assertIn("nodrop.lua.result/v2", output)
        self.assertIn("#define LUA_RESULT_LINE_MAX 4096", output)
        self.assertIn('open("/proc/self/stat"', output)
        self.assertIn("process_start_ticks will be 0", output)
        for field in (
            "capture_generation",
            "tgid",
            "process_start_ticks",
            "thread_start_us",
        ):
            self.assertIn(field, output)

    def test_error_event_target_includes_result_bearing_failure(self) -> None:
        target = STRICT_TARGET.read_text(encoding="utf-8")
        self.assertIn('getenv("NODROP_LUA_ERROR_EVENT")', target)
        self.assertIn("if(close(-1) >= 0)", target)

    def test_lua_smoke_requires_error_evidence_for_both_policies(self) -> None:
        smoke = LUA_SMOKE.read_text(encoding="utf-8")
        error_rate = smoke.split("check_case error_rate", 1)[1].split("run_case high_rate", 1)[0]
        showcase = smoke.split("check_case showcase", 1)[1].split('echo "PASS:', 1)[0]
        self.assertIn("--min-errors 1", error_rate)
        self.assertIn("--min-errors 1", showcase)


if __name__ == "__main__":
    unittest.main()
