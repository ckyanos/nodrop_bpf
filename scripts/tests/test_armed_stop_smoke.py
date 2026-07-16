from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts/tests/check_armed_stop_smoke.py"
SPEC = importlib.util.spec_from_file_location("check_armed_stop_smoke", CHECKER_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


def status() -> dict[str, object]:
    return {
        "status": "running",
        "enabled": 1,
        "runtime_state": 2,
        "mode": 3,
        "target_pid": 0,
        "target_comm": "nodrop-arm",
        "collector_pid": 4242,
        "active_threads": 0,
        "seen": 0,
        "emitted": 0,
        "dropped": 0,
        "ebpf_seen": 0,
        "ebpf_emitted": 0,
        "ebpf_dropped": 0,
        "threadlet_seen": 0,
        "threadlet_emitted": 0,
        "threadlet_dropped": 0,
        "dropped_ring_full": 0,
        "dropped_not_ready": 0,
        "skipped": 0,
        "filtered": 0,
        "attach_ok": 0,
        "attach_fail": 0,
        "kfunc_ready": 1,
        "threadlet_ready": 1,
        "collector_alive": 1,
        "threadlet_active_threads": 0,
        "nodrop_bpf_gate": 1,
        "last_error_code": 0,
        "invariant_violation": 0,
    }


def lua_pending_status() -> dict[str, object]:
    value = status()
    value.update(
        {
            "lua_enabled": 1,
            "lua_status_available": 1,
            "lua_state": "pending",
            "lua_ready": 0,
            "lua_loads_ok": 0,
            "lua_load_errors": 0,
            "lua_init_errors": 0,
            "lua_events_seen": 0,
            "lua_events_processed": 0,
            "lua_runtime_errors": 0,
            "lua_unknown_fields": 0,
            "lua_results_emitted": 0,
            "lua_result_errors": 0,
        }
    )
    return value


def lua_post_status() -> dict[str, object]:
    value = lua_pending_status()
    value.update(
        {
            "seen": 1,
            "emitted": 1,
            "ebpf_seen": 1,
            "ebpf_emitted": 1,
            "threadlet_seen": 1,
            "threadlet_emitted": 1,
            "lua_state": "ready",
            "lua_ready": 1,
            "lua_loads_ok": 1,
            "lua_events_seen": 1,
            "lua_events_processed": 1,
        }
    )
    return value


class Fixture:
    def __init__(self, root: Path, *, expect_lua: bool = False) -> None:
        self.root = root
        self.expect_lua = expect_lua
        self.target_log = root / "target.log"
        self.collector_log = root / "collector.log"
        self.first_stop_stdout = root / "stop-first.stdout"
        self.first_stop_stderr = root / "stop-first.stderr"
        self.stop_stdout = root / "stop.stdout"
        self.stop_stderr = root / "stop.stderr"
        self.completion_receipt = root / "collector.completion.env"
        self.lifecycle = root / "lifecycle.env"
        self.dmesg = root / "dmesg.delta.log"
        self.buf = root / "501-100.buf"
        self.buf_list = root / "buf.list"
        self.statuses = [root / f"status-{index}.json" for index in range(5)]
        self.status_post_monitor = root / "status-post-monitor.json"
        self.status_disabled = root / "status-disabled.json"
        self.maps = [root / f"armed-{index}.json" for index in range(3)]
        self.map_post_monitor = root / "armed-post-monitor.json"
        self.guard_buf = root / "503-101.buf"
        self.write_valid()

    def write_valid(self) -> None:
        target_lines = []
        if self.expect_lua:
            target_lines.append("lua-guard-ready tid=503 gate_fd=9 release_fd=11")
        target_lines.extend(
            [
                "ready pid=500 blocker_tid=501 probe_tid=502 "
                "blocker_gate_fd=3 blocker_release_fd=5 probe_gate_fd=7 "
                "read_syscall=0 probe_calls=256 comm=nodrop-arm",
                "blocker-started tid=501",
            ]
        )
        if self.expect_lua:
            target_lines.append("lua-guard-started tid=503")
        target_lines.extend(
            [
                "probe-complete tid=502 calls=256 failures=0",
                "blocker-complete tid=501 read_rc=1 byte=R",
            ]
        )
        if self.expect_lua:
            target_lines.append("lua-guard-complete tid=503 read_rc=1 byte=G")
        target_lines.append("complete probe_calls=256")
        self.target_log.write_text("\n".join(target_lines) + "\n", encoding="utf-8")
        expected_events = 2 if self.expect_lua else 1
        self.collector_log.write_text(
            "nodrop-bpf-drain=admission-closed\n"
            "nodrop-bpf-drain=enter-critical-zero\n"
            "nodrop-bpf-drain=sys-enter-detached\n"
            "nodrop-bpf-drain=armed-wait tid=501\n"
            "nodrop-bpf-drain=sys-exit-detached\n"
            "nodrop-bpf-drain=kernel-stop-complete\n"
            f"nodrop-final threadlet seen={expected_events} "
            f"emitted={expected_events} dropped=0 "
            "dropped_ring_full=0 dropped_not_ready=0 skipped=0 filtered=0 "
            "active_threads=0 invariant_violation=0 last_error_code=0\n"
            f"nodrop-final stats seen={expected_events} "
            f"emitted={expected_events} dropped=0 "
            "dropped_ring_full=0 dropped_not_ready=0 skipped=0 "
            "skip_tail_call_miss=0 skip_filler_internal=0 filtered=0 "
            "drop_build_fail=0 drop_submit_enospc=0 "
            "drop_submit_not_ready=0 drop_output_full=0 "
            "attach_ok=0 attach_fail=0 active_threads=0\n"
            "nodrop-bpf-drain=runtime-disabled\n",
            encoding="utf-8",
        )
        self.first_stop_stdout.write_text("", encoding="utf-8")
        self.first_stop_stderr.write_text(
            "nodrop_bpf_ctl stop pending: collector pid=4242 is draining; "
            "retry status/stop later\n",
            encoding="utf-8",
        )
        self.stop_stdout.write_text(
            "nodrop_bpf_ctl stopped; collector receipt and disabled runtime verified\n",
            encoding="utf-8",
        )
        self.stop_stderr.write_text("", encoding="utf-8")
        self.completion_receipt.write_text(
            "schema=nodrop.collector.completion/v1\n"
            "run_id=0123456789abcdef0123456789abcdef\n"
            "status=success\n"
            f"ebpf_seen={expected_events}\n"
            f"ebpf_emitted={expected_events}\n"
            "ebpf_dropped=0\n"
            "ebpf_skipped=0\n"
            "ebpf_filtered=0\n"
            "ebpf_attach_fail=0\n"
            f"threadlet_seen={expected_events}\n"
            f"threadlet_emitted={expected_events}\n"
            "threadlet_dropped=0\n"
            "threadlet_skipped=0\n"
            "threadlet_filtered=0\n"
            "threadlet_active_threads=0\n"
            "threadlet_invariant_violation=0\n"
            "threadlet_flush_stop=1\n"
            "enabled=0\n"
            "runtime_state=0\n"
            "nodrop_bpf_gate=0\n"
            "active_threads=0\n",
            encoding="utf-8",
        )
        self.lifecycle.write_text(
            "stop_alive_pending=1\n"
            "stop_alive_pending_stable=1\n"
            "collector_alive_pending=1\n"
            "collector_alive_after_probe=1\n"
            "collector_alive_after_first_stop=1\n"
            "state_present_after_first_stop=1\n"
            "completion_receipt_present=1\n"
            "first_stop_rc=75\n"
            "stop_rc=0\n"
            "target_rc=0\n"
            "initial_module=absent\n"
            "final_module=absent\n"
            "initial_collectors=none\n"
            "final_collectors=none\n"
            "initial_taint=0\n"
            "final_taint=12288\n"
            "control_present_final=0\n"
            "state_file_present_final=0\n"
            "rmmod_rc=0\n",
            encoding="utf-8",
        )
        self.dmesg.write_text("", encoding="utf-8")
        self.buf.write_text(
            "123456 501 (0): read(fd=5, size=1, res=1, data=R)\n",
            encoding="utf-8",
        )
        buf_files = [self.buf]
        if self.expect_lua:
            self.guard_buf.write_text(
                "123457 503 (0): read(fd=11, size=1, res=1, data=G)\n",
                encoding="utf-8",
            )
            buf_files.append(self.guard_buf)
        self.buf_list.write_text(
            "".join(f"{path}\n" for path in buf_files), encoding="utf-8"
        )
        for path in self.statuses:
            value = lua_pending_status() if self.expect_lua else status()
            path.write_text(json.dumps(value) + "\n", encoding="utf-8")
        if self.expect_lua:
            self.status_post_monitor.write_text(
                json.dumps(lua_post_status()) + "\n", encoding="utf-8"
            )
        disabled = status()
        disabled.update(
            {
                "status": "collector-dead",
                "enabled": 0,
                "runtime_state": 0,
                "collector_alive": 0,
                "kfunc_ready": 0,
                "threadlet_ready": 0,
                "nodrop_bpf_gate": 0,
            }
        )
        self.status_disabled.write_text(json.dumps(disabled) + "\n", encoding="utf-8")
        def map_row(tid: int) -> dict[str, object]:
            return {
                "key": [
                    f"0x{byte:02x}"
                    for byte in tid.to_bytes(4, byteorder=CHECKER.sys.byteorder)
                ],
                "value": [1],
            }

        pre_rows = [map_row(501)]
        if self.expect_lua:
            pre_rows.append(map_row(503))
        for path in self.maps:
            path.write_text(json.dumps(pre_rows) + "\n", encoding="utf-8")
        if self.expect_lua:
            self.map_post_monitor.write_text(
                json.dumps([map_row(503)]) + "\n", encoding="utf-8"
            )

    def validate(self) -> None:
        args = type(
            "Args",
            (),
            {
                "target_log": str(self.target_log),
                "collector_log": str(self.collector_log),
                "first_stop_stdout": str(self.first_stop_stdout),
                "first_stop_stderr": str(self.first_stop_stderr),
                "stop_stdout": str(self.stop_stdout),
                "stop_stderr": str(self.stop_stderr),
                "status_ready": str(self.statuses[0]),
                "status_armed": str(self.statuses[1]),
                "status_pending": str(self.statuses[2]),
                "status_pending_stable": str(self.statuses[3]),
                "status_after_probe": str(self.statuses[4]),
                "status_post_monitor": (
                    str(self.status_post_monitor) if self.expect_lua else None
                ),
                "status_disabled": str(self.status_disabled),
                "completion_receipt": str(self.completion_receipt),
                "armed_before_stop": str(self.maps[0]),
                "armed_pending": str(self.maps[1]),
                "armed_after_probe": str(self.maps[2]),
                "armed_post_monitor": (
                    str(self.map_post_monitor) if self.expect_lua else None
                ),
                "buf_files_from": str(self.buf_list),
                "lifecycle": str(self.lifecycle),
                "dmesg_delta": str(self.dmesg),
                "expect_lua": self.expect_lua,
            },
        )()
        CHECKER.validate_full(args)


class ArmedStopCheckerTests(unittest.TestCase):
    def test_valid_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Fixture(Path(tmp)).validate()

    def test_valid_lua_guard_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Fixture(Path(tmp), expect_lua=True).validate()

    def test_lua_post_status_focused_validation_passes(self) -> None:
        CHECKER.validate_lua_post_status(lua_post_status(), comm="nodrop-arm")

    def test_lua_post_status_focused_cli_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "status.json"
            path.write_text(json.dumps(lua_post_status()), encoding="utf-8")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(CHECKER_PATH),
                    "--lua-post-status-only",
                    "--status-file",
                    str(path),
                    "--expected-comm",
                    "nodrop-arm",
                ],
                check=False,
                text=True,
                capture_output=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_map_accepts_exact_multiple_tids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            CHECKER.validate_map_tids(fixture.maps[0], (503, 501))

    def test_map_only_cli_accepts_repeated_expected_tid(self) -> None:
        with patch(
            "sys.argv",
            [
                str(CHECKER_PATH),
                "--map-only",
                "--map-file",
                "armed.json",
                "--expect-tid",
                "501",
                "--expect-tid",
                "503",
            ],
        ):
            args = CHECKER.parse_args()
        self.assertEqual(args.expect_tid, [501, 503])

    def test_lua_guard_markers_are_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            text = fixture.target_log.read_text(encoding="utf-8")
            fixture.target_log.write_text(
                text.replace("lua-guard-started tid=503\n", ""),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_lua_pre_handoff_status_must_remain_pending_and_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            broken = lua_pending_status()
            broken["lua_state"] = "ready"
            broken["lua_ready"] = 1
            broken["lua_loads_ok"] = 1
            fixture.statuses[1].write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_lua_post_handoff_status_requires_one_healthy_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            broken = lua_post_status()
            broken["lua_events_processed"] = 0
            fixture.status_post_monitor.write_text(
                json.dumps(broken), encoding="utf-8"
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_lua_post_handoff_status_rejects_runtime_error(self) -> None:
        broken = lua_post_status()
        broken["lua_runtime_errors"] = 1
        with self.assertRaises(CHECKER.ValidationError):
            CHECKER.validate_lua_post_status(broken, comm="nodrop-arm")

    def test_lua_pre_handoff_map_requires_blocker_and_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            fixture.maps[1].write_text(
                json.dumps(
                    [{"key": list((501).to_bytes(4, CHECKER.sys.byteorder))}]
                ),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_lua_post_handoff_map_requires_guard_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            fixture.map_post_monitor.write_text(
                fixture.maps[0].read_text(encoding="utf-8"), encoding="utf-8"
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_lua_collector_wait_rejects_unrelated_tid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            text = fixture.collector_log.read_text(encoding="utf-8")
            fixture.collector_log.write_text(
                text.replace("armed-wait tid=501", "armed-wait tid=999"),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_lua_collector_wait_may_identify_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            text = fixture.collector_log.read_text(encoding="utf-8")
            fixture.collector_log.write_text(
                text.replace("armed-wait tid=501", "armed-wait tid=503"),
                encoding="utf-8",
            )
            fixture.validate()

    def test_lua_raw_output_requires_guard_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            fixture.guard_buf.write_text(
                "123457 503 (0): read(fd=11, size=1, res=1, data=X)\n",
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_map_requires_exact_blocker_tid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            fixture.maps[1].write_text(
                json.dumps(
                    [
                        {"key": list((501).to_bytes(4, CHECKER.sys.byteorder))},
                        {"key": list((502).to_bytes(4, CHECKER.sys.byteorder))},
                    ]
                ),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_map_rejects_malformed_hex_byte(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            fixture.maps[0].write_text(
                json.dumps([{"key": ["0xf5", "0x0g", "0x00", "0x00"]}]),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_pending_gate_must_remain_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            broken = status()
            broken["nodrop_bpf_gate"] = 0
            fixture.statuses[2].write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_probe_cannot_advance_capture_counters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            broken = status()
            broken["seen"] = 1
            broken["emitted"] = 1
            broken["threadlet_seen"] = 1
            broken["threadlet_emitted"] = 1
            fixture.statuses[4].write_text(json.dumps(broken), encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_missing_shutdown_marker_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.collector_log.read_text(encoding="utf-8")
            fixture.collector_log.write_text(
                text.replace("nodrop-bpf-drain=sys-exit-detached\n", ""),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_final_drop_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.collector_log.read_text(encoding="utf-8")
            fixture.collector_log.write_text(
                text.replace(
                    "nodrop-final stats seen=1 emitted=1 dropped=0",
                    "nodrop-final stats seen=1 emitted=1 dropped=1",
                ),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_raw_output_must_contain_only_expected_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            with fixture.buf.open("a", encoding="utf-8") as stream:
                stream.write("123457 502 (500): write(fd=9, size=1, res=1, data=p)\n")
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_cleanup_and_taint_are_mandatory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.lifecycle.read_text(encoding="utf-8")
            fixture.lifecycle.write_text(
                text.replace("final_taint=12288", "final_taint=12289"),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_first_stop_must_return_pending_and_preserve_owner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.lifecycle.read_text(encoding="utf-8")
            fixture.lifecycle.write_text(
                text.replace("first_stop_rc=75", "first_stop_rc=0"),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_completion_receipt_and_single_stop_flush_are_mandatory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.completion_receipt.read_text(encoding="utf-8")
            fixture.completion_receipt.write_text(
                text.replace("threadlet_flush_stop=1", "threadlet_flush_stop=2"),
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_dmesg_rejects_project_cleanup_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            fixture.dmesg.write_text(
                "nodrop_bpf: unload drain did not complete\n", encoding="utf-8"
            )
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_expected_unsigned_module_taint_line_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            fixture.dmesg.write_text(
                "[ 1.0] nodrop_bpf: module verification failed: signature and/or "
                "required key missing - tainting kernel\n",
                encoding="utf-8",
            )
            fixture.validate()

    def test_static_vm_wiring_contract(self) -> None:
        target = (ROOT / "scripts/tests/nodrop_armed_stop_target.c").read_text(
            encoding="utf-8"
        )
        smoke = (ROOT / "scripts/dev/armed-stop-smoke.sh").read_text(
            encoding="utf-8"
        )
        xstate_smoke = (ROOT / "scripts/dev/xstate-smoke.sh").read_text(
            encoding="utf-8"
        )
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        runner = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")

        self.assertIn("SYS_read", target)
        self.assertIn("SYS_write", target)
        self.assertIn("CAPTURE_COMM", target)
        self.assertIn("--post-monitor-guard", target)
        self.assertIn("SIGWINCH", target)
        self.assertIn("nodrop-bpf-drain=armed-wait", smoke)
        self.assertIn("bpftool -j map dump", smoke)
        self.assertIn('[[ "${first_stop_rc}" -eq 75 ]]', smoke)
        self.assertIn("collector.completion.env", smoke)
        self.assertIn('EXPECT_LUA="${ARMED_STOP_EXPECT_LUA:-0}"', smoke)
        self.assertIn("--lua-post-status-only", smoke)
        self.assertIn("status.post-monitor.json", smoke)
        self.assertIn("armed.post-monitor.json", smoke)
        self.assertIn('kill -WINCH "${target_pid}"', smoke)
        self.assertIn('ARMED_STOP_EXPECT_LUA="${expect_lua}"', xstate_smoke)
        self.assertIn("armed-stop-smoke:", makefile)
        self.assertIn("guest-armed-stop-smoke:", makefile)
        self.assertIn("armed-stop-smoke", runner)


if __name__ == "__main__":
    unittest.main()
