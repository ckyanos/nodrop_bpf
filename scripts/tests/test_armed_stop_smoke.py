from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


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


class Fixture:
    def __init__(self, root: Path) -> None:
        self.root = root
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
        self.status_disabled = root / "status-disabled.json"
        self.maps = [root / f"armed-{index}.json" for index in range(3)]
        self.write_valid()

    def write_valid(self) -> None:
        self.target_log.write_text(
            "ready pid=500 blocker_tid=501 probe_tid=502 "
            "blocker_gate_fd=3 blocker_release_fd=5 probe_gate_fd=7 "
            "read_syscall=0 probe_calls=256 comm=nodrop-arm\n"
            "blocker-started tid=501\n"
            "probe-complete tid=502 calls=256 failures=0\n"
            "blocker-complete tid=501 read_rc=1 byte=R\n"
            "complete probe_calls=256\n",
            encoding="utf-8",
        )
        self.collector_log.write_text(
            "nodrop-bpf-drain=admission-closed\n"
            "nodrop-bpf-drain=enter-critical-zero\n"
            "nodrop-bpf-drain=sys-enter-detached\n"
            "nodrop-bpf-drain=armed-wait tid=501\n"
            "nodrop-bpf-drain=sys-exit-detached\n"
            "nodrop-bpf-drain=kernel-stop-complete\n"
            "nodrop-final threadlet seen=1 emitted=1 dropped=0 "
            "dropped_ring_full=0 dropped_not_ready=0 skipped=0 filtered=0 "
            "active_threads=0 invariant_violation=0 last_error_code=0\n"
            "nodrop-final stats seen=1 emitted=1 dropped=0 "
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
            "ebpf_seen=1\n"
            "ebpf_emitted=1\n"
            "ebpf_dropped=0\n"
            "ebpf_skipped=0\n"
            "ebpf_filtered=0\n"
            "ebpf_attach_fail=0\n"
            "threadlet_seen=1\n"
            "threadlet_emitted=1\n"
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
        self.buf_list.write_text(f"{self.buf}\n", encoding="utf-8")
        for path in self.statuses:
            path.write_text(json.dumps(status()) + "\n", encoding="utf-8")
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
        raw_key = [
            f"0x{byte:02x}"
            for byte in (501).to_bytes(4, byteorder=CHECKER.sys.byteorder)
        ]
        for path in self.maps:
            path.write_text(
                json.dumps([{"key": raw_key, "value": [1]}]) + "\n",
                encoding="utf-8",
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
                "status_disabled": str(self.status_disabled),
                "completion_receipt": str(self.completion_receipt),
                "armed_before_stop": str(self.maps[0]),
                "armed_pending": str(self.maps[1]),
                "armed_after_probe": str(self.maps[2]),
                "buf_files_from": str(self.buf_list),
                "lifecycle": str(self.lifecycle),
                "dmesg_delta": str(self.dmesg),
            },
        )()
        CHECKER.validate_full(args)


class ArmedStopCheckerTests(unittest.TestCase):
    def test_valid_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            Fixture(Path(tmp)).validate()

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
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        runner = (ROOT / "scripts/lab/run-vm.sh").read_text(encoding="utf-8")

        self.assertIn("SYS_read", target)
        self.assertIn("SYS_write", target)
        self.assertIn("CAPTURE_COMM", target)
        self.assertIn("nodrop-bpf-drain=armed-wait", smoke)
        self.assertIn("bpftool -j map dump", smoke)
        self.assertIn('[[ "${first_stop_rc}" -eq 75 ]]', smoke)
        self.assertIn("collector.completion.env", smoke)
        self.assertIn("armed-stop-smoke:", makefile)
        self.assertIn("guest-armed-stop-smoke:", makefile)
        self.assertIn("armed-stop-smoke", runner)


if __name__ == "__main__":
    unittest.main()
