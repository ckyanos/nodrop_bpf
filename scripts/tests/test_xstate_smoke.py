from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts/tests/check_xstate_smoke.py"
SMOKE_PATH = ROOT / "scripts/dev/xstate-smoke.sh"
TEST_CMAKE_PATH = ROOT / "scripts/tests/CMakeLists.txt"
ASSEMBLY_PATH = ROOT / "scripts/tests/nodrop_xstate_sentinel.S"
SPEC = importlib.util.spec_from_file_location("check_xstate_smoke", CHECKER_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CHECKER
SPEC.loader.exec_module(CHECKER)


def hex_pattern(byte: int, count: int) -> str:
    return bytes((byte + index) & 0xFF for index in range(count)).hex()


def record(phase: str, worker: int, tid: int, calls: int, *, avx: bool) -> str:
    pattern = worker
    fields = {
        "phase": phase,
        "worker": str(worker),
        "tid": str(tid),
        "pattern": str(pattern),
        "avx": "supported" if avx else "unsupported",
        "result": "80" if phase.startswith("watermark") else "1",
        "calls": str(calls),
        "completed": str(calls),
        "stack_guard_bytes": "128",
        "stack_guard_mismatches": "0",
        "status": "pass",
        "fcw_before": ("027f", "037f")[pattern],
        "fsw_before": ("0000", "0002")[pattern],
        "ftw_before": "ff",
        "mxcsr_before": ("00001f80", "00005f80")[pattern],
        "x87_env_before": hex_pattern(0x10 + 0x40 * pattern, 23),
        "x87_regs_before": hex_pattern(0x20 + 0x40 * pattern, 80),
        "xmm_before": hex_pattern(0x30 + 0x40 * pattern, 256),
        "ymm_before": hex_pattern(0x40 + 0x40 * pattern, 256)
        if avx
        else "unsupported",
    }
    for name in ("fcw", "fsw", "ftw", "mxcsr", "x87_env", "x87_regs", "xmm", "ymm"):
        fields[f"{name}_after"] = fields[f"{name}_before"]
    order = (
        "phase worker tid pattern avx result calls completed "
        "stack_guard_bytes stack_guard_mismatches status "
        "fcw_before fcw_after fsw_before fsw_after ftw_before ftw_after "
        "mxcsr_before mxcsr_after x87_env_before x87_env_after "
        "x87_regs_before x87_regs_after xmm_before xmm_after "
        "ymm_before ymm_after"
    ).split()
    return "xstate " + " ".join(f"{key}={fields[key]}" for key in order) + "\n"


def status(lua: bool, *, phase: str = "post-monitor") -> dict[str, object]:
    value: dict[str, object] = {
        "lua_enabled": int(lua),
        "lua_status_available": int(lua),
        "lua_state": "disabled",
        "lua_ready": 0,
        "lua_load_errors": 0,
        "lua_init_errors": 0,
        "lua_runtime_errors": 0,
        "lua_unknown_fields": 0,
        "lua_result_errors": 0,
    }
    if not lua:
        return value
    value.update(
        {
            "lua_loads_ok": 0,
            "lua_events_seen": 0,
            "lua_events_processed": 0,
            "lua_results_emitted": 0,
        }
    )
    if phase == "armed":
        value["lua_state"] = "pending"
        return value
    if phase != "post-monitor":
        raise ValueError(f"unsupported Lua status phase: {phase}")
    value.update(
        {
            "lua_state": "ready",
            "lua_ready": 1,
            "lua_loads_ok": 1,
            "lua_events_seen": 256,
            "lua_events_processed": 256,
        }
    )
    return value


class Fixture:
    def __init__(self, root: Path, *, avx: bool = True) -> None:
        self.root = root
        self.avx = avx
        self.write_valid()

    def capability(self) -> str:
        return (
            "xstate-capability fxsave=supported avx="
            + ("supported" if self.avx else "unsupported")
            + "\n"
        )

    def write_valid(self) -> None:
        for mode in ("raw", "lua"):
            watermark = self.root / mode / "watermark"
            stop = self.root / mode / "armed-stop"
            stop.mkdir(parents=True)
            for threads in (1, 2):
                thread_root = watermark / f"threads-{threads}"
                thread_root.mkdir(parents=True)
                tids = (101, 102)[:threads]
                watermark_log = self.capability()
                watermark_log += (
                    f"ready pid=100 threads={threads} phases=2 buffer_size=272 "
                    "write_event_bytes=136 writes_per_phase=3 payload_bytes=80 "
                    f"tids={','.join(str(tid) for tid in tids)}\n"
                )
                for phase in (1, 2):
                    for worker, tid in enumerate(tids):
                        watermark_log += record(
                            f"watermark-{phase}", worker, tid, 3, avx=self.avx
                        )
                (thread_root / "target.log").write_text(
                    watermark_log, encoding="utf-8"
                )
                (thread_root / "status.phase1.json").write_text(
                    json.dumps(status(mode == "lua")), encoding="utf-8"
                )
                (thread_root / "verification.json").write_text(
                    json.dumps(
                        {
                            "schema": "nodrop.watermark.verification/v1",
                            "result": "pass",
                            "producer_write_conservation": True,
                            "conservation": {
                                "all_layers_equal": True,
                                "drops": 0,
                                "invariant_violations": 0,
                            },
                        }
                    )
                    + "\n",
                    encoding="utf-8",
                )
            (watermark / "lifecycle.txt").write_text(
                "initial_module=absent\nfinal_module=absent\n"
                "initial_collector_pids=none\nfinal_collector_pids=none\n",
                encoding="utf-8",
            )
            (watermark / "dmesg.delta.log").write_text("", encoding="utf-8")

            stop_log = self.capability()
            if mode == "lua":
                stop_log += "lua-guard-ready tid=203 gate_fd=9 release_fd=11\n"
            stop_log += (
                "ready pid=200 blocker_tid=201 probe_tid=202 blocker_gate_fd=3 "
                "blocker_release_fd=5 probe_gate_fd=7 read_syscall=0 "
                "probe_calls=256 comm=nodrop-arm\n"
            )
            if mode == "lua":
                stop_log += "lua-guard-started tid=203\n"
            stop_log += record("stop-blocker", 0, 201, 1, avx=self.avx)
            stop_log += record("stop-probe", 1, 202, 256, avx=self.avx)
            if mode == "lua":
                stop_log += "lua-guard-complete tid=203 read_rc=1 byte=G\n"
            (stop / "target.log").write_text(stop_log, encoding="utf-8")
            (stop / "status.armed.json").write_text(
                json.dumps(status(mode == "lua", phase="armed")),
                encoding="utf-8",
            )
            if mode == "lua":
                (stop / "status.post-monitor.json").write_text(
                    json.dumps(status(True, phase="post-monitor")),
                    encoding="utf-8",
                )
            (stop / "lifecycle.env").write_text(
                "initial_module=absent\nfinal_module=absent\n"
                "initial_collectors=none\nfinal_collectors=none\nrmmod_rc=0\n",
                encoding="utf-8",
            )
            (stop / "dmesg.delta.log").write_text("", encoding="utf-8")


class XstateSmokeCheckerTests(unittest.TestCase):
    def test_targets_enable_and_link_the_assembly_sentinel(self) -> None:
        cmake = TEST_CMAKE_PATH.read_text(encoding="utf-8")
        assembly = ASSEMBLY_PATH.read_text(encoding="utf-8")
        self.assertIn("enable_language(ASM)", cmake)
        self.assertEqual(cmake.count("nodrop_xstate_sentinel.S"), 2)
        for instruction in (
            "fxsave64 NOD_XSTATE_OFF_BEFORE_FXSAVE",
            "fxsave64 NOD_XSTATE_OFF_AFTER_FXSAVE",
            "fxrstor64 NOD_XSTATE_OFF_ORIGINAL_FXSAVE",
            "leaq -NOD_STACK_GUARD_BYTES(%rsp)",
            "NOD_XSTATE_OFF_STACK_GUARD_MISMATCHES",
            "vextractf128 $1, %ymm15",
            "syscall",
        ):
            self.assertIn(instruction, assembly)

    def test_lua_policy_is_staged_for_the_target_uid(self) -> None:
        source = SMOKE_PATH.read_text(encoding="utf-8")
        self.assertIn('chmod 0755 "${EVIDENCE_DIR}"', source)
        self.assertIn('install -m 0644 "${LUA_POLICY}" "${STAGED_LUA_POLICY}"', source)
        self.assertIn('export XSTATE_LUA_POLICY="${STAGED_LUA_POLICY}"', source)
        self.assertIn('WATERMARK_EXPECT_LUA="${expect_lua}"', source)
        self.assertNotIn('realpath "${LUA_POLICY}"', source)

    def test_valid_avx_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), avx=True)
            proof = CHECKER.validate_evidence(fixture.root)
            self.assertEqual(proof["schema"], "nodrop.xstate.sentinel/v2")
            self.assertEqual(proof["status"], "pass")
            self.assertEqual(proof["avx"], "supported")
            self.assertEqual(
                sum(case["records"] for case in proof["cases"].values()), 16
            )

    def test_explicit_unsupported_avx_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), avx=False)
            proof = CHECKER.validate_evidence(fixture.root)
            self.assertEqual(proof["avx"], "unsupported")

    def test_changed_xmm_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "raw/watermark/threads-2/target.log"
            text = path.read_text(encoding="utf-8")
            text = text.replace("xmm_after=", "xmm_after=00", 1)
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)

    def test_single_thread_original_stack_guard_corruption_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "raw/watermark/threads-1/target.log"
            text = path.read_text(encoding="utf-8")
            text = text.replace(
                "stack_guard_mismatches=0",
                "stack_guard_mismatches=1",
                1,
            )
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)

    def test_bad_dmesg_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "raw/watermark/dmesg.delta.log"
            path.write_text(
                "nodrop_bpf: WARNING: original stack corruption\n",
                encoding="utf-8",
            )
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)

    def test_watermark_proof_with_drop_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "raw/watermark/threads-1/verification.json"
            proof = json.loads(path.read_text(encoding="utf-8"))
            proof["conservation"]["drops"] = 1
            path.write_text(json.dumps(proof) + "\n", encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)

    def test_cross_thread_pattern_reuse_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "raw/armed-stop/target.log"
            text = path.read_text(encoding="utf-8")
            first = next(
                line for line in text.splitlines() if "phase=stop-blocker" in line
            )
            second = next(
                line for line in text.splitlines() if "phase=stop-probe" in line
            )
            first_values = CHECKER.parse_tokens(first)
            second_values = CHECKER.parse_tokens(second)
            for component in CHECKER.STATE_COMPONENTS:
                second_values[f"{component}_before"] = first_values[
                    f"{component}_before"
                ]
                second_values[f"{component}_after"] = first_values[
                    f"{component}_after"
                ]
            rebuilt = "xstate " + " ".join(
                f"{key}={value}" for key, value in second_values.items()
            )
            path.write_text(text.replace(second, rebuilt), encoding="utf-8")
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)

    def test_raw_armed_stop_remains_single_status_without_post_monitor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            self.assertFalse(
                (fixture.root / "raw/armed-stop/status.post-monitor.json").exists()
            )
            proof = CHECKER.validate_evidence(fixture.root)
            self.assertEqual(proof["cases"]["raw-stop"]["records"], 2)

    def test_lua_optional_guard_adds_no_xstate_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "lua/armed-stop/target.log"
            text = path.read_text(encoding="utf-8")
            self.assertIn("lua-guard-complete", text)
            self.assertEqual(
                sum(line.startswith("xstate ") for line in text.splitlines()), 2
            )
            proof = CHECKER.validate_evidence(fixture.root)
            self.assertEqual(proof["cases"]["lua-stop"]["records"], 2)

    def test_lua_armed_status_must_be_pending_with_zero_counters(self) -> None:
        mutations = (
            ("state", lambda value: value.update({"lua_state": "ready"})),
            ("ready", lambda value: value.update({"lua_ready": 1})),
            ("load", lambda value: value.update({"lua_loads_ok": 1})),
            ("event", lambda value: value.update({"lua_events_seen": 1})),
            ("error", lambda value: value.update({"lua_runtime_errors": 1})),
        )
        for label, mutate in mutations:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                fixture = Fixture(Path(tmp))
                path = fixture.root / "lua/armed-stop/status.armed.json"
                payload = status(True, phase="armed")
                mutate(payload)
                path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(CHECKER.ValidationError):
                    CHECKER.validate_evidence(fixture.root)

    def test_lua_post_monitor_status_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            (fixture.root / "lua/armed-stop/status.post-monitor.json").unlink()
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)

    def test_lua_post_monitor_status_requires_ready_load_and_conservation(self) -> None:
        mutations = (
            ("state", lambda value: value.update({"lua_state": "pending"})),
            ("ready", lambda value: value.update({"lua_ready": 0})),
            ("load", lambda value: value.update({"lua_loads_ok": 0})),
            (
                "zero-events",
                lambda value: value.update(
                    {"lua_events_seen": 0, "lua_events_processed": 0}
                ),
            ),
            (
                "mismatch",
                lambda value: value.update({"lua_events_processed": 255}),
            ),
            ("error", lambda value: value.update({"lua_result_errors": 1})),
        )
        for label, mutate in mutations:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                fixture = Fixture(Path(tmp))
                path = fixture.root / "lua/armed-stop/status.post-monitor.json"
                payload = status(True, phase="post-monitor")
                mutate(payload)
                path.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(CHECKER.ValidationError):
                    CHECKER.validate_evidence(fixture.root)

    def test_optional_guard_xstate_record_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.root / "lua/armed-stop/target.log"
            with path.open("a", encoding="utf-8") as stream:
                stream.write(record("stop-guard", 0, 203, 1, avx=fixture.avx))
            with self.assertRaises(CHECKER.ValidationError):
                CHECKER.validate_evidence(fixture.root)


if __name__ == "__main__":
    unittest.main()
