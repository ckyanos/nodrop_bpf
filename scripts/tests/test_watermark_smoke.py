from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts/tests/check_watermark_smoke.py"
SPEC = importlib.util.spec_from_file_location("check_watermark_smoke", CHECKER_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = CHECKER
SPEC.loader.exec_module(CHECKER)


PAYLOAD = "w" * 80


def raw_write(tid: int, sequence: int) -> str:
    return (
        f"{1_000_000 + sequence} {tid} (0): "
        f"write(fd=9, size=80, res=80, data={PAYLOAD})\n"
    )


def make_status(emitted: int, watermark: int, *, event_exit: int = 0) -> dict[str, object]:
    return {
        "status": "running",
        "enabled": 1,
        "runtime_state": 2,
        "mode": 3,
        "target_pid": 0,
        "target_comm": "nodrop-wm",
        "collector_alive": 1,
        "active_threads": 0,
        "seen": emitted,
        "emitted": emitted,
        "dropped": 0,
        "ebpf_seen": emitted,
        "ebpf_emitted": emitted,
        "ebpf_dropped": 0,
        "threadlet_seen": emitted,
        "threadlet_emitted": emitted,
        "threadlet_dropped": 0,
        "dropped_ring_full": 0,
        "dropped_not_ready": 0,
        "skipped": 0,
        "filtered": 0,
        "attach_ok": 0,
        "attach_fail": 0,
        "kfunc_ready": 1,
        "threadlet_ready": 1,
        "threadlet_active_threads": 0,
        "nodrop_bpf_gate": 1,
        "flush_event_exit": event_exit,
        "flush_process_exit": 0,
        "flush_stop": 0,
        "flush_watermark": watermark,
        "last_error_code": 0,
        "invariant_violation": 0,
        "lua_enabled": 0,
        "lua_path": "",
        "lua_status_available": 1,
        "lua_state": "disabled",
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


def make_lua_status(
    emitted: int,
    watermark: int,
    *,
    state: str,
    loads_ok: int,
    events_seen: int,
    results_emitted: int = 0,
    event_exit: int = 0,
) -> dict[str, object]:
    value = make_status(emitted, watermark, event_exit=event_exit)
    value.update(
        {
            "lua_enabled": 1,
            "lua_path": "/tmp/nodrop-watermark-fixture.lua",
            "lua_state": state,
            "lua_ready": int(state == "ready"),
            "lua_loads_ok": loads_ok,
            "lua_events_seen": events_seen,
            "lua_events_processed": events_seen,
            "lua_results_emitted": results_emitted,
        }
    )
    return value


class Fixture:
    pid = 100
    tids = (101, 102)
    writes_per_phase = 3

    def __init__(self, root: Path, *, expect_lua: bool = False) -> None:
        self.root = root
        self.expect_lua = expect_lua
        self.target_log = root / "target.log"
        self.status_ready = root / "status-ready.json"
        self.status_phase1 = root / "status-phase1.json"
        self.status_phase2 = root / "status-phase2.json"
        self.status_settled = root / "status-settled.json"
        self.liveness_phase1 = root / "liveness-phase1.tsv"
        self.liveness_phase2 = root / "liveness-phase2.tsv"
        self.artifacts_phase1 = root / "artifacts-phase1.tsv"
        self.artifacts_phase2 = root / "artifacts-phase2.tsv"
        self.artifacts_final = root / "artifacts-final.tsv"
        self.nodrop_log = root / "nodrop.log"
        self.proof_output = root / "verification.json"
        self.raw_paths = {
            tid: root / f"{tid}-{2_000_000 + tid}.buf"
            for tid in (self.pid, *self.tids)
        }
        self.phase1_lengths: dict[int, int] = {}
        self.phase2_lengths: dict[int, int] = {}
        self.write_valid()

    def write_valid(self) -> None:
        self.target_log.write_text(
            "ready pid=100 threads=2 phases=2 buffer_size=272 "
            "write_event_bytes=136 writes_per_phase=3 payload_bytes=80 "
            "tids=101,102\n"
            "checkpoint phase=1 pid=100 threads=2 completed=2 "
            "writes_per_thread=3 total_phase_writes=6\n"
            "checkpoint phase=2 pid=100 threads=2 completed=2 "
            "writes_per_thread=3 total_phase_writes=6\n"
            "complete pid=100 threads=2 phases=2 writes_per_phase=3 "
            "total_writes=12\n",
            encoding="utf-8",
        )
        if self.expect_lua:
            statuses = (
                (
                    self.status_ready,
                    make_lua_status(
                        0,
                        0,
                        state="pending",
                        loads_ok=0,
                        events_seen=0,
                    ),
                ),
                (
                    self.status_phase1,
                    make_lua_status(
                        6,
                        2,
                        state="ready",
                        loads_ok=1,
                        events_seen=4,
                    ),
                ),
                (
                    self.status_phase2,
                    make_lua_status(
                        12,
                        4,
                        state="ready",
                        loads_ok=2,
                        events_seen=9,
                    ),
                ),
                (
                    self.status_settled,
                    make_lua_status(
                        15,
                        4,
                        state="ready",
                        loads_ok=3,
                        events_seen=15,
                        results_emitted=4,
                        event_exit=3,
                    ),
                ),
            )
        else:
            statuses = (
                (self.status_ready, make_status(0, 0)),
                (self.status_phase1, make_status(6, 2)),
                (self.status_phase2, make_status(12, 4)),
                (self.status_settled, make_status(15, 4, event_exit=3)),
            )
        for path, status in statuses:
            self.write_status(path, status)

        self.write_liveness(self.liveness_phase1, "phase1")
        self.write_liveness(self.liveness_phase2, "phase2")

        for tid in self.tids:
            phase1 = "".join(raw_write(tid, index) for index in range(3))
            phase2 = phase1 + "".join(
                raw_write(tid, 10 + index) for index in range(3)
            )
            final = phase2 + f"2000000 {tid} (0): exit(code=0)\n"
            self.raw_paths[tid].write_text(final, encoding="utf-8")
            self.phase1_lengths[tid] = len(phase1.encode("utf-8"))
            self.phase2_lengths[tid] = len(phase2.encode("utf-8"))
        self.raw_paths[self.pid].write_text(
            "2000001 100 (0): exit_group(code=0)\n", encoding="utf-8"
        )
        self.rewrite_phase_table("phase1")
        self.rewrite_phase_table("phase2")
        self.refresh_final_table()
        self.nodrop_log.write_text(
            "nodrop-final threadlet seen=15 emitted=15 dropped=0 "
            "dropped_ring_full=0 dropped_not_ready=0 skipped=0 filtered=0 "
            "active_threads=0 invariant_violation=0 last_error_code=0\n"
            "nodrop-final stats seen=15 emitted=15 dropped=0 "
            "dropped_ring_full=0 dropped_not_ready=0 skipped=0 "
            "skip_tail_call_miss=0 skip_filler_internal=0 filtered=0 "
            "drop_build_fail=0 drop_submit_enospc=0 "
            "drop_submit_not_ready=0 drop_output_full=0 "
            "attach_ok=0 attach_fail=0 active_threads=0\n",
            encoding="utf-8",
        )

    def write_status(self, path: Path, status: dict[str, object]) -> None:
        payload = (json.dumps(status) + "\n").encode("utf-8")
        path.write_bytes(payload)
        for index in (1, 2):
            CHECKER.status_candidate_path(path, index).write_bytes(payload)

    def write_liveness(
        self, path: Path, phase: str, states: dict[int, str] | None = None
    ) -> None:
        states = states or {}
        snapshot_dir = path.with_suffix(".proc")
        snapshot_dir.mkdir(exist_ok=True)
        rows = []
        for tid in self.tids:
            state = states.get(tid, "T")
            start_ticks = 900_000 + tid
            stat_path = snapshot_dir / f"{tid}.stat"
            status_path = snapshot_dir / f"{tid}.status"
            stat_fields = [state, *("0" for _ in range(18)), str(start_ticks)]
            stat_path.write_text(
                f"{tid} (nodrop-wm) " + " ".join(stat_fields) + "\n",
                encoding="utf-8",
            )
            status_path.write_text(
                f"Name:\tnodrop-wm\nState:\t{state} (stopped)\n"
                f"Tgid:\t{self.pid}\nPid:\t{tid}\n",
                encoding="utf-8",
            )
            rows.append(
                "\t".join(
                    (
                        phase,
                        str(self.pid),
                        str(tid),
                        f"/proc/{self.pid}/task/{tid}",
                        str(stat_path),
                        str(status_path),
                        hashlib.sha256(stat_path.read_bytes()).hexdigest(),
                        hashlib.sha256(status_path.read_bytes()).hexdigest(),
                    )
                )
            )
        path.write_text(
            "\t".join(CHECKER.LIVENESS_FIELDS) + "\n" + "\n".join(rows) + "\n",
            encoding="utf-8",
        )

    def artifact_row(self, phase: str, tid: int, length: int, path: Path | None = None) -> str:
        artifact = path or self.raw_paths[tid]
        data = artifact.read_bytes()[:length]
        status = artifact.stat()
        return "\t".join(
            (
                phase,
                str(tid),
                str(artifact),
                str(status.st_dev),
                str(status.st_ino),
                str(len(data)),
                str(data.count(b"\n")),
                hashlib.sha256(data).hexdigest(),
            )
        )

    def write_artifact_table(self, path: Path, rows: list[str]) -> None:
        path.write_text(
            "\t".join(CHECKER.ARTIFACT_FIELDS) + "\n" + "\n".join(rows) + "\n",
            encoding="utf-8",
        )

    def rewrite_phase_table(self, phase: str) -> None:
        if phase == "phase1":
            lengths = self.phase1_lengths
            destination = self.artifacts_phase1
        elif phase == "phase2":
            lengths = self.phase2_lengths
            destination = self.artifacts_phase2
        else:
            raise AssertionError(phase)
        self.write_artifact_table(
            destination,
            [self.artifact_row(phase, tid, lengths[tid]) for tid in self.tids],
        )

    def refresh_final_table(self, overrides: dict[int, Path] | None = None) -> None:
        overrides = overrides or {}
        rows = []
        for tid in (self.pid, *self.tids):
            path = overrides.get(tid, self.raw_paths[tid])
            rows.append(self.artifact_row("final", tid, path.stat().st_size, path))
        self.write_artifact_table(self.artifacts_final, rows)

    def args(self) -> object:
        return type(
            "Args",
            (),
            {
                "target_log": str(self.target_log),
                "status_ready": str(self.status_ready),
                "status_phase1": str(self.status_phase1),
                "status_phase2": str(self.status_phase2),
                "status_settled": str(self.status_settled),
                "liveness_phase1": str(self.liveness_phase1),
                "liveness_phase2": str(self.liveness_phase2),
                "artifacts_phase1": str(self.artifacts_phase1),
                "artifacts_phase2": str(self.artifacts_phase2),
                "artifacts_final": str(self.artifacts_final),
                "nodrop_log": str(self.nodrop_log),
                "proof_output": str(self.proof_output),
                "expect_lua": self.expect_lua,
            },
        )()

    def validate(self) -> dict[str, object]:
        return CHECKER.validate_full(self.args())


class WatermarkSmokeCheckerTests(unittest.TestCase):
    def test_lua_pending_then_ready_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            proof = fixture.validate()
            self.assertTrue(proof["lua_expected"])

    def test_lua_ready_before_first_monitor_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            value = json.loads(fixture.status_ready.read_text(encoding="utf-8"))
            value["lua_state"] = "ready"
            value["lua_ready"] = 1
            value["lua_loads_ok"] = 1
            fixture.write_status(fixture.status_ready, value)
            with self.assertRaisesRegex(CHECKER.ValidationError, "pending before first monitor"):
                fixture.validate()

    def test_lua_must_be_ready_after_first_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            value = json.loads(fixture.status_phase1.read_text(encoding="utf-8"))
            value["lua_state"] = "pending"
            value["lua_ready"] = 0
            fixture.write_status(fixture.status_phase1, value)
            with self.assertRaisesRegex(CHECKER.ValidationError, "ready after monitor handoff"):
                fixture.validate()

    def test_lua_seen_processed_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            value = json.loads(fixture.status_phase2.read_text(encoding="utf-8"))
            value["lua_events_processed"] -= 1
            fixture.write_status(fixture.status_phase2, value)
            with self.assertRaisesRegex(CHECKER.ValidationError, "do not conserve"):
                fixture.validate()

    def test_lua_runtime_error_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp), expect_lua=True)
            value = json.loads(fixture.status_settled.read_text(encoding="utf-8"))
            value["lua_runtime_errors"] = 1
            fixture.write_status(fixture.status_settled, value)
            with self.assertRaisesRegex(CHECKER.ValidationError, "lua_runtime_errors=0"):
                fixture.validate()

    def test_raw_default_still_rejects_lua(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            value = json.loads(fixture.status_ready.read_text(encoding="utf-8"))
            value["lua_enabled"] = 1
            value["lua_state"] = "pending"
            fixture.write_status(fixture.status_ready, value)
            with self.assertRaisesRegex(CHECKER.ValidationError, "unexpectedly enabled Lua"):
                fixture.validate()

    def test_valid_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            proof = fixture.validate()
            CHECKER.write_verification_proof(fixture.proof_output, proof)
            persisted = json.loads(fixture.proof_output.read_text(encoding="utf-8"))
            self.assertEqual(persisted["schema"], "nodrop.watermark.verification/v1")
            self.assertTrue(persisted["conservation"]["all_layers_equal"])
            self.assertEqual(
                [entry["observed"] for entry in persisted["producer_writes"]],
                [6, 6],
            )
            self.assertTrue(
                all(
                    entry["prefix_verified"]
                    for entry in persisted["prefix_sha256"]
                )
            )

    def test_ready_tid_index_protocol_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.target_log.read_text(encoding="utf-8")
            fixture.target_log.write_text(
                text.replace(" payload_bytes=80 tids=101,102", " tid_0=101 tid_1=102"),
                encoding="utf-8",
            )
            fixture.validate()

    def test_each_phase_must_exceed_one_buffer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            text = fixture.target_log.read_text(encoding="utf-8")
            fixture.target_log.write_text(
                text.replace("buffer_size=272", "buffer_size=408"), encoding="utf-8"
            )
            with self.assertRaisesRegex(CHECKER.ValidationError, "exceed one complete buffer"):
                fixture.validate()

    def test_each_phase_requires_one_watermark_per_producer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            status = json.loads(fixture.status_phase1.read_text(encoding="utf-8"))
            status["flush_watermark"] = 1
            fixture.write_status(fixture.status_phase1, status)
            with self.assertRaisesRegex(CHECKER.ValidationError, "phase1 did not flush"):
                fixture.validate()

    def test_non_watermark_flush_cannot_change_during_phases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            status = json.loads(fixture.status_phase2.read_text(encoding="utf-8"))
            status["flush_event_exit"] = 1
            fixture.write_status(fixture.status_phase2, status)
            with self.assertRaisesRegex(CHECKER.ValidationError, "changed during producer phases"):
                fixture.validate()

    def test_truncated_file_is_rejected_even_when_final_table_is_refreshed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.raw_paths[101]
            os.truncate(path, fixture.phase2_lengths[101] - 1)
            fixture.refresh_final_table()
            with self.assertRaises(CHECKER.ValidationError):
                fixture.validate()

    def test_same_inode_prefix_mutation_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.raw_paths[101]
            inode = path.stat().st_ino
            with path.open("r+b") as stream:
                stream.seek(0)
                stream.write(b"9")
            self.assertEqual(path.stat().st_ino, inode)
            fixture.refresh_final_table()
            with self.assertRaisesRegex(CHECKER.ValidationError, "historical prefix changed"):
                fixture.validate()

    def test_same_inode_different_path_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            alternate = fixture.root / "101-999999.buf"
            os.link(fixture.raw_paths[101], alternate)
            self.assertEqual(alternate.stat().st_ino, fixture.raw_paths[101].stat().st_ino)
            fixture.refresh_final_table({101: alternate})
            with self.assertRaisesRegex(CHECKER.ValidationError, "path/device/inode changed"):
                fixture.validate()

    def test_phase2_must_grow_in_bytes_and_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            rows = [
                fixture.artifact_row("phase2", tid, fixture.phase1_lengths[tid])
                for tid in fixture.tids
            ]
            fixture.write_artifact_table(fixture.artifacts_phase2, rows)
            with self.assertRaisesRegex(CHECKER.ValidationError, "phase2 artifact did not grow"):
                fixture.validate()

    def test_status_layer_counter_mismatch_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            status = json.loads(fixture.status_phase2.read_text(encoding="utf-8"))
            status["threadlet_emitted"] = 11
            fixture.write_status(fixture.status_phase2, status)
            with self.assertRaisesRegex(CHECKER.ValidationError, "do not conserve exactly"):
                fixture.validate()

    def test_status_requires_two_identical_settle_candidates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            candidate = CHECKER.status_candidate_path(fixture.status_phase2, 2)
            candidate.write_text(
                candidate.read_text(encoding="utf-8") + "\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(
                CHECKER.ValidationError, "stable status candidates do not exactly match"
            ):
                fixture.validate()

    def test_liveness_requires_stopped_same_thread_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            fixture.write_liveness(
                fixture.liveness_phase2, "phase2", states={101: "R"}
            )
            with self.assertRaisesRegex(CHECKER.ValidationError, "was not stopped/alive"):
                fixture.validate()

    def test_exact_producer_write_count_is_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.raw_paths[101]
            data = path.read_bytes()
            fourth = data.find(PAYLOAD.encode("ascii"), fixture.phase1_lengths[101])
            self.assertGreaterEqual(fourth, fixture.phase1_lengths[101])
            mutated = bytearray(data)
            mutated[fourth] = ord("x")
            path.write_bytes(mutated)
            fixture.rewrite_phase_table("phase2")
            fixture.refresh_final_table()
            with self.assertRaisesRegex(CHECKER.ValidationError, "producer write count mismatch"):
                fixture.validate()

    def test_raw_timestamp_regression_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.raw_paths[101]
            text = path.read_text(encoding="utf-8")
            path.write_text(
                text.replace("2000000 101 (0): exit", "999999 101 (0): exit"),
                encoding="utf-8",
            )
            fixture.refresh_final_table()
            with self.assertRaisesRegex(CHECKER.ValidationError, "raw timestamp regressed"):
                fixture.validate()

    def test_exact_duplicate_raw_line_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            path = fixture.raw_paths[101]
            lines = path.read_bytes().splitlines(keepends=True)
            lines[-1] = lines[-2]
            path.write_bytes(b"".join(lines))
            fixture.refresh_final_table()
            with self.assertRaisesRegex(CHECKER.ValidationError, "exact duplicate raw line"):
                fixture.validate()

    def test_all_final_raw_lines_must_match_settled_and_final_stats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Fixture(Path(tmp))
            with fixture.raw_paths[fixture.pid].open("a", encoding="utf-8") as stream:
                stream.write("2000002 100 (0): close(fd=9, res=0)\n")
            fixture.refresh_final_table()
            with self.assertRaisesRegex(CHECKER.ValidationError, "conservation failed"):
                fixture.validate()

    def test_monitor_persistence_failure_markers_are_rejected(self) -> None:
        for marker in (
            "Cannot persist log file",
            "monitor output handoff was not acknowledged",
        ):
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as tmp:
                fixture = Fixture(Path(tmp))
                with fixture.nodrop_log.open("a", encoding="utf-8") as stream:
                    stream.write(marker + "\n")
                with self.assertRaisesRegex(CHECKER.ValidationError, "failure marker"):
                    fixture.validate()


if __name__ == "__main__":
    unittest.main()
