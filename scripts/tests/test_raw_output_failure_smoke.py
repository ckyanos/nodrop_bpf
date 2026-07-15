#!/usr/bin/env python3
"""Fixture tests for the raw-output failure evidence checker."""

from __future__ import annotations

import argparse
import csv
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = ROOT / "scripts/tests/check_raw_output_failure_smoke.py"
SPEC = importlib.util.spec_from_file_location(
    "check_raw_output_failure_smoke", CHECKER_PATH
)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load checker: {CHECKER_PATH}")
checker = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = checker
SPEC.loader.exec_module(checker)


class EvidenceFixture:
    pid = 4000
    tid = 4321
    comm = "nodrop_watermar"
    writes = 65776

    def __init__(self, root: Path) -> None:
        self.root = root
        self.uid = os.getuid()
        self.raw = root / f"{self.tid}-123456.buf"
        self.prefix = b"phase-one\n" * 10
        self.final = self.prefix + b"restored-exit\n" * 5
        self.raw.write_bytes(self.final)
        self.raw.chmod(0o600)
        self.metadata = self.raw.stat()
        self.paths: dict[str, Path] = {}
        self._write_target_log()
        self._write_statuses()
        self._write_artifacts()
        self._write_process_snapshots()
        self._write_collector_log()
        self._write_dmesg()
        self._write_lifecycle()

    @staticmethod
    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def write_text(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        self.paths[name] = path
        return path

    def write_json(self, name: str, value: dict[str, object]) -> Path:
        return self.write_text(name, json.dumps(value, indent=2, sort_keys=True) + "\n")

    def read_json(self, name: str) -> dict[str, object]:
        return json.loads(self.paths[name].read_text(encoding="utf-8"))

    def update_json(self, name: str, update) -> None:
        value = self.read_json(name)
        update(value)
        self.write_json(name, value)

    def _write_target_log(self) -> None:
        total = self.writes * 2
        self.write_text(
            "target.log",
            (
                f"ready pid={self.pid} threads=1 phases=2 buffer_size=8388608 "
                f"write_event_bytes=136 writes_per_phase={self.writes} "
                f"payload_bytes=80 tids={self.tid}\n"
                f"checkpoint phase=1 pid={self.pid} threads=1 completed=1 "
                f"writes_per_thread={self.writes} total_phase_writes={self.writes}\n"
                "Cannot open log file: Permission denied\n"
                f"checkpoint phase=2 pid={self.pid} threads=1 completed=1 "
                f"writes_per_thread={self.writes} total_phase_writes={self.writes}\n"
                f"complete pid={self.pid} threads=1 phases=2 "
                f"writes_per_phase={self.writes} total_writes={total}\n"
            ),
        )

    def status(
        self,
        emitted: int,
        watermark: int,
        *,
        failed: bool,
        settled: bool = False,
    ) -> dict[str, object]:
        value: dict[str, object] = {
            "status": "running",
            "enabled": 1,
            "runtime_state": 2,
            "mode": 3,
            "target_pid": 0,
            "target_comm": self.comm,
            "active_threads": 0,
            "threadlet_active_threads": 0,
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
            "attach_ok": 1,
            "attach_fail": 0,
            "kfunc_ready": 1,
            "threadlet_ready": 1,
            "nodrop_bpf_gate": 1,
            "flush_event_exit": 1 if settled else 0,
            "flush_process_exit": 0,
            "flush_stop": 0,
            "flush_watermark": watermark,
            "last_error_code": -5 if failed else 0,
            "invariant_violation": 1 if failed else 0,
            "lua_enabled": 0,
            "lua_state": "disabled",
            "skip_tail_call_miss": 0,
            "skip_filler_internal": 0,
            "drop_build_fail": 0,
            "drop_submit_enospc": 0,
            "drop_submit_not_ready": 0,
            "drop_output_full": 0,
        }
        return value

    def _write_statuses(self) -> None:
        self.write_json("status.ready.json", self.status(0, 0, failed=False))
        self.write_json(
            "status.phase1.json", self.status(65785, 1, failed=False)
        )
        self.write_json(
            "status.phase2.json", self.status(131570, 2, failed=True)
        )
        self.write_json(
            "status.settled.json",
            self.status(131578, 2, failed=True, settled=True),
        )
        self.write_json(
            "status.disabled.json",
            {
                "status": "disabled",
                "enabled": 0,
                "runtime_state": 0,
                "kfunc_ready": 0,
                "threadlet_ready": 0,
                "nodrop_bpf_gate": 0,
                "active_threads": 0,
                "threadlet_active_threads": 0,
                "last_error_code": 0,
                "invariant_violation": 0,
                "collector_alive": 0,
            },
        )

    def artifact_row(
        self, phase: str, mode: str, data: bytes
    ) -> dict[str, str]:
        return {
            "phase": phase,
            "tid": str(self.tid),
            "path": str(self.raw),
            "device": str(self.metadata.st_dev),
            "inode": str(self.metadata.st_ino),
            "uid": str(self.uid),
            "mode": mode,
            "bytes": str(len(data)),
            "lines": str(data.count(b"\n")),
            "sha256": self.digest(data),
        }

    def write_artifact(
        self, name: str, phase: str, mode: str, data: bytes
    ) -> None:
        path = self.root / name
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(
                stream, fieldnames=checker.ARTIFACT_FIELDS, delimiter="\t"
            )
            writer.writeheader()
            writer.writerow(self.artifact_row(phase, mode, data))
        self.paths[name] = path

    def _write_artifacts(self) -> None:
        self.write_artifact(
            "artifact.phase1.tsv", "phase1", "0600", self.prefix
        )
        self.write_artifact(
            "artifact.phase2.tsv", "phase2", "0400", self.prefix
        )
        self.write_artifact(
            "artifact.final.tsv", "final", "0600", self.final
        )

    def process_snapshot(self, phase: str, mode: str) -> dict[str, object]:
        return {
            "schema": checker.PROCESS_SCHEMA,
            "phase": phase,
            "target_pid": self.pid,
            "tid": self.tid,
            "proc_path": f"/proc/{self.pid}/task/{self.tid}",
            "state": "T",
            "start_ticks": "987654",
            "uids": {
                "real": self.uid,
                "effective": self.uid,
                "saved": self.uid,
                "fs": self.uid,
            },
            "cap_eff": "0000000000000000",
            "matching_output_fds": [],
            "file": {
                "path": str(self.raw),
                "device": self.metadata.st_dev,
                "inode": self.metadata.st_ino,
                "uid": self.uid,
                "mode": mode,
                "bytes": len(self.prefix),
                "lines": self.prefix.count(b"\n"),
                "sha256": self.digest(self.prefix),
            },
        }

    def _write_process_snapshots(self) -> None:
        for phase, mode in (
            ("phase1", "0600"),
            ("restricted", "0400"),
            ("phase2", "0400"),
            ("restored", "0600"),
        ):
            self.write_json(
                f"process.{phase}.json", self.process_snapshot(phase, mode)
            )

    def _write_collector_log(self) -> None:
        emitted = 131578
        self.write_text(
            "nodrop.log",
            (
                "nodrop-bpf-drain=admission-closed\n"
                "nodrop-bpf-drain=enter-critical-zero\n"
                "nodrop-bpf-drain=sys-enter-detached\n"
                "nodrop-bpf-drain=sys-exit-detached\n"
                "nodrop-bpf-drain=kernel-stop-complete\n"
                f"nodrop-final threadlet seen={emitted} emitted={emitted} "
                "dropped=0 dropped_ring_full=0 dropped_not_ready=0 skipped=0 "
                "filtered=0 active_threads=0 invariant_violation=1 "
                "last_error_code=-5\n"
                f"nodrop-final stats seen={emitted} emitted={emitted} dropped=0 "
                "dropped_ring_full=0 dropped_not_ready=0 skipped=0 "
                "skip_tail_call_miss=0 skip_filler_internal=0 filtered=0 "
                "drop_build_fail=0 drop_submit_enospc=0 "
                "drop_submit_not_ready=0 drop_output_full=0 attach_ok=0 "
                "attach_fail=0 active_threads=0\n"
                "nodrop-bpf-drain=runtime-disabled\n"
            ),
        )

    def _write_dmesg(self) -> None:
        self.write_text(
            "dmesg.delta.log",
            (
                "nodrop_bpf: loaded\n"
                "nodrop_bpf: monitor output handoff was not acknowledged "
                f"pid={self.tid} tail=6291456 nevents=46261\n"
                "nodrop_bpf: unloaded\n"
            ),
        )

    def _write_lifecycle(self) -> None:
        self.write_text(
            "lifecycle.env",
            (
                "initial_module=absent\n"
                "initial_collector_pids=none\n"
                "initial_taint=0\n"
                "target_rc=0\n"
                "collector_stop_requested=1\n"
                "collector_rc=0\n"
                "status_disabled_captured=1\n"
                "file_mode_restored=1\n"
                "rmmod_rc=0\n"
                "final_module=absent\n"
                "final_collector_pids=none\n"
                "final_taint=12288\n"
                "control_present_final=0\n"
            ),
        )

    def args(self) -> argparse.Namespace:
        return argparse.Namespace(
            target_log=str(self.paths["target.log"]),
            target_comm=self.comm,
            target_uid=self.uid,
            status_ready=str(self.paths["status.ready.json"]),
            status_phase1=str(self.paths["status.phase1.json"]),
            status_phase2=str(self.paths["status.phase2.json"]),
            status_settled=str(self.paths["status.settled.json"]),
            status_disabled=str(self.paths["status.disabled.json"]),
            process_phase1=str(self.paths["process.phase1.json"]),
            process_restricted=str(self.paths["process.restricted.json"]),
            process_phase2=str(self.paths["process.phase2.json"]),
            process_restored=str(self.paths["process.restored.json"]),
            artifact_phase1=str(self.paths["artifact.phase1.tsv"]),
            artifact_phase2=str(self.paths["artifact.phase2.tsv"]),
            artifact_final=str(self.paths["artifact.final.tsv"]),
            nodrop_log=str(self.paths["nodrop.log"]),
            dmesg_delta=str(self.paths["dmesg.delta.log"]),
            lifecycle=str(self.paths["lifecycle.env"]),
            proof_output=str(self.root / "verification.json"),
        )


class RawOutputFailureCheckerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="nodrop-raw-output-failure-"
        )
        self.fixture = EvidenceFixture(Path(self.temporary.name))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def validate(self) -> dict[str, object]:
        return checker.validate_evidence(self.fixture.args())

    def test_accepts_complete_failure_and_recovery_evidence(self) -> None:
        proof = self.validate()
        self.assertTrue(proof["verified"])
        self.assertEqual(proof["handoff"]["pid"], self.fixture.tid)
        self.assertGreater(
            proof["artifact"]["final_bytes"],
            proof["artifact"]["phase2_bytes"],
        )

    def test_rejects_phase2_file_mutation(self) -> None:
        self.fixture.write_artifact(
            "artifact.phase2.tsv", "phase2", "0400", self.fixture.prefix + b"x\n"
        )
        with self.assertRaisesRegex(checker.ValidationError, "phase2 raw file changed"):
            self.validate()

    def test_rejects_pid_tid_reuse_via_start_ticks(self) -> None:
        self.fixture.update_json(
            "process.phase2.json",
            lambda value: value.__setitem__("start_ticks", "987655"),
        )
        with self.assertRaisesRegex(checker.ValidationError, "start_ticks changed"):
            self.validate()

    def test_rejects_missing_eio_invariant_status(self) -> None:
        def break_status(value):
            value["last_error_code"] = 0
            value["invariant_violation"] = 0

        self.fixture.update_json("status.phase2.json", break_status)
        with self.assertRaisesRegex(checker.ValidationError, "last_error_code=-5"):
            self.validate()

    def test_rejects_open_raw_fd_at_checkpoint(self) -> None:
        self.fixture.update_json(
            "process.restricted.json",
            lambda value: value.__setitem__(
                "matching_output_fds",
                [{"fd": 6, "target": str(self.fixture.raw)}],
            ),
        )
        with self.assertRaisesRegex(checker.ValidationError, "still has the raw file open"):
            self.validate()

    def test_rejects_duplicate_handoff_warning(self) -> None:
        path = self.fixture.paths["dmesg.delta.log"]
        text = path.read_text(encoding="utf-8")
        warning = (
            "nodrop_bpf: monitor output handoff was not acknowledged "
            f"pid={self.fixture.tid} tail=1 nevents=1\n"
        )
        path.write_text(text + warning, encoding="utf-8")
        with self.assertRaisesRegex(checker.ValidationError, "exactly one"):
            self.validate()

    def test_rejects_missing_exit_flush_growth(self) -> None:
        self.fixture.raw.write_bytes(self.fixture.prefix)
        self.fixture.raw.chmod(0o600)
        self.fixture.metadata = self.fixture.raw.stat()
        self.fixture.write_artifact(
            "artifact.final.tsv", "final", "0600", self.fixture.prefix
        )
        with self.assertRaisesRegex(checker.ValidationError, "did not grow"):
            self.validate()

    def test_rejects_nonzero_collector_exit_even_if_module_is_gone(self) -> None:
        path = self.fixture.paths["lifecycle.env"]
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "collector_rc=0", "collector_rc=1"
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(checker.ValidationError, "collector_rc=0"):
            self.validate()

    def test_rejects_incomplete_collector_disable(self) -> None:
        path = self.fixture.paths["nodrop.log"]
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "nodrop-bpf-drain=runtime-disabled\n", ""
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(checker.ValidationError, "runtime-disabled"):
            self.validate()


if __name__ == "__main__":
    unittest.main()
