#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[2]
GUARD = SOURCE_ROOT / "scripts/dev/codex-kernel-safety-guard.py"
RECORD_ID = "DR-20260717-900-benchmark-hook-fixture"
RECORD_PATH = Path("docs/development-records") / f"{RECORD_ID}.md"


def run(
    cwd: Path,
    *args: str,
    check: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    result = subprocess.run(
        list(args),
        cwd=cwd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=merged,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {' '.join(args)}\n{result.stdout}"
        )
    return result


class CodexHookGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="nodrop-codex-hook-")
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        run(self.repo, "git", "init", "--quiet")
        run(self.repo, "git", "config", "user.name", "Hook Test")
        run(self.repo, "git", "config", "user.email", "hook@example.invalid")

        checker = self.repo / "scripts/dev/development_record.py"
        checker.parent.mkdir(parents=True)
        shutil.copy2(SOURCE_ROOT / "scripts/dev/development_record.py", checker)

        seed = self.repo / "seed.txt"
        seed.write_text("seed\n", encoding="utf-8")
        run(self.repo, "git", "add", "seed.txt", "scripts/dev/development_record.py")
        run(self.repo, "git", "commit", "--quiet", "-m", "test: seed repository")
        self.base = self.git("rev-parse", "HEAD")
        self.branch = self.git("branch", "--show-current")

        self.evidence_dir = self.repo / ".git/evidence"
        self.evidence_dir.mkdir(parents=True)
        self.write_record()
        run(self.repo, "git", "add", str(RECORD_PATH))
        run(self.repo, "git", "commit", "--quiet", "-m", "test: blocked benchmark gate")
        pointer = self.git("rev-parse", "--git-path", "nodrop-active-record")
        pointer_path = Path(pointer)
        if not pointer_path.is_absolute():
            pointer_path = self.repo / pointer_path
        pointer_path.write_text(str(RECORD_PATH) + "\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def git(self, *args: str) -> str:
        return run(self.repo, "git", *args).stdout.strip()

    def create_evidence(self, name: str) -> str:
        path = self.evidence_dir / name
        path.write_text('{"status":"pass"}\n', encoding="utf-8")
        return str(path)

    def write_record(
        self,
        *,
        phase: str = "triage",
        failure_gate: str = "open",
        blocker: str = "native-runner-crash-001",
        focused: str = "pending",
        focused_commit: str = "pending",
        complete_smoke: str = "pending",
        complete_smoke_commit: str = "pending",
        candidate: str = "pending",
    ) -> None:
        path = self.repo / RECORD_PATH
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            textwrap.dedent(
                f"""\
                ---
                record_id: {RECORD_ID}
                title: Benchmark Hook Fixture
                status: in_progress
                type: benchmark
                created_at: 2026-07-17T00:00:00Z
                updated_at: 2026-07-17T00:00:00Z
                branch: {self.branch}
                base_commit: {self.base}
                completion_commit: pending
                risk_level: high
                runtime_validation: temporary Hook fixture
                benchmark_phase: {phase}
                benchmark_failure_gate: {failure_gate}
                benchmark_blocker: {blocker}
                benchmark_focused_evidence: {focused}
                benchmark_focused_commit: {focused_commit}
                benchmark_complete_smoke_evidence: {complete_smoke}
                benchmark_complete_smoke_commit: {complete_smoke_commit}
                benchmark_candidate_commit: {candidate}
                ---

                # Goal and success criteria

                Exercise the Codex command guard in a temporary repository.

                # Scope and invariants

                Only temporary Git state is changed; no kernel or VM runtime is used.

                # Baseline and environment

                Temporary Git repository and the current Python interpreter.

                # Plan and key decisions

                Assert exact allow and deny outcomes for machine-readable benchmark phases.

                # Chronological development log

                | Time (UTC) | Action | Result |
                | --- | --- | --- |
                | 2026-07-17 00:00 | Execute fixture. | Result is asserted by unittest. |

                # Change summary

                Temporary fixture only.

                # Validation matrix

                | Command | Result | Evidence |
                | --- | --- | --- |
                | Hook fixture | pass | unittest assertion. |

                # Failures and corrections

                | correction_id | Kind | Signal | Root cause | Fix | Evidence | Disposition |
                | --- | --- | --- | --- | --- | --- | --- |
                | none | lesson | No material correction. | N/A | N/A | N/A | none-with-reason; fixture only. |

                # Safety and final state

                No module, BPF program, collector, monitor, VM, or Host state changed.

                # Tests not run

                Kernel and VM tests are not applicable to this temporary fixture.

                # Risks and follow-up

                None after temporary-directory removal.

                # Completion

                Fixture remains in progress for the duration of each test.
                """
            ),
            encoding="utf-8",
        )

    def commit_record(self, subject: str) -> str:
        run(self.repo, "git", "add", str(RECORD_PATH))
        run(self.repo, "git", "commit", "--quiet", "-m", subject)
        return self.git("rev-parse", "HEAD")

    def guard_payload(self, payload: dict[str, object]) -> subprocess.CompletedProcess[str]:
        return run(
            self.repo,
            sys.executable,
            str(GUARD),
            check=False,
            input_text=json.dumps(payload),
            env={"NODROP_CODEX_GUARD_ROOT": str(self.repo)},
        )

    def guard(self, command: str) -> subprocess.CompletedProcess[str]:
        return self.guard_payload({"tool": "unified_exec", "cmd": command})

    def assert_allowed(self, command: str) -> None:
        result = self.guard(command)
        self.assertEqual(result.returncode, 0, result.stdout)

    def assert_blocked(self, command: str, message: str) -> None:
        result = self.guard(command)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn(message, result.stdout)

    def open_complete_smoke_gate(self) -> str:
        focused_commit = self.git("rev-parse", "HEAD")
        focused = self.create_evidence("focused.json")
        self.write_record(
            phase="complete-smoke",
            failure_gate="clear",
            blocker="none",
            focused=focused,
            focused_commit=focused_commit,
            candidate="SELF",
        )
        self.focused_commit = focused_commit
        self.focused_evidence = focused
        self.candidate = self.commit_record("test: open complete-smoke gate")
        return self.candidate

    def open_formal_gate(self) -> str:
        candidate = self.open_complete_smoke_gate()
        complete_smoke = self.create_evidence("complete-smoke.json")
        self.write_record(
            phase="formal",
            failure_gate="clear",
            blocker="none",
            focused=self.focused_evidence,
            focused_commit=self.focused_commit,
            complete_smoke=complete_smoke,
            complete_smoke_commit=candidate,
            candidate=candidate,
        )
        self.complete_smoke_evidence = complete_smoke
        return self.commit_record("test: open formal gate")

    def test_registered_hook_points_to_guard(self) -> None:
        config = json.loads(
            (SOURCE_ROOT / ".codex/hooks/hooks.json").read_text(encoding="utf-8")
        )
        hooks = config["hooks"]["PreToolUse"]
        self.assertEqual(len(hooks), 1)
        self.assertEqual(hooks[0]["matcher"], "shell|unified_exec")
        self.assertEqual(
            hooks[0]["hooks"],
            [
                {
                    "type": "command",
                    "command": "./scripts/dev/codex-kernel-safety-guard.py",
                }
            ],
        )

    def test_benchmark_skill_defines_hard_stop_state_machine(self) -> None:
        skill = (
            SOURCE_ROOT / ".agents/skills/nodrop-benchmark/SKILL.md"
        ).read_text(encoding="utf-8")
        for required in (
            "benchmark_phase: triage|focused|complete-smoke|formal|publication|not-applicable",
            "benchmark_failure_gate: open|clear",
            "benchmark_focused_commit: pending|<source-commit>",
            "A later PASS is a counterexample",
            "is not admissible focused evidence",
            "Budget exhaustion leaves the task in `triage`",
            "never escalate to the complete 40-row smoke or 220-case formal matrix",
            "benchmark_candidate_commit: SELF",
            "reset both evidence/commit pairs and the candidate to `pending`",
            "replace `SELF` with that actual frozen candidate hash",
        ):
            with self.subTest(required=required):
                self.assertIn(required, skill)

    def test_vm_make_target_remains_allowed(self) -> None:
        self.assert_allowed("make smoke VM=kmod-noble-68")

    def test_direct_host_module_action_is_blocked(self) -> None:
        self.assert_blocked("sudo rmmod nodrop_bpf", "physical-host kernel action")

    def test_safe_target_cannot_whitelist_semicolon_or_newline_host_action(self) -> None:
        for command in (
            "make smoke VM=kmod-noble-68; sudo rmmod nodrop_bpf",
            "rg status docs\nsudo rmmod nodrop_bpf",
        ):
            with self.subTest(command=command):
                self.assert_blocked(command, "physical-host kernel action")

    def test_read_only_command_text_is_allowed(self) -> None:
        self.assert_allowed("rg 'make sysdig-bench' docs/developer/benchmarking.md")
        self.assert_allowed("echo rmmod")

    def test_apply_patch_text_is_not_treated_as_a_shell_command(self) -> None:
        result = self.guard_payload(
            {
                "tool": "unified_exec",
                "input": "const patch = 'make sysdig-bench; sudo rmmod nodrop_bpf'; "
                "await tools.apply_patch(patch);",
            }
        )
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_literal_tools_exec_command_is_inspected(self) -> None:
        result = self.guard_payload(
            {
                "tool": "unified_exec",
                "input": "await tools.exec_command({cmd: \"make sysdig-bench VM=nodrop-compare-68\"});",
            }
        )
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("benchmark_phase must be formal", result.stdout)

    def test_unscoped_or_newline_complete_run_is_blocked(self) -> None:
        for command in (
            "make sysdig-bench-smoke VM=nodrop-compare-68",
            "printf prep\nmake sysdig-bench VM=nodrop-compare-68",
        ):
            with self.subTest(command=command):
                self.assert_blocked(command, "benchmark_phase must be")

    def test_invalid_gate_metadata_is_rejected_by_canonical_checker(self) -> None:
        path = self.repo / RECORD_PATH
        text = path.read_text(encoding="utf-8").replace(
            "benchmark_failure_gate: open", "benchmark_failure_gate: maybe"
        )
        path.write_text(text, encoding="utf-8")
        self.assert_blocked(
            "make sysdig-bench VM=nodrop-compare-68",
            "invalid benchmark_failure_gate",
        )

    def test_exact_literal_one_mode_one_workload_smoke_is_allowed(self) -> None:
        self.assert_allowed(
            "make sysdig-bench-smoke VM=nodrop-compare-68 "
            "SYSDIG_BENCH_SMOKE_MODES=nodrop-global "
            "SYSDIG_BENCH_SMOKE_WORKLOADS=redis_get_300k"
        )

    def test_explicit_controlled_targeted_targets_are_allowed_without_global_gate(
        self,
    ) -> None:
        self.assert_allowed("make sysdig-targeted-bench-smoke")
        self.assert_allowed("make sysdig-targeted-bench-smoke BENCH_REPEATS=1")
        self.assert_allowed(
            "make sysdig-targeted-bench VM=nodrop-compare-68 "
            "BENCH_REPEATS=12 BENCH_SEED=42"
        )
        self.assert_allowed("make sysdig-targeted-normal-bench-smoke")
        self.assert_allowed(
            "make sysdig-targeted-normal-bench VM=nodrop-compare-68 "
            "BENCH_REPEATS=10 BENCH_SEED=42"
        )
        self.assert_allowed("make sysdig-targeted-normal-5k-bench-smoke")
        self.assert_allowed(
            "make sysdig-targeted-normal-5k-bench VM=nodrop-compare-68 "
            "BENCH_REPEATS=10 BENCH_SEED=42"
        )

    def test_controlled_targeted_target_rejects_scope_overrides(self) -> None:
        commands = (
            (
                "make sysdig-targeted-bench CONTROLLED_TARGETED=0",
                "CONTROLLED_TARGETED must remain 1",
            ),
            (
                "make sysdig-targeted-bench BENCH_REPEATS=9",
                "BENCH_REPEATS>=10",
            ),
            (
                "make sysdig-targeted-bench-smoke BENCH_REPEATS=2",
                "smoke requires BENCH_REPEATS=1",
            ),
            (
                "make sysdig-targeted-bench "
                "CONTROLLED_TARGETED_MODES=baseline",
                "modes are fixed",
            ),
            (
                "make sysdig-targeted-bench "
                "CONTROLLED_TARGETED_WORKLOADS=io_pwrite_6s",
                "workload is fixed",
            ),
            (
                "make sysdig-targeted-bench-smoke "
                "SYSDIG_BENCH_SMOKE_MODES=nodrop-global "
                "SYSDIG_BENCH_SMOKE_WORKLOADS=common_event_oracle",
                "cannot take global Sysdig selections",
            ),
            (
                "make sysdig-targeted-normal-bench "
                "CONTROLLED_TARGETED_PROFILE=burst",
                "CONTROLLED_TARGETED_PROFILE=normal-1k",
            ),
            (
                "make sysdig-targeted-normal-bench BENCH_REPEATS=12",
                "BENCH_REPEATS=10",
            ),
            (
                "make sysdig-targeted-normal-bench BENCH_REPEATS=9",
                "BENCH_REPEATS=10",
            ),
            (
                "make sysdig-targeted-normal-bench "
                "CONTROLLED_TARGETED_PROFILE=normal-5k",
                "CONTROLLED_TARGETED_PROFILE=normal-1k",
            ),
            (
                "make sysdig-targeted-normal-5k-bench "
                "CONTROLLED_TARGETED_PROFILE=normal-1k",
                "CONTROLLED_TARGETED_PROFILE=normal-5k",
            ),
            (
                "make sysdig-targeted-normal-5k-bench BENCH_REPEATS=12",
                "BENCH_REPEATS=10",
            ),
            (
                "make sysdig-targeted-bench "
                "CONTROLLED_TARGETED_PROFILE=normal-1k",
                "CONTROLLED_TARGETED_PROFILE=burst",
            ),
        )
        for command, message in commands:
            with self.subTest(command=command):
                self.assert_blocked(command, message)

    def test_controlled_targeted_flag_cannot_relabel_a_global_or_direct_action(
        self,
    ) -> None:
        for command in (
            "make sysdig-bench-smoke CONTROLLED_TARGETED=1",
            "CONTROLLED_TARGETED=1 scripts/lab/run-vm.sh sysdig-bench-smoke",
        ):
            with self.subTest(command=command):
                self.assert_blocked(command, "explicit")

    def test_partial_multi_or_expanded_selector_does_not_bypass_gate(self) -> None:
        commands = (
            "make sysdig-bench-smoke VM=nodrop-compare-68 "
            "SYSDIG_BENCH_SMOKE_MODES=nodrop-global",
            "make sysdig-bench-smoke VM=nodrop-compare-68 "
            "SYSDIG_BENCH_SMOKE_MODES=nodrop-global,baseline "
            "SYSDIG_BENCH_SMOKE_WORKLOADS=redis_get_300k",
            "MODES=nodrop-global WORKLOAD=redis_get_300k "
            "make sysdig-bench-smoke VM=nodrop-compare-68 "
            "SYSDIG_BENCH_SMOKE_MODES=$MODES "
            "SYSDIG_BENCH_SMOKE_WORKLOADS=$WORKLOAD",
        )
        for command in commands:
            with self.subTest(command=command):
                self.assert_blocked(command, "unscoped Sysdig comparison smoke")

    def test_complete_smoke_gate_is_source_bound_and_one_shot(self) -> None:
        self.open_complete_smoke_gate()
        self.assert_allowed("make sysdig-bench-smoke VM=nodrop-compare-68")
        self.assert_blocked(
            "make sysdig-bench-smoke VM=nodrop-compare-68",
            "authorization already consumed",
        )

    def test_missing_focused_evidence_blocks_complete_smoke(self) -> None:
        focused_commit = self.git("rev-parse", "HEAD")
        self.write_record(
            phase="complete-smoke",
            failure_gate="clear",
            blocker="none",
            focused=str(self.evidence_dir / "missing.json"),
            focused_commit=focused_commit,
            candidate="SELF",
        )
        self.commit_record("test: missing focused evidence")
        self.assert_blocked(
            "make sysdig-bench-smoke VM=nodrop-compare-68",
            "benchmark_focused_evidence must exist",
        )

    def test_formal_gate_allows_each_suite_once(self) -> None:
        self.open_formal_gate()
        self.assert_allowed("make sysdig-bench VM=nodrop-compare-68")
        self.assert_blocked(
            "make sysdig-bench VM=nodrop-compare-68",
            "authorization already consumed",
        )
        self.assert_allowed("make lua-bench VM=nodrop-perf-68")
        self.assert_blocked(
            "make lua-bench VM=nodrop-perf-68",
            "authorization already consumed",
        )

    def test_duplicate_formal_action_in_one_payload_is_blocked(self) -> None:
        self.open_formal_gate()
        self.assert_blocked(
            "make sysdig-bench VM=nodrop-compare-68 || "
            "make sysdig-bench VM=nodrop-compare-68",
            "cannot repeat a benchmark phase action",
        )

    def test_formal_alias_and_direct_runner_are_gated(self) -> None:
        for command in (
            "make bpf_unified_bench",
            "make guest-sysdig-bench-formal",
            "scripts/lab/run-vm.sh sysdig-bench-formal",
        ):
            with self.subTest(command=command):
                self.assert_blocked(command, "benchmark_phase must be formal")

    def test_formal_gate_is_invalidated_by_later_source_commit(self) -> None:
        self.open_formal_gate()
        extra = self.repo / "later.txt"
        extra.write_text("source changed\n", encoding="utf-8")
        run(self.repo, "git", "add", "later.txt")
        run(self.repo, "git", "commit", "--quiet", "-m", "test: later source change")
        self.assert_blocked(
            "make sysdig-bench VM=nodrop-compare-68",
            "source-equivalent",
        )

    def test_formal_gate_is_invalidated_by_later_record_commit(self) -> None:
        self.open_formal_gate()
        path = self.repo / RECORD_PATH
        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        self.commit_record("test: later record change")
        self.assert_blocked(
            "make sysdig-bench VM=nodrop-compare-68",
            "formal gate was not opened by the current transition commit",
        )

    def test_formal_dry_run_does_not_require_gate(self) -> None:
        self.assert_allowed("make -n sysdig-bench VM=nodrop-compare-68")


if __name__ == "__main__":
    unittest.main()
