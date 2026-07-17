#!/usr/bin/env python3
"""Integration tests for the mandatory development-record workflow.

The tests clone the repository history into disposable directories, overlay the
current workflow implementation, and use a stub Makefile so exercising tracked
Git Hooks never recurses into the real repository checks.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path


SOURCE_ROOT = Path(__file__).resolve().parents[2]
CUTOVER = "2f4c9abbd92b588ad15b97a637628c05a1b29eae"
FIXTURE_RECORD = "DR-20260713-900-workflow-test-fixture"


def run(
    cwd: Path,
    *args: str,
    check: bool = True,
    input_text: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    result = subprocess.run(
        list(args),
        cwd=cwd,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=merged_env,
        check=False,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {' '.join(args)}\n{result.stdout}"
        )
    return result


def record_text(
    record_id: str,
    base_commit: str,
    *,
    status: str = "in_progress",
    risk: str = "low",
    validation_result: str = "pass",
    validation_evidence: str = "Temporary-repository fixture completed.",
    corrections: list[tuple[str, str]] | None = None,
) -> str:
    completion_commit = "SELF" if status == "accepted" else "pending"
    completion = (
        "Acceptance criteria and temporary-repository validation are complete."
        if status == "accepted"
        else "The temporary workflow fixture remains in progress."
    )
    if corrections:
        correction_rows = "\n".join(
            "| {cid} | lesson | Repeated workflow signal. | Shared fixture cause. | "
            "Recorded the workflow response. | Temporary-repository assertion. | {disp} |".format(
                cid=correction_id,
                disp=disposition,
            )
            for correction_id, disposition in corrections
        )
    else:
        correction_rows = (
            "| none | lesson | No material correction. | N/A | N/A | N/A | "
            "none-with-reason; no material correction occurred. |"
        )
    template = textwrap.dedent(
        f"""\
        ---
        record_id: {record_id}
        title: Temporary workflow fixture
        status: {status}
        type: workflow
        created_at: 2026-07-13T00:00:00Z
        updated_at: 2026-07-13T00:00:00Z
        branch: observability
        base_commit: {base_commit}
        completion_commit: {completion_commit}
        risk_level: {risk}
        runtime_validation: temporary Git repository only
        ---

        # Goal and success criteria

        Exercise one independently checkable development-workflow behavior.

        # Scope and invariants

        Only disposable Git state is changed; kernel and runtime state remain untouched.

        # Baseline and environment

        The fixture uses a temporary clone, the current Python interpreter, and no Guest.

        # Plan and key decisions

        Run the requested workflow boundary and assert its exact success or failure state.

        # Chronological development log

        | Time (UTC) | Action | Result |
        | --- | --- | --- |
        | 2026-07-13 00:00 | Execute the temporary-repository fixture. | Evidence is captured by unittest. |

        # Change summary

        The record exists only to exercise repository workflow enforcement.

        # Validation matrix

        | Command | Result | Evidence |
        | --- | --- | --- |
        | temporary workflow assertion | `{validation_result}` | {validation_evidence} |

        # Failures and corrections

        | correction_id | Kind | Signal | Root cause | Fix | Evidence | Disposition |
        | --- | --- | --- | --- | --- | --- | --- |
        __CORRECTION_ROWS__

        # Safety and final state

        No module, BPF program, collector, monitor, VM, or host taint state was changed.

        # Tests not run

        Kernel and VM tests are not applicable to this temporary workflow fixture.

        # Risks and follow-up

        No persistent repository or runtime risk remains after the temporary directory is removed.

        # Completion

        {completion}
        """
    )
    return template.replace("__CORRECTION_ROWS__", correction_rows)


class DevelopmentWorkflowTest(unittest.TestCase):
    def test_public_result_readmes_are_canonical_documents(self) -> None:
        from scripts.dev import development_record

        documents = development_record.canonical_documents()
        self.assertIn("results/linux-6.8-x86_64/README.md", documents)
        self.assertIn("results/linux-6.8-x86_64/README.zh-CN.md", documents)

    def test_public_entry_readmes_use_inventory_only_provenance(self) -> None:
        from scripts.dev import development_record

        expected = {
            "README.md",
            "README.zh-CN.md",
            "results/linux-6.8-x86_64/README.md",
            "results/linux-6.8-x86_64/README.zh-CN.md",
        }
        self.assertEqual(
            set(development_record.INVENTORY_ONLY_PUBLIC_DOCUMENTS), expected
        )
        for relative in sorted(expected):
            with self.subTest(path=relative):
                text = (SOURCE_ROOT / relative).read_text(encoding="utf-8")
                self.assertIsNone(
                    development_record.RECORD_ID_TOKEN_RE.search(text)
                )

    @classmethod
    def setUpClass(cls) -> None:
        cls.seed_tmp = tempfile.TemporaryDirectory(prefix="nodrop-workflow-seed-")
        cls.seed = Path(cls.seed_tmp.name) / "repo"
        run(Path(cls.seed_tmp.name), "git", "clone", "--quiet", "--shared", str(SOURCE_ROOT), str(cls.seed))
        run(cls.seed, "git", "config", "user.name", "Workflow Test")
        run(cls.seed, "git", "config", "user.email", "workflow-test@example.invalid")

        copies = (
            "scripts/dev/development_record.py",
            "scripts/dev/install-hooks.sh",
            "docs/development-record-template.md",
        )
        for relative in copies:
            destination = cls.seed / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SOURCE_ROOT / relative, destination)
        hooks_destination = cls.seed / ".githooks"
        if hooks_destination.exists():
            shutil.rmtree(hooks_destination)
        shutil.copytree(SOURCE_ROOT / ".githooks", hooks_destination, copy_function=shutil.copy2)

        records = cls.seed / "docs/development-records"
        if records.exists():
            shutil.rmtree(records)
        records.mkdir(parents=True)
        (records / f"{FIXTURE_RECORD}.md").write_text(
            record_text(FIXTURE_RECORD, CUTOVER), encoding="utf-8"
        )
        (cls.seed / "Makefile").write_text(
            textwrap.dedent(
                """\
                .PHONY: check agent-check
                check:
                \t@:
                agent-check:
                \t@:
                """
            ),
            encoding="utf-8",
        )
        run(cls.seed, "git", "add", "Makefile", ".githooks", "scripts/dev", "docs/development-record-template.md", "docs/development-records")
        run(
            cls.seed,
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--quiet",
            "-m",
            "test: establish workflow fixture",
            "-m",
            f"Dev-Record: {FIXTURE_RECORD}",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.seed_tmp.cleanup()

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="nodrop-workflow-test-")
        self.repo = Path(self.tmp.name) / "repo"
        run(Path(self.tmp.name), "git", "clone", "--quiet", "--shared", str(self.seed), str(self.repo))
        run(self.repo, "git", "config", "user.name", "Workflow Test")
        run(self.repo, "git", "config", "user.email", "workflow-test@example.invalid")
        self.base = self.git("rev-parse", "HEAD").stdout.strip()
        self.active = self.repo / ".git/nodrop-active-record"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return run(self.repo, "git", *args, check=check)

    def workflow(self, *args: str, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return run(
            self.repo,
            "python3",
            "scripts/dev/development_record.py",
            *args,
            check=check,
            input_text=input_text,
        )

    def record_path(self, record_id: str) -> Path:
        return self.repo / "docs/development-records" / f"{record_id}.md"

    def write_record(self, record_id: str, **kwargs: object) -> Path:
        path = self.record_path(record_id)
        path.write_text(record_text(record_id, self.base, **kwargs), encoding="utf-8")
        return path

    def activate(self, record_id: str) -> None:
        self.active.write_text(f"docs/development-records/{record_id}.md\n", encoding="utf-8")

    def install_hooks(self, *, force: str = "0", check: bool = True) -> subprocess.CompletedProcess[str]:
        return run(
            self.repo,
            "./scripts/dev/install-hooks.sh",
            env={"FORCE": force},
            check=check,
        )

    def commit_without_hooks(self, subject: str, record_id: str, *paths: str) -> str:
        if paths:
            self.git("add", "-f", *paths)
        run(
            self.repo,
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--quiet",
            "-m",
            subject,
            "-m",
            f"Dev-Record: {record_id}",
        )
        return self.git("rev-parse", "HEAD").stdout.strip()

    def test_dev_start_creates_a_valid_template_record(self) -> None:
        result = self.workflow(
            "start",
            "--title",
            "Template creation probe",
            "--type",
            "workflow",
            "--risk",
            "medium",
        )
        relative = result.stdout.strip().splitlines()[-1]
        path = self.repo / relative
        self.assertTrue(path.is_file())
        created = path.read_text(encoding="utf-8")
        self.assertIn("TODO:", created)
        self.assertIn("benchmark_phase: not-applicable", created)
        self.assertIn("benchmark_failure_gate: clear", created)
        self.assertIn("benchmark_focused_commit: pending", created)
        self.assertIn("benchmark_complete_smoke_commit: pending", created)
        self.assertIn("benchmark_candidate_commit: pending", created)
        self.assertEqual(self.active.read_text(encoding="utf-8").strip(), relative)
        checked = self.workflow("check")
        self.assertIn("PASS: active development record", checked.stdout)
        finalized = self.workflow("finalize", "--record", path.stem, check=False)
        self.assertNotEqual(finalized.returncode, 0)
        self.assertIn("TODO/TBD", finalized.stdout)

    def test_record_schema_rejects_missing_frontmatter_section_result_and_risk(self) -> None:
        record_id = "DR-20260713-901-invalid-schema"
        path = self.record_path(record_id)
        valid = record_text(record_id, self.base, status="accepted")
        cases = {
            "frontmatter": (valid.removeprefix("---\n"), "frontmatter"),
            "section": (valid.replace("# Safety and final state", "# Removed safety section"), "Safety and final state"),
            "risk_section": (
                valid.replace("# Risks and follow-up", "# Removed risks section"),
                "Risks and follow-up",
            ),
            "missing_result": (
                valid.replace(
                    "| temporary workflow assertion | `pass` | Temporary-repository fixture completed. |\n",
                    "",
                ),
                "validation table has no command rows",
            ),
            "result": (valid.replace("| `pass` |", "| `unfinished` |"), "invalid final validation result"),
            "risk": (valid.replace("risk_level: low", "risk_level: impossible"), "invalid risk_level"),
        }
        for name, (content, expected) in cases.items():
            with self.subTest(name=name):
                path.write_text(content, encoding="utf-8")
                result = self.workflow("check", "--record", record_id, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stdout)
        path.write_text(
            valid.replace(
                "The record exists only to exercise repository workflow enforcement.",
                "The record documents the literal TODO: sentinel without retaining a template placeholder.",
            ),
            encoding="utf-8",
        )
        narrative = self.workflow("check", "--record", record_id)
        self.assertIn("PASS", narrative.stdout)

    def test_duplicate_ids_status_trailers_and_missing_record_are_rejected(self) -> None:
        duplicate_record_path = self.record_path("DR-20260713-901-duplicate-record-alias")
        duplicate_record_path.write_text(
            record_text(FIXTURE_RECORD, self.base), encoding="utf-8"
        )
        duplicate_record = self.workflow("check", "--all", check=False)
        self.assertNotEqual(duplicate_record.returncode, 0)
        self.assertIn("duplicate record_id", duplicate_record.stdout)
        duplicate_record_path.unlink()

        duplicate_id = "DR-20260713-902-duplicate-correction"
        self.write_record(
            duplicate_id,
            corrections=[
                ("same-correction", "none-with-reason; first occurrence is not promoted."),
                ("same-correction", "none-with-reason; duplicate occurrence is invalid."),
            ],
        )
        duplicate = self.workflow("check", "--record", duplicate_id, check=False)
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertIn("duplicate correction_id", duplicate.stdout)
        self.record_path(duplicate_id).unlink()

        bad_status = "DR-20260713-903-invalid-status"
        self.write_record(bad_status)
        path = self.record_path(bad_status)
        path.write_text(
            path.read_text(encoding="utf-8").replace("status: in_progress", "status: reviewing"),
            encoding="utf-8",
        )
        invalid = self.workflow("check", "--record", bad_status, check=False)
        self.assertNotEqual(invalid.returncode, 0)
        self.assertIn("invalid status", invalid.stdout)
        path.unlink()

        self.activate(FIXTURE_RECORD)
        message = self.repo / "duplicate-message.txt"
        message.write_text(
            f"subject\n\nDev-Record: {FIXTURE_RECORD}\nDev-Record: {FIXTURE_RECORD}\n",
            encoding="utf-8",
        )
        trailers = self.workflow("commit-msg", str(message), check=False)
        self.assertNotEqual(trailers.returncode, 0)
        self.assertIn("expected exactly one", trailers.stdout)

        message.write_text("subject\n\nDev-Record: not-a-valid-record\n", encoding="utf-8")
        malformed = self.workflow("commit-msg", str(message), check=False)
        self.assertNotEqual(malformed.returncode, 0)
        self.assertIn("expected exactly one valid", malformed.stdout)

        message.write_text(
            f"subject\n\ndev-record: {FIXTURE_RECORD}\n", encoding="utf-8"
        )
        wrong_case = self.workflow("commit-msg", str(message), check=False)
        self.assertNotEqual(wrong_case.returncode, 0)
        self.assertIn("expected exactly one valid", wrong_case.stdout)

        message.write_text(
            f"subject\n\n```text\nDev-Record: {FIXTURE_RECORD}\n```\n",
            encoding="utf-8",
        )
        self.workflow("prepare-commit-msg", str(message))
        self.assertEqual(message.read_text(encoding="utf-8").count("Dev-Record:"), 2)
        parsed_footer = self.workflow("commit-msg", str(message))
        self.assertEqual(parsed_footer.returncode, 0)

        if self.active.exists():
            self.active.unlink()
        missing_id = "DR-20260713-999-record-does-not-exist"
        (self.repo / "missing-record.txt").write_text("missing\n", encoding="utf-8")
        self.commit_without_hooks("test: missing record association", missing_id, "missing-record.txt")
        missing = self.workflow("check", "--range", f"{self.base}..HEAD", check=False)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("referenced record does not exist", missing.stdout)

    def test_pre_commit_blocks_without_an_active_record(self) -> None:
        self.install_hooks()
        (self.repo / "unrecorded.txt").write_text("unrecorded\n", encoding="utf-8")
        self.git("add", "-f", "unrecorded.txt")
        result = self.git("commit", "-m", "test: unrecorded change", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no active development record", result.stdout)
        self.assertEqual(self.git("rev-parse", "HEAD").stdout.strip(), self.base)

    def test_multiple_commits_share_one_active_record(self) -> None:
        record_id = "DR-20260713-904-multi-commit"
        self.write_record(record_id)
        self.activate(record_id)
        self.install_hooks()

        (self.repo / "first.txt").write_text("first\n", encoding="utf-8")
        self.git("add", "-f", str(self.record_path(record_id).relative_to(self.repo)), "first.txt")
        self.git("commit", "-m", "test: first recorded change")
        first = self.git("rev-parse", "HEAD").stdout.strip()

        (self.repo / "second.txt").write_text("second\n", encoding="utf-8")
        self.git("add", "-f", "second.txt")
        self.git("commit", "-m", "test: second recorded change")
        second = self.git("rev-parse", "HEAD").stdout.strip()

        self.assertNotEqual(first, second)
        for commit in (first, second):
            message = self.git("show", "-s", "--format=%B", commit).stdout
            self.assertEqual(message.count(f"Dev-Record: {record_id}"), 1)
        checked = self.workflow("check", "--range", f"{self.base}..HEAD")
        self.assertIn("PASS", checked.stdout)

    def test_pull_request_gate_requires_the_final_record_to_be_accepted(self) -> None:
        record_id = "DR-20260713-905-accepted-gate"
        self.write_record(record_id)
        self.activate(record_id)
        self.install_hooks()

        (self.repo / "gate.txt").write_text("in progress\n", encoding="utf-8")
        self.git("add", "-f", str(self.record_path(record_id).relative_to(self.repo)), "gate.txt")
        self.git("commit", "-m", "test: in-progress PR commit")
        rejected = self.workflow(
            "check",
            "--range",
            f"{self.base}..HEAD",
            "--require-accepted",
            check=False,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("range head record is not accepted", rejected.stdout)

        unfinished = self.workflow("finalize", "--record", record_id, check=False)
        self.assertNotEqual(unfinished.returncode, 0)
        self.assertIn("Completion still describes unfinished work", unfinished.stdout)
        record_path = self.record_path(record_id)
        record_path.write_text(
            record_path.read_text(encoding="utf-8").replace(
                "The temporary workflow fixture remains in progress.",
                "Acceptance criteria and temporary-repository validation are complete.",
            ),
            encoding="utf-8",
        )
        finalized = self.workflow("finalize", "--record", record_id)
        self.assertIn("PASS: finalized", finalized.stdout)
        self.assertIn("status: accepted", self.record_path(record_id).read_text(encoding="utf-8"))
        self.git("add", str(self.record_path(record_id).relative_to(self.repo)))
        self.git("commit", "-m", "test: accept PR record")
        accepted = self.workflow(
            "check",
            "--range",
            f"{self.base}..HEAD",
            "--require-accepted",
        )
        self.assertIn("PASS", accepted.stdout)
        self.assertFalse(self.active.exists())

        accepted_base = self.git("rev-parse", "HEAD").stdout.strip()
        (self.repo / "reused-record.txt").write_text("must use a new record\n", encoding="utf-8")
        self.commit_without_hooks(
            "test: reject reuse of a base accepted record",
            record_id,
            "reused-record.txt",
        )
        same_pr_reuse = self.workflow(
            "check",
            "--range",
            f"{self.base}..HEAD",
            "--require-accepted",
            check=False,
        )
        self.assertNotEqual(same_pr_reuse.returncode, 0)
        self.assertIn("was already closed by", same_pr_reuse.stdout)
        reused = self.workflow(
            "check",
            "--range",
            f"{accepted_base}..HEAD",
            "--require-accepted",
            check=False,
        )
        self.assertNotEqual(reused.returncode, 0)
        self.assertIn("terminal record already exists on range base", reused.stdout)

    def test_pr_gate_rejects_an_unreferenced_in_progress_record(self) -> None:
        accepted_id = "DR-20260713-913-referenced-accepted"
        orphan_id = "DR-20260713-914-unreferenced-in-progress"
        self.write_record(accepted_id, status="accepted")
        self.write_record(orphan_id)
        (self.repo / "orphan-record.txt").write_text("orphan\n", encoding="utf-8")
        self.commit_without_hooks(
            "test: reject unaccepted touched record",
            accepted_id,
            str(self.record_path(accepted_id).relative_to(self.repo)),
            str(self.record_path(orphan_id).relative_to(self.repo)),
            "orphan-record.txt",
        )
        rejected = self.workflow(
            "check",
            "--range",
            f"{self.base}..HEAD",
            "--require-accepted",
            check=False,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("record is not accepted", rejected.stdout)

    def test_pre_push_hook_validates_the_git_stdin_protocol(self) -> None:
        record_id = "DR-20260713-912-pre-push-protocol"
        self.write_record(record_id)
        (self.repo / "pre-push.txt").write_text("pre-push\n", encoding="utf-8")
        local_sha = self.commit_without_hooks(
            "test: pre-push protocol",
            record_id,
            str(self.record_path(record_id).relative_to(self.repo)),
            "pre-push.txt",
        )
        line = f"refs/heads/observability {local_sha} refs/heads/observability {self.base}\n"
        result = run(
            self.repo,
            "./.githooks/pre-push",
            input_text=line,
        )
        self.assertIn("PASS: validated 1 pushed commit ranges", result.stdout)

    def test_merge_and_cutover_commits_are_exempt(self) -> None:
        cutoff_parent = self.git("rev-parse", f"{CUTOVER}^").stdout.strip()
        cutover = self.workflow("check", "--range", f"{cutoff_parent}..{CUTOVER}")
        self.assertIn("PASS", cutover.stdout)

        main_branch = self.git("branch", "--show-current").stdout.strip()
        self.git("checkout", "-q", "-b", "workflow-feature")
        (self.repo / "feature.txt").write_text("feature\n", encoding="utf-8")
        self.commit_without_hooks("test: valid feature parent", FIXTURE_RECORD, "feature.txt")
        self.git("checkout", "-q", main_branch)
        (self.repo / "main.txt").write_text("main\n", encoding="utf-8")
        self.commit_without_hooks("test: valid main parent", FIXTURE_RECORD, "main.txt")
        run(
            self.repo,
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "merge",
            "--quiet",
            "--no-ff",
            "workflow-feature",
            "-m",
            "custom merge message without a trailer",
        )
        merged = self.workflow("check", "--range", f"{self.base}..HEAD")
        self.assertIn("PASS", merged.stdout)

    def test_heartbeat_requires_promotion_after_three_task_records(self) -> None:
        ids = [
            "DR-20260713-906-repeat-one",
            "DR-20260713-907-repeat-two",
            "DR-20260713-908-repeat-three",
        ]
        for record_id in ids:
            self.write_record(
                record_id,
                corrections=[
                    (
                        "repeatable-workflow-error",
                        "none-with-reason; promotion has not been selected yet.",
                    )
                ],
            )
        due = self.workflow("heartbeat", check=False)
        self.assertNotEqual(due.returncode, 0)
        self.assertIn("corrections require promotion", due.stdout)

        self.write_record(
            ids[-1],
            corrections=[
                (
                    "repeatable-workflow-error",
                    "test; scripts/tests/test_development_workflow.py covers the recurrence.",
                )
            ],
        )
        promoted = self.workflow("heartbeat")
        self.assertIn("promoted=yes", promoted.stdout)

    def test_hook_installer_refuses_custom_path_without_force(self) -> None:
        self.git("config", "--local", "core.hooksPath", "custom-hooks")
        refused = self.install_hooks(check=False)
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("refusing to replace", refused.stdout)
        self.assertEqual(
            self.git("config", "--local", "--get", "core.hooksPath").stdout.strip(),
            "custom-hooks",
        )
        forced = self.install_hooks(force="1")
        self.assertIn("PASS", forced.stdout)
        self.assertEqual(
            self.git("config", "--local", "--get", "core.hooksPath").stdout.strip(),
            ".githooks",
        )

    def test_staged_record_is_validated_instead_of_only_the_worktree_copy(self) -> None:
        record_id = "DR-20260713-909-index-validation"
        valid = record_text(record_id, self.base)
        path = self.record_path(record_id)
        path.write_text("not valid frontmatter\n", encoding="utf-8")
        self.activate(record_id)
        self.git("add", str(path.relative_to(self.repo)))
        path.write_text(valid, encoding="utf-8")

        result = self.workflow("check", "--staged", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("frontmatter", result.stdout)

    def test_post_commit_only_clears_the_matching_active_pointer(self) -> None:
        accepted_id = "DR-20260713-910-accepted-pointer"
        other_id = "DR-20260713-911-other-pointer"
        self.write_record(accepted_id, status="accepted")
        self.write_record(other_id)
        self.commit_without_hooks(
            "test: accepted record commit",
            accepted_id,
            str(self.record_path(accepted_id).relative_to(self.repo)),
            str(self.record_path(other_id).relative_to(self.repo)),
        )

        self.activate(other_id)
        self.workflow("post-commit")
        self.assertTrue(self.active.is_file())
        self.assertIn(other_id, self.active.read_text(encoding="utf-8"))

        self.activate(accepted_id)
        self.workflow("post-commit")
        self.assertFalse(self.active.exists())

    def test_prepare_commit_msg_accepts_amend_commit_object(self) -> None:
        self.activate(FIXTURE_RECORD)
        message = self.repo / "amend-message.txt"
        message.write_text("test: amend existing commit\n", encoding="utf-8")

        result = self.workflow(
            "prepare-commit-msg", str(message), "commit", "HEAD"
        )

        self.assertEqual(result.returncode, 0)
        self.assertEqual(message.read_text(encoding="utf-8").count("Dev-Record:"), 1)

    def test_post_commit_preserves_pointer_for_modified_accepted_record(self) -> None:
        record_id = "DR-20260713-912-modified-accepted-pointer"
        path = self.write_record(record_id, status="accepted")
        self.commit_without_hooks(
            "test: accepted record before amendment",
            record_id,
            str(path.relative_to(self.repo)),
        )
        self.activate(record_id)
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                "title: Temporary workflow fixture",
                "title: Temporary workflow fixture with amendment",
            ),
            encoding="utf-8",
        )

        self.workflow("post-commit")

        self.assertTrue(self.active.is_file())
        self.assertIn(record_id, self.active.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
