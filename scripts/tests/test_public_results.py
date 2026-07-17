#!/usr/bin/env python3
"""Unit tests for sanitized public benchmark-result publication."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/dev/public_results.py"
SPEC = importlib.util.spec_from_file_location("public_results", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
public_results = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = public_results
SPEC.loader.exec_module(public_results)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_tsv(path: Path, header: tuple[str, ...], rows: list[dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream, fieldnames=header, delimiter="\t", lineterminator="\n"
        )
        writer.writeheader()
        writer.writerows(rows)


def metric_columns(metrics: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(
        f"{metric}_{suffix}"
        for metric in metrics
        for suffix in ("p50", "p95", "p99", "cv")
    )


INTERNAL_METRICS = ("throughput_value", "latency_p99_ns")
INTERNAL_HEADER = (
    *public_results.SUMMARY_ID_COLUMNS,
    "stability",
    *metric_columns(INTERNAL_METRICS),
)
SYSDIG_METRICS = (
    "throughput_value",
    "latency_p99_us",
    "capture_drops",
    "oracle_success_ratio",
)
SYSDIG_HEADER = (
    *public_results.SUMMARY_ID_COLUMNS,
    "conclusion",
    *metric_columns(SYSDIG_METRICS),
)


class EvidenceFixture:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.internal = root / "internal"
        self.sysdig = root / "sysdig"
        self.output = root / "public"
        self.readme_en = root / "README.md"
        self.readme_zh = root / "README.zh-CN.md"
        self.internal.mkdir()
        self.sysdig.mkdir()
        self.readme_en.write_text(
            "# Project\n\n"
            + public_results.README_BEGIN
            + "\nplaceholder\n"
            + public_results.README_END
            + "\n",
            encoding="utf-8",
        )
        self.readme_zh.write_text(
            "# 项目\n\n"
            + public_results.README_BEGIN
            + "\n占位\n"
            + public_results.README_END
            + "\n",
            encoding="utf-8",
        )
        self.write_internal()
        self.write_sysdig()

    @staticmethod
    def summary_metric_values(
        metrics: tuple[str, ...], values: dict[str, object]
    ) -> dict[str, object]:
        result: dict[str, object] = {}
        for metric in metrics:
            value = values.get(metric, "")
            for suffix in ("p50", "p95", "p99"):
                result[f"{metric}_{suffix}"] = value
            result[f"{metric}_cv"] = "" if value == "" else "0.01"
        return result

    def write_internal(self) -> None:
        manifest = {
            "schema": public_results.INTERNAL_MANIFEST_SCHEMA,
            "suite": "lua-overhead",
            "status": "completed",
            "evidence_class": "formal",
            "accepted_baseline_eligible": True,
            "repository": {
                "commit": "1" * 40,
                "dirty": False,
                "path": "/home/private/nodrop_bpf",
            },
            "configuration": {
                "modes": list(public_results.INTERNAL_MODES),
                "workloads": list(public_results.INTERNAL_WORKLOADS),
                "repeats": 10,
                "seed": 20260713,
                "smoke": False,
                "capture_scope": "targeted-workload",
            },
            "environment_fingerprint": "a" * 64,
            "cleanup_errors": [],
            "final_module_loaded": False,
            "environment": {
                "kernel": "6.8.0-124-generic",
                "machine": "x86_64",
                "vm": "nodrop-perf-68",
                "cpu_model": "Test CPU",
                "logical_cpus": 4,
                "mem_total_kib": 8 * 1024 * 1024,
                "toolchain": {
                    "cc": "cc 13.3.0",
                    "cmake": "cmake 3.28.3",
                    "python": "Python 3.12.3",
                },
                "storage": {
                    "path": "/srv/kernel-module-lab/private-results",
                    "fstype": "ext4",
                    "total_bytes": 64 * 1024**3,
                },
            },
        }
        write_json(self.internal / "manifest.json", manifest)
        source = {
            "schema": "nodrop.benchmark.source-snapshot/v1",
            "source_commit": "1" * 40,
            "source_dirty": False,
            "source_snapshot_sha256": "b" * 64,
        }
        write_json(self.internal / "source-snapshot.json", source)
        rows: list[dict[str, object]] = []
        for workload_index, workload in enumerate(public_results.INTERNAL_WORKLOADS):
            baseline_throughput = 1000 + workload_index * 100
            baseline_latency = 100000 + workload_index * 10000
            for mode_index, mode in enumerate(public_results.INTERNAL_MODES):
                throughput = baseline_throughput * (1 if mode_index == 0 else 0.80 - mode_index * 0.05)
                latency = baseline_latency * (1 if mode_index == 0 else 1.05 + mode_index * 0.05)
                row: dict[str, object] = {
                    "suite": "lua-overhead",
                    "workload": workload,
                    "mode": mode,
                    "comparability": "targeted-workload",
                    "throughput_metric": "io_ops_per_sec",
                    "runs_requested": 10,
                    "attempts": 10,
                    "runs_ok": 10,
                    "runs_failed": 0,
                    "stability": "conclusive",
                }
                row.update(
                    self.summary_metric_values(
                        INTERNAL_METRICS,
                        {
                            "throughput_value": throughput,
                            "latency_p99_ns": latency,
                        },
                    )
                )
                rows.append(row)
        write_tsv(self.internal / "summary.tsv", INTERNAL_HEADER, rows)
        self.refresh_internal_attestation()

    def refresh_internal_attestation(self) -> None:
        source = json.loads((self.internal / "source-snapshot.json").read_text())
        attestation = {
            "schema": public_results.INTERNAL_ATTESTATION_SCHEMA,
            "status": "accepted",
            "environment_fingerprint": json.loads(
                (self.internal / "manifest.json").read_text()
            )["environment_fingerprint"],
            "manifest_sha256": sha256(self.internal / "manifest.json"),
            "summary_sha256": sha256(self.internal / "summary.tsv"),
            "source_snapshot_evidence_sha256": sha256(
                self.internal / "source-snapshot.json"
            ),
            "source_snapshot_sha256": source["source_snapshot_sha256"],
        }
        write_json(self.internal / "runner-attestation.json", attestation)

    def write_sysdig(self) -> None:
        manifest = {
            "schema": public_results.SYSDIG_MANIFEST_SCHEMA,
            "suite": "sysdig-comparison",
            "status": "completed",
            "conclusion": "conclusive",
            "source_commit": "1" * 40,
            "source_dirty": False,
            "source_clean": True,
            "source_snapshot_sha256": "c" * 64,
            "environment_fingerprint": "d" * 64,
            "kernel": "6.8.0-124-generic",
            "machine": "x86_64",
            "vm_name": "nodrop-compare-68",
            "smoke": False,
            "repeats": 10,
            "seed": 20260713,
            "case_retries": 0,
            "modes": list(public_results.SYSDIG_MODES),
            "workloads": list(public_results.SYSDIG_WORKLOADS),
            "snaplen": 80,
            "capture_scope": "system-global",
            "sysdig_provision": {
                "evidence": "sysdig-provision.json",
                "sha256": "e" * 64,
                "schema": "nodrop.benchmark.sysdig-provision/v2",
                "version": "0.41.4",
                "source_commit": "7f09646f010f257f3854bc7a6cfbf432c85897d3",
            },
            "accepted_baseline_eligible": True,
            "cleanup_errors": [],
            "final_module_loaded": False,
            "raw_capture_cleanup": {
                "disposition": public_results.SYSDIG_RAW_REMOVED_STATUS,
                "files": 2,
                "bytes": 30,
            },
            "host_environment": {"private_root": "/root/private"},
        }
        write_json(self.sysdig / "manifest.json", manifest)
        rows: list[dict[str, object]] = []
        for workload_index, workload in enumerate(public_results.SYSDIG_WORKLOADS):
            baseline_throughput = 2000 + workload_index * 100
            baseline_latency = 100 + workload_index * 10
            for mode_index, mode in enumerate(public_results.SYSDIG_MODES):
                is_baseline = mode == "baseline"
                throughput = baseline_throughput * (
                    1 if is_baseline else 0.90 - (mode_index - 1) * 0.05
                )
                latency = baseline_latency * (
                    1 if is_baseline else 1.10 + (mode_index - 1) * 0.05
                )
                oracle = ""
                if workload == "common_event_oracle" and not is_baseline:
                    oracle = {"nodrop-global": 1, "sysdig-kmod": 0.999, "sysdig-modern-bpf": 0.998}[mode]
                drops = "" if is_baseline else {"nodrop-global": 0, "sysdig-kmod": 1, "sysdig-modern-bpf": 2}[mode]
                row: dict[str, object] = {
                    "suite": "sysdig-comparison",
                    "workload": workload,
                    "mode": mode,
                    "comparability": "system-global",
                    "throughput_metric": "requests_per_sec",
                    "runs_requested": 10,
                    "attempts": 10,
                    "runs_ok": 10,
                    "runs_failed": 0,
                    "conclusion": "conclusive",
                }
                row.update(
                    self.summary_metric_values(
                        SYSDIG_METRICS,
                        {
                            "throughput_value": throughput,
                            "latency_p99_us": latency,
                            "capture_drops": drops,
                            "oracle_success_ratio": oracle,
                        },
                    )
                )
                rows.append(row)
        write_tsv(self.sysdig / "summary.tsv", SYSDIG_HEADER, rows)
        summary_header, summary_rows = public_results.read_tsv(
            self.sysdig / "summary.tsv"
        )
        _, sanitized = public_results.validate_summary(
            header=summary_header,
            rows=summary_rows,
            suite="sysdig-comparison",
            modes=public_results.SYSDIG_MODES,
            workloads=public_results.SYSDIG_WORKLOADS,
            comparability="system-global",
            conclusion_column="conclusion",
            repeats=10,
            required_metrics=(
                "throughput_value_p50",
                "latency_p99_us_p50",
                "capture_drops_p50",
                "oracle_success_ratio_p50",
            ),
        )
        comparisons = public_results.build_public_comparisons(
            sanitized,
            modes=public_results.SYSDIG_MODES,
            workloads=public_results.SYSDIG_WORKLOADS,
            latency_metric="latency_p99_us",
            include_completeness=True,
        )
        source_comparisons = [dict(row, notes="private native paths omitted") for row in comparisons]
        write_tsv(
            self.sysdig / "comparisons.tsv",
            public_results.SYSDIG_SOURCE_COMPARISON_COLUMNS,
            source_comparisons,
        )

        oracle_rows: list[dict[str, object]] = []
        for mode in public_results.SYSDIG_MODES[1:]:
            for run_idx in range(1, 11):
                if mode == "nodrop-global":
                    matched, missing, drops = 40000, 0, 0
                elif mode == "sysdig-kmod":
                    matched, missing, drops = 39960, 40, 1
                else:
                    matched, missing, drops = 39920, 80, 2
                oracle_rows.append(
                    {
                        "phase": "measured",
                        "mode": mode,
                        "run_idx": run_idx,
                        "attempt": 1,
                        "status": "ok",
                        "error": "",
                        "expected": 40000,
                        "observed": matched,
                        "matched": matched,
                        "duplicates": 0,
                        "missing": missing,
                        "unexpected": 0,
                        "success_ratio": matched / 40000,
                        "self_reported_drops": drops,
                        "capture_sha256": hashlib.sha256(
                            f"capture-{mode}-{run_idx}".encode()
                        ).hexdigest(),
                        "canonical_sha256": hashlib.sha256(
                            f"canonical-{mode}-{run_idx}".encode()
                        ).hexdigest(),
                        "case_dir": f"cases/private-{mode}-{run_idx}",
                    }
                )
        write_tsv(
            self.sysdig / "common_event_oracle.tsv",
            public_results.SYSDIG_ORACLE_COLUMNS,
            oracle_rows,
        )
        self.write_sysdig_artifact_manifest()
        self.refresh_sysdig_attestation()

    def write_sysdig_artifact_manifest(self) -> None:
        files: list[dict[str, object]] = []
        removals: list[dict[str, object]] = []
        captures = (
            ("nodrop", "nodrop-raw", "capture.buf", b"n" * 10),
            ("sysdig", "sysdig-scap", "capture.scap", b"s" * 20),
        )
        for case_name, role, filename, raw_data in captures:
            case_dir = self.sysdig / "cases" / case_name
            case_dir.mkdir(parents=True, exist_ok=True)
            relative = (
                Path("cases") / case_name / "raw" / filename
                if role == "nodrop-raw"
                else Path("cases") / case_name / filename
            )
            digest = hashlib.sha256(raw_data).hexdigest()
            inventory = [{"path": filename, "bytes": len(raw_data), "sha256": digest}]
            verification = case_dir / "capture.verification.json"
            write_json(verification, {"first": inventory, "second": inventory})
            verification_relative = verification.relative_to(self.sysdig).as_posix()
            files.append(
                {
                    "role": "capture-verification",
                    "path": verification_relative,
                    "bytes": verification.stat().st_size,
                    "sha256": sha256(verification),
                    "retained": "yes",
                }
            )
            files.append(
                {
                    "role": role,
                    "path": relative.as_posix(),
                    "bytes": len(raw_data),
                    "sha256": digest,
                    "retained": public_results.SYSDIG_RAW_REMOVED_STATUS,
                }
            )
            removals.append(
                {
                    "path": relative.as_posix(),
                    "bytes": len(raw_data),
                    "sha256": digest,
                    "status": public_results.SYSDIG_RAW_REMOVED_STATUS,
                    "verification": verification_relative,
                }
            )
        write_json(
            self.sysdig / "artifact_manifest.json",
            {
                "schema": public_results.SYSDIG_ARTIFACT_MANIFEST_SCHEMA,
                "suite": "sysdig-comparison",
                "files": files,
                "raw_removals": removals,
            },
        )

    def refresh_sysdig_attestation(self) -> None:
        manifest = json.loads((self.sysdig / "manifest.json").read_text())
        attestation = {
            "schema": public_results.SYSDIG_ATTESTATION_SCHEMA,
            "status": "accepted",
            "run_id": "20260715T000000Z-deadbee",
            "environment_fingerprint": manifest["environment_fingerprint"],
            "source_snapshot_sha256": manifest["source_snapshot_sha256"],
            "sysdig_provision": {
                "manifest_sha256": manifest["sysdig_provision"]["sha256"],
                "version": "0.41.4",
                "source_commit": "7f09646f010f257f3854bc7a6cfbf432c85897d3",
            },
            "raw_capture_cleanup": {
                "status": public_results.SYSDIG_RAW_REMOVED_STATUS,
                "files": 2,
                "bytes": 30,
                "artifact_manifest_sha256": sha256(
                    self.sysdig / "artifact_manifest.json"
                ),
            },
            "cleanup": {
                "raw_captures": True,
                "host_safety": True,
                "vm_reverted": True,
            },
            "manifest_sha256": sha256(self.sysdig / "manifest.json"),
            "summary_sha256": sha256(self.sysdig / "summary.tsv"),
            "comparisons_sha256": sha256(self.sysdig / "comparisons.tsv"),
            "common_event_oracle_sha256": sha256(
                self.sysdig / "common_event_oracle.tsv"
            ),
            "artifact_manifest_sha256": sha256(
                self.sysdig / "artifact_manifest.json"
            ),
        }
        write_json(self.sysdig / "runner-attestation.json", attestation)

    def publish(self) -> None:
        with mock.patch.object(
            public_results,
            "canonical_accepted_fingerprints",
            return_value=("a" * 64, "d" * 64),
        ):
            public_results.publish(
                self.internal,
                self.sysdig,
                self.output,
                self.readme_en,
                self.readme_zh,
                False,
            )


class PublicResultsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.fixture = EvidenceFixture(Path(self.tempdir.name))

    def tearDown(self) -> None:
        self.tempdir.cleanup()

    def test_publish_is_sanitized_deterministic_and_checkable(self) -> None:
        self.fixture.publish()
        first = {
            path.relative_to(self.fixture.output).as_posix(): path.read_bytes()
            for path in self.fixture.output.rglob("*")
            if path.is_file()
        }
        self.fixture.publish()
        second = {
            path.relative_to(self.fixture.output).as_posix(): path.read_bytes()
            for path in self.fixture.output.rglob("*")
            if path.is_file()
        }
        self.assertEqual(first, second)
        public_results.check(
            self.fixture.output,
            self.fixture.readme_en,
            self.fixture.readme_zh,
            False,
        )
        combined = b"\n".join(second.values()).decode("utf-8")
        for private in ("/home/private", "/srv/kernel-module-lab", "/root/private"):
            self.assertNotIn(private, combined)
        self.assertIn("<svg", combined)
        self.assertNotIn("<image", combined)
        sysdig_header, _ = public_results.read_tsv(
            self.fixture.output / "sysdig-comparison/summary.tsv"
        )
        self.assertFalse(
            any(column.startswith("capture_success_ratio_") for column in sysdig_header)
        )
        self.assertIn("Accepted performance results", self.fixture.readme_en.read_text())
        self.assertIn("已验收性能结果", self.fixture.readme_zh.read_text())
        self.assertIn(
            "fully validated formal benchmark series",
            (self.fixture.output / "README.md").read_text(),
        )
        self.assertIn(
            "通过完整认证的正式 benchmark series",
            (self.fixture.output / "README.zh-CN.md").read_text(),
        )

    def test_publish_accepts_nested_lua_run_from_the_same_source_commit(self) -> None:
        commit = "1" * 40
        run_id = "20260715T000000Z-f0ff224"
        nested = (
            self.fixture.root
            / "lua-overhead"
            / "accepted-runs"
            / commit
            / run_id
        )
        nested.parent.mkdir(parents=True)
        self.fixture.internal.rename(nested)
        self.fixture.internal = nested

        self.fixture.publish()

        environment = json.loads(
            (self.fixture.output / "environment.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            environment["internal_overhead"]["source"]["commit"], commit
        )
        self.assertTrue((self.fixture.output / "internal-overhead/summary.tsv").is_file())

    def test_publish_uses_canonical_complete_acceptance_functions(self) -> None:
        validator = mock.Mock()
        validator.accepted_baseline_fingerprint.return_value = "a" * 64
        validator.accepted_sysdig_series_fingerprint.return_value = "d" * 64
        with mock.patch.object(
            public_results, "load_canonical_benchmark_validator", return_value=validator
        ):
            public_results.publish(
                self.fixture.internal,
                self.fixture.sysdig,
                self.fixture.output,
                self.fixture.readme_en,
                self.fixture.readme_zh,
                False,
            )
        validator.accepted_baseline_fingerprint.assert_called_once_with(
            self.fixture.internal / "manifest.json"
        )
        validator.accepted_sysdig_series_fingerprint.assert_called_once_with(
            self.fixture.sysdig
        )

    def test_canonical_acceptance_rejection_blocks_publication(self) -> None:
        validator = mock.Mock()
        validator.accepted_baseline_fingerprint.side_effect = RuntimeError(
            "missing Host restoration evidence"
        )
        with mock.patch.object(
            public_results, "load_canonical_benchmark_validator", return_value=validator
        ):
            with self.assertRaisesRegex(
                public_results.PublicationError,
                "canonical internal accepted-baseline.*Host restoration",
            ):
                public_results.publish(
                    self.fixture.internal,
                    self.fixture.sysdig,
                    self.fixture.output,
                    self.fixture.readme_en,
                    self.fixture.readme_zh,
                    False,
                )
        self.assertFalse(self.fixture.output.exists())
        validator.accepted_sysdig_series_fingerprint.assert_not_called()

    def test_public_result_path_is_trackable_but_raw_captures_are_ignored(self) -> None:
        public_readme = "results/linux-6.8-x86_64/README.md"
        raw_capture = "results/linux-6.8-x86_64/sysdig-comparison/case.scap"
        transient = "results-local"

        public_check = subprocess.run(
            ["git", "check-ignore", "--no-index", public_readme],
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.assertEqual(public_check.returncode, 1, public_check.stdout + public_check.stderr)

        for ignored in (raw_capture, transient):
            check = subprocess.run(
                ["git", "check-ignore", "--no-index", ignored],
                cwd=ROOT,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)

    def test_publish_regenerates_public_bundle_document_pages(self) -> None:
        self.fixture.output.mkdir()
        (self.fixture.output / "README.md").write_text(
            "# Public evidence\n", encoding="utf-8"
        )
        (self.fixture.output / "README.zh-CN.md").write_text(
            "# 公开证据\n", encoding="utf-8"
        )
        self.fixture.publish()
        english = (self.fixture.output / "README.md").read_text()
        chinese = (self.fixture.output / "README.zh-CN.md").read_text()
        self.assertNotEqual(english, "# Public evidence\n")
        self.assertNotEqual(chinese, "# 公开证据\n")
        self.assertIn("## Accepted sources", english)
        self.assertIn("## 已验收来源", chinese)
        self.assertNotIn("No release-facing series has been published", english)
        self.assertNotIn("还没有发布正式 series", chinese)

    def test_sysdig_direct_rows_do_not_collide_with_baseline_rows(self) -> None:
        self.fixture.publish()
        _, rows = public_results.read_tsv(
            self.fixture.output / "sysdig-comparison/comparisons.tsv"
        )
        comparison_kinds = {row["comparison"] for row in rows}
        self.assertEqual(
            comparison_kinds, {"versus-baseline", "sysdig-versus-nodrop"}
        )
        keys = {
            (
                row["comparison"],
                row["workload"],
                row["mode"],
                row["reference_mode"],
                row["metric"],
            )
            for row in rows
        }
        self.assertEqual(len(keys), len(rows))

    def test_dirty_internal_source_is_rejected_even_with_matching_hashes(self) -> None:
        manifest_path = self.fixture.internal / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        manifest["repository"]["dirty"] = True
        write_json(manifest_path, manifest)
        self.fixture.refresh_internal_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "source is dirty"):
            self.fixture.publish()

    def test_inconclusive_sysdig_summary_is_rejected(self) -> None:
        summary = self.fixture.sysdig / "summary.tsv"
        text = summary.read_text(encoding="utf-8")
        summary.write_text(text.replace("conclusive", "inconclusive", 1), encoding="utf-8")
        self.fixture.refresh_sysdig_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "inconclusive summary row"):
            self.fixture.publish()

    def test_missing_attested_hash_is_rejected(self) -> None:
        path = self.fixture.sysdig / "runner-attestation.json"
        value = json.loads(path.read_text())
        del value["comparisons_sha256"]
        write_json(path, value)
        with self.assertRaisesRegex(public_results.PublicationError, "missing a hash"):
            self.fixture.publish()

    def test_missing_or_drifted_artifact_manifest_is_rejected(self) -> None:
        artifact = self.fixture.sysdig / "artifact_manifest.json"
        artifact.unlink()
        with self.assertRaisesRegex(
            public_results.PublicationError, "artifact_manifest.json"
        ):
            self.fixture.publish()

        self.fixture.write_sysdig_artifact_manifest()
        self.fixture.refresh_sysdig_attestation()
        artifact.write_text(artifact.read_text(encoding="utf-8") + " ", encoding="utf-8")
        with self.assertRaisesRegex(public_results.PublicationError, "hash mismatch"):
            self.fixture.publish()

    def test_pending_attestation_or_raw_cleanup_is_rejected(self) -> None:
        attestation_path = self.fixture.sysdig / "runner-attestation.json"
        attestation = json.loads(attestation_path.read_text())
        attestation["status"] = "validated-pending-raw-cleanup"
        write_json(attestation_path, attestation)
        with self.assertRaisesRegex(public_results.PublicationError, "not accepted"):
            self.fixture.publish()

        self.fixture.refresh_sysdig_attestation()
        artifact_path = self.fixture.sysdig / "artifact_manifest.json"
        artifact = json.loads(artifact_path.read_text())
        raw_entry = next(
            item
            for item in artifact["files"]
            if item["role"] in public_results.SYSDIG_RAW_ROLES
        )
        raw_entry["retained"] = "delete-pending-after-case-verification"
        write_json(artifact_path, artifact)
        self.fixture.refresh_sysdig_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "pending"):
            self.fixture.publish()

    def test_raw_capture_reappearance_and_uninventoried_raw_are_rejected(self) -> None:
        artifact = json.loads(
            (self.fixture.sysdig / "artifact_manifest.json").read_text()
        )
        raw_entry = next(
            item
            for item in artifact["files"]
            if item["role"] == "nodrop-raw"
        )
        raw_path = self.fixture.sysdig / raw_entry["path"]
        raw_path.parent.mkdir(parents=True, exist_ok=True)
        raw_path.write_bytes(b"n" * 10)
        with self.assertRaisesRegex(public_results.PublicationError, "reappeared"):
            self.fixture.publish()

        raw_path.unlink()
        stray = self.fixture.sysdig / "cases" / "stray.scap"
        stray.write_bytes(b"unexpected")
        with self.assertRaisesRegex(public_results.PublicationError, "native raw capture"):
            self.fixture.publish()

    def test_artifact_manifest_verification_content_is_enforced(self) -> None:
        artifact_path = self.fixture.sysdig / "artifact_manifest.json"
        artifact = json.loads(artifact_path.read_text())
        removal = artifact["raw_removals"][0]
        verification_path = self.fixture.sysdig / removal["verification"]
        verification = json.loads(verification_path.read_text())
        verification["first"][0]["sha256"] = "f" * 64
        verification["second"] = verification["first"]
        write_json(verification_path, verification)
        verification_entry = next(
            item
            for item in artifact["files"]
            if item["path"] == removal["verification"]
        )
        verification_entry["bytes"] = verification_path.stat().st_size
        verification_entry["sha256"] = sha256(verification_path)
        write_json(artifact_path, artifact)
        self.fixture.refresh_sysdig_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "does not bind"):
            self.fixture.publish()

    def test_capture_success_ratio_is_optional_source_only_metadata(self) -> None:
        summary_path = self.fixture.sysdig / "summary.tsv"
        header, rows = public_results.read_tsv(summary_path)
        extra = tuple(
            f"capture_success_ratio_{suffix}"
            for suffix in ("p50", "p95", "p99", "cv")
        )
        expanded: list[dict[str, object]] = []
        for row in rows:
            value = "" if row["mode"] == "baseline" else "1"
            expanded.append(
                {
                    **row,
                    extra[0]: value,
                    extra[1]: value,
                    extra[2]: value,
                    extra[3]: "" if value == "" else "0.01",
                }
            )
        write_tsv(summary_path, (*header, *extra), expanded)
        self.fixture.refresh_sysdig_attestation()
        self.fixture.publish()
        public_header, _ = public_results.read_tsv(
            self.fixture.output / "sysdig-comparison/summary.tsv"
        )
        self.assertTrue(all(column not in public_header for column in extra))

    def test_public_summary_rejects_reintroduced_capture_success_ratio(self) -> None:
        self.fixture.publish()
        summary_path = self.fixture.output / "sysdig-comparison/summary.tsv"
        header, rows = public_results.read_tsv(summary_path)
        changed = [{**row, "capture_success_ratio_p50": "1"} for row in rows]
        write_tsv(summary_path, (*header, "capture_success_ratio_p50"), changed)
        bundle_path = self.fixture.output / "bundle.json"
        bundle = json.loads(bundle_path.read_text())
        bundle["files"]["sysdig-comparison/summary.tsv"] = sha256(summary_path)
        write_json(bundle_path, bundle)
        with self.assertRaisesRegex(public_results.PublicationError, "non-publishable"):
            public_results.check(
                self.fixture.output,
                self.fixture.readme_en,
                self.fixture.readme_zh,
                False,
            )

    def test_missing_attested_identity_or_cleanup_is_rejected(self) -> None:
        path = self.fixture.sysdig / "runner-attestation.json"
        value = json.loads(path.read_text())
        del value["environment_fingerprint"]
        write_json(path, value)
        with self.assertRaisesRegex(public_results.PublicationError, "fingerprint"):
            self.fixture.publish()

        self.fixture.refresh_sysdig_attestation()
        value = json.loads(path.read_text())
        value["cleanup"]["raw_captures"] = False
        write_json(path, value)
        with self.assertRaisesRegex(public_results.PublicationError, "cleanup"):
            self.fixture.publish()

    def test_series_from_different_commits_are_rejected(self) -> None:
        path = self.fixture.sysdig / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["source_commit"] = "2" * 40
        write_json(path, manifest)
        self.fixture.refresh_sysdig_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "same commit"):
            self.fixture.publish()

    def test_oracle_missing_hash_is_rejected(self) -> None:
        path = self.fixture.sysdig / "common_event_oracle.tsv"
        text = path.read_text(encoding="utf-8")
        first_hash = next(
            value for value in text.split("\t") if len(value.strip()) == 64
        ).strip()
        path.write_text(text.replace(first_hash, "", 1), encoding="utf-8")
        self.fixture.refresh_sysdig_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "oracle capture hash"):
            self.fixture.publish()

    def test_private_path_in_public_allowlist_field_is_rejected(self) -> None:
        path = self.fixture.internal / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["environment"]["storage"]["fstype"] = "/root/private-fstype"
        write_json(path, manifest)
        self.fixture.refresh_internal_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "private absolute path"):
            self.fixture.publish()

    def test_secret_like_value_in_public_allowlist_field_is_rejected(self) -> None:
        path = self.fixture.internal / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["environment"]["storage"]["fstype"] = "api_key=do-not-publish"
        write_json(path, manifest)
        self.fixture.refresh_internal_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "secret-like"):
            self.fixture.publish()

    def test_comparison_drift_is_rejected_even_when_rehashed(self) -> None:
        path = self.fixture.sysdig / "comparisons.tsv"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("-0.100000", "-0.200000", 1), encoding="utf-8")
        self.fixture.refresh_sysdig_attestation()
        with self.assertRaisesRegex(public_results.PublicationError, "numeric mismatch"):
            self.fixture.publish()

    def test_check_rejects_bundle_and_readme_drift(self) -> None:
        self.fixture.publish()
        chart = self.fixture.output / "sysdig-comparison/completeness.svg"
        chart.write_text(chart.read_text(encoding="utf-8") + "<!-- drift -->\n")
        with self.assertRaisesRegex(public_results.PublicationError, "hash mismatch"):
            public_results.check(
                self.fixture.output,
                self.fixture.readme_en,
                self.fixture.readme_zh,
                False,
            )

        self.fixture.publish()
        self.fixture.readme_en.write_text(
            self.fixture.readme_en.read_text().replace("0.750×", "9.999×", 1),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(public_results.PublicationError, "README.*drifted"):
            public_results.check(
                self.fixture.output,
                self.fixture.readme_en,
                self.fixture.readme_zh,
                False,
            )

        self.fixture.publish()
        package_readme = self.fixture.output / "README.md"
        package_readme.write_text(
            package_readme.read_text().replace("a" * 64, "f" * 64, 1),
            encoding="utf-8",
        )
        bundle_path = self.fixture.output / "bundle.json"
        bundle = json.loads(bundle_path.read_text())
        bundle["files"]["README.md"] = sha256(package_readme)
        write_json(bundle_path, bundle)
        with self.assertRaisesRegex(
            public_results.PublicationError, "result-package README drifted"
        ):
            public_results.check(
                self.fixture.output,
                self.fixture.readme_en,
                self.fixture.readme_zh,
                False,
            )

    def test_check_rejects_rehashed_oracle_semantic_drift(self) -> None:
        self.fixture.publish()
        oracle = self.fixture.output / "sysdig-comparison/common_event_oracle.tsv"
        header, rows = public_results.read_tsv(oracle)
        changed = [dict(row) for row in rows]
        changed[0]["missing"] = "1"
        write_tsv(oracle, header, changed)
        bundle_path = self.fixture.output / "bundle.json"
        bundle = json.loads(bundle_path.read_text())
        relative = "sysdig-comparison/common_event_oracle.tsv"
        bundle["files"][relative] = sha256(oracle)
        write_json(bundle_path, bundle)
        with self.assertRaisesRegex(public_results.PublicationError, "conservation"):
            public_results.check(
                self.fixture.output,
                self.fixture.readme_en,
                self.fixture.readme_zh,
                False,
            )


if __name__ == "__main__":
    unittest.main()
