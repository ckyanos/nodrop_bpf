#!/usr/bin/env python3
"""Publish and verify a sanitized NoDrop BPF performance-results bundle."""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Iterable, Mapping, Sequence


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_OUTPUT_ROOT = REPO_ROOT / "results/linux-6.8-x86_64"
DEFAULT_README_EN = REPO_ROOT / "README.md"
DEFAULT_README_ZH = REPO_ROOT / "README.zh-CN.md"
CANONICAL_VALIDATOR_PATH = REPO_ROOT / "scripts/lab/validate-benchmark-baseline.py"

INTERNAL_MANIFEST_SCHEMA = "nodrop.benchmark.manifest/v1"
INTERNAL_ATTESTATION_SCHEMA = "nodrop.benchmark.runner-attestation/v2"
SYSDIG_MANIFEST_SCHEMA = "nodrop.benchmark.sysdig-comparison/v1"
SYSDIG_ATTESTATION_SCHEMA = "nodrop.benchmark.sysdig-runner-attestation/v1"
SYSDIG_ARTIFACT_MANIFEST_SCHEMA = (
    "nodrop.benchmark.sysdig-artifact-manifest/v1"
)
PUBLIC_ENVIRONMENT_SCHEMA = "nodrop.public-results.environment/v1"
PUBLIC_BUNDLE_SCHEMA = "nodrop.public-results.bundle/v1"

PUBLIC_PLATFORM = "linux-6.8-x86_64"
PUBLIC_RESULT_PATH = "results/linux-6.8-x86_64"
README_BEGIN = "<!-- BEGIN ACCEPTED PERFORMANCE RESULTS -->"
README_END = "<!-- END ACCEPTED PERFORMANCE RESULTS -->"

INTERNAL_MODES = ("baseline", "raw", "lua-count", "lua-selective")
INTERNAL_WORKLOADS = (
    "io_super_producer_6s",
    "latency_isolation_off",
    "latency_isolation_on",
)
SYSDIG_MODES = ("baseline", "nodrop-global", "sysdig-kmod", "sysdig-modern-bpf")
SYSDIG_WORKLOADS = (
    "io_pwrite_6s",
    "nginx_wrk_6s",
    "redis_get_300k",
    "redis_set_300k",
    "common_event_oracle",
)
SYSDIG_RAW_ROLES = {
    "nodrop-raw": ".buf",
    "sysdig-scap": ".scap",
}
SYSDIG_FAILED_RAW_ROLES = {"nodrop-raw-failure", "sysdig-scap-failure"}
SYSDIG_RAW_REMOVED_STATUS = "removed-after-case-verification"

SUMMARY_ID_COLUMNS = (
    "suite",
    "workload",
    "mode",
    "comparability",
    "throughput_metric",
    "runs_requested",
    "attempts",
    "runs_ok",
    "runs_failed",
)
PUBLIC_COMPARISON_COLUMNS = (
    "comparison",
    "workload",
    "mode",
    "reference_mode",
    "metric",
    "reference_value",
    "current_value",
    "delta",
    "delta_ratio",
    "completeness_value",
    "self_reported_drops",
    "conclusion",
)
SYSDIG_SOURCE_COMPARISON_COLUMNS = (*PUBLIC_COMPARISON_COLUMNS, "notes")
SYSDIG_ORACLE_COLUMNS = (
    "phase",
    "mode",
    "run_idx",
    "attempt",
    "status",
    "error",
    "expected",
    "observed",
    "matched",
    "duplicates",
    "missing",
    "unexpected",
    "success_ratio",
    "self_reported_drops",
    "capture_sha256",
    "canonical_sha256",
    "case_dir",
)
PUBLIC_ORACLE_COLUMNS = (
    "mode",
    "run_idx",
    "expected",
    "observed",
    "matched",
    "duplicates",
    "missing",
    "unexpected",
    "success_ratio",
    "self_reported_drops",
    "capture_sha256",
    "canonical_sha256",
)

GENERATED_FILES = (
    "README.md",
    "README.zh-CN.md",
    "environment.json",
    "internal-overhead/summary.tsv",
    "internal-overhead/comparisons.tsv",
    "internal-overhead/throughput-relative.svg",
    "internal-overhead/latency-p99-relative.svg",
    "sysdig-comparison/summary.tsv",
    "sysdig-comparison/comparisons.tsv",
    "sysdig-comparison/common_event_oracle.tsv",
    "sysdig-comparison/throughput-relative.svg",
    "sysdig-comparison/latency-p99-relative.svg",
    "sysdig-comparison/completeness.svg",
)
ALLOWED_DOCUMENT_FILES = {"README.md", "README.zh-CN.md"}

SHA256_RE = re.compile(r"[0-9a-f]{64}")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}")
METRIC_RE = re.compile(r"[a-z][a-z0-9_]*")
SUMMARY_METRIC_COLUMN_RE = re.compile(r"[a-z][a-z0-9_]*_(?:p50|p95|p99|cv)")
PRIVATE_PATH_RE = re.compile(
    r"(?:^|[\s\"'=])/(?:[A-Za-z0-9._-]+/)+[^\s\"']*"
)
SECRET_RE = re.compile(
    r"(?:BEGIN [A-Z ]*PRIVATE KEY|(?:password|passwd|api[_-]?key|access[_-]?token|secret)\s*[:=])",
    re.IGNORECASE,
)

MODE_COLORS = {
    "baseline": "#64748b",
    "raw": "#0f766e",
    "lua-count": "#2563eb",
    "lua-selective": "#7c3aed",
    "nodrop-global": "#0f766e",
    "sysdig-kmod": "#ea580c",
    "sysdig-modern-bpf": "#ca8a04",
}


class PublicationError(RuntimeError):
    """Raised when source evidence or a public bundle is not publishable."""


@dataclass(frozen=True)
class SeriesData:
    name: str
    root: Path
    manifest: dict[str, object]
    attestation: dict[str, object]
    manifest_sha256: str
    attestation_sha256: str
    summary_sha256: str
    summary_header: tuple[str, ...]
    summary: tuple[dict[str, str], ...]
    source_commit: str
    source_snapshot_sha256: str
    environment_fingerprint: str
    comparisons: tuple[dict[str, str], ...] = ()
    oracle: tuple[dict[str, str], ...] = ()


def load_canonical_benchmark_validator() -> object:
    """Load the benchmark validator that owns accepted-series semantics."""
    module_name = "_nodrop_validate_benchmark_baseline"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, CANONICAL_VALIDATOR_PATH)
    if spec is None or spec.loader is None:
        raise PublicationError(
            f"cannot load canonical benchmark validator: {CANONICAL_VALIDATOR_PATH}"
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return module


def canonical_accepted_fingerprints(
    internal_series: Path, sysdig_series: Path
) -> tuple[str, str]:
    """Require both source directories to pass the complete acceptance validators."""
    try:
        validator = load_canonical_benchmark_validator()
    except Exception as exc:
        raise PublicationError(
            f"cannot load canonical benchmark acceptance validator: {exc}"
        ) from exc
    try:
        internal = validator.accepted_baseline_fingerprint(  # type: ignore[attr-defined]
            internal_series / "manifest.json"
        )
    except Exception as exc:
        raise PublicationError(
            f"canonical internal accepted-baseline validation failed: {exc}"
        ) from exc
    try:
        sysdig = validator.accepted_sysdig_series_fingerprint(  # type: ignore[attr-defined]
            sysdig_series
        )
    except Exception as exc:
        raise PublicationError(
            f"canonical Sysdig accepted-series validation failed: {exc}"
        ) from exc
    return (
        require_sha256(internal, "canonical internal accepted fingerprint"),
        require_sha256(sysdig, "canonical Sysdig accepted fingerprint"),
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def require_sha256(value: object, label: str) -> str:
    rendered = str(value or "")
    if SHA256_RE.fullmatch(rendered) is None:
        raise PublicationError(f"{label} is missing or is not a SHA256 digest")
    return rendered


def require_commit(value: object, label: str) -> str:
    rendered = str(value or "")
    if COMMIT_RE.fullmatch(rendered) is None:
        raise PublicationError(f"{label} is missing or is not a full Git commit")
    return rendered


def safe_public_string(value: object, label: str, *, max_length: int = 256) -> str:
    rendered = str(value or "")
    if (
        not rendered
        or len(rendered) > max_length
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in rendered)
    ):
        raise PublicationError(f"{label} is empty, oversized, or contains control characters")
    return rendered


def require_regular_file(root: Path, relative: str, max_bytes: int = 64 * 1024 * 1024) -> Path:
    path = root / relative
    if path.is_symlink() or not path.is_file():
        raise PublicationError(f"required regular file is missing: {relative}")
    size = path.stat().st_size
    if size <= 0 or size > max_bytes:
        raise PublicationError(f"invalid file size for {relative}: {size}")
    return path


def load_json(path: Path) -> dict[str, object]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise PublicationError(f"cannot parse JSON {path.name}: {exc}") from exc
    if not isinstance(value, dict):
        raise PublicationError(f"JSON root must be an object: {path.name}")
    return value


def read_tsv(path: Path) -> tuple[tuple[str, ...], tuple[dict[str, str], ...]]:
    try:
        with path.open("r", encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream, delimiter="\t")
            if reader.fieldnames is None:
                raise PublicationError(f"TSV has no header: {path.name}")
            header = tuple(reader.fieldnames)
            if any(not field for field in header) or len(set(header)) != len(header):
                raise PublicationError(f"TSV has an invalid or duplicate header: {path.name}")
            rows: list[dict[str, str]] = []
            for line_number, row in enumerate(reader, start=2):
                if None in row:
                    raise PublicationError(
                        f"TSV row has extra fields: {path.name}:{line_number}"
                    )
                normalized = {field: str(row.get(field, "")) for field in header}
                if any("\n" in value or "\r" in value for value in normalized.values()):
                    raise PublicationError(
                        f"TSV row contains a newline: {path.name}:{line_number}"
                    )
                rows.append(normalized)
    except OSError as exc:
        raise PublicationError(f"cannot read TSV {path.name}: {exc}") from exc
    if not rows:
        raise PublicationError(f"TSV contains no data rows: {path.name}")
    return header, tuple(rows)


def write_json(path: Path, value: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def write_tsv(path: Path, header: Sequence[str], rows: Iterable[Mapping[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=list(header),
            delimiter="\t",
            lineterminator="\n",
            extrasaction="raise",
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({field: row.get(field, "") for field in header})


def decimal_value(value: object, label: str, *, allow_blank: bool = False) -> Decimal | None:
    rendered = str(value)
    if rendered == "" and allow_blank:
        return None
    try:
        number = Decimal(rendered)
    except InvalidOperation as exc:
        raise PublicationError(f"{label} is not numeric: {rendered!r}") from exc
    if not number.is_finite():
        raise PublicationError(f"{label} must be finite")
    if len(rendered) > 128 or (number != 0 and not -30 <= number.adjusted() <= 30):
        raise PublicationError(f"{label} is outside the supported public numeric range")
    return number


def integer_value(value: object, label: str, *, minimum: int = 0) -> int:
    rendered = str(value)
    if re.fullmatch(r"[0-9]+", rendered) is None:
        raise PublicationError(f"{label} is not an unsigned integer: {rendered!r}")
    number = int(rendered)
    if number < minimum:
        raise PublicationError(f"{label} must be at least {minimum}")
    return number


def canonical_decimal(value: object) -> str:
    number = decimal_value(value, "numeric value")
    assert number is not None
    if number == 0:
        return "0"
    rendered = format(number.normalize(), "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered


def format_fixed(value: Decimal, places: int = 6) -> str:
    return f"{value:.{places}f}"


def attested_hash(attestation: Mapping[str, object], filename: str, *aliases: str) -> str:
    for key in aliases:
        if key in attestation:
            return require_sha256(attestation[key], f"attested hash for {filename}")
    files = attestation.get("files")
    if isinstance(files, dict) and filename in files:
        entry = files[filename]
        if isinstance(entry, dict):
            return require_sha256(entry.get("sha256"), f"attested hash for {filename}")
        return require_sha256(entry, f"attested hash for {filename}")
    artifacts = attestation.get("artifacts")
    if isinstance(artifacts, list):
        for item in artifacts:
            if isinstance(item, dict) and item.get("path") == filename:
                return require_sha256(item.get("sha256"), f"attested hash for {filename}")
    raise PublicationError(f"accepted attestation is missing a hash for {filename}")


def verify_attested_file(
    root: Path,
    attestation: Mapping[str, object],
    filename: str,
    *aliases: str,
) -> tuple[Path, str]:
    path = require_regular_file(root, filename)
    expected = attested_hash(attestation, filename, *aliases)
    actual = sha256_file(path)
    if actual != expected:
        raise PublicationError(f"attested hash mismatch for {filename}")
    return path, actual


def safe_relative_artifact_path(value: object, label: str) -> Path:
    rendered = safe_public_string(value, label, max_length=4096)
    relative = Path(rendered)
    if (
        "\\" in rendered
        or relative.is_absolute()
        or not relative.parts
        or any(part in ("", ".", "..") for part in relative.parts)
        or relative.as_posix() != rendered
    ):
        raise PublicationError(f"{label} must be a normalized relative path")
    return relative


def json_unsigned_integer(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise PublicationError(f"{label} must be an integer of at least {minimum}")
    return value


def validate_capture_verification(
    path: Path,
    *,
    capture_name: str,
    capture_bytes: int,
    capture_sha256: str,
) -> None:
    evidence = load_json(path)
    first = evidence.get("first")
    second = evidence.get("second")
    if not isinstance(first, list) or not first or first != second:
        raise PublicationError(
            f"capture verification does not contain two identical inventories: {path.name}"
        )
    matches = [
        item
        for item in first
        if isinstance(item, dict)
        and item.get("path") == capture_name
        and item.get("bytes") == capture_bytes
        and item.get("sha256") == capture_sha256
    ]
    if len(matches) != 1:
        raise PublicationError(
            f"capture verification does not bind the removed capture: {capture_name}"
        )


def validate_sysdig_artifact_manifest(
    root: Path, path: Path
) -> tuple[int, int]:
    value = load_json(path)
    if set(value) != {"schema", "suite", "files", "raw_removals"}:
        raise PublicationError("Sysdig artifact manifest has an unexpected field set")
    if (
        value.get("schema") != SYSDIG_ARTIFACT_MANIFEST_SCHEMA
        or value.get("suite") != "sysdig-comparison"
    ):
        raise PublicationError("Sysdig artifact manifest schema/suite is invalid")
    files = value.get("files")
    removals = value.get("raw_removals")
    if not isinstance(files, list) or not files:
        raise PublicationError("Sysdig artifact manifest has no file inventory")
    if not isinstance(removals, list):
        raise PublicationError("Sysdig raw-removal inventory is malformed")

    artifact_index: dict[str, dict[str, object]] = {}
    raw_index: dict[str, tuple[int, str]] = {}
    root_resolved = root.resolve(strict=True)
    for index, item in enumerate(files):
        if not isinstance(item, dict) or set(item) != {
            "role",
            "path",
            "bytes",
            "sha256",
            "retained",
        }:
            raise PublicationError(
                f"Sysdig artifact row {index} has an unexpected field set"
            )
        role = safe_public_string(item.get("role"), f"Sysdig artifact row {index} role")
        relative = safe_relative_artifact_path(
            item.get("path"), f"Sysdig artifact row {index} path"
        )
        path_text = relative.as_posix()
        if path_text in artifact_index:
            raise PublicationError(f"duplicate Sysdig artifact path: {path_text}")
        size = json_unsigned_integer(
            item.get("bytes"), f"Sysdig artifact row {index} bytes"
        )
        digest = require_sha256(
            item.get("sha256"), f"Sysdig artifact row {index} digest"
        )
        retained = safe_public_string(
            item.get("retained"), f"Sysdig artifact row {index} retention"
        )
        candidate = root / relative
        suffix = relative.suffix.lower()

        if role in SYSDIG_FAILED_RAW_ROLES:
            raise PublicationError(
                f"accepted Sysdig series contains failed raw-capture evidence: {path_text}"
            )
        if role in SYSDIG_RAW_ROLES:
            if suffix != SYSDIG_RAW_ROLES[role]:
                raise PublicationError(
                    f"Sysdig raw artifact has the wrong extension: {path_text}"
                )
            if retained != SYSDIG_RAW_REMOVED_STATUS:
                raise PublicationError(
                    f"Sysdig raw artifact is pending or not case-verified: {path_text}"
                )
            if size <= 0:
                raise PublicationError(f"Sysdig raw artifact is empty: {path_text}")
            if os.path.lexists(candidate):
                raise PublicationError(
                    f"removed Sysdig raw capture reappeared: {path_text}"
                )
            raw_index[path_text] = (size, digest)
        else:
            if suffix in {".buf", ".scap"}:
                raise PublicationError(
                    f"native capture extension has a non-capture role: {path_text}"
                )
            if retained == "yes":
                retained_path = require_regular_file(root, path_text)
                try:
                    retained_path.resolve(strict=True).relative_to(root_resolved)
                except ValueError as exc:
                    raise PublicationError(
                        f"Sysdig artifact escapes the accepted series: {path_text}"
                    ) from exc
                if retained_path.stat().st_size != size or sha256_file(retained_path) != digest:
                    raise PublicationError(
                        f"Sysdig artifact identity is stale: {path_text}"
                    )
            elif retained == "removed-after-double-parse":
                if os.path.lexists(candidate):
                    raise PublicationError(
                        f"removed Sysdig intermediate reappeared: {path_text}"
                    )
            else:
                raise PublicationError(
                    f"accepted Sysdig artifact has a pending retention state: {path_text}"
                )
        artifact_index[path_text] = item

    if not raw_index:
        raise PublicationError("Sysdig artifact manifest contains no removed raw captures")

    removal_index: dict[str, tuple[int, str]] = {}
    for index, item in enumerate(removals):
        if not isinstance(item, dict) or set(item) != {
            "path",
            "bytes",
            "sha256",
            "status",
            "verification",
        }:
            raise PublicationError(
                f"Sysdig raw-removal row {index} has an unexpected field set"
            )
        relative = safe_relative_artifact_path(
            item.get("path"), f"Sysdig raw-removal row {index} path"
        )
        path_text = relative.as_posix()
        if path_text in removal_index:
            raise PublicationError(f"duplicate Sysdig raw-removal row: {path_text}")
        size = json_unsigned_integer(
            item.get("bytes"), f"Sysdig raw-removal row {index} bytes", minimum=1
        )
        digest = require_sha256(
            item.get("sha256"), f"Sysdig raw-removal row {index} digest"
        )
        if item.get("status") != SYSDIG_RAW_REMOVED_STATUS:
            raise PublicationError(
                f"Sysdig raw-removal row is pending or not case-verified: {path_text}"
            )
        verification = safe_relative_artifact_path(
            item.get("verification"),
            f"Sysdig raw-removal row {index} verification",
        )
        raw_entry = artifact_index.get(path_text)
        raw_role = raw_entry.get("role") if isinstance(raw_entry, dict) else None
        if raw_role == "nodrop-raw":
            if len(relative.parts) != 4 or relative.parts[-2] != "raw":
                raise PublicationError(
                    f"NoDrop raw-removal path is outside its case raw directory: {path_text}"
                )
        elif raw_role == "sysdig-scap":
            if len(relative.parts) != 3:
                raise PublicationError(
                    f"Sysdig scap-removal path is outside its case directory: {path_text}"
                )
        else:
            raise PublicationError(
                f"Sysdig raw-removal row has no matching raw artifact: {path_text}"
            )
        expected_verification = (
            Path(*relative.parts[:2]) / "capture.verification.json"
        )
        if verification != expected_verification:
            raise PublicationError(
                f"Sysdig raw-removal verification is outside its case: {path_text}"
            )
        verification_entry = artifact_index.get(verification.as_posix())
        if (
            verification_entry is None
            or verification_entry.get("role") != "capture-verification"
            or verification_entry.get("retained") != "yes"
        ):
            raise PublicationError(
                f"Sysdig raw-removal verification is not retained: {path_text}"
            )
        validate_capture_verification(
            root / verification,
            capture_name=relative.name,
            capture_bytes=size,
            capture_sha256=digest,
        )
        removal_index[path_text] = (size, digest)

    if removal_index != raw_index:
        raise PublicationError(
            "Sysdig raw-removal receipts differ from the raw artifact inventory"
        )

    for candidate in root.rglob("*"):
        if candidate.suffix.lower() in {".buf", ".scap"}:
            raise PublicationError(
                "accepted Sysdig series contains a native raw capture: "
                f"{candidate.relative_to(root)}"
            )
    return len(raw_index), sum(size for size, _ in raw_index.values())


def summary_rows_by_key(
    rows: Sequence[Mapping[str, str]],
) -> dict[tuple[str, str], Mapping[str, str]]:
    result: dict[tuple[str, str], Mapping[str, str]] = {}
    for row in rows:
        key = (row["workload"], row["mode"])
        if key in result:
            raise PublicationError(f"duplicate summary row: workload={key[0]} mode={key[1]}")
        result[key] = row
    return result


def validate_summary(
    *,
    header: Sequence[str],
    rows: Sequence[dict[str, str]],
    suite: str,
    modes: Sequence[str],
    workloads: Sequence[str],
    comparability: str,
    conclusion_column: str,
    repeats: int,
    required_metrics: Sequence[str],
    omitted_metric_families: Sequence[str] = (),
    reject_omitted_metrics: bool = False,
) -> tuple[tuple[str, ...], tuple[dict[str, str], ...]]:
    expected_prefix = (*SUMMARY_ID_COLUMNS, conclusion_column)
    if tuple(header[: len(expected_prefix)]) != expected_prefix:
        raise PublicationError(
            f"{suite} summary header prefix differs from the public contract"
        )
    metric_columns = tuple(header[len(expected_prefix) :])
    if not metric_columns or any(
        SUMMARY_METRIC_COLUMN_RE.fullmatch(column) is None for column in metric_columns
    ):
        raise PublicationError(f"{suite} summary contains an unsafe metric column")
    for metric in required_metrics:
        if metric not in metric_columns:
            raise PublicationError(f"{suite} summary is missing metric {metric}")
    omitted = set(omitted_metric_families)
    omitted_columns = {
        column
        for column in metric_columns
        if column.rsplit("_", 1)[0] in omitted
    }
    if reject_omitted_metrics and omitted_columns:
        raise PublicationError(
            f"{suite} public summary contains non-publishable metrics: "
            + ", ".join(sorted(omitted_columns))
        )
    public_metric_columns = tuple(
        column for column in metric_columns if column not in omitted_columns
    )

    expected_keys = {(workload, mode) for workload in workloads for mode in modes}
    indexed = summary_rows_by_key(rows)
    if set(indexed) != expected_keys:
        missing = sorted(expected_keys - set(indexed))
        extra = sorted(set(indexed) - expected_keys)
        raise PublicationError(
            f"{suite} summary matrix mismatch: missing={missing} extra={extra}"
        )

    sanitized: list[dict[str, str]] = []
    for workload in workloads:
        for mode in modes:
            source = indexed[(workload, mode)]
            if source["suite"] != suite:
                raise PublicationError(f"invalid suite in summary row: {source['suite']!r}")
            if source["comparability"] != comparability:
                raise PublicationError(
                    f"invalid comparability for {suite}/{workload}/{mode}"
                )
            if (
                len(source["throughput_metric"]) > 64
                or METRIC_RE.fullmatch(source["throughput_metric"]) is None
            ):
                raise PublicationError(
                    f"unsafe throughput metric for {suite}/{workload}/{mode}"
                )
            requested = integer_value(source["runs_requested"], "runs_requested", minimum=1)
            attempts = integer_value(source["attempts"], "attempts", minimum=1)
            runs_ok = integer_value(source["runs_ok"], "runs_ok")
            runs_failed = integer_value(source["runs_failed"], "runs_failed")
            if requested != repeats or attempts != repeats or runs_ok != repeats or runs_failed != 0:
                raise PublicationError(
                    f"incomplete summary row: {suite}/{workload}/{mode}"
                )
            if source[conclusion_column] != "conclusive":
                raise PublicationError(
                    f"inconclusive summary row: {suite}/{workload}/{mode}"
                )
            row = {column: source[column] for column in expected_prefix}
            for column in metric_columns:
                value = decimal_value(
                    source[column],
                    f"{suite}/{workload}/{mode}/{column}",
                    allow_blank=True,
                )
                if value is not None and value < 0:
                    raise PublicationError(
                        f"negative summary value: {suite}/{workload}/{mode}/{column}"
                    )
                if column in public_metric_columns:
                    row[column] = "" if value is None else canonical_decimal(value)
            sanitized.append(row)
    return (*expected_prefix, *public_metric_columns), tuple(sanitized)


def build_public_comparisons(
    summary: Sequence[Mapping[str, str]],
    *,
    modes: Sequence[str],
    workloads: Sequence[str],
    latency_metric: str,
    include_completeness: bool,
) -> tuple[dict[str, str], ...]:
    indexed = summary_rows_by_key(summary)
    result: list[dict[str, str]] = []
    for workload in workloads:
        baseline = indexed[(workload, "baseline")]
        for mode in modes[1:]:
            current = indexed[(workload, mode)]
            for metric in ("throughput_value", latency_metric):
                reference = decimal_value(
                    baseline.get(f"{metric}_p50", ""),
                    f"baseline {workload} {metric}",
                    allow_blank=True,
                )
                value = decimal_value(
                    current.get(f"{metric}_p50", ""),
                    f"{mode} {workload} {metric}",
                    allow_blank=True,
                )
                if reference is None or value is None:
                    continue
                delta = value - reference
                ratio = None if reference == 0 else delta / reference
                completeness = ""
                drops = ""
                if include_completeness:
                    completeness_value = decimal_value(
                        current.get("oracle_success_ratio_p50", ""),
                        "oracle completeness",
                        allow_blank=True,
                    )
                    drop_value = decimal_value(
                        current.get("capture_drops_p50", ""),
                        "self-reported drops",
                        allow_blank=True,
                    )
                    completeness = (
                        "" if completeness_value is None else format_fixed(completeness_value)
                    )
                    drops = "" if drop_value is None else format_fixed(drop_value)
                result.append(
                    {
                        "comparison": "versus-baseline",
                        "workload": workload,
                        "mode": mode,
                        "reference_mode": "baseline",
                        "metric": metric,
                        "reference_value": format_fixed(reference),
                        "current_value": format_fixed(value),
                        "delta": format_fixed(delta),
                        "delta_ratio": "" if ratio is None else format_fixed(ratio),
                        "completeness_value": completeness,
                        "self_reported_drops": drops,
                        "conclusion": "conclusive",
                    }
                )
        if "nodrop-global" not in modes:
            continue
        nodrop = indexed[(workload, "nodrop-global")]
        for mode in ("sysdig-kmod", "sysdig-modern-bpf"):
            if mode not in modes:
                continue
            current = indexed[(workload, mode)]
            for metric in ("throughput_value", latency_metric):
                reference = decimal_value(
                    nodrop.get(f"{metric}_p50", ""),
                    f"nodrop-global {workload} {metric}",
                    allow_blank=True,
                )
                value = decimal_value(
                    current.get(f"{metric}_p50", ""),
                    f"{mode} {workload} {metric}",
                    allow_blank=True,
                )
                if reference is None or value is None:
                    continue
                delta = value - reference
                ratio = None if reference == 0 else delta / reference
                completeness_value = decimal_value(
                    current.get("oracle_success_ratio_p50", ""),
                    "oracle completeness",
                    allow_blank=True,
                )
                drop_value = decimal_value(
                    current.get("capture_drops_p50", ""),
                    "self-reported drops",
                    allow_blank=True,
                )
                result.append(
                    {
                        "comparison": "sysdig-versus-nodrop",
                        "workload": workload,
                        "mode": mode,
                        "reference_mode": "nodrop-global",
                        "metric": metric,
                        "reference_value": format_fixed(reference),
                        "current_value": format_fixed(value),
                        "delta": format_fixed(delta),
                        "delta_ratio": "" if ratio is None else format_fixed(ratio),
                        "completeness_value": (
                            ""
                            if completeness_value is None
                            else format_fixed(completeness_value)
                        ),
                        "self_reported_drops": (
                            "" if drop_value is None else format_fixed(drop_value)
                        ),
                        "conclusion": "conclusive",
                    }
                )
    return tuple(result)


def validate_source_comparisons(
    rows: Sequence[Mapping[str, str]],
    expected: Sequence[Mapping[str, str]],
) -> None:
    def key(row: Mapping[str, str]) -> tuple[str, str, str, str, str]:
        return (
            row["comparison"],
            row["workload"],
            row["mode"],
            row["reference_mode"],
            row["metric"],
        )

    actual_index = {key(row): row for row in rows}
    expected_index = {key(row): row for row in expected}
    if len(actual_index) != len(rows) or set(actual_index) != set(expected_index):
        raise PublicationError("Sysdig comparisons do not match the conclusive summary matrix")
    numeric = (
        "reference_value",
        "current_value",
        "delta",
        "delta_ratio",
        "completeness_value",
        "self_reported_drops",
    )
    for row_key, expected_row in expected_index.items():
        source = actual_index[row_key]
        for field in ("comparison", "reference_mode", "conclusion"):
            if source[field] != expected_row[field]:
                raise PublicationError(f"Sysdig comparison mismatch for {row_key}: {field}")
        for field in numeric:
            source_value = decimal_value(
                source[field], f"Sysdig comparison {row_key}/{field}", allow_blank=True
            )
            expected_value = decimal_value(
                expected_row[field], f"expected comparison {row_key}/{field}", allow_blank=True
            )
            if source_value is None or expected_value is None:
                if source_value is not None or expected_value is not None:
                    raise PublicationError(
                        f"Sysdig comparison blank mismatch for {row_key}: {field}"
                    )
            elif abs(source_value - expected_value) > Decimal("0.000001"):
                raise PublicationError(
                    f"Sysdig comparison numeric mismatch for {row_key}: {field}"
                )


def validate_oracle(
    rows: Sequence[Mapping[str, str]], repeats: int
) -> tuple[dict[str, str], ...]:
    capture_modes = SYSDIG_MODES[1:]
    measured = [row for row in rows if row["phase"] == "measured" and row["mode"] in capture_modes]
    expected_count = repeats * len(capture_modes)
    if len(measured) != expected_count:
        raise PublicationError(
            f"common-event oracle row count mismatch: expected {expected_count}, got {len(measured)}"
        )
    seen: set[tuple[str, int]] = set()
    sanitized: list[dict[str, str]] = []
    for source in measured:
        mode = source["mode"]
        run_idx = integer_value(source["run_idx"], "oracle run_idx", minimum=1)
        if run_idx > repeats or (mode, run_idx) in seen:
            raise PublicationError(f"duplicate or out-of-range oracle row: {mode}/{run_idx}")
        seen.add((mode, run_idx))
        if source["status"] != "ok" or source["error"] != "":
            raise PublicationError(f"failed common-event oracle row: {mode}/{run_idx}")
        if integer_value(source["attempt"], "oracle attempt", minimum=1) != 1:
            raise PublicationError("formal Sysdig comparison must not publish retried oracle rows")
        expected = integer_value(source["expected"], "oracle expected", minimum=1)
        observed = integer_value(source["observed"], "oracle observed")
        matched = integer_value(source["matched"], "oracle matched")
        duplicates = integer_value(source["duplicates"], "oracle duplicates")
        missing = integer_value(source["missing"], "oracle missing")
        unexpected = integer_value(source["unexpected"], "oracle unexpected")
        drops = decimal_value(source["self_reported_drops"], "oracle drops", allow_blank=True)
        ratio = decimal_value(source["success_ratio"], "oracle success ratio")
        assert ratio is not None
        if (
            ratio < 0
            or ratio > 1
            or matched > expected
            or missing != expected - matched
            or observed != matched + duplicates + unexpected
            or abs(ratio - (Decimal(matched) / Decimal(expected))) > Decimal("0.000001")
            or (drops is not None and drops < 0)
        ):
            raise PublicationError(f"invalid common-event oracle conservation: {mode}/{run_idx}")
        capture_sha = require_sha256(source["capture_sha256"], "oracle capture hash")
        canonical_sha = require_sha256(source["canonical_sha256"], "oracle canonical hash")
        if mode == "nodrop-global" and (
            ratio != 1 or missing != 0 or duplicates != 0 or unexpected != 0 or drops not in (None, 0)
        ):
            raise PublicationError(f"NoDrop oracle is not lossless: run {run_idx}")
        sanitized.append(
            {
                "mode": mode,
                "run_idx": str(run_idx),
                "expected": str(expected),
                "observed": str(observed),
                "matched": str(matched),
                "duplicates": str(duplicates),
                "missing": str(missing),
                "unexpected": str(unexpected),
                "success_ratio": canonical_decimal(ratio),
                "self_reported_drops": "" if drops is None else canonical_decimal(drops),
                "capture_sha256": capture_sha,
                "canonical_sha256": canonical_sha,
            }
        )
    sanitized.sort(key=lambda row: (capture_modes.index(row["mode"]), int(row["run_idx"])))
    return tuple(sanitized)


def validate_internal_series(series: Path) -> SeriesData:
    """Load and sanitize an already canonically accepted internal series."""
    root = series.resolve(strict=True)
    if not root.is_dir():
        raise PublicationError("internal series is not a directory")
    manifest_path = require_regular_file(root, "manifest.json", 16 * 1024 * 1024)
    attestation_path = require_regular_file(root, "runner-attestation.json", 4 * 1024 * 1024)
    source_path = require_regular_file(root, "source-snapshot.json", 4 * 1024 * 1024)
    manifest = load_json(manifest_path)
    attestation = load_json(attestation_path)
    source = load_json(source_path)

    if manifest.get("schema") != INTERNAL_MANIFEST_SCHEMA or manifest.get("suite") != "lua-overhead":
        raise PublicationError("internal benchmark manifest schema/suite is invalid")
    if manifest.get("status") != "completed" or manifest.get("evidence_class") != "formal":
        raise PublicationError("internal benchmark is not completed formal evidence")
    if manifest.get("accepted_baseline_eligible") is not True:
        raise PublicationError("internal benchmark is not accepted-baseline eligible")
    repository = manifest.get("repository")
    if not isinstance(repository, dict) or repository.get("dirty") is not False:
        raise PublicationError("internal benchmark source is dirty")
    source_commit = require_commit(repository.get("commit"), "internal source commit")
    configuration = manifest.get("configuration")
    if not isinstance(configuration, dict):
        raise PublicationError("internal benchmark configuration is missing")
    repeats = integer_value(configuration.get("repeats"), "internal repeats", minimum=10)
    if configuration.get("smoke") is not False:
        raise PublicationError("internal smoke evidence cannot be published")
    if tuple(configuration.get("modes", ())) != INTERNAL_MODES:
        raise PublicationError("internal benchmark mode matrix is not canonical")
    if tuple(configuration.get("workloads", ())) != INTERNAL_WORKLOADS:
        raise PublicationError("internal benchmark workload matrix is not canonical")
    if configuration.get("capture_scope") != "targeted-workload":
        raise PublicationError("internal capture scope is not targeted-workload")
    if manifest.get("cleanup_errors") != [] or manifest.get("final_module_loaded") is not False:
        raise PublicationError("internal benchmark cleanup is incomplete")

    if attestation.get("schema") != INTERNAL_ATTESTATION_SCHEMA or attestation.get("status") != "accepted":
        raise PublicationError("internal runner attestation is not accepted v2")
    manifest_verified, manifest_sha = verify_attested_file(
        root, attestation, "manifest.json", "manifest_sha256"
    )
    assert manifest_verified == manifest_path
    summary_path, summary_sha = verify_attested_file(
        root, attestation, "summary.tsv", "summary_sha256"
    )
    source_file_sha = sha256_file(source_path)
    expected_source_file_sha = attested_hash(
        attestation, "source-snapshot.json", "source_snapshot_evidence_sha256"
    )
    if source_file_sha != expected_source_file_sha:
        raise PublicationError("attested hash mismatch for source-snapshot.json")
    if source.get("source_dirty") is not False:
        raise PublicationError("internal source snapshot is dirty")
    if require_commit(source.get("source_commit"), "source snapshot commit") != source_commit:
        raise PublicationError("internal source commit evidence disagrees")
    source_snapshot_sha = require_sha256(
        source.get("source_snapshot_sha256"), "internal source snapshot hash"
    )
    if require_sha256(
        attestation.get("source_snapshot_sha256"), "attested source snapshot hash"
    ) != source_snapshot_sha:
        raise PublicationError("internal source snapshot content hash disagrees")
    fingerprint = require_sha256(
        manifest.get("environment_fingerprint"), "internal environment fingerprint"
    )
    if attestation.get("environment_fingerprint") != fingerprint:
        raise PublicationError("internal environment fingerprint disagrees with attestation")

    summary_header, summary_rows = read_tsv(summary_path)
    public_header, public_summary = validate_summary(
        header=summary_header,
        rows=summary_rows,
        suite="lua-overhead",
        modes=INTERNAL_MODES,
        workloads=INTERNAL_WORKLOADS,
        comparability="targeted-workload",
        conclusion_column="stability",
        repeats=repeats,
        required_metrics=(
            "throughput_value_p50",
            "throughput_value_cv",
            "latency_p99_ns_p50",
            "latency_p99_ns_cv",
        ),
    )
    comparisons = build_public_comparisons(
        public_summary,
        modes=INTERNAL_MODES,
        workloads=INTERNAL_WORKLOADS,
        latency_metric="latency_p99_ns",
        include_completeness=False,
    )
    return SeriesData(
        name="internal-overhead",
        root=root,
        manifest=manifest,
        attestation=attestation,
        manifest_sha256=manifest_sha,
        attestation_sha256=sha256_file(attestation_path),
        summary_sha256=summary_sha,
        summary_header=public_header,
        summary=public_summary,
        source_commit=source_commit,
        source_snapshot_sha256=source_snapshot_sha,
        environment_fingerprint=fingerprint,
        comparisons=comparisons,
    )


def validate_sysdig_series(series: Path) -> SeriesData:
    """Load and sanitize an already canonically accepted Sysdig series."""
    root = series.resolve(strict=True)
    if not root.is_dir():
        raise PublicationError("Sysdig series is not a directory")
    manifest_path = require_regular_file(root, "manifest.json", 16 * 1024 * 1024)
    attestation_path = require_regular_file(root, "runner-attestation.json", 4 * 1024 * 1024)
    manifest = load_json(manifest_path)
    attestation = load_json(attestation_path)

    if manifest.get("schema") != SYSDIG_MANIFEST_SCHEMA or manifest.get("suite") != "sysdig-comparison":
        raise PublicationError("Sysdig comparison manifest schema/suite is invalid")
    if manifest.get("status") != "completed" or manifest.get("conclusion") != "conclusive":
        raise PublicationError("Sysdig comparison is incomplete or inconclusive")
    if manifest.get("source_clean") is not True or manifest.get("source_dirty") is not False:
        raise PublicationError("Sysdig comparison source is dirty")
    if manifest.get("smoke") is not False or manifest.get("accepted_baseline_eligible") is not True:
        raise PublicationError("Sysdig comparison is not formal accepted evidence")
    if manifest.get("cleanup_errors") != [] or manifest.get("final_module_loaded") is not False:
        raise PublicationError("Sysdig comparison cleanup is incomplete")
    if manifest.get("capture_scope") != "system-global" or manifest.get("snaplen") != 80:
        raise PublicationError("Sysdig comparison fairness scope/snaplen is invalid")
    if tuple(manifest.get("modes", ())) != SYSDIG_MODES:
        raise PublicationError("Sysdig comparison mode matrix is not canonical")
    if tuple(manifest.get("workloads", ())) != SYSDIG_WORKLOADS:
        raise PublicationError("Sysdig comparison workload matrix is not canonical")
    provision = manifest.get("sysdig_provision")
    if (
        not isinstance(provision, dict)
        or provision.get("version") != "0.41.4"
        or provision.get("source_commit")
        != "7f09646f010f257f3854bc7a6cfbf432c85897d3"
    ):
        raise PublicationError("Sysdig comparison did not use the pinned 0.41.4 source")
    require_sha256(provision.get("sha256"), "Sysdig provision manifest hash")
    repeats = integer_value(manifest.get("repeats"), "Sysdig repeats", minimum=10)
    if integer_value(manifest.get("case_retries"), "Sysdig case retries") != 0:
        raise PublicationError("formal Sysdig comparison retries must be disabled")
    source_commit = require_commit(manifest.get("source_commit"), "Sysdig source commit")
    source_snapshot_sha = require_sha256(
        manifest.get("source_snapshot_sha256"), "Sysdig source snapshot hash"
    )
    fingerprint = require_sha256(
        manifest.get("environment_fingerprint"), "Sysdig environment fingerprint"
    )

    if attestation.get("schema") != SYSDIG_ATTESTATION_SCHEMA or attestation.get("status") != "accepted":
        raise PublicationError("Sysdig runner attestation is not accepted v1")
    if RUN_ID_RE.fullmatch(str(attestation.get("run_id", ""))) is None:
        raise PublicationError("Sysdig runner attestation run ID is invalid")
    attested_fingerprint = require_sha256(
        attestation.get("environment_fingerprint"),
        "attested Sysdig environment fingerprint",
    )
    if attested_fingerprint != fingerprint:
        raise PublicationError("Sysdig environment fingerprint disagrees with attestation")
    attested_source = require_sha256(
        attestation.get("source_snapshot_sha256"),
        "attested Sysdig source snapshot hash",
    )
    if attested_source != source_snapshot_sha:
        raise PublicationError("Sysdig source snapshot hash disagrees with attestation")
    attested_provision = attestation.get("sysdig_provision")
    if (
        not isinstance(attested_provision, dict)
        or attested_provision.get("version") != "0.41.4"
        or attested_provision.get("source_commit")
        != "7f09646f010f257f3854bc7a6cfbf432c85897d3"
        or attested_provision.get("manifest_sha256") != provision.get("sha256")
    ):
        raise PublicationError("Sysdig provision evidence disagrees with attestation")
    raw_cleanup = attestation.get("raw_capture_cleanup")
    cleanup = attestation.get("cleanup")
    if not isinstance(cleanup, dict) or (
        cleanup.get("raw_captures") is not True
        or cleanup.get("host_safety") is not True
        or cleanup.get("vm_reverted") is not True
    ):
        raise PublicationError("Sysdig attestation cleanup is incomplete")

    _, manifest_sha = verify_attested_file(
        root, attestation, "manifest.json", "manifest_sha256"
    )
    artifact_path, artifact_sha = verify_attested_file(
        root,
        attestation,
        "artifact_manifest.json",
        "artifact_manifest_sha256",
    )
    raw_files, raw_bytes = validate_sysdig_artifact_manifest(root, artifact_path)
    expected_raw_cleanup = {
        "status": SYSDIG_RAW_REMOVED_STATUS,
        "files": raw_files,
        "bytes": raw_bytes,
        "artifact_manifest_sha256": artifact_sha,
    }
    if raw_cleanup != expected_raw_cleanup:
        raise PublicationError("Sysdig raw-capture cleanup attestation is stale or pending")
    manifest_raw_cleanup = manifest.get("raw_capture_cleanup")
    if manifest_raw_cleanup != {
        "disposition": SYSDIG_RAW_REMOVED_STATUS,
        "files": raw_files,
        "bytes": raw_bytes,
    }:
        raise PublicationError("Sysdig manifest raw-capture cleanup is stale or pending")

    summary_path, summary_sha = verify_attested_file(
        root, attestation, "summary.tsv", "summary_sha256"
    )
    comparisons_path, _ = verify_attested_file(
        root, attestation, "comparisons.tsv", "comparisons_sha256"
    )
    oracle_path, _ = verify_attested_file(
        root,
        attestation,
        "common_event_oracle.tsv",
        "common_event_oracle_sha256",
        "oracle_sha256",
    )

    summary_header, summary_rows = read_tsv(summary_path)
    public_header, public_summary = validate_summary(
        header=summary_header,
        rows=summary_rows,
        suite="sysdig-comparison",
        modes=SYSDIG_MODES,
        workloads=SYSDIG_WORKLOADS,
        comparability="system-global",
        conclusion_column="conclusion",
        repeats=repeats,
        required_metrics=(
            "throughput_value_p50",
            "throughput_value_cv",
            "latency_p99_us_p50",
            "latency_p99_us_cv",
            "capture_drops_p50",
            "oracle_success_ratio_p50",
        ),
        omitted_metric_families=("capture_success_ratio",),
    )
    expected_comparisons = build_public_comparisons(
        public_summary,
        modes=SYSDIG_MODES,
        workloads=SYSDIG_WORKLOADS,
        latency_metric="latency_p99_us",
        include_completeness=True,
    )
    comparisons_header, comparisons_rows = read_tsv(comparisons_path)
    if comparisons_header != SYSDIG_SOURCE_COMPARISON_COLUMNS:
        raise PublicationError("Sysdig comparisons header differs from the v1 contract")
    validate_source_comparisons(comparisons_rows, expected_comparisons)

    oracle_header, oracle_rows = read_tsv(oracle_path)
    if oracle_header != SYSDIG_ORACLE_COLUMNS:
        raise PublicationError("Sysdig oracle header differs from the v1 contract")
    public_oracle = validate_oracle(oracle_rows, repeats)

    return SeriesData(
        name="sysdig-comparison",
        root=root,
        manifest=manifest,
        attestation=attestation,
        manifest_sha256=manifest_sha,
        attestation_sha256=sha256_file(attestation_path),
        summary_sha256=summary_sha,
        summary_header=public_header,
        summary=public_summary,
        source_commit=source_commit,
        source_snapshot_sha256=source_snapshot_sha,
        environment_fingerprint=fingerprint,
        comparisons=expected_comparisons,
        oracle=public_oracle,
    )


def environment_payload(internal: SeriesData, sysdig: SeriesData) -> dict[str, object]:
    if internal.source_commit != sysdig.source_commit:
        raise PublicationError("internal and Sysdig results were not built from the same commit")
    internal_env = internal.manifest.get("environment")
    if not isinstance(internal_env, dict):
        raise PublicationError("internal environment metadata is missing")
    toolchain = internal_env.get("toolchain")
    if not isinstance(toolchain, dict):
        raise PublicationError("internal toolchain metadata is missing")
    storage = internal_env.get("storage")
    if not isinstance(storage, dict):
        raise PublicationError("internal storage metadata is missing")
    internal_config = internal.manifest.get("configuration")
    assert isinstance(internal_config, dict)
    public_toolchain: dict[str, str] = {}
    for key in ("cc", "cmake", "python"):
        value = toolchain.get(key)
        if not isinstance(value, str):
            raise PublicationError(f"internal toolchain field is invalid: {key}")
        public_toolchain[key] = safe_public_string(
            value, f"internal toolchain {key}", max_length=512
        )
    internal_environment = {
        "kernel": safe_public_string(internal_env.get("kernel"), "internal kernel"),
        "machine": safe_public_string(internal_env.get("machine"), "internal machine"),
        "vm": safe_public_string(internal_env.get("vm"), "internal VM"),
        "cpu_model": safe_public_string(
            internal_env.get("cpu_model"), "internal CPU model", max_length=512
        ),
        "logical_cpus": integer_value(internal_env.get("logical_cpus"), "logical CPUs", minimum=1),
        "memory_kib": integer_value(internal_env.get("mem_total_kib"), "memory KiB", minimum=1),
        "toolchain": public_toolchain,
        "storage": {
            "fstype": safe_public_string(storage.get("fstype"), "storage fstype", max_length=64),
            "total_bytes": integer_value(storage.get("total_bytes"), "storage bytes", minimum=1),
        },
        "capture_scope": str(internal_config.get("capture_scope", "")),
        "repeats": integer_value(internal_config.get("repeats"), "internal repeats", minimum=10),
        "seed": integer_value(internal_config.get("seed"), "internal seed"),
    }
    sysdig_environment = {
        "kernel": safe_public_string(sysdig.manifest.get("kernel"), "Sysdig kernel"),
        "machine": safe_public_string(sysdig.manifest.get("machine"), "Sysdig machine"),
        "vm": safe_public_string(sysdig.manifest.get("vm_name"), "Sysdig VM"),
        "capture_scope": str(sysdig.manifest.get("capture_scope", "")),
        "snaplen": integer_value(sysdig.manifest.get("snaplen"), "Sysdig snaplen", minimum=1),
        "repeats": integer_value(sysdig.manifest.get("repeats"), "Sysdig repeats", minimum=10),
        "seed": integer_value(sysdig.manifest.get("seed"), "Sysdig seed"),
        "sysdig_version": "0.41.4",
        "sysdig_source_commit": "7f09646f010f257f3854bc7a6cfbf432c85897d3",
    }
    if (
        internal_environment["kernel"] != sysdig_environment["kernel"]
        or internal_environment["machine"] != sysdig_environment["machine"]
    ):
        raise PublicationError("internal and Sysdig result environments are not kernel/architecture aligned")

    return {
        "schema": PUBLIC_ENVIRONMENT_SCHEMA,
        "platform": PUBLIC_PLATFORM,
        "internal_overhead": {
            "source": {
                "commit": internal.source_commit,
                "snapshot_sha256": internal.source_snapshot_sha256,
                "environment_fingerprint": internal.environment_fingerprint,
                "manifest_schema": INTERNAL_MANIFEST_SCHEMA,
                "attestation_schema": INTERNAL_ATTESTATION_SCHEMA,
                "manifest_sha256": internal.manifest_sha256,
                "summary_sha256": internal.summary_sha256,
                "attestation_sha256": internal.attestation_sha256,
            },
            "environment": internal_environment,
        },
        "sysdig_comparison": {
            "source": {
                "commit": sysdig.source_commit,
                "snapshot_sha256": sysdig.source_snapshot_sha256,
                "environment_fingerprint": sysdig.environment_fingerprint,
                "manifest_schema": SYSDIG_MANIFEST_SCHEMA,
                "attestation_schema": SYSDIG_ATTESTATION_SCHEMA,
                "manifest_sha256": sysdig.manifest_sha256,
                "summary_sha256": sysdig.summary_sha256,
                "attestation_sha256": sysdig.attestation_sha256,
            },
            "environment": sysdig_environment,
        },
    }


def ratio_entries(
    comparisons: Sequence[Mapping[str, str]], metric: str
) -> list[tuple[str, Decimal, str]]:
    entries: list[tuple[str, Decimal, str]] = []
    for row in comparisons:
        if row["metric"] != metric:
            continue
        delta_ratio = decimal_value(row["delta_ratio"], "comparison delta ratio", allow_blank=True)
        if delta_ratio is None:
            continue
        ratio = Decimal(1) + delta_ratio
        if ratio < 0:
            raise PublicationError("relative chart ratio cannot be negative")
        entries.append((f"{row['workload']} / {row['mode']}", ratio, row["mode"]))
    if not entries:
        raise PublicationError(f"no values are available for chart metric {metric}")
    return entries


def completeness_entries(
    summary: Sequence[Mapping[str, str]],
) -> list[tuple[str, Decimal, str]]:
    indexed = summary_rows_by_key(summary)
    entries: list[tuple[str, Decimal, str]] = []
    for mode in SYSDIG_MODES[1:]:
        value = decimal_value(
            indexed[("common_event_oracle", mode)].get("oracle_success_ratio_p50", ""),
            f"oracle completeness {mode}",
        )
        assert value is not None
        if value < 0 or value > 1:
            raise PublicationError(f"oracle completeness is outside 0..1 for {mode}")
        entries.append((mode, value, mode))
    return entries


def render_bar_svg(
    title: str,
    entries: Sequence[tuple[str, Decimal, str]],
    *,
    reference: Decimal | None,
    fixed_max: Decimal | None = None,
) -> str:
    left = 350
    right = 90
    top = 72
    row_height = 28
    chart_width = 620
    width = left + chart_width + right
    height = top + len(entries) * row_height + 48
    maximum = fixed_max or max([value for _, value, _ in entries] + [Decimal(1)])
    maximum = max(maximum, Decimal("0.000001"))
    if fixed_max is None:
        maximum *= Decimal("1.1")

    def x(value: Decimal) -> int:
        return left + int((value / maximum) * chart_width)

    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" role="img" '
        f'aria-label="{html.escape(title)}" viewBox="0 0 {width} {height}">',
        f'  <rect width="{width}" height="{height}" fill="#ffffff"/>',
        f'  <text x="24" y="34" font-family="sans-serif" font-size="22" font-weight="700" fill="#0f172a">{html.escape(title)}</text>',
    ]
    for tick in range(6):
        value = maximum * Decimal(tick) / Decimal(5)
        tick_x = x(value)
        lines.append(
            f'  <line x1="{tick_x}" y1="52" x2="{tick_x}" y2="{height - 34}" stroke="#e2e8f0" stroke-width="1"/>'
        )
        lines.append(
            f'  <text x="{tick_x}" y="{height - 14}" text-anchor="middle" font-family="monospace" font-size="11" fill="#475569">{float(value):.2f}</text>'
        )
    if reference is not None and reference <= maximum:
        ref_x = x(reference)
        lines.append(
            f'  <line x1="{ref_x}" y1="48" x2="{ref_x}" y2="{height - 34}" stroke="#dc2626" stroke-width="2" stroke-dasharray="5 4"/>'
        )
        lines.append(
            f'  <text x="{ref_x + 5}" y="62" font-family="sans-serif" font-size="11" fill="#b91c1c">baseline 1.00</text>'
        )
    for index, (label, value, mode) in enumerate(entries):
        y = top + index * row_height
        bar_width = max(0, x(value) - left)
        color = MODE_COLORS.get(mode, "#334155")
        lines.append(
            f'  <text x="{left - 12}" y="{y + 16}" text-anchor="end" font-family="sans-serif" font-size="12" fill="#0f172a">{html.escape(label)}</text>'
        )
        lines.append(
            f'  <rect x="{left}" y="{y + 3}" width="{bar_width}" height="18" rx="2" fill="{color}"/>'
        )
        value_x = min(width - 8, x(value) + 6)
        anchor = "end" if value_x == width - 8 else "start"
        lines.append(
            f'  <text x="{value_x}" y="{y + 17}" text-anchor="{anchor}" font-family="monospace" font-size="11" fill="#0f172a">{float(value):.3f}</text>'
        )
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def write_public_files(stage: Path, internal: SeriesData, sysdig: SeriesData) -> None:
    write_json(stage / "environment.json", environment_payload(internal, sysdig))
    write_tsv(
        stage / "internal-overhead/summary.tsv",
        internal.summary_header,
        internal.summary,
    )
    write_tsv(
        stage / "internal-overhead/comparisons.tsv",
        PUBLIC_COMPARISON_COLUMNS,
        internal.comparisons,
    )
    (stage / "internal-overhead/throughput-relative.svg").write_text(
        render_bar_svg(
            "Internal throughput relative to baseline",
            ratio_entries(internal.comparisons, "throughput_value"),
            reference=Decimal(1),
        ),
        encoding="utf-8",
    )
    (stage / "internal-overhead/latency-p99-relative.svg").write_text(
        render_bar_svg(
            "Internal P99 latency relative to baseline",
            ratio_entries(internal.comparisons, "latency_p99_ns"),
            reference=Decimal(1),
        ),
        encoding="utf-8",
    )

    write_tsv(
        stage / "sysdig-comparison/summary.tsv",
        sysdig.summary_header,
        sysdig.summary,
    )
    write_tsv(
        stage / "sysdig-comparison/comparisons.tsv",
        PUBLIC_COMPARISON_COLUMNS,
        sysdig.comparisons,
    )
    write_tsv(
        stage / "sysdig-comparison/common_event_oracle.tsv",
        PUBLIC_ORACLE_COLUMNS,
        sysdig.oracle,
    )
    (stage / "sysdig-comparison/throughput-relative.svg").write_text(
        render_bar_svg(
            "Global-capture throughput relative to baseline",
            ratio_entries(sysdig.comparisons, "throughput_value"),
            reference=Decimal(1),
        ),
        encoding="utf-8",
    )
    (stage / "sysdig-comparison/latency-p99-relative.svg").write_text(
        render_bar_svg(
            "Global-capture P99 latency relative to baseline",
            ratio_entries(sysdig.comparisons, "latency_p99_us"),
            reference=Decimal(1),
        ),
        encoding="utf-8",
    )
    (stage / "sysdig-comparison/completeness.svg").write_text(
        render_bar_svg(
            "Common-event oracle completeness",
            completeness_entries(sysdig.summary),
            reference=Decimal(1),
            fixed_max=Decimal(1),
        ),
        encoding="utf-8",
    )


def render_result_package_readme(root: Path, language: str) -> str:
    environment = load_json(root / "environment.json")
    internal = environment.get("internal_overhead")
    sysdig = environment.get("sysdig_comparison")
    if not isinstance(internal, dict) or not isinstance(sysdig, dict):
        raise PublicationError("public result-package source sections are missing")
    internal_source = internal.get("source")
    sysdig_source = sysdig.get("source")
    internal_environment = internal.get("environment")
    sysdig_environment = sysdig.get("environment")
    if not all(
        isinstance(value, dict)
        for value in (
            internal_source,
            sysdig_source,
            internal_environment,
            sysdig_environment,
        )
    ):
        raise PublicationError("public result-package source metadata is malformed")
    assert isinstance(internal_source, dict)
    assert isinstance(sysdig_source, dict)
    assert isinstance(internal_environment, dict)
    assert isinstance(sysdig_environment, dict)
    commit = require_commit(internal_source.get("commit"), "result-package commit")
    if require_commit(sysdig_source.get("commit"), "result-package Sysdig commit") != commit:
        raise PublicationError("result-package source commits disagree")
    internal_fp = require_sha256(
        internal_source.get("environment_fingerprint"),
        "result-package internal fingerprint",
    )
    sysdig_fp = require_sha256(
        sysdig_source.get("environment_fingerprint"),
        "result-package Sysdig fingerprint",
    )
    kernel = safe_public_string(internal_environment.get("kernel"), "result-package kernel")
    machine = safe_public_string(
        internal_environment.get("machine"), "result-package architecture"
    )
    internal_repeats = integer_value(
        internal_environment.get("repeats"), "result-package internal repeats", minimum=10
    )
    sysdig_repeats = integer_value(
        sysdig_environment.get("repeats"), "result-package Sysdig repeats", minimum=10
    )
    internal_seed = integer_value(
        internal_environment.get("seed"), "result-package internal seed"
    )
    sysdig_seed = integer_value(
        sysdig_environment.get("seed"), "result-package Sysdig seed"
    )

    if language == "zh":
        lines = [
            "[English](README.md) | 简体中文",
            "",
            "# Linux 6.8 公开结果",
            "",
            "本目录是由两套通过完整认证的正式 benchmark series 确定性生成的脱敏结果包。它不包含原始 `.buf`、`.scap`、VM 镜像或完整实验日志。",
            "",
            "## 已验收来源",
            "",
            f"- 源码提交：`{commit}`",
            f"- 平台：`{machine}` / `{kernel}`",
            f"- 内部开销环境指纹：`{internal_fp}`（{internal_repeats} 次正式测量，seed `{internal_seed}`）",
            f"- Sysdig 对比环境指纹：`{sysdig_fp}`（{sysdig_repeats} 次正式测量，seed `{sysdig_seed}`）",
            "",
            "## 包内容",
            "",
            "- `environment.json`：脱敏环境、源码和认证身份。",
            "- `internal-overhead/`：baseline、raw、lua-count 和 lua-selective 的摘要、对比与 SVG 图表。",
            "- `sysdig-comparison/`：global NoDrop、Sysdig kmod 和 Sysdig modern BPF 的摘要、对比、共同事件 oracle 与 SVG 图表。",
            "- `bundle.json`：本结果包全部生成文件的 SHA256 清单。",
            "",
            "运行 `make results-check` 可验证文件哈希、表格语义、图表、共同事件守恒、根 README 数字区块和本双语索引是否漂移。",
        ]
    else:
        lines = [
            "English | [简体中文](README.zh-CN.md)",
            "",
            "# Published Linux 6.8 results",
            "",
            "This directory is a deterministic, sanitized package generated from two fully validated formal benchmark series. It contains no raw `.buf` or `.scap` captures, VM images, or complete lab logs.",
            "",
            "## Accepted sources",
            "",
            f"- Source commit: `{commit}`",
            f"- Platform: `{machine}` / `{kernel}`",
            f"- Internal-overhead fingerprint: `{internal_fp}` ({internal_repeats} measured runs, seed `{internal_seed}`)",
            f"- Sysdig-comparison fingerprint: `{sysdig_fp}` ({sysdig_repeats} measured runs, seed `{sysdig_seed}`)",
            "",
            "## Package contents",
            "",
            "- `environment.json`: sanitized environment, source, and attestation identities.",
            "- `internal-overhead/`: summaries, comparisons, and SVG figures for baseline, raw, lua-count, and lua-selective.",
            "- `sysdig-comparison/`: summaries, comparisons, common-event oracle evidence, and SVG figures for global NoDrop, Sysdig kmod, and Sysdig modern BPF.",
            "- `bundle.json`: SHA256 inventory for every generated file in this package.",
            "",
            "Run `make results-check` to verify file hashes, table semantics, figures, common-event conservation, the root README result blocks, and this bilingual index.",
        ]
    lines.append("")
    return "\n".join(lines)


def write_result_package_readmes(stage: Path) -> None:
    (stage / "README.md").write_text(
        render_result_package_readme(stage, "en"), encoding="utf-8"
    )
    (stage / "README.zh-CN.md").write_text(
        render_result_package_readme(stage, "zh"), encoding="utf-8"
    )


def validate_result_package_readmes(root: Path) -> None:
    for relative, language in (("README.md", "en"), ("README.zh-CN.md", "zh")):
        path = require_regular_file(root, relative, 1024 * 1024)
        if path.read_text(encoding="utf-8") != render_result_package_readme(root, language):
            raise PublicationError(f"result-package README drifted: {relative}")


def write_bundle_manifest(stage: Path, internal: SeriesData, sysdig: SeriesData) -> None:
    files = {relative: sha256_file(stage / relative) for relative in GENERATED_FILES}
    write_json(
        stage / "bundle.json",
        {
            "schema": PUBLIC_BUNDLE_SCHEMA,
            "platform": PUBLIC_PLATFORM,
            "public_path": PUBLIC_RESULT_PATH,
            "sources": {
                "internal_overhead": {
                    "environment_fingerprint": internal.environment_fingerprint,
                    "attestation_sha256": internal.attestation_sha256,
                },
                "sysdig_comparison": {
                    "environment_fingerprint": sysdig.environment_fingerprint,
                    "attestation_sha256": sysdig.attestation_sha256,
                },
            },
            "files": files,
        },
    )


def scan_generated_output(root: Path) -> None:
    for relative in (*GENERATED_FILES, "bundle.json"):
        text = (root / relative).read_text(encoding="utf-8")
        if PRIVATE_PATH_RE.search(text):
            raise PublicationError(f"public output contains a private absolute path: {relative}")
        if SECRET_RE.search(text):
            raise PublicationError(f"public output contains secret-like material: {relative}")


def generated_relative_paths(root: Path) -> set[str]:
    paths: set[str] = set()
    for path in root.rglob("*"):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise PublicationError(f"public bundle contains a symlink: {relative}")
        if path.is_file():
            paths.add(relative)
        elif not path.is_dir():
            raise PublicationError(f"public bundle contains a special file: {relative}")
    return paths


def validate_existing_layout(root: Path) -> None:
    if root.is_symlink() or not root.is_dir():
        raise PublicationError("existing public output root is not a regular directory")
    allowed = set(GENERATED_FILES) | {"bundle.json"} | ALLOWED_DOCUMENT_FILES
    extra = generated_relative_paths(root) - allowed
    if extra:
        raise PublicationError(f"existing public output contains unknown files: {sorted(extra)}")


def validate_public_summary(
    root: Path,
    relative: str,
    *,
    suite: str,
    modes: Sequence[str],
    workloads: Sequence[str],
    comparability: str,
    conclusion_column: str,
    latency_metric: str,
    repeats: int,
    required_metric_columns: Sequence[str] = (),
    forbidden_metric_families: Sequence[str] = (),
) -> tuple[tuple[str, ...], tuple[dict[str, str], ...]]:
    header, rows = read_tsv(require_regular_file(root, relative))
    return validate_summary(
        header=header,
        rows=rows,
        suite=suite,
        modes=modes,
        workloads=workloads,
        comparability=comparability,
        conclusion_column=conclusion_column,
        repeats=repeats,
        required_metrics=(
            "throughput_value_p50",
            "throughput_value_cv",
            f"{latency_metric}_p50",
            f"{latency_metric}_cv",
            *required_metric_columns,
        ),
        omitted_metric_families=forbidden_metric_families,
        reject_omitted_metrics=True,
    )


def compare_public_tsv(
    path: Path, expected_header: Sequence[str], expected_rows: Sequence[Mapping[str, str]]
) -> None:
    header, rows = read_tsv(path)
    if header != tuple(expected_header) or rows != tuple(dict(row) for row in expected_rows):
        raise PublicationError(f"public derived table drifted: {path.relative_to(path.parents[1])}")


def validate_public_oracle(
    rows: Sequence[Mapping[str, str]],
    repeats: int,
    summary: Sequence[Mapping[str, str]],
) -> None:
    expected_keys = {
        (mode, run_idx)
        for mode in SYSDIG_MODES[1:]
        for run_idx in range(1, repeats + 1)
    }
    indexed: dict[tuple[str, int], Mapping[str, str]] = {}
    ratios: dict[str, list[Decimal]] = {mode: [] for mode in SYSDIG_MODES[1:]}
    drops_by_mode: dict[str, list[Decimal]] = {mode: [] for mode in SYSDIG_MODES[1:]}
    for row in rows:
        mode = row["mode"]
        if mode not in SYSDIG_MODES[1:]:
            raise PublicationError(f"public oracle contains an invalid mode: {mode}")
        run_idx = integer_value(row["run_idx"], "public oracle run_idx", minimum=1)
        key = (mode, run_idx)
        if key in indexed:
            raise PublicationError(f"public oracle contains a duplicate row: {mode}/{run_idx}")
        indexed[key] = row
        expected = integer_value(row["expected"], "public oracle expected", minimum=1)
        observed = integer_value(row["observed"], "public oracle observed")
        matched = integer_value(row["matched"], "public oracle matched")
        duplicates = integer_value(row["duplicates"], "public oracle duplicates")
        missing = integer_value(row["missing"], "public oracle missing")
        unexpected = integer_value(row["unexpected"], "public oracle unexpected")
        ratio = decimal_value(row["success_ratio"], "public oracle ratio")
        drops = decimal_value(
            row["self_reported_drops"], "public oracle drops", allow_blank=True
        )
        assert ratio is not None
        if (
            ratio < 0
            or ratio > 1
            or matched > expected
            or missing != expected - matched
            or observed != matched + duplicates + unexpected
            or abs(ratio - (Decimal(matched) / Decimal(expected))) > Decimal("0.000001")
            or (drops is not None and drops < 0)
        ):
            raise PublicationError(f"public oracle conservation failed: {mode}/{run_idx}")
        require_sha256(row["capture_sha256"], "public oracle capture hash")
        require_sha256(row["canonical_sha256"], "public oracle canonical hash")
        if mode == "nodrop-global" and (
            ratio != 1
            or missing != 0
            or duplicates != 0
            or unexpected != 0
            or drops not in (None, 0)
        ):
            raise PublicationError(f"public NoDrop oracle is not lossless: run {run_idx}")
        ratios[mode].append(ratio)
        if drops is not None:
            drops_by_mode[mode].append(drops)
    if set(indexed) != expected_keys:
        raise PublicationError("public common-event oracle matrix is incomplete")

    summary_index = summary_rows_by_key(summary)
    for mode in SYSDIG_MODES[1:]:
        ordered_ratios = sorted(ratios[mode])
        median_ratio = (
            ordered_ratios[len(ordered_ratios) // 2]
            if len(ordered_ratios) % 2 == 1
            else (
                ordered_ratios[len(ordered_ratios) // 2 - 1]
                + ordered_ratios[len(ordered_ratios) // 2]
            )
            / 2
        )
        summary_ratio = decimal_value(
            summary_index[("common_event_oracle", mode)]["oracle_success_ratio_p50"],
            f"summary oracle ratio {mode}",
        )
        assert summary_ratio is not None
        if abs(summary_ratio - median_ratio) > Decimal("0.000001"):
            raise PublicationError(f"public oracle disagrees with summary: {mode}")
        if drops_by_mode[mode]:
            ordered_drops = sorted(drops_by_mode[mode])
            median_drops = (
                ordered_drops[len(ordered_drops) // 2]
                if len(ordered_drops) % 2 == 1
                else (
                    ordered_drops[len(ordered_drops) // 2 - 1]
                    + ordered_drops[len(ordered_drops) // 2]
                )
                / 2
            )
            summary_drops = decimal_value(
                summary_index[("common_event_oracle", mode)]["capture_drops_p50"],
                f"summary capture drops {mode}",
            )
            assert summary_drops is not None
            if abs(summary_drops - median_drops) > Decimal("0.000001"):
                raise PublicationError(f"public drop evidence disagrees with summary: {mode}")


def validate_bundle(root: Path) -> dict[str, object]:
    if root.is_symlink() or not root.is_dir():
        raise PublicationError("public result bundle is missing or is not a directory")
    bundle_path = require_regular_file(root, "bundle.json", 4 * 1024 * 1024)
    bundle = load_json(bundle_path)
    if bundle.get("schema") != PUBLIC_BUNDLE_SCHEMA or bundle.get("platform") != PUBLIC_PLATFORM:
        raise PublicationError("public bundle schema/platform is invalid")
    if bundle.get("public_path") != PUBLIC_RESULT_PATH:
        raise PublicationError("public bundle path contract is invalid")
    files = bundle.get("files")
    if not isinstance(files, dict) or set(files) != set(GENERATED_FILES):
        raise PublicationError("public bundle file manifest is incomplete")
    for relative in GENERATED_FILES:
        path = require_regular_file(root, relative)
        expected = require_sha256(files.get(relative), f"public hash for {relative}")
        if sha256_file(path) != expected:
            raise PublicationError(f"public bundle hash mismatch: {relative}")
    allowed = set(GENERATED_FILES) | {"bundle.json"} | ALLOWED_DOCUMENT_FILES
    extra = generated_relative_paths(root) - allowed
    if extra:
        raise PublicationError(f"public bundle contains unknown files: {sorted(extra)}")
    scan_generated_output(root)

    environment = load_json(root / "environment.json")
    if environment.get("schema") != PUBLIC_ENVIRONMENT_SCHEMA or environment.get("platform") != PUBLIC_PLATFORM:
        raise PublicationError("public environment schema/platform is invalid")
    internal_environment = environment.get("internal_overhead")
    sysdig_environment = environment.get("sysdig_comparison")
    if not isinstance(internal_environment, dict) or not isinstance(sysdig_environment, dict):
        raise PublicationError("public environment source sections are missing")
    internal_source = internal_environment.get("source")
    sysdig_source = sysdig_environment.get("source")
    if not isinstance(internal_source, dict) or not isinstance(sysdig_source, dict):
        raise PublicationError("public source identities are missing")
    if (
        internal_source.get("manifest_schema") != INTERNAL_MANIFEST_SCHEMA
        or internal_source.get("attestation_schema") != INTERNAL_ATTESTATION_SCHEMA
        or sysdig_source.get("manifest_schema") != SYSDIG_MANIFEST_SCHEMA
        or sysdig_source.get("attestation_schema") != SYSDIG_ATTESTATION_SCHEMA
    ):
        raise PublicationError("public source schema identity is invalid")
    for name, source in (("internal", internal_source), ("sysdig", sysdig_source)):
        require_commit(source.get("commit"), f"public {name} commit")
        for field in (
            "snapshot_sha256",
            "environment_fingerprint",
            "manifest_sha256",
            "summary_sha256",
            "attestation_sha256",
        ):
            require_sha256(source.get(field), f"public {name} {field}")

    internal_repeats = integer_value(
        internal_environment.get("environment", {}).get("repeats")
        if isinstance(internal_environment.get("environment"), dict)
        else "",
        "public internal repeats",
        minimum=10,
    )
    sysdig_repeats = integer_value(
        sysdig_environment.get("environment", {}).get("repeats")
        if isinstance(sysdig_environment.get("environment"), dict)
        else "",
        "public Sysdig repeats",
        minimum=10,
    )
    _, internal_summary = validate_public_summary(
        root,
        "internal-overhead/summary.tsv",
        suite="lua-overhead",
        modes=INTERNAL_MODES,
        workloads=INTERNAL_WORKLOADS,
        comparability="targeted-workload",
        conclusion_column="stability",
        latency_metric="latency_p99_ns",
        repeats=internal_repeats,
    )
    _, sysdig_summary = validate_public_summary(
        root,
        "sysdig-comparison/summary.tsv",
        suite="sysdig-comparison",
        modes=SYSDIG_MODES,
        workloads=SYSDIG_WORKLOADS,
        comparability="system-global",
        conclusion_column="conclusion",
        latency_metric="latency_p99_us",
        repeats=sysdig_repeats,
        required_metric_columns=(
            "capture_drops_p50",
            "oracle_success_ratio_p50",
        ),
        forbidden_metric_families=("capture_success_ratio",),
    )
    internal_comparisons = build_public_comparisons(
        internal_summary,
        modes=INTERNAL_MODES,
        workloads=INTERNAL_WORKLOADS,
        latency_metric="latency_p99_ns",
        include_completeness=False,
    )
    sysdig_comparisons = build_public_comparisons(
        sysdig_summary,
        modes=SYSDIG_MODES,
        workloads=SYSDIG_WORKLOADS,
        latency_metric="latency_p99_us",
        include_completeness=True,
    )
    compare_public_tsv(
        root / "internal-overhead/comparisons.tsv",
        PUBLIC_COMPARISON_COLUMNS,
        internal_comparisons,
    )
    compare_public_tsv(
        root / "sysdig-comparison/comparisons.tsv",
        PUBLIC_COMPARISON_COLUMNS,
        sysdig_comparisons,
    )

    expected_svgs = {
        "internal-overhead/throughput-relative.svg": render_bar_svg(
            "Internal throughput relative to baseline",
            ratio_entries(internal_comparisons, "throughput_value"),
            reference=Decimal(1),
        ),
        "internal-overhead/latency-p99-relative.svg": render_bar_svg(
            "Internal P99 latency relative to baseline",
            ratio_entries(internal_comparisons, "latency_p99_ns"),
            reference=Decimal(1),
        ),
        "sysdig-comparison/throughput-relative.svg": render_bar_svg(
            "Global-capture throughput relative to baseline",
            ratio_entries(sysdig_comparisons, "throughput_value"),
            reference=Decimal(1),
        ),
        "sysdig-comparison/latency-p99-relative.svg": render_bar_svg(
            "Global-capture P99 latency relative to baseline",
            ratio_entries(sysdig_comparisons, "latency_p99_us"),
            reference=Decimal(1),
        ),
        "sysdig-comparison/completeness.svg": render_bar_svg(
            "Common-event oracle completeness",
            completeness_entries(sysdig_summary),
            reference=Decimal(1),
            fixed_max=Decimal(1),
        ),
    }
    for relative, expected in expected_svgs.items():
        if (root / relative).read_text(encoding="utf-8") != expected:
            raise PublicationError(f"public SVG is not deterministic: {relative}")
    oracle_header, oracle_rows = read_tsv(root / "sysdig-comparison/common_event_oracle.tsv")
    if oracle_header != PUBLIC_ORACLE_COLUMNS:
        raise PublicationError("public common-event oracle header is invalid")
    validate_public_oracle(oracle_rows, sysdig_repeats, sysdig_summary)
    validate_result_package_readmes(root)
    return bundle


def relative_ratio(
    summary: Mapping[tuple[str, str], Mapping[str, str]],
    workload: str,
    mode: str,
    metric: str,
) -> str:
    baseline = decimal_value(
        summary[(workload, "baseline")].get(f"{metric}_p50", ""),
        "README baseline metric",
        allow_blank=True,
    )
    current = decimal_value(
        summary[(workload, mode)].get(f"{metric}_p50", ""),
        "README current metric",
        allow_blank=True,
    )
    if baseline is None or current is None or baseline == 0:
        return "N/A"
    return f"{float(current / baseline):.3f}×"


def render_readme_block(root: Path, language: str) -> str:
    environment = load_json(root / "environment.json")
    _, internal_rows = read_tsv(root / "internal-overhead/summary.tsv")
    _, sysdig_rows = read_tsv(root / "sysdig-comparison/summary.tsv")
    internal = summary_rows_by_key(internal_rows)
    sysdig = summary_rows_by_key(sysdig_rows)
    internal_fp = str(
        environment["internal_overhead"]["source"]["environment_fingerprint"]
    )[:12]
    sysdig_fp = str(
        environment["sysdig_comparison"]["source"]["environment_fingerprint"]
    )[:12]
    if language == "zh":
        lines = [
            README_BEGIN,
            "### 已验收性能结果",
            "",
            f"以下数字来自 clean、conclusive 且已认证的正式运行。内部开销环境指纹为 `{internal_fp}`，Sysdig 对比环境指纹为 `{sysdig_fp}`。",
            "",
            "内部开销（相对同 workload baseline）：",
            "",
            "| 模式 | I/O 吞吐相对值 | producer-on P99 延迟相对值 |",
            "| --- | ---: | ---: |",
        ]
    else:
        lines = [
            README_BEGIN,
            "### Accepted performance results",
            "",
            f"These numbers come from clean, conclusive, attested formal runs. Internal-overhead fingerprint: `{internal_fp}`; Sysdig-comparison fingerprint: `{sysdig_fp}`.",
            "",
            "Internal overhead (relative to the matching workload baseline):",
            "",
            "| Mode | I/O throughput relative | Producer-on P99 latency relative |",
            "| --- | ---: | ---: |",
        ]
    for mode in INTERNAL_MODES[1:]:
        lines.append(
            f"| `{mode}` | {relative_ratio(internal, 'io_super_producer_6s', mode, 'throughput_value')} | {relative_ratio(internal, 'latency_isolation_on', mode, 'latency_p99_ns')} |"
        )
    if language == "zh":
        lines.extend(
            [
                "",
                "全局采集对比（相对同 workload baseline）：",
                "",
                "| Workload | 模式 | 吞吐相对值 | P99 延迟相对值 |",
                "| --- | --- | ---: | ---: |",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "System-global comparison (relative to the matching workload baseline):",
                "",
                "| Workload | Mode | Throughput relative | P99 latency relative |",
                "| --- | --- | ---: | ---: |",
            ]
        )
    for workload in SYSDIG_WORKLOADS[:-1]:
        for mode in SYSDIG_MODES[1:]:
            lines.append(
                f"| `{workload}` | `{mode}` | {relative_ratio(sysdig, workload, mode, 'throughput_value')} | {relative_ratio(sysdig, workload, mode, 'latency_p99_us')} |"
            )
    if language == "zh":
        lines.extend(
            [
                "",
                "共同事件 oracle 完整率：",
                "",
                "| 模式 | 完整率 |",
                "| --- | ---: |",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "Common-event oracle completeness:",
                "",
                "| Mode | Completeness |",
                "| --- | ---: |",
            ]
        )
    for mode in SYSDIG_MODES[1:]:
        completeness = decimal_value(
            sysdig[("common_event_oracle", mode)].get("oracle_success_ratio_p50", ""),
            "README completeness",
        )
        assert completeness is not None
        lines.append(f"| `{mode}` | {float(completeness) * 100:.3f}% |")
    link_text = "完整结果包" if language == "zh" else "Full result bundle"
    lines.extend(
        [
            "",
            f"[{link_text}]({PUBLIC_RESULT_PATH}/)",
            README_END,
        ]
    )
    return "\n".join(lines)


def marker_span(text: str) -> tuple[int, int]:
    if text.count(README_BEGIN) != 1 or text.count(README_END) != 1:
        raise PublicationError("README must contain exactly one accepted-results marker pair")
    begin = text.index(README_BEGIN)
    end = text.index(README_END, begin) + len(README_END)
    return begin, end


def replaced_readme(path: Path, block: str) -> str:
    if path.is_symlink() or not path.is_file():
        raise PublicationError(f"README is missing or is not a regular file: {path}")
    text = path.read_text(encoding="utf-8")
    begin, end = marker_span(text)
    return text[:begin] + block + text[end:]


def write_atomic(path: Path, text: str) -> None:
    fd, raw_path = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    tmp = Path(raw_path)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()


def check_readmes(root: Path, readme_en: Path, readme_zh: Path) -> None:
    for path, language in ((readme_en, "en"), (readme_zh, "zh")):
        if path.is_symlink() or not path.is_file():
            raise PublicationError(f"README is missing or is not a regular file: {path}")
        text = path.read_text(encoding="utf-8")
        begin, end = marker_span(text)
        if text[begin:end] != render_readme_block(root, language):
            raise PublicationError(f"README accepted-results block drifted: {path.name}")


def publish(
    internal_series: Path,
    sysdig_series: Path,
    output_root: Path,
    readme_en: Path,
    readme_zh: Path,
    skip_readme: bool,
) -> None:
    accepted_internal_fp, accepted_sysdig_fp = canonical_accepted_fingerprints(
        internal_series, sysdig_series
    )
    internal = validate_internal_series(internal_series)
    sysdig = validate_sysdig_series(sysdig_series)
    if internal.environment_fingerprint != accepted_internal_fp:
        raise PublicationError(
            "canonical internal accepted fingerprint disagrees with publication data"
        )
    if sysdig.environment_fingerprint != accepted_sysdig_fp:
        raise PublicationError(
            "canonical Sysdig accepted fingerprint disagrees with publication data"
        )
    output = output_root.absolute()
    if output in (Path("/"), REPO_ROOT, REPO_ROOT / ".git"):
        raise PublicationError(f"unsafe public output root: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        validate_existing_layout(output)

    staged_readmes: dict[Path, str] = {}
    original_readmes: dict[Path, str] = {}
    if not skip_readme:
        for path in (readme_en, readme_zh):
            if path.is_symlink() or not path.is_file():
                raise PublicationError(f"README is missing or is not a regular file: {path}")
            original_readmes[path] = path.read_text(encoding="utf-8")
            marker_span(original_readmes[path])

    stage = Path(tempfile.mkdtemp(prefix=f".{output.name}.stage-", dir=output.parent))
    backup: Path | None = None
    output_installed = False
    try:
        write_public_files(stage, internal, sysdig)
        write_result_package_readmes(stage)
        write_bundle_manifest(stage, internal, sysdig)
        validate_bundle(stage)
        if not skip_readme:
            staged_readmes[readme_en] = replaced_readme(
                readme_en, render_readme_block(stage, "en")
            )
            staged_readmes[readme_zh] = replaced_readme(
                readme_zh, render_readme_block(stage, "zh")
            )
        if output.exists():
            backup = output.parent / f".{output.name}.previous-{os.getpid()}"
            if backup.exists():
                raise PublicationError(f"stale public-results backup exists: {backup}")
            os.replace(output, backup)
        os.replace(stage, output)
        output_installed = True
        for path, content in staged_readmes.items():
            write_atomic(path, content)
        validate_bundle(output)
        if not skip_readme:
            check_readmes(output, readme_en, readme_zh)
        if backup is not None:
            shutil.rmtree(backup, ignore_errors=True)
    except BaseException:
        for path, content in original_readmes.items():
            try:
                if path.exists() and path.read_text(encoding="utf-8") != content:
                    write_atomic(path, content)
            except OSError:
                pass
        if output_installed and output.exists():
            shutil.rmtree(output)
        if backup is not None and backup.exists():
            os.replace(backup, output)
        raise
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def check(output_root: Path, readme_en: Path, readme_zh: Path, skip_readme: bool) -> None:
    root = output_root.absolute()
    validate_bundle(root)
    if not skip_readme:
        check_readmes(root, readme_en, readme_zh)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    publish_parser = subparsers.add_parser("publish", help="publish two accepted series")
    publish_parser.add_argument("--internal-series", type=Path, required=True)
    publish_parser.add_argument("--sysdig-series", type=Path, required=True)
    for command_parser in (publish_parser, subparsers.add_parser("check", help="check a public bundle")):
        command_parser.add_argument("--output-root", type=Path, default=DEFAULT_OUTPUT_ROOT)
        command_parser.add_argument("--readme-en", type=Path, default=DEFAULT_README_EN)
        command_parser.add_argument("--readme-zh", type=Path, default=DEFAULT_README_ZH)
        command_parser.add_argument("--skip-readme", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "publish":
            publish(
                args.internal_series,
                args.sysdig_series,
                args.output_root,
                args.readme_en,
                args.readme_zh,
                args.skip_readme,
            )
            print(f"PASS: public results published to {args.output_root}")
        else:
            check(args.output_root, args.readme_en, args.readme_zh, args.skip_readme)
            print(f"PASS: public results verified at {args.output_root}")
    except (PublicationError, OSError, UnicodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
