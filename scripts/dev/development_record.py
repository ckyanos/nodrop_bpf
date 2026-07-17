#!/usr/bin/env python3
"""Create, validate, and enforce NoDrop-BPF development records."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
RECORD_DIR = ROOT / "docs" / "development-records"
TEMPLATE = ROOT / "docs" / "development-record-template.md"
INVENTORY = RECORD_DIR / "archive-inventory.json"
CUTOFF_DEFAULT = "2f4c9abbd92b588ad15b97a637628c05a1b29eae"
EXTRA_HISTORICAL_COMMITS = {"1773fa08d86b00021dadfb89e2516da3e71525ff"}
INVENTORY_ONLY_PUBLIC_DOCUMENTS = frozenset(
    {
        "README.md",
        "README.zh-CN.md",
        "results/linux-6.8-x86_64/README.md",
        "results/linux-6.8-x86_64/README.zh-CN.md",
    }
)

VALID_STATUSES = {
    "in_progress",
    "blocked",
    "accepted",
    "abandoned",
    "superseded",
}
VALID_TYPES = {
    "feature",
    "fix",
    "refactor",
    "docs",
    "workflow",
    "test",
    "benchmark",
    "release",
    "investigation",
    "historical",
}
VALID_RISKS = {"low", "medium", "high", "critical"}
VALID_DISPOSITIONS = {
    "test",
    "agents",
    "skill",
    "hook",
    "docs",
    "none-with-reason",
}
PROMOTION_DISPOSITIONS = VALID_DISPOSITIONS - {"none-with-reason"}
VALID_CORRECTION_KINDS = {"failure", "user_correction", "lesson"}
PLACEHOLDER_VALUES = {
    "",
    "pending",
    "pending implementation",
    "tbd",
    "todo",
    "replace me",
}
REQUIRED_META = (
    "record_id",
    "title",
    "status",
    "type",
    "created_at",
    "updated_at",
    "branch",
    "base_commit",
    "completion_commit",
    "risk_level",
    "runtime_validation",
)
BENCHMARK_META = (
    "benchmark_phase",
    "benchmark_failure_gate",
    "benchmark_blocker",
    "benchmark_focused_evidence",
    "benchmark_focused_commit",
    "benchmark_complete_smoke_evidence",
    "benchmark_complete_smoke_commit",
    "benchmark_candidate_commit",
)
VALID_BENCHMARK_PHASES = {
    "not-applicable",
    "triage",
    "focused",
    "complete-smoke",
    "formal",
    "publication",
}
VALID_BENCHMARK_FAILURE_GATES = {"open", "clear"}
REQUIRED_SECTIONS = (
    "Goal and success criteria",
    "Scope and invariants",
    "Baseline and environment",
    "Plan and key decisions",
    "Chronological development log",
    "Change summary",
    "Validation matrix",
    "Failures and corrections",
    "Safety and final state",
    "Tests not run",
    "Risks and follow-up",
    "Completion",
)
RECORD_ID_RE = re.compile(r"^DR-\d{8}-\d{3}-[a-z0-9]+(?:-[a-z0-9]+)*$")
RECORD_ID_TOKEN_RE = re.compile(
    r"\bDR-\d{8}-\d{3}-[a-z0-9]+(?:-[a-z0-9]+)*\b"
)
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class WorkflowError(RuntimeError):
    pass


def run_git(*args: str, check: bool = True, input_text: str | None = None) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=ROOT,
        input=input_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if check and result.returncode != 0:
        raise WorkflowError(result.stderr.strip() or f"git {' '.join(args)} failed")
    return result.stdout.strip()


def git_succeeds(*args: str) -> bool:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_path(name: str) -> Path:
    value = run_git("rev-parse", "--git-path", name)
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def active_pointer() -> Path:
    return git_path("nodrop-active-record")


def record_files() -> list[Path]:
    if not RECORD_DIR.is_dir():
        return []
    return sorted(RECORD_DIR.glob("DR-*.md"))


def parse_frontmatter(text: str, path: Path) -> tuple[dict[str, str], int]:
    lines = text.splitlines()
    if not lines or lines[0] != "---":
        raise WorkflowError(f"{path}: missing opening YAML frontmatter delimiter")
    try:
        end = lines.index("---", 1)
    except ValueError as exc:
        raise WorkflowError(f"{path}: missing closing YAML frontmatter delimiter") from exc
    meta: dict[str, str] = {}
    for line in lines[1:end]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep or not key.strip() or not value.strip():
            raise WorkflowError(f"{path}: invalid frontmatter line: {line!r}")
        key = key.strip()
        if key in meta:
            raise WorkflowError(f"{path}: duplicate frontmatter key {key}")
        meta[key] = value.strip().strip('"')
    return meta, end + 1


def parse_sections(text: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in text.splitlines():
        if line.startswith("# "):
            current = line[2:].strip()
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)
    return {name: "\n".join(lines).strip() for name, lines in sections.items()}


def parse_record(path: Path) -> tuple[dict[str, str], dict[str, str], str]:
    text = path.read_text(encoding="utf-8")
    meta, _ = parse_frontmatter(text, path)
    return meta, parse_sections(text), text


def table_rows(section: str) -> list[list[str]]:
    def split_row(value: str) -> list[str]:
        cells: list[str] = []
        current: list[str] = []
        in_code = False
        escaped = False
        for char in value[1:-1]:
            if escaped:
                current.append(char)
                escaped = False
                continue
            if char == "\\":
                current.append(char)
                escaped = True
                continue
            if char == "`":
                in_code = not in_code
                current.append(char)
                continue
            if char == "|" and not in_code:
                cells.append("".join(current).strip())
                current = []
                continue
            current.append(char)
        cells.append("".join(current).strip())
        return cells

    rows: list[list[str]] = []
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|") or not stripped.endswith("|"):
            continue
        cells = split_row(stripped)
        if not cells or all(re.fullmatch(r":?-{3,}:?", cell) for cell in cells):
            continue
        rows.append(cells)
    return rows


def normalize_header(value: str) -> str:
    value = value.strip().lower().replace("/", " ")
    value = re.sub(r"[^a-z0-9]+", "_", value).strip("_")
    aliases = {
        "signal_or_user_correction": "signal",
        "disposition_and_promotion_action": "disposition",
        "evidence_and_artifact_path": "evidence",
    }
    return aliases.get(value, value)


def parse_disposition(path: Path, value: str) -> tuple[str, str]:
    raw = value.strip().strip("`")
    alternatives = "|".join(re.escape(item) for item in sorted(VALID_DISPOSITIONS, key=len, reverse=True))
    match = re.fullmatch(rf"({alternatives})(?:\s*[:;\u2014]\s*(.*))?", raw)
    if not match:
        raise WorkflowError(f"{path}: invalid disposition {value!r}")
    disposition = match.group(1)
    action = (match.group(2) or "").strip()
    if not action:
        raise WorkflowError(
            f"{path}: disposition {disposition!r} requires a promotion action or reason"
        )
    return disposition, action


def correction_rows(path: Path, sections: dict[str, str]) -> list[dict[str, str]]:
    rows = table_rows(sections.get("Failures and corrections", ""))
    if not rows:
        raise WorkflowError(f"{path}: correction table is missing")
    header = [normalize_header(cell) for cell in rows[0]]
    required = ["correction_id", "signal", "root_cause", "fix", "evidence", "disposition"]
    allowed = required[:1] + ["kind"] + required[1:]
    if header not in (required, allowed):
        raise WorkflowError(
            f"{path}: correction table header must be {' | '.join(allowed)}"
        )
    parsed: list[dict[str, str]] = []
    seen: set[str] = set()
    for row in rows[1:]:
        if len(row) != len(header):
            raise WorkflowError(f"{path}: invalid correction table row: {row}")
        item = dict(zip(header, row))
        correction_id = item["correction_id"].strip("`")
        if correction_id.lower() in {"none", "n/a", "na", ""}:
            continue
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", correction_id):
            raise WorkflowError(f"{path}: invalid correction_id {correction_id!r}")
        if correction_id in seen:
            raise WorkflowError(f"{path}: duplicate correction_id {correction_id}")
        seen.add(correction_id)
        if "kind" in item and item["kind"].strip("`") not in VALID_CORRECTION_KINDS:
            raise WorkflowError(f"{path}: invalid correction kind {item['kind']!r}")
        disposition, action = parse_disposition(path, item["disposition"])
        item["correction_id"] = correction_id
        item["disposition"] = disposition
        item["promotion_action"] = action
        parsed.append(item)
    return parsed


def validation_rows(path: Path, sections: dict[str, str]) -> list[list[str]]:
    rows = table_rows(sections.get("Validation matrix", ""))
    if not rows or [normalize_header(cell) for cell in rows[0]] != [
        "command",
        "result",
        "evidence",
    ]:
        raise WorkflowError(f"{path}: validation table header must be Command | Result | Evidence")
    if len(rows) < 2:
        raise WorkflowError(f"{path}: validation table has no command rows")
    for row in rows[1:]:
        if len(row) != 3:
            raise WorkflowError(f"{path}: invalid validation table row: {row}")
    return rows[1:]


def is_placeholder(value: str) -> bool:
    normalized = value.strip().strip("` .:").lower()
    return normalized in PLACEHOLDER_VALUES or normalized.startswith("pending implementation")


def has_template_guidance(text: str) -> bool:
    marker = re.compile(r"^(?:(?:[-*]|\d+\.)\s+)?(?:TODO|TBD):", re.IGNORECASE)
    for line in text.splitlines():
        stripped = line.strip()
        if marker.match(stripped):
            return True
        if stripped.startswith("|") and stripped.endswith("|"):
            for cell in table_rows(stripped):
                if any(marker.match(value.strip()) for value in cell):
                    return True
    return False


def validate_record_text(
    path: Path,
    text: str,
    require_accepted: bool = False,
) -> dict[str, str]:
    meta, _ = parse_frontmatter(text, path)
    sections = parse_sections(text)
    errors: list[str] = []
    for key in REQUIRED_META:
        if not meta.get(key):
            errors.append(f"missing metadata {key}")
    record_id = meta.get("record_id", "")
    if record_id and not RECORD_ID_RE.fullmatch(record_id):
        errors.append(f"invalid record_id {record_id!r}")
    if record_id and path.stem != record_id:
        errors.append(f"filename must match record_id ({record_id}.md)")
    if meta.get("status") not in VALID_STATUSES:
        errors.append(f"invalid status {meta.get('status')!r}")
    if meta.get("type") not in VALID_TYPES:
        errors.append(f"invalid type {meta.get('type')!r}")
    if meta.get("risk_level") not in VALID_RISKS:
        errors.append(f"invalid risk_level {meta.get('risk_level')!r}")
    for key in ("created_at", "updated_at"):
        if meta.get(key) and not ISO_UTC_RE.fullmatch(meta[key]):
            errors.append(f"{key} must be UTC ISO-8601 seconds")
    base = meta.get("base_commit", "")
    if base and not re.fullmatch(r"[0-9a-f]{40}|historical", base):
        errors.append("base_commit must be a full hash or historical")
    benchmark_fields_present = any(key in meta for key in BENCHMARK_META)
    if benchmark_fields_present:
        for key in BENCHMARK_META:
            if not meta.get(key):
                errors.append(f"missing metadata {key}")
        phase = meta.get("benchmark_phase")
        failure_gate = meta.get("benchmark_failure_gate")
        blocker = meta.get("benchmark_blocker")
        if phase not in VALID_BENCHMARK_PHASES:
            errors.append(f"invalid benchmark_phase {phase!r}")
        if failure_gate not in VALID_BENCHMARK_FAILURE_GATES:
            errors.append(f"invalid benchmark_failure_gate {failure_gate!r}")
        if failure_gate == "open" and blocker in {None, "", "none", "pending"}:
            errors.append("open benchmark_failure_gate requires a concrete blocker")
        if failure_gate == "clear" and blocker != "none":
            errors.append("clear benchmark_failure_gate requires benchmark_blocker none")
        for key in (
            "benchmark_focused_commit",
            "benchmark_complete_smoke_commit",
            "benchmark_candidate_commit",
        ):
            value = meta.get(key, "")
            if value and not re.fullmatch(r"pending|SELF|[0-9a-f]{40}", value):
                errors.append(f"invalid {key} {value!r}")
        if phase in {"complete-smoke", "formal", "publication"}:
            if failure_gate != "clear" or blocker != "none":
                errors.append(f"benchmark phase {phase} requires a clear failure gate")
            if is_placeholder(meta.get("benchmark_focused_evidence", "")):
                errors.append(f"benchmark phase {phase} requires focused evidence")
            if not re.fullmatch(r"[0-9a-f]{40}", meta.get("benchmark_focused_commit", "")):
                errors.append(f"benchmark phase {phase} requires a focused source commit")
        if phase == "complete-smoke" and meta.get("benchmark_candidate_commit") != "SELF":
            errors.append("complete-smoke phase requires benchmark_candidate_commit SELF")
        if phase in {"formal", "publication"}:
            if is_placeholder(meta.get("benchmark_complete_smoke_evidence", "")):
                errors.append(f"benchmark phase {phase} requires complete-smoke evidence")
            if not re.fullmatch(
                r"[0-9a-f]{40}", meta.get("benchmark_complete_smoke_commit", "")
            ):
                errors.append(f"benchmark phase {phase} requires a complete-smoke commit")
            if not re.fullmatch(
                r"[0-9a-f]{40}", meta.get("benchmark_candidate_commit", "")
            ):
                errors.append(f"benchmark phase {phase} requires the frozen candidate hash")
    for section in REQUIRED_SECTIONS:
        if section not in sections or not sections[section].strip():
            errors.append(f"missing or empty section: {section}")
        if len(re.findall(rf"^# {re.escape(section)}\s*$", text, re.MULTILINE)) != 1:
            errors.append(f"section must appear exactly once: {section}")
    if "{{" in text or "}}" in text:
        errors.append("unresolved template placeholder")
    try:
        validations = validation_rows(path, sections)
        corrections = correction_rows(path, sections)
    except WorkflowError as exc:
        errors.append(str(exc).split(": ", 1)[-1])
        validations = []
        corrections = []
    accepted = meta.get("status") == "accepted"
    if require_accepted and not accepted:
        errors.append("record is not accepted")
    if accepted:
        if meta.get("completion_commit") in {"", "pending"}:
            errors.append("accepted record requires completion_commit SELF or a hash")
        elif not re.fullmatch(r"SELF|[0-9a-f]{40}", meta["completion_commit"]):
            errors.append("invalid completion_commit")
        completion = sections.get("Completion", "").lower()
        if not completion or completion.startswith("pending"):
            errors.append("accepted record has incomplete Completion section")
        if re.search(
            r"\b(?:remains?|is|still)\s+(?:in[ _-]progress|incomplete|pending)\b",
            completion,
        ):
            errors.append("accepted record Completion still describes unfinished work")
        if "pending implementation" in text.lower():
            errors.append("accepted record still contains Pending implementation")
        if has_template_guidance(text):
            errors.append("accepted record still contains TODO/TBD template guidance")
        if is_placeholder(meta.get("runtime_validation", "")):
            errors.append("accepted record requires final runtime_validation scope")
        for section in REQUIRED_SECTIONS:
            content = sections.get(section, "")
            if is_placeholder(content):
                errors.append(f"accepted record has placeholder section: {section}")
        for row in validations:
            command, result, evidence = row
            normalized_result = result.strip().strip("`").lower()
            if normalized_result not in {"pass", "fail", "not run", "not applicable"}:
                errors.append(f"invalid final validation result {result!r} for {command}")
            if normalized_result == "fail" and meta.get("type") != "historical":
                errors.append(f"accepted non-historical record retains failed validation: {command}")
            if is_placeholder(evidence):
                errors.append(f"validation row lacks final evidence: {command}")
        for item in corrections:
            for key in ("signal", "root_cause", "fix", "evidence"):
                if is_placeholder(item.get(key, "")):
                    errors.append(
                        f"correction {item['correction_id']} lacks final {key.replace('_', ' ')}"
                    )
    if errors:
        raise WorkflowError(f"{path}: " + "; ".join(errors))
    return meta


def validate_record(path: Path, require_accepted: bool = False) -> dict[str, str]:
    return validate_record_text(
        path,
        path.read_text(encoding="utf-8"),
        require_accepted=require_accepted,
    )


def all_record_metadata(require_accepted: bool = False) -> dict[str, tuple[Path, dict[str, str]]]:
    records: dict[str, tuple[Path, dict[str, str]]] = {}
    for path in record_files():
        raw_meta, _ = parse_frontmatter(path.read_text(encoding="utf-8"), path)
        raw_record_id = raw_meta.get("record_id", "")
        if raw_record_id and raw_record_id in records:
            raise WorkflowError(
                f"duplicate record_id {raw_record_id}: {records[raw_record_id][0]} and {path}"
            )
        meta = validate_record(path, require_accepted=require_accepted)
        record_id = meta["record_id"]
        records[record_id] = (path, meta)
    return records


def resolve_record(value: str) -> Path:
    candidate = Path(value)
    if not candidate.is_absolute():
        direct = ROOT / candidate
        if direct.is_file():
            candidate = direct
        else:
            name = value[:-3] if value.endswith(".md") else value
            candidate = RECORD_DIR / f"{name}.md"
    candidate = candidate.resolve()
    try:
        candidate.relative_to(RECORD_DIR.resolve())
    except ValueError as exc:
        raise WorkflowError(f"record must be under {RECORD_DIR}") from exc
    if not candidate.is_file():
        raise WorkflowError(f"development record not found: {value}")
    return candidate


def read_active() -> Path:
    pointer = active_pointer()
    if not pointer.is_file():
        raise WorkflowError("no active development record; run make dev-start or make dev-resume")
    value = pointer.read_text(encoding="utf-8").strip()
    if not value:
        raise WorkflowError(f"active record pointer is empty: {pointer}")
    return resolve_record(value)


def write_active(path: Path) -> None:
    pointer = active_pointer()
    pointer.parent.mkdir(parents=True, exist_ok=True)
    pointer.write_text(str(path.relative_to(ROOT)) + "\n", encoding="utf-8")


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    if not slug:
        raise WorkflowError("title does not produce a valid lowercase slug")
    return slug[:64].rstrip("-")


def extract_template() -> str:
    if not TEMPLATE.is_file():
        raise WorkflowError(f"missing canonical template: {TEMPLATE}")
    text = TEMPLATE.read_text(encoding="utf-8")
    match = re.search(r"```markdown\n(.*?)\n```", text, re.DOTALL)
    body = match.group(1) if match else text
    required_tokens = {
        "{{RECORD_ID}}",
        "{{TITLE}}",
        "{{STATUS}}",
        "{{TYPE}}",
        "{{CREATED_AT}}",
        "{{UPDATED_AT}}",
        "{{BRANCH}}",
        "{{BASE_COMMIT}}",
        "{{COMPLETION_COMMIT}}",
        "{{RISK_LEVEL}}",
        "{{RUNTIME_VALIDATION}}",
    }
    missing = sorted(token for token in required_tokens if token not in body)
    if missing:
        raise WorkflowError(f"template is missing placeholders: {', '.join(missing)}")
    return body + "\n"


def cmd_start(args: argparse.Namespace) -> int:
    pointer = active_pointer()
    if pointer.is_file() and pointer.read_text(encoding="utf-8").strip():
        active = read_active()
        meta = validate_record(active)
        if meta.get("status") in {"in_progress", "blocked"}:
            raise WorkflowError(f"active record already exists: {active.relative_to(ROOT)}")
        relative = str(active.relative_to(ROOT))
        try:
            committed_meta = record_from_commit("HEAD", meta["record_id"])
        except WorkflowError:
            raise WorkflowError(
                f"terminal active record must be committed before starting a new task: {relative}"
            )
        if committed_meta["status"] != meta["status"]:
            raise WorkflowError(
                f"terminal active record has uncommitted state: {relative}"
            )
        pointer.unlink()
    if "\n" in args.title or "\r" in args.title:
        raise WorkflowError("title must be a single line")
    now = utc_now()
    day = now[:10].replace("-", "")
    sequence = 1
    for path in RECORD_DIR.glob(f"DR-{day}-*.md"):
        match = re.match(rf"DR-{day}-(\d{{3}})-", path.stem)
        if match:
            sequence = max(sequence, int(match.group(1)) + 1)
    record_id = f"DR-{day}-{sequence:03d}-{slugify(args.title)}"
    path = RECORD_DIR / f"{record_id}.md"
    branch = run_git("branch", "--show-current") or "detached"
    base_commit = run_git("rev-parse", "HEAD")
    values = {
        "{{RECORD_ID}}": record_id,
        "{{TITLE}}": args.title,
        "{{STATUS}}": "in_progress",
        "{{TYPE}}": args.type,
        "{{CREATED_AT}}": now,
        "{{UPDATED_AT}}": now,
        "{{BRANCH}}": branch,
        "{{BASE_COMMIT}}": base_commit,
        "{{COMPLETION_COMMIT}}": "pending",
        "{{RISK_LEVEL}}": args.risk,
        "{{RUNTIME_VALIDATION}}": args.runtime_validation,
    }
    body = extract_template()
    for key, value in values.items():
        body = body.replace(key, value)
    validate_record_text(path, body)
    RECORD_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    write_active(path)
    print(path.relative_to(ROOT))
    return 0


def cmd_resume(args: argparse.Namespace) -> int:
    path = resolve_record(args.record)
    meta = validate_record(path)
    if meta["status"] not in {"in_progress", "blocked"}:
        raise WorkflowError(f"cannot resume record in state {meta['status']}: {meta['record_id']}")
    write_active(path)
    print(path.relative_to(ROOT))
    return 0


def staged_paths() -> set[str]:
    output = run_git("diff", "--cached", "--name-only", "--diff-filter=ACMR")
    return {line for line in output.splitlines() if line}


def record_from_index(path: Path, require_accepted: bool = False) -> dict[str, str]:
    relative = str(path.relative_to(ROOT))
    if not git_succeeds("cat-file", "-e", f":{relative}"):
        raise WorkflowError(
            f"active development record is not present in the Git index: {relative}"
        )
    text = run_git("show", f":{relative}")
    return validate_record_text(path, text, require_accepted=require_accepted)


def record_from_commit(commit: str, record_id: str) -> dict[str, str]:
    path = RECORD_DIR / f"{record_id}.md"
    relative = str(path.relative_to(ROOT))
    if not git_succeeds("cat-file", "-e", f"{commit}:{relative}"):
        raise WorkflowError(f"{commit}: referenced record is absent: {relative}")
    return validate_record_text(path, run_git("show", f"{commit}:{relative}"))


def validate_git_association(path: Path, meta: dict[str, str]) -> None:
    if meta.get("type") == "historical" or meta.get("base_commit") == "historical":
        return
    base = meta["base_commit"]
    if not git_succeeds("cat-file", "-e", f"{base}^{{commit}}"):
        raise WorkflowError(f"{path}: base_commit does not exist: {base}")
    if not git_succeeds("merge-base", "--is-ancestor", base, "HEAD"):
        raise WorkflowError(f"{path}: base_commit is not an ancestor of HEAD: {base}")
    branch = run_git("branch", "--show-current") or "detached"
    if meta.get("branch") != branch:
        raise WorkflowError(
            f"{path}: record branch {meta.get('branch')!r} does not match current branch {branch!r}"
        )


def dev_record_trailers(text: str) -> list[tuple[str, str]]:
    result = subprocess.run(
        ["git", "interpret-trailers", "--parse"],
        cwd=ROOT,
        input=text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        raise WorkflowError(result.stderr.strip() or "git interpret-trailers failed")
    trailers: list[tuple[str, str]] = []
    for line in result.stdout.splitlines():
        key, separator, value = line.partition(":")
        if separator and key.strip().lower() == "dev-record":
            trailers.append((key.strip(), value.strip()))
    return trailers


def exact_trailer(text: str, context: str) -> str:
    trailers = dev_record_trailers(text)
    if (
        len(trailers) != 1
        or trailers[0][0] != "Dev-Record"
        or not RECORD_ID_RE.fullmatch(trailers[0][1])
    ):
        raise WorkflowError(
            f"{context}: expected exactly one valid Dev-Record Git trailer, saw {trailers}"
        )
    return trailers[0][1]


def is_merge(commit: str) -> bool:
    parents = run_git("show", "-s", "--format=%P", commit).split()
    return len(parents) > 1


def commits_in_range(value: str) -> list[str]:
    output = run_git("rev-list", "--topo-order", "--reverse", value)
    return [line for line in output.splitlines() if line]


def range_endpoints(value: str) -> tuple[str, str]:
    if "..." in value or value.count("..") != 1:
        raise WorkflowError(f"range validation requires BASE..HEAD, got {value!r}")
    base, head = value.split("..", 1)
    if not base or not head:
        raise WorkflowError(f"range validation requires BASE..HEAD, got {value!r}")
    return base, head


def touched_paths_in_range(value: str) -> set[str]:
    output = run_git("log", "--format=", "--name-only", value)
    return {line.strip() for line in output.splitlines() if line.strip()}


def touched_paths_in_commit(commit: str) -> set[str]:
    output = run_git(
        "diff-tree",
        "--root",
        "--no-commit-id",
        "--name-only",
        "-r",
        commit,
    )
    return {line.strip() for line in output.splitlines() if line.strip()}


def inventory_data(required: bool = False) -> dict[str, object]:
    if not INVENTORY.is_file():
        if required:
            raise WorkflowError(f"missing history inventory: {INVENTORY}")
        return {}
    data = json.loads(INVENTORY.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise WorkflowError(f"history inventory must be a JSON object: {INVENTORY}")
    return data


def historical_commits() -> set[str]:
    commits = set(commits_in_range(CUTOFF_DEFAULT))
    commits.update(EXTRA_HISTORICAL_COMMITS)
    return commits


def validate_commit_range(value: str, require_accepted: bool) -> None:
    records = all_record_metadata()
    exempt = historical_commits()
    range_base, range_head = range_endpoints(value)
    touched_paths = touched_paths_in_range(value)
    checked_base: set[str] = set()
    referenced_records: set[str] = set()
    terminal_commits: dict[str, str] = {}
    for commit in commits_in_range(value):
        if commit in exempt or is_merge(commit):
            continue
        message = run_git("show", "-s", "--format=%B", commit)
        record_id = exact_trailer(message, commit)
        if record_id not in records:
            raise WorkflowError(f"{commit}: referenced record does not exist: {record_id}")
        referenced_records.add(record_id)
        record_path = RECORD_DIR / f"{record_id}.md"
        relative = str(record_path.relative_to(ROOT))
        commit_meta = record_from_commit(commit, record_id)
        if record_id not in checked_base:
            checked_base.add(record_id)
            if git_succeeds("cat-file", "-e", f"{range_base}:{relative}"):
                base_meta = validate_record_text(
                    record_path,
                    run_git("show", f"{range_base}:{relative}"),
                )
                if base_meta["status"] in {"accepted", "abandoned", "superseded"}:
                    raise WorkflowError(
                        f"{record_id}: terminal record already exists on range base and cannot be reused"
                    )
        if record_id in terminal_commits:
            raise WorkflowError(
                f"{commit}: record {record_id} was already closed by {terminal_commits[record_id]}"
            )
        if commit_meta["status"] in {"accepted", "abandoned", "superseded"}:
            if relative not in touched_paths_in_commit(commit):
                raise WorkflowError(
                    f"{commit}: terminal record must be staged in its closing commit: {record_id}"
                )
            terminal_commits[record_id] = commit
        if commit_meta["type"] != "historical" and not git_succeeds(
            "merge-base", "--is-ancestor", commit_meta["base_commit"], commit
        ):
            raise WorkflowError(
                f"{commit}: record base_commit is not an ancestor: {commit_meta['base_commit']}"
            )
    if require_accepted:
        for record_id in referenced_records:
            record_path = RECORD_DIR / f"{record_id}.md"
            relative = str(record_path.relative_to(ROOT))
            final_meta = record_from_commit(range_head, record_id)
            if relative not in touched_paths:
                raise WorkflowError(
                    f"{record_id}: accepted record does not belong to commit range {value}"
                )
            if final_meta["status"] != "accepted":
                raise WorkflowError(f"range head record is not accepted: {record_id}")
        record_prefix = str(RECORD_DIR.relative_to(ROOT)) + "/"
        for relative in sorted(touched_paths):
            if not relative.startswith(record_prefix) or not relative.endswith(".md"):
                continue
            record_id = Path(relative).stem
            if not RECORD_ID_RE.fullmatch(record_id):
                continue
            record_path = ROOT / relative
            if not git_succeeds("cat-file", "-e", f"{range_head}:{relative}"):
                raise WorkflowError(f"range deletes development record: {record_id}")
            validate_record_text(
                record_path,
                run_git("show", f"{range_head}:{relative}"),
                require_accepted=True,
            )


def cmd_check(args: argparse.Namespace) -> int:
    records = all_record_metadata(require_accepted=args.require_accepted and args.all)
    if args.range:
        validate_commit_range(args.range, args.require_accepted)
    if not args.all and not args.range:
        path = resolve_record(args.record) if args.record else read_active()
        meta = validate_record(path, require_accepted=args.require_accepted)
        validate_git_association(path, meta)
        if args.staged:
            paths = staged_paths()
            if not paths:
                raise WorkflowError("no staged changes to validate")
            relative = str(path.relative_to(ROOT))
            index_meta = record_from_index(path, require_accepted=args.require_accepted)
            if index_meta["record_id"] != meta["record_id"]:
                raise WorkflowError("active record worktree and index IDs differ")
            validate_git_association(path, index_meta)
            meta = index_meta
            if meta["status"] in {"accepted", "abandoned", "superseded"} and relative not in paths:
                raise WorkflowError(
                    f"closed record {meta['record_id']} may only be used for the commit that stages it"
                )
        print(f"PASS: active development record {meta['record_id']} status={meta['status']}")
    else:
        print(f"PASS: validated {len(records)} development records")
    return 0


def replace_meta(text: str, key: str, value: str) -> str:
    pattern = re.compile(rf"^({re.escape(key)}:\s*).*$", re.MULTILINE)
    if not pattern.search(text):
        raise WorkflowError(f"record is missing metadata key {key}")
    return pattern.sub(rf"\g<1>{value}", text, count=1)


def cmd_finalize(args: argparse.Namespace) -> int:
    path = resolve_record(args.record)
    if read_active().resolve() != path.resolve():
        raise WorkflowError(f"cannot finalize inactive record: {path.relative_to(ROOT)}")
    meta, _sections, text = parse_record(path)
    if meta.get("status") not in {"in_progress", "blocked"}:
        raise WorkflowError(f"cannot finalize record in state {meta.get('status')}")
    candidate = replace_meta(text, "status", "accepted")
    candidate = replace_meta(candidate, "updated_at", utc_now())
    candidate = replace_meta(candidate, "completion_commit", "SELF")
    validate_record_text(path, candidate, require_accepted=True)
    due = corrections_due(collect_corrections())
    if due:
        raise WorkflowError("cannot finalize; corrections require promotion: " + ", ".join(due))
    path.write_text(candidate, encoding="utf-8")
    write_active(path)
    print(f"PASS: finalized {path.relative_to(ROOT)}")
    return 0


def collect_corrections() -> dict[str, list[tuple[Path, dict[str, str]]]]:
    grouped: dict[str, list[tuple[Path, dict[str, str]]]] = {}
    for path in record_files():
        _, sections, _ = parse_record(path)
        for item in correction_rows(path, sections):
            grouped.setdefault(item["correction_id"], []).append((path, item))
    return grouped


def corrections_due(
    grouped: dict[str, list[tuple[Path, dict[str, str]]]],
) -> list[str]:
    due: list[str] = []
    for correction_id, occurrences in sorted(grouped.items()):
        task_count = len({path.resolve() for path, _item in occurrences})
        promoted = any(item["disposition"] in PROMOTION_DISPOSITIONS for _, item in occurrences)
        if task_count >= 3 and not promoted:
            due.append(correction_id)
    return due


def cmd_heartbeat(args: argparse.Namespace) -> int:
    grouped = collect_corrections()
    for correction_id, occurrences in sorted(grouped.items()):
        task_count = len({path.resolve() for path, _item in occurrences})
        promoted = any(item["disposition"] in PROMOTION_DISPOSITIONS for _, item in occurrences)
        print(
            f"{correction_id}: tasks={task_count} "
            f"promoted={'yes' if promoted else 'no'}"
        )
    due = corrections_due(grouped)
    if due:
        raise WorkflowError("corrections require promotion: " + ", ".join(due))
    print(f"PASS: workflow heartbeat checked {len(grouped)} correction IDs")
    return 0


def cmd_prepare_commit_msg(args: argparse.Namespace) -> int:
    if args.source == "merge":
        return 0
    message_path = Path(args.message_file)
    text = message_path.read_text(encoding="utf-8")
    if dev_record_trailers(text):
        return 0
    path = read_active()
    meta = validate_record(path)
    suffix = "" if text.endswith("\n") else "\n"
    message_path.write_text(
        text + suffix + f"\nDev-Record: {meta['record_id']}\n", encoding="utf-8"
    )
    return 0


def cmd_commit_msg(args: argparse.Namespace) -> int:
    text = Path(args.message_file).read_text(encoding="utf-8")
    if text.startswith("Merge ") or git_path("MERGE_HEAD").exists():
        return 0
    trailer = exact_trailer(text, "commit message")
    path = read_active()
    meta = record_from_index(path)
    if trailer != meta["record_id"]:
        raise WorkflowError(
            f"commit trailer {trailer} does not match active record {meta['record_id']}"
        )
    return 0


def cmd_post_commit(args: argparse.Namespace) -> int:
    try:
        trailer = exact_trailer(run_git("show", "-s", "--format=%B", "HEAD"), "HEAD")
    except WorkflowError:
        return 0
    try:
        meta = record_from_commit("HEAD", trailer)
    except WorkflowError:
        return 0
    if meta["status"] == "accepted":
        pointer = active_pointer()
        if pointer.exists() and pointer.read_text(encoding="utf-8").strip().endswith(
            f"/{trailer}.md"
        ):
            try:
                active = read_active()
                relative = str(active.relative_to(ROOT))
                committed_text = run_git("show", f"HEAD:{relative}")
            except WorkflowError:
                return 0
            if active.read_text(encoding="utf-8").strip() != committed_text:
                return 0
            pointer.unlink()
    return 0


def zero_oid(value: str) -> bool:
    return bool(value) and set(value) == {"0"}


def cmd_pre_push(args: argparse.Namespace) -> int:
    ranges: list[str] = []
    for raw in sys.stdin:
        fields = raw.split()
        if len(fields) != 4:
            continue
        _local_ref, local_sha, _remote_ref, remote_sha = fields
        if zero_oid(local_sha):
            continue
        if zero_oid(remote_sha):
            ranges.append(f"{CUTOFF_DEFAULT}..{local_sha}")
        else:
            ranges.append(f"{remote_sha}..{local_sha}")
    for value in ranges:
        validate_commit_range(value, require_accepted=False)
    print(f"PASS: validated {len(ranges)} pushed commit ranges")
    return 0


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_documents() -> set[str]:
    paths = {
        "README.md",
        "README.zh-CN.md",
        "AGENTS.md",
        "falco_plugin/README.md",
        "observability/README.md",
    }
    for path in (ROOT / "docs").rglob("*.md"):
        relative = str(path.relative_to(ROOT))
        if relative.startswith("docs/development-records/"):
            continue
        paths.add(relative)
    results_root = ROOT / "results"
    if results_root.is_dir():
        for path in results_root.rglob("*.md"):
            paths.add(str(path.relative_to(ROOT)))
    for path in ROOT.rglob("AGENTS.md"):
        if ".git" not in path.parts:
            paths.add(str(path.relative_to(ROOT)))
    return paths


def cmd_history_audit(args: argparse.Namespace) -> int:
    data = inventory_data(required=True)
    required_top = {
        "schema_version",
        "cutover_commit",
        "extra_historical_commits",
        "milestones",
        "commits",
        "vm_runs",
        "documents",
    }
    missing_top = sorted(required_top - set(data))
    if missing_top:
        raise WorkflowError(f"history inventory is missing keys: {', '.join(missing_top)}")
    if data.get("schema_version") != 1:
        raise WorkflowError("history inventory schema_version must be 1")
    cutoff = data.get("cutover_commit", CUTOFF_DEFAULT)
    if cutoff != CUTOFF_DEFAULT:
        raise WorkflowError(f"history cutover must remain {CUTOFF_DEFAULT}")
    extra = set(data.get("extra_historical_commits", []))
    if len(extra) != len(data.get("extra_historical_commits", [])):
        raise WorkflowError("history inventory contains duplicate extra commits")
    if any(not re.fullmatch(r"[0-9a-f]{40}", value) for value in extra):
        raise WorkflowError("extra historical commits must use full object IDs")
    if extra != EXTRA_HISTORICAL_COMMITS:
        raise WorkflowError(
            "extra historical commits are immutable after cutover: "
            + ", ".join(sorted(EXTRA_HISTORICAL_COMMITS))
        )
    expected_commits = set(commits_in_range(cutoff)) | extra
    commit_entries = data.get("commits", [])
    mapped_commits = [entry.get("commit") for entry in commit_entries]
    if len(mapped_commits) != len(set(mapped_commits)):
        raise WorkflowError("history inventory contains duplicate commits")
    if set(mapped_commits) != expected_commits:
        missing = sorted(expected_commits - set(mapped_commits))
        extra_mapped = sorted(set(mapped_commits) - expected_commits)
        raise WorkflowError(
            f"history commit mismatch missing={missing} unexpected={extra_mapped}"
        )
    if len(mapped_commits) != 182:
        raise WorkflowError(f"history inventory must map 182 commits, saw {len(mapped_commits)}")
    for commit in mapped_commits:
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise WorkflowError(f"invalid historical commit ID: {commit!r}")
        if not git_succeeds("cat-file", "-e", f"{commit}^{{commit}}"):
            raise WorkflowError(f"historical commit object is missing: {commit}")

    milestones = data.get("milestones", [])
    milestone_ids = [item.get("record_id") for item in milestones]
    if len(milestone_ids) != 8 or len(set(milestone_ids)) != 8:
        raise WorkflowError("history inventory must contain eight unique milestones")
    records = all_record_metadata()
    record_ids = set(records)
    if not set(milestone_ids) <= record_ids:
        raise WorkflowError("history milestone records are missing")
    for record_id in milestone_ids:
        meta = records[record_id][1]
        if meta["type"] != "historical" or meta["status"] != "accepted":
            raise WorkflowError(f"history milestone is not an accepted historical record: {record_id}")
    for entry in commit_entries:
        record_id = entry.get("record_id") or entry.get("milestone_id")
        if record_id not in set(milestone_ids):
            raise WorkflowError(f"commit {entry.get('commit')} has invalid milestone {record_id}")
    for milestone in milestones:
        record_id = milestone["record_id"]
        commit_count = sum(entry.get("record_id") == record_id for entry in commit_entries)
        if milestone.get("commit_count") != commit_count:
            raise WorkflowError(f"milestone commit_count mismatch for {record_id}")

    vm_entries = data.get("vm_runs", [])
    run_ids = [entry.get("run_id") for entry in vm_entries]
    if len(run_ids) != len(set(run_ids)):
        raise WorkflowError("history inventory contains duplicate VM run IDs")
    if len(run_ids) != 54:
        raise WorkflowError(f"history inventory must map 54 VM runs, saw {len(run_ids)}")
    vm_required = {
        "run_id",
        "action",
        "base_commit",
        "dirty",
        "result",
        "log_dir",
        "metadata_sha256",
        "record_id",
    }
    for entry in vm_entries:
        missing = sorted(vm_required - set(entry))
        if missing:
            raise WorkflowError(f"VM entry {entry.get('run_id')} is missing {missing}")
        if entry["record_id"] not in set(milestone_ids):
            raise WorkflowError(f"VM run {entry['run_id']} has invalid milestone")
        if not re.fullmatch(r"[0-9a-f]{40}", entry["base_commit"]):
            raise WorkflowError(f"VM run {entry['run_id']} has invalid base commit")
        if not isinstance(entry["dirty"], bool):
            raise WorkflowError(f"VM run {entry['run_id']} dirty must be boolean")
        if entry["result"] not in {"pass", "failed", "unknown"}:
            raise WorkflowError(f"VM run {entry['run_id']} has invalid result")
        if not re.fullmatch(r"[0-9a-f]{64}", entry["metadata_sha256"]):
            raise WorkflowError(f"VM run {entry['run_id']} has invalid metadata SHA256")
    for milestone in milestones:
        record_id = milestone["record_id"]
        vm_count = sum(entry.get("record_id") == record_id for entry in vm_entries)
        if milestone.get("vm_run_count") != vm_count:
            raise WorkflowError(f"milestone vm_run_count mismatch for {record_id}")

    lab_root = Path(args.lab_root)
    metadata_files = sorted(lab_root.glob("logs/nodrop_bpf/*/*/metadata.json"))
    if metadata_files:
        actual: dict[str, Path] = {}
        for path in metadata_files:
            metadata = json.loads(path.read_text(encoding="utf-8"))
            run_id = metadata.get("run_id")
            if not isinstance(run_id, str) or not run_id:
                raise WorkflowError(f"VM metadata is missing run_id: {path}")
            if run_id in actual:
                raise WorkflowError(
                    f"duplicate archived VM run_id {run_id}: {actual[run_id]} and {path}"
                )
            actual[run_id] = path
        if set(run_ids) != set(actual):
            raise WorkflowError(
                f"VM inventory mismatch missing={sorted(set(actual)-set(run_ids))} "
                f"unexpected={sorted(set(run_ids)-set(actual))}"
            )
        for entry in vm_entries:
            path = actual[entry["run_id"]]
            if entry.get("metadata_sha256") != sha256_file(path):
                raise WorkflowError(f"metadata SHA256 mismatch for {entry['run_id']}")
            metadata = json.loads(path.read_text(encoding="utf-8"))
            for inventory_key, metadata_key in (
                ("run_id", "run_id"),
                ("action", "action"),
                ("base_commit", "commit"),
                ("dirty", "dirty"),
            ):
                if entry[inventory_key] != metadata.get(metadata_key):
                    raise WorkflowError(
                        f"VM metadata field mismatch for {entry['run_id']}: {inventory_key}"
                    )
            if Path(entry["log_dir"]).resolve() != path.parent.resolve():
                raise WorkflowError(f"VM log_dir mismatch for {entry['run_id']}")
            runner = path.parent / "runner.log"
            runner_text = runner.read_text(encoding="utf-8", errors="replace") if runner.is_file() else ""
            pass_marker = f"PASS: {entry['action']} completed"
            classified = (
                "pass"
                if pass_marker in runner_text
                else "failed"
                if "VM action failed" in runner_text
                else "unknown"
            )
            if entry["result"] != classified:
                raise WorkflowError(f"VM result classification mismatch for {entry['run_id']}")
    elif not args.allow_missing_lab:
        raise WorkflowError(f"no VM metadata found below {lab_root}")

    document_entries = data.get("documents", [])
    mapped_documents = [entry.get("path") for entry in document_entries]
    if len(mapped_documents) != len(set(mapped_documents)):
        raise WorkflowError("history inventory contains duplicate document paths")
    expected_documents = canonical_documents()
    if set(mapped_documents) != expected_documents:
        raise WorkflowError(
            f"document inventory mismatch missing={sorted(expected_documents-set(mapped_documents))} "
            f"unexpected={sorted(set(mapped_documents)-expected_documents)}"
        )
    for entry in document_entries:
        record_id = entry.get("record_id") or entry.get("milestone_id")
        if record_id not in record_ids:
            raise WorkflowError(f"document {entry.get('path')} references missing record {record_id}")
        path = ROOT / entry["path"]
        if not path.is_file():
            raise WorkflowError(f"mapped document is missing: {entry['path']}")
        text = path.read_text(encoding="utf-8", errors="replace")
        if entry["path"] in INVENTORY_ONLY_PUBLIC_DOCUMENTS:
            if RECORD_ID_TOKEN_RE.search(text):
                raise WorkflowError(
                    "inventory-only public document names a development record: "
                    f"{entry['path']}"
                )
        elif record_id not in text:
            raise WorkflowError(
                f"mapped document does not name its development record: {entry['path']}"
            )
    index_path = RECORD_DIR / "README.md"
    if not index_path.is_file():
        raise WorkflowError("missing generated development-record archive index")
    index_text = index_path.read_text(encoding="utf-8")
    result_counts = {
        result: sum(entry["result"] == result for entry in vm_entries)
        for result in ("pass", "failed", "unknown")
    }
    required_index_fragments = (
        f"Cutover commit: `{cutoff}`",
        f"Total commit mappings: {len(mapped_commits)}",
        f"Archived VM metadata: {len(run_ids)}",
        f"Run results: {result_counts['pass']} `pass`, {result_counts['failed']} `failed`, "
        f"and {result_counts['unknown']} `unknown`.",
        f"Document mappings: {len(mapped_documents)}",
    )
    for fragment in required_index_fragments:
        if fragment not in index_text:
            raise WorkflowError(f"archive index summary is stale: {fragment}")
    for milestone in milestones:
        record_id = milestone["record_id"]
        row = re.compile(
            rf"\]\({re.escape(record_id)}\.md\)\s*\|\s*"
            rf"{milestone['commit_count']}\s*\|\s*{milestone['vm_run_count']}\s*\|"
        )
        if not row.search(index_text):
            raise WorkflowError(f"archive index milestone row is stale: {record_id}")
    print(
        f"PASS: history inventory commits={len(mapped_commits)} "
        f"vm_runs={len(run_ids)} documents={len(mapped_documents)}"
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    start = sub.add_parser("start")
    start.add_argument("--title", required=True)
    start.add_argument("--type", choices=sorted(VALID_TYPES - {"historical"}), required=True)
    start.add_argument("--risk", choices=sorted(VALID_RISKS), required=True)
    start.add_argument("--runtime-validation", default="pending")
    start.set_defaults(func=cmd_start)

    resume = sub.add_parser("resume")
    resume.add_argument("--record", required=True)
    resume.set_defaults(func=cmd_resume)

    check = sub.add_parser("check")
    check.add_argument("--record")
    check.add_argument("--staged", action="store_true")
    check.add_argument("--range")
    check.add_argument("--require-accepted", action="store_true")
    check.add_argument("--all", action="store_true")
    check.set_defaults(func=cmd_check)

    finalize = sub.add_parser("finalize")
    finalize.add_argument("--record", required=True)
    finalize.set_defaults(func=cmd_finalize)

    heartbeat = sub.add_parser("heartbeat")
    heartbeat.set_defaults(func=cmd_heartbeat)

    prepare = sub.add_parser("prepare-commit-msg")
    prepare.add_argument("message_file")
    prepare.add_argument("source", nargs="?", default="")
    prepare.add_argument("commit_object", nargs="?", default="")
    prepare.set_defaults(func=cmd_prepare_commit_msg)

    message = sub.add_parser("commit-msg")
    message.add_argument("message_file")
    message.set_defaults(func=cmd_commit_msg)

    post = sub.add_parser("post-commit")
    post.set_defaults(func=cmd_post_commit)

    push = sub.add_parser("pre-push")
    push.set_defaults(func=cmd_pre_push)

    history = sub.add_parser("history-audit")
    history.add_argument("--lab-root", default="/srv/kernel-module-lab")
    history.add_argument("--allow-missing-lab", action="store_true")
    history.set_defaults(func=cmd_history_audit)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    try:
        return int(args.func(args))
    except (WorkflowError, OSError, json.JSONDecodeError) as exc:
        print(f"development-record error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
