#!/usr/bin/env python3
from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PAIR_DIRS = (ROOT / "docs/user", ROOT / "docs/developer")
FIXED_WORKFLOW_PATHS = (
    ROOT / "docs/development-workflow.md",
    ROOT / "docs/development-record-template.md",
    ROOT / "docs/development-records",
)
TOP_LEVEL_PAIRS = (
    (ROOT / "README.md", ROOT / "README.zh-CN.md"),
    (ROOT / "docs/README.md", ROOT / "docs/README.zh-CN.md"),
    (ROOT / "docs/research/README.md", ROOT / "docs/research/README.zh-CN.md"),
)
PUBLIC_STAGE_RE = re.compile(r"(?<![A-Za-z0-9])P[012](?![A-Za-z0-9])")
INTERNAL_NAV_TARGETS = (
    "development-workflow.md",
    "development-record-template.md",
    "development-records/",
)
LOSSLESS_REQUIREMENTS = (
    ("README.md", ("lossless Linux system-event capture pipeline", "violation of the lossless contract")),
    ("README.zh-CN.md", ("无丢失的 Linux 系统事件采集链路", "对无丢失契约的违背")),
    ("docs/user/README.md", ("lossless Linux system-event capture",)),
    ("docs/user/README.zh-CN.md", ("Linux 系统事件无丢失采集",)),
    ("docs/user/usage.md", ("nonzero `dropped` count is a lossless-contract violation",)),
    ("docs/user/usage.zh-CN.md", ("非零 `dropped` 都表示无丢失契约被违背",)),
)
LOSSLESS_HEDGE_RE = re.compile(
    r"does not claim[^.\n]*lossless|不宣称[^。\n]*无丢失",
    re.IGNORECASE,
)
FENCE_RE = re.compile(r"^```([^\n]*)\n(.*?)^```\s*$", re.MULTILINE | re.DOTALL)
HEADING_RE = re.compile(r"^(#+)\s", re.MULTILINE)
MACHINE_FENCE_LANGUAGES = {"bash", "sh", "shell", "json", "lua", "c", "cpp", "python"}
HEADING_RE = re.compile(r"^(#{1,6})\s+", re.MULTILINE)
COMMAND_BLOCK_RE = re.compile(
    r"^```(bash|sh|shell|json|lua)\s*\n(.*?)^```\s*$",
    re.MULTILINE | re.DOTALL,
)


def language_link_present(path: Path, target: Path) -> bool:
    first_lines = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
    return f"]({target.name})" in first_lines


def machine_fences(path: Path) -> list[tuple[str, str]]:
    blocks = []
    for raw_language, body in FENCE_RE.findall(path.read_text(encoding="utf-8")):
        language = raw_language.strip().lower()
        if language in MACHINE_FENCE_LANGUAGES:
            blocks.append((language, body))
    return blocks


def heading_levels(path: Path) -> list[int]:
    return [len(value) for value in HEADING_RE.findall(path.read_text(encoding="utf-8"))]


def add_pair_errors(errors: list[str], english: Path, chinese: Path) -> None:
    if not english.is_file():
        errors.append(f"missing English document: {english.relative_to(ROOT)}")
    if not chinese.is_file():
        errors.append(f"missing Simplified Chinese document: {chinese.relative_to(ROOT)}")
    if not english.is_file() or not chinese.is_file():
        return
    if not language_link_present(english, chinese):
        errors.append(
            f"English document lacks a top language link to {chinese.name}: "
            f"{english.relative_to(ROOT)}"
        )
    if not language_link_present(chinese, english):
        errors.append(
            f"Chinese document lacks a top language link to {english.name}: "
            f"{chinese.relative_to(ROOT)}"
        )
    if heading_levels(english) != heading_levels(chinese):
        errors.append(
            f"bilingual heading structure differs: {english.relative_to(ROOT)} and "
            f"{chinese.relative_to(ROOT)}"
        )
    if machine_fences(english) != machine_fences(chinese):
        errors.append(
            f"bilingual command/API blocks differ: {english.relative_to(ROOT)} and "
            f"{chinese.relative_to(ROOT)}"
        )
    english_text = english.read_text(encoding="utf-8")
    chinese_text = chinese.read_text(encoding="utf-8")
    if HEADING_RE.findall(english_text) != HEADING_RE.findall(chinese_text):
        errors.append(
            f"bilingual document heading structure differs: {english.relative_to(ROOT)}"
        )
    if COMMAND_BLOCK_RE.findall(english_text) != COMMAND_BLOCK_RE.findall(chinese_text):
        errors.append(
            f"bilingual command/API blocks differ: {english.relative_to(ROOT)}"
        )


def paired_documents(errors: list[str]) -> None:
    for english, chinese in TOP_LEVEL_PAIRS:
        add_pair_errors(errors, english, chinese)

    for directory in PAIR_DIRS:
        if not directory.is_dir():
            errors.append(f"missing bilingual documentation directory: {directory.relative_to(ROOT)}")
            continue
        english_files = {
            path.relative_to(directory)
            for path in directory.rglob("*.md")
            if not path.name.endswith(".zh-CN.md")
        }
        chinese_files = {
            Path(str(path.relative_to(directory)).removesuffix(".zh-CN.md") + ".md")
            for path in directory.rglob("*.zh-CN.md")
        }
        for relative in sorted(english_files | chinese_files):
            english = directory / relative
            chinese = english.with_name(english.stem + ".zh-CN.md")
            add_pair_errors(errors, english, chinese)


def public_stage_names(errors: list[str]) -> None:
    public_paths = [
        ROOT / "README.md",
        ROOT / "README.zh-CN.md",
        ROOT / "docs/README.md",
        ROOT / "docs/README.zh-CN.md",
    ]
    public_paths.extend((ROOT / "docs/user").rglob("*.md"))
    public_paths.extend((ROOT / "docs/developer").rglob("*.md"))
    for path in public_paths:
        if not path.is_file():
            continue
        if PUBLIC_STAGE_RE.search(path.read_text(encoding="utf-8")):
            errors.append(
                f"public documentation exposes an internal P0/P1/P2 stage label: "
                f"{path.relative_to(ROOT)}"
            )


def primary_navigation_boundaries(errors: list[str]) -> None:
    for path in (ROOT / "README.md", ROOT / "README.zh-CN.md", ROOT / "docs/README.md", ROOT / "docs/README.zh-CN.md"):
        text = path.read_text(encoding="utf-8")
        for target in INTERNAL_NAV_TARGETS:
            if re.search(rf"\]\((?:docs/)?{re.escape(target)}", text):
                errors.append(
                    f"primary documentation links directly to internal workflow state: "
                    f"{path.relative_to(ROOT)} -> {target}"
                )


def public_lossless_positioning(errors: list[str]) -> None:
    for relative, fragments in LOSSLESS_REQUIREMENTS:
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"missing lossless-positioning document: {relative}")
            continue
        text = path.read_text(encoding="utf-8")
        for fragment in fragments:
            if fragment not in text:
                errors.append(
                    f"public documentation lost the NoDrop lossless contract: "
                    f"{relative} lacks {fragment!r}"
                )
        if LOSSLESS_HEDGE_RE.search(text):
            errors.append(f"public documentation hedges the lossless contract: {relative}")


def main() -> int:
    errors: list[str] = []
    for path in FIXED_WORKFLOW_PATHS:
        if not path.exists():
            errors.append(f"missing fixed workflow path: {path.relative_to(ROOT)}")
    paired_documents(errors)
    public_stage_names(errors)
    primary_navigation_boundaries(errors)
    public_lossless_positioning(errors)
    if errors:
        print("Documentation structure check failed:", file=sys.stderr)
        for error in errors:
            print(f"  {error}", file=sys.stderr)
        return 1
    print("PASS: bilingual documentation structure is consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
