#!/usr/bin/env python3
"""Capture and verify the exact Git-backed source set used by a formal run."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from typing import Any


class ProvenanceError(RuntimeError):
    pass


def git(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise ProvenanceError(
            f"git {' '.join(args)} failed in {repo}: "
            + proc.stderr.decode("utf-8", errors="replace").strip()
        )
    return proc.stdout


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def submodule_paths(repo: Path) -> list[str]:
    modules = repo / ".gitmodules"
    if not modules.is_file():
        return []
    proc = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "config",
            "--file",
            ".gitmodules",
            "--get-regexp",
            r"^submodule\..*\.path$",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode == 1 and not proc.stdout:
        return []
    if proc.returncode != 0:
        raise ProvenanceError(
            f"cannot enumerate submodules in {repo}: {proc.stderr.strip()}"
        )
    return sorted(line.split(None, 1)[1] for line in proc.stdout.splitlines())


def discover_repositories(root: Path) -> list[tuple[str, Path]]:
    repositories: list[tuple[str, Path]] = []

    def visit(prefix: str, repo: Path) -> None:
        repositories.append((prefix, repo))
        for relative in submodule_paths(repo):
            child = repo / relative
            if not child.is_dir():
                raise ProvenanceError(f"submodule worktree is missing: {child}")
            child_prefix = f"{prefix}/{relative}" if prefix else relative
            visit(child_prefix, child)

    visit("", root)
    return repositories


def gitlinks(repo: Path) -> set[str]:
    links: set[str] = set()
    for record in git(repo, "ls-files", "-s", "-z").split(b"\0"):
        if not record:
            continue
        metadata, path = record.split(b"\t", 1)
        if metadata.split(None, 1)[0] == b"160000":
            links.add(os.fsdecode(path))
    return links


def file_record(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    info = path.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if stat.S_ISREG(info.st_mode):
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return {
            "path": relative,
            "type": "file",
            "mode": mode,
            "size": info.st_size,
            "sha256": digest.hexdigest(),
        }
    if stat.S_ISLNK(info.st_mode):
        return {
            "path": relative,
            "type": "symlink",
            "mode": mode,
            "target": os.readlink(path),
        }
    raise ProvenanceError(f"unsupported source entry type: {relative}")


def capture(root: Path) -> dict[str, Any]:
    root = root.resolve()
    repositories = discover_repositories(root)
    repository_rows: list[dict[str, Any]] = []
    source_paths: set[str] = set()
    dirty = False

    for prefix, repo in repositories:
        head = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
        status_bytes = git(
            repo,
            "status",
            "--porcelain=v2",
            "--untracked-files=all",
            "--ignore-submodules=none",
            "-z",
        )
        diff_bytes = git(repo, "diff", "--binary", "HEAD", "--")
        dirty = dirty or bool(status_bytes)
        links = gitlinks(repo)
        entries = git(
            repo, "ls-files", "--cached", "--others", "--exclude-standard", "-z"
        ).split(b"\0")
        for raw in entries:
            if not raw:
                continue
            relative = os.fsdecode(raw)
            if relative in links:
                continue
            source_relative = f"{prefix}/{relative}" if prefix else relative
            source_path = root / source_relative
            if not source_path.exists() and not source_path.is_symlink():
                # A tracked deletion is represented by status/diff evidence and
                # must be absent from the source archive.
                continue
            source_paths.add(source_relative)
        repository_rows.append(
            {
                "path": prefix or ".",
                "commit": head,
                "status_sha256": sha256_bytes(status_bytes),
                "diff_sha256": sha256_bytes(diff_bytes),
            }
        )

    files = [file_record(root, relative) for relative in sorted(source_paths)]
    state = {
        "main_commit": repository_rows[0]["commit"],
        "dirty": dirty,
        "repositories": repository_rows,
        "files": files,
    }
    encoded = json.dumps(
        state, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return {
        "schema": "nodrop.benchmark.source-provenance/v1",
        **state,
        "state_sha256": hashlib.sha256(encoded).hexdigest(),
    }


def write_evidence(path: Path, value: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def write_file_list(path: Path, value: dict[str, Any]) -> None:
    with path.open("wb") as stream:
        for item in value["files"]:
            stream.write(os.fsencode(item["path"]) + b"\0")


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 5 and argv[1] == "capture":
            value = capture(Path(argv[2]))
            write_evidence(Path(argv[3]), value)
            write_file_list(Path(argv[4]), value)
            return 0
        if len(argv) == 5 and argv[1] == "verify":
            expected = json.loads(Path(argv[3]).read_text(encoding="utf-8"))
            current = capture(Path(argv[2]))
            write_evidence(Path(argv[4]), current)
            if current.get("state_sha256") != expected.get("state_sha256"):
                raise ProvenanceError("source tree changed while snapshot was created")
            if current.get("main_commit") != expected.get("main_commit"):
                raise ProvenanceError("source commit changed while snapshot was created")
            if current.get("dirty") is not expected.get("dirty"):
                raise ProvenanceError("source dirty state changed while snapshot was created")
            return 0
        raise ProvenanceError(
            f"usage: {argv[0]} capture REPO EVIDENCE FILE_LIST | "
            "verify REPO EXPECTED_EVIDENCE CURRENT_EVIDENCE"
        )
    except (OSError, json.JSONDecodeError, ProvenanceError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
