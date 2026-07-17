#!/usr/bin/env python3
"""Tests for the offline NoDrop monitor dependency materializer."""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
MODULE_PATH = ROOT / "scripts/lab/install-nodrop-build-deps.py"
SPEC = importlib.util.spec_from_file_location("nodrop_build_dependencies", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
deps = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deps)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def add_tar_file(
    archive: tarfile.TarFile,
    name: str,
    data: bytes,
    *,
    mode: int = 0o644,
    kind: bytes | None = None,
    linkname: str = "",
) -> None:
    member = tarfile.TarInfo(name)
    member.mode = mode
    member.mtime = 0
    if kind is not None:
        member.type = kind
        member.linkname = linkname
        member.size = 0
        archive.addfile(member)
        return
    member.size = len(data)
    archive.addfile(member, io.BytesIO(data))


class OfflineBuildDependencyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name)
        self.bundle = self.base / "bundle"
        (self.bundle / "inputs").mkdir(parents=True)
        self.root = self.base / "source"
        (self.root / "monitor").mkdir(parents=True)
        self.evidence = self.base / "evidence.json"
        self.run_id = "20260716T000000Z-abcdef0"
        self.source_sha = deps.ZERO_SHA256
        self.musl_archive = self.bundle / "inputs/musl-test.tar.gz"
        self.lua_archive = self.bundle / "inputs/lua-test.tar.gz"
        self._write_musl_archive(self.musl_archive)
        self._write_lua_archive(self.lua_archive)
        self.contract = {
            "musl": {
                "path": "inputs/musl-test.tar.gz",
                "version": "test",
                "url": "https://example.invalid/musl-test.tar.gz",
                "sha256": digest(self.musl_archive),
                "root": "musl-test",
                "required": (
                    "musl-test/configure",
                    "musl-test/Makefile",
                    "musl-test/src/internal/libc.c",
                ),
            },
            "lua": {
                "path": "inputs/lua-test.tar.gz",
                "version": "test",
                "url": "https://example.invalid/lua-test.tar.gz",
                "sha256": digest(self.lua_archive),
                "root": "lua-test",
                "required": (
                    "lua-test/src/lua.h",
                    "lua-test/src/lapi.c",
                    "lua-test/src/linit.c",
                ),
            },
        }
        self.prepared_linit_sha = hashlib.sha256(
            b"//   {LUA_LOADLIBNAME, luaopen_package},\n"
        ).hexdigest()
        self.source_linit_sha = hashlib.sha256(
            b"  {LUA_LOADLIBNAME, luaopen_package},\n"
        ).hexdigest()
        self.manifest = self.bundle / "manifest.json"
        self._write_manifest()

    @staticmethod
    def _write_musl_archive(path: Path) -> None:
        configure = b"""#!/bin/sh
set -eu
prefix=
for argument in "$@"; do
    case "$argument" in
        --prefix=*) prefix=${argument#--prefix=} ;;
    esac
done
test -n "$prefix"
cat > Makefile <<EOF
all:\n\t@true
install:\n\tmkdir -p '$prefix/lib' '$prefix/include'\n\tprintf 'fake-musl-libc\\n' > '$prefix/lib/libc.a'\n\tprintf 'fake-musl-header\\n' > '$prefix/include/stdio.h'
EOF
"""
        with tarfile.open(path, "w:gz") as archive:
            add_tar_file(archive, "musl-test/configure", configure, mode=0o755)
            add_tar_file(archive, "musl-test/Makefile", b"all:\n\t@true\n")
            add_tar_file(
                archive, "musl-test/src/internal/libc.c", b"int fake_libc;\n"
            )

    @staticmethod
    def _write_lua_archive(path: Path) -> None:
        with tarfile.open(path, "w:gz") as archive:
            add_tar_file(archive, "lua-test/src/lua.h", b"/* lua header */\n")
            add_tar_file(archive, "lua-test/src/lapi.c", b"/* lua api */\n")
            add_tar_file(
                archive,
                "lua-test/src/linit.c",
                b"  {LUA_LOADLIBNAME, luaopen_package},\n",
            )

    def _write_manifest(self) -> None:
        recipes = {}
        for name, relative in deps.RECIPE_PATHS.items():
            recipes[name] = {
                "path": relative,
                "sha256": digest(ROOT / relative),
            }
        value = {
            "schema": deps.PROVISION_SCHEMA,
            "nodrop_build_inputs": {
                "schema": deps.BUILD_INPUTS_SCHEMA,
                "architecture": deps.ARCHITECTURE,
                "archives": {
                    name: {
                        "path": item["path"],
                        "version": item["version"],
                        "url": item["url"],
                        "sha256": item["sha256"],
                        "bytes": (self.bundle / item["path"]).stat().st_size,
                    }
                    for name, item in self.contract.items()
                },
                "recipes": recipes,
            },
        }
        self.manifest.write_text(
            json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def _patch_contract(self, **overrides):
        values = {
            "ARCHIVE_CONTRACT": copy.deepcopy(self.contract),
            "LUA_LINIT_SOURCE_SHA256": self.source_linit_sha,
            "PREPARED_LINIT_SHA256": self.prepared_linit_sha,
        }
        values.update(overrides)
        return mock.patch.multiple(deps, **values)

    def _install_args(self) -> argparse.Namespace:
        return argparse.Namespace(
            bundle=str(self.bundle),
            manifest=str(self.manifest),
            root=str(self.root),
            evidence=str(self.evidence),
            run_id=self.run_id,
            source_snapshot_sha256=self.source_sha,
            provision_manifest_sha256=digest(self.manifest),
            evidence_class="smoke",
            jobs=1,
        )

    def _verify_install_args(self) -> argparse.Namespace:
        args = self._install_args()
        delattr(args, "jobs")
        return args

    def test_valid_bundle_installs_and_reverifies_without_network(self) -> None:
        with self._patch_contract():
            deps.verify(
                argparse.Namespace(
                    bundle=str(self.bundle), manifest=str(self.manifest)
                )
            )
            with mock.patch.object(
                deps.subprocess,
                "run",
                wraps=deps.subprocess.run,
            ) as runner:
                deps.install(self._install_args())
            deps.verify_install(self._verify_install_args())
        commands = [tuple(call.args[0]) for call in runner.call_args_list]
        self.assertEqual(commands[0][0], "./configure")
        self.assertTrue(all(command[0] in {"./configure", "make"} for command in commands))
        self.assertTrue((self.root / "musl/lib/libc.a").is_file())
        self.assertTrue((self.root / "lua/lua.h").is_file())
        specs = (self.root / "monitor/musl.specs").read_text(encoding="utf-8")
        self.assertIn(str(self.root / "musl/include"), specs)
        evidence = json.loads(self.evidence.read_text(encoding="utf-8"))
        self.assertEqual(evidence["status"], "installed")
        self.assertEqual(evidence["evidence_class"], "smoke")

    def test_pinned_lua_initializer_identities_are_exact(self) -> None:
        self.assertEqual(
            deps.LUA_LINIT_SOURCE_SHA256,
            "3578568e27b9c1e2f4a7f9a53fdb4bc8ac095db75cc86e966bb1deec2792158e",
        )
        self.assertEqual(
            deps.PREPARED_LINIT_SHA256,
            "423bd11e37e246d698afca1ba9007aa55114c991ae7f09434cc795028f56f0e9",
        )

    def test_lua_initializer_source_drift_is_rejected_without_publication(self) -> None:
        with self._patch_contract(
            LUA_LINIT_SOURCE_SHA256="0" * 64
        ), self.assertRaisesRegex(deps.DependencyError, "source identity"):
            deps.install(self._install_args())
        self.assertFalse((self.root / "musl").exists())
        self.assertFalse((self.root / "lua").exists())
        self.assertFalse((self.root / "monitor/musl.specs").exists())
        self.assertFalse(self.evidence.exists())

    def test_lua_initializer_output_drift_is_rejected_without_publication(self) -> None:
        with self._patch_contract(
            PREPARED_LINIT_SHA256="0" * 64
        ), self.assertRaisesRegex(deps.DependencyError, "prepared Lua"):
            deps.install(self._install_args())
        self.assertFalse((self.root / "musl").exists())
        self.assertFalse((self.root / "lua").exists())
        self.assertFalse((self.root / "monitor/musl.specs").exists())
        self.assertFalse(self.evidence.exists())

    def test_recipe_digest_drift_is_rejected(self) -> None:
        value = json.loads(self.manifest.read_text(encoding="utf-8"))
        value["nodrop_build_inputs"]["recipes"]["materializer"]["sha256"] = "0" * 64
        self.manifest.write_text(json.dumps(value), encoding="utf-8")
        with self._patch_contract(), self.assertRaises(deps.DependencyError):
            deps.verify(
                argparse.Namespace(
                    bundle=str(self.bundle), manifest=str(self.manifest)
                )
            )

    def test_existing_install_target_is_rejected_without_mutation(self) -> None:
        target = self.root / "musl"
        target.mkdir()
        marker = target / "owned"
        marker.write_text("keep", encoding="utf-8")
        with self._patch_contract(), self.assertRaises(deps.DependencyError):
            deps.install(self._install_args())
        self.assertEqual(marker.read_text(encoding="utf-8"), "keep")
        self.assertFalse(self.evidence.exists())

    def test_unsafe_archive_members_are_rejected(self) -> None:
        cases = (
            ("traversal", "../escape", None, ""),
            ("absolute", "/escape", None, ""),
            ("symlink", "musl-test/link", tarfile.SYMTYPE, "target"),
            ("hardlink", "musl-test/link", tarfile.LNKTYPE, "musl-test/configure"),
            ("fifo", "musl-test/fifo", tarfile.FIFOTYPE, ""),
        )
        for label, name, kind, linkname in cases:
            with self.subTest(label=label):
                archive_path = self.base / f"{label}.tar.gz"
                with tarfile.open(archive_path, "w:gz") as archive:
                    add_tar_file(archive, name, b"x", kind=kind, linkname=linkname)
                contract = copy.deepcopy(self.contract)
                contract["musl"]["root"] = "musl-test"
                contract["musl"]["required"] = ()
                with mock.patch.object(deps, "ARCHIVE_CONTRACT", contract):
                    with self.assertRaises(deps.DependencyError):
                        deps.inspect_archive(
                            archive_path, "musl", extract_root=None
                        )

    def test_duplicate_and_oversized_members_are_rejected(self) -> None:
        duplicate = self.base / "duplicate.tar.gz"
        with tarfile.open(duplicate, "w:gz") as archive:
            add_tar_file(archive, "musl-test/file", b"one")
            add_tar_file(archive, "musl-test/file", b"two")
        contract = copy.deepcopy(self.contract)
        contract["musl"]["required"] = ()
        with mock.patch.object(deps, "ARCHIVE_CONTRACT", contract):
            with self.assertRaises(deps.DependencyError):
                deps.inspect_archive(duplicate, "musl", extract_root=None)
            with mock.patch.object(deps, "MAX_ARCHIVE_MEMBER_BYTES", 1):
                with self.assertRaises(deps.DependencyError):
                    deps.inspect_archive(
                        self.musl_archive, "musl", extract_root=None
                    )

    def test_build_dependency_sources_are_not_hidden_by_gitignore(self) -> None:
        required_paths = (
            MODULE_PATH,
            Path(__file__).resolve(),
            ROOT / "docs/developer/build.md",
            ROOT / "docs/developer/build.zh-CN.md",
            ROOT / "docs/archive/README.md",
        )
        for path in required_paths:
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertTrue(path.is_file())
                result = subprocess.run(
                    ["git", "check-ignore", "--quiet", str(path.relative_to(ROOT))],
                    cwd=ROOT,
                    check=False,
                )
                self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
