#!/usr/bin/env python3
"""Verify and materialize NoDrop monitor build inputs from a pinned bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
from typing import Any


PROVISION_SCHEMA = "nodrop.benchmark.sysdig-provision/v2"
BUILD_INPUTS_SCHEMA = "nodrop.benchmark.nodrop-build-inputs/v1"
MATERIALIZATION_SCHEMA = (
    "nodrop.benchmark.nodrop-build-dependency-materialization/v1"
)
ARCHITECTURE = "x86_64"
SHA256_RE = re.compile(r"[0-9a-f]{64}")
RUN_ID_RE = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,64}")
ZERO_SHA256 = "0" * 64
MAX_ARCHIVE_MEMBERS = 8192
MAX_ARCHIVE_UNPACKED_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBER_BYTES = 64 * 1024 * 1024
LUA_LINIT_SOURCE_SHA256 = (
    "3578568e27b9c1e2f4a7f9a53fdb4bc8ac095db75cc86e966bb1deec2792158e"
)
PREPARED_LINIT_SHA256 = (
    "423bd11e37e246d698afca1ba9007aa55114c991ae7f09434cc795028f56f0e9"
)
ARCHIVE_CONTRACT = {
    "musl": {
        "path": "inputs/musl-1.2.3.tar.gz",
        "version": "1.2.3",
        "url": "https://musl.libc.org/releases/musl-1.2.3.tar.gz",
        "sha256": (
            "7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4"
        ),
        "root": "musl-1.2.3",
        "required": (
            "musl-1.2.3/configure",
            "musl-1.2.3/Makefile",
            "musl-1.2.3/src/internal/libc.c",
        ),
    },
    "lua": {
        "path": "inputs/lua-5.4.6.tar.gz",
        "version": "5.4.6",
        "url": "https://www.lua.org/ftp/lua-5.4.6.tar.gz",
        "sha256": (
            "7d5ea1b9cb6aa0b59ca3dde1c6adcb57ef83a1ba8e5432c0ecd06bf439b3ad88"
        ),
        "root": "lua-5.4.6",
        "required": (
            "lua-5.4.6/src/lua.h",
            "lua-5.4.6/src/lapi.c",
            "lua-5.4.6/src/linit.c",
        ),
    },
}
RECIPE_PATHS = {
    "getmusl": "scripts/getmusl.sh",
    "getlua": "scripts/getlua.sh",
    "materializer": "scripts/lab/install-nodrop-build-deps.py",
}


class DependencyError(RuntimeError):
    """Raised when the offline dependency contract is invalid."""


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_regular_file(path: Path, label: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise DependencyError(f"cannot inspect {label} {path}: {exc}") from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise DependencyError(f"{label} must be a regular non-symlink file: {path}")
    return metadata


def require_real_directory(path: Path, label: str) -> os.stat_result:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise DependencyError(f"cannot inspect {label} {path}: {exc}") from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise DependencyError(f"{label} must be a real directory: {path}")
    return metadata


def load_manifest(path: Path) -> dict[str, Any]:
    require_regular_file(path, "provision manifest")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DependencyError(f"cannot read provision manifest: {exc}") from exc
    if not isinstance(value, dict) or value.get("schema") != PROVISION_SCHEMA:
        raise DependencyError("unexpected provision manifest schema")
    return value


def repository_root() -> Path:
    return Path(__file__).resolve(strict=True).parents[2]


def validate_build_inputs(
    manifest: dict[str, Any], bundle: Path
) -> dict[str, Any]:
    value = manifest.get("nodrop_build_inputs")
    if not isinstance(value, dict) or set(value) != {
        "schema",
        "architecture",
        "archives",
        "recipes",
    }:
        raise DependencyError("NoDrop build-input contract has unexpected fields")
    if value.get("schema") != BUILD_INPUTS_SCHEMA:
        raise DependencyError("unexpected NoDrop build-input schema")
    if value.get("architecture") != ARCHITECTURE:
        raise DependencyError("NoDrop build inputs are not pinned to x86_64")
    if platform.machine() != ARCHITECTURE:
        raise DependencyError(
            f"active machine is {platform.machine()!r}, expected {ARCHITECTURE!r}"
        )

    archives = value.get("archives")
    if not isinstance(archives, dict) or set(archives) != set(ARCHIVE_CONTRACT):
        raise DependencyError("NoDrop build-input archive set is incomplete")
    for name, expected in ARCHIVE_CONTRACT.items():
        item = archives.get(name)
        if not isinstance(item, dict) or set(item) != {
            "path",
            "version",
            "url",
            "sha256",
            "bytes",
        }:
            raise DependencyError(f"NoDrop build-input archive is malformed: {name}")
        for field in ("path", "version", "url", "sha256"):
            if item.get(field) != expected[field]:
                raise DependencyError(
                    f"NoDrop build-input archive {name} {field} is not pinned"
                )
        recorded_bytes = item.get("bytes")
        if (
            isinstance(recorded_bytes, bool)
            or not isinstance(recorded_bytes, int)
            or recorded_bytes <= 0
        ):
            raise DependencyError(f"NoDrop build-input archive {name} size is invalid")
        archive_path = bundle / str(item["path"])
        metadata = require_regular_file(
            archive_path, f"NoDrop build-input archive {name}"
        )
        if metadata.st_size != recorded_bytes:
            raise DependencyError(f"NoDrop build-input archive {name} size is stale")
        if sha256_file(archive_path) != item["sha256"]:
            raise DependencyError(f"NoDrop build-input archive {name} hash is stale")
        inspect_archive(archive_path, name, extract_root=None)

    recipes = value.get("recipes")
    if not isinstance(recipes, dict) or set(recipes) != set(RECIPE_PATHS):
        raise DependencyError("NoDrop build-input recipe set is incomplete")
    root = repository_root()
    for name, expected_path in RECIPE_PATHS.items():
        item = recipes.get(name)
        if (
            not isinstance(item, dict)
            or set(item) != {"path", "sha256"}
            or item.get("path") != expected_path
            or SHA256_RE.fullmatch(str(item.get("sha256", ""))) is None
        ):
            raise DependencyError(f"NoDrop build-input recipe is malformed: {name}")
        recipe_path = root / expected_path
        require_regular_file(recipe_path, f"NoDrop build-input recipe {name}")
        if sha256_file(recipe_path) != item["sha256"]:
            raise DependencyError(f"NoDrop build-input recipe {name} hash is stale")
    return value


def normalized_member_name(member: tarfile.TarInfo, archive_name: str) -> str:
    raw = member.name.rstrip("/")
    if not raw or "\\" in raw or raw.startswith("/"):
        raise DependencyError(f"unsafe {archive_name} archive member path: {member.name!r}")
    pure = PurePosixPath(raw)
    if any(part in ("", ".", "..") for part in pure.parts):
        raise DependencyError(f"unsafe {archive_name} archive member path: {member.name!r}")
    normalized = pure.as_posix()
    if normalized != raw:
        raise DependencyError(
            f"non-canonical {archive_name} archive member path: {member.name!r}"
        )
    return normalized


def inspect_archive(
    archive_path: Path, archive_name: str, *, extract_root: Path | None
) -> tuple[int, int]:
    expected = ARCHIVE_CONTRACT[archive_name]
    seen: set[str] = set()
    total_bytes = 0
    member_count = 0
    try:
        archive = tarfile.open(archive_path, mode="r:gz", errorlevel=2)
    except (OSError, tarfile.TarError) as exc:
        raise DependencyError(f"cannot open {archive_name} archive: {exc}") from exc
    with archive:
        for member in archive:
            member_count += 1
            if member_count > MAX_ARCHIVE_MEMBERS:
                raise DependencyError(f"{archive_name} archive has too many members")
            name = normalized_member_name(member, archive_name)
            if name in seen:
                raise DependencyError(f"duplicate {archive_name} archive member: {name}")
            seen.add(name)
            if PurePosixPath(name).parts[0] != expected["root"]:
                raise DependencyError(
                    f"{archive_name} archive member has an unexpected root: {name}"
                )
            if member.mode & 0o7000:
                raise DependencyError(
                    f"{archive_name} archive member has unsafe mode bits: {name}"
                )
            if member.isdir():
                if extract_root is not None:
                    target = extract_root / name
                    target.mkdir(parents=True, exist_ok=True, mode=0o755)
                continue
            if not member.isfile():
                raise DependencyError(
                    f"{archive_name} archive member is not a directory/regular file: {name}"
                )
            if member.size < 0 or member.size > MAX_ARCHIVE_MEMBER_BYTES:
                raise DependencyError(
                    f"{archive_name} archive member size is unsafe: {name}"
                )
            total_bytes += member.size
            if total_bytes > MAX_ARCHIVE_UNPACKED_BYTES:
                raise DependencyError(f"{archive_name} archive is too large when unpacked")
            if extract_root is None:
                continue
            target = extract_root / name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            mode = 0o755 if member.mode & 0o111 else 0o644
            try:
                descriptor = os.open(
                    target,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | getattr(os, "O_NOFOLLOW", 0),
                    mode,
                )
            except OSError as exc:
                raise DependencyError(
                    f"cannot create extracted {archive_name} member {name}: {exc}"
                ) from exc
            source = archive.extractfile(member)
            if source is None:
                os.close(descriptor)
                raise DependencyError(
                    f"cannot read extracted {archive_name} member: {name}"
                )
            copied = 0
            try:
                with source, os.fdopen(descriptor, "wb", closefd=True) as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        copied += len(chunk)
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            except OSError as exc:
                raise DependencyError(
                    f"cannot extract {archive_name} member {name}: {exc}"
                ) from exc
            if copied != member.size:
                raise DependencyError(
                    f"short extraction for {archive_name} archive member: {name}"
                )
    missing = sorted(set(expected["required"]) - seen)
    if missing:
        raise DependencyError(
            f"{archive_name} archive is missing required members: {missing}"
        )
    return member_count, total_bytes


def run_checked(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> None:
    try:
        subprocess.run(command, cwd=cwd, env=env, check=True)
    except (OSError, subprocess.CalledProcessError) as exc:
        raise DependencyError(f"command failed in {cwd}: {command!r}: {exc}") from exc


def tree_identity(path: Path, label: str) -> dict[str, Any]:
    require_real_directory(path, label)
    files: list[dict[str, Any]] = []
    total_bytes = 0
    for child in sorted(path.rglob("*"), key=lambda value: value.relative_to(path).as_posix()):
        metadata = child.lstat()
        relative = child.relative_to(path).as_posix()
        if stat.S_ISDIR(metadata.st_mode):
            continue
        if not stat.S_ISREG(metadata.st_mode):
            raise DependencyError(f"{label} contains a non-regular file: {relative}")
        digest = sha256_file(child)
        total_bytes += metadata.st_size
        files.append(
            {
                "path": relative,
                "mode": format(stat.S_IMODE(metadata.st_mode), "04o"),
                "bytes": metadata.st_size,
                "sha256": digest,
            }
        )
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return {
        "tree_sha256": sha256_bytes(canonical),
        "file_count": len(files),
        "bytes": total_bytes,
    }


def write_atomic_json(path: Path, value: dict[str, Any]) -> None:
    require_real_directory(path.parent, "materialization evidence parent")
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    if os.path.lexists(temporary):
        raise DependencyError(f"temporary evidence path already exists: {temporary}")
    try:
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(value, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def musl_specs(root: Path) -> bytes:
    include = root / "musl/include"
    library = root / "musl/lib"
    return f"""%rename cpp_options old_cpp_options

*cpp_options:
-nostdinc -isystem {include} -isystem include%s %(old_cpp_options)

*cc1:
%(cc1_cpu) -nostdinc -isystem {include} -isystem include%s

*link_libgcc:
-L{library} -L .%s

*libgcc:
libgcc.a%s %:if-exists(libgcc_eh.a%s)

*startfile:
%{{shared:;static:{library}/crt1.o%s; static-pie:{library}/rcrt1.o%s; pie:{library}/Scrt1.o%s; :{library}/crt1.o%s}} {library}/crti.o%s %{{static:crtbeginT.o%s; shared|static-pie|pie:crtbeginS.o%s; :crtbegin.o%s}}

*endfile:
%{{static:crtend.o%s; shared|static-pie|pie:crtendS.o%s; :crtend.o%s}} {library}/crtn.o%s

*link:
%{{!r:--build-id}} --no-add-needed %{{!static|static-pie:--eh-frame-hdr}} --hash-style=gnu %{{shared:-shared}} %{{!shared:%{{!static:%{{!static-pie:%{{rdynamic:-export-dynamic}} -dynamic-linker /lib/ld-musl-x86_64.so.1}}}} %{{static:-static}} %{{static-pie:-static -pie --no-dynamic-linker -z text}}}}

*esp_link:


*esp_options:


*esp_cpp_options:


""".encode("utf-8")


def prepare_lua(source: Path, destination: Path) -> None:
    shutil.move(str(source / "src"), destination)
    linit = destination / "linit.c"
    require_regular_file(linit, "prepared Lua linit.c")
    if sha256_file(linit) != LUA_LINIT_SOURCE_SHA256:
        raise DependencyError("Lua linit.c source identity is unexpected")
    lines = linit.read_text(encoding="utf-8").splitlines(keepends=True)
    matches = [
        index
        for index, line in enumerate(lines)
        if "LUA_LOADLIBNAME" in line and "luaopen_package" in line
    ]
    if len(matches) != 1 or lines[matches[0]].lstrip().startswith("//"):
        raise DependencyError("Lua package-library initializer is not in the expected state")
    lines[matches[0]] = "// " + lines[matches[0]]
    temporary = linit.with_name(f".{linit.name}.tmp-{os.getpid()}")
    temporary.write_text("".join(lines), encoding="utf-8")
    os.chmod(temporary, 0o644)
    os.replace(temporary, linit)
    if sha256_file(linit) != PREPARED_LINIT_SHA256:
        raise DependencyError("prepared Lua linit.c identity is unexpected")


def install(args: argparse.Namespace) -> None:
    bundle = Path(args.bundle).resolve(strict=True)
    manifest_path = Path(args.manifest).resolve(strict=True)
    if manifest_path.parent != bundle:
        raise DependencyError("provision manifest must be inside the bundle root")
    root = Path(args.root)
    if not root.is_absolute():
        raise DependencyError("installation root must be absolute")
    root = root.resolve(strict=True)
    require_real_directory(bundle, "provision bundle")
    require_real_directory(root, "NoDrop source root")
    monitor = root / "monitor"
    require_real_directory(monitor, "NoDrop monitor source directory")
    for target in (root / "musl", root / "lua", monitor / "musl.specs"):
        if os.path.lexists(target):
            raise DependencyError(f"dependency installation target already exists: {target}")
    if RUN_ID_RE.fullmatch(args.run_id) is None:
        raise DependencyError("materialization run ID is malformed")
    for label, value in (
        ("source snapshot", args.source_snapshot_sha256),
        ("provision manifest", args.provision_manifest_sha256),
    ):
        if SHA256_RE.fullmatch(value) is None:
            raise DependencyError(f"{label} digest is malformed")
    if args.evidence_class == "formal" and args.source_snapshot_sha256 == ZERO_SHA256:
        raise DependencyError("formal materialization requires a real source snapshot")
    if args.evidence_class == "smoke" and args.source_snapshot_sha256 != ZERO_SHA256:
        raise DependencyError("smoke materialization must use the explicit unavailable digest")
    if args.jobs <= 0:
        raise DependencyError("jobs must be positive")
    evidence_path = Path(args.evidence)
    if os.path.lexists(evidence_path):
        raise DependencyError(f"materialization evidence already exists: {evidence_path}")
    manifest = load_manifest(manifest_path)
    build_inputs = validate_build_inputs(manifest, bundle)
    actual_manifest_sha = sha256_file(manifest_path)
    if actual_manifest_sha != args.provision_manifest_sha256:
        raise DependencyError("provision manifest changed before materialization")

    stage = Path(tempfile.mkdtemp(prefix=".nodrop-build-deps-", dir=root.parent))
    published: list[Path] = []
    try:
        extracted = stage / "extracted"
        extracted.mkdir(mode=0o700)
        for name, item in build_inputs["archives"].items():
            inspect_archive(bundle / item["path"], name, extract_root=extracted)

        musl_source = extracted / ARCHIVE_CONTRACT["musl"]["root"]
        musl_install = stage / "musl"
        environment = os.environ.copy()
        environment["CFLAGS"] = "-fPIE"
        run_checked(
            [
                "./configure",
                f"--prefix={musl_install}",
                "--disable-shared",
                "--enable-optimize",
                "--disable-wrapper",
            ],
            cwd=musl_source,
            env=environment,
        )
        run_checked(["make", f"-j{args.jobs}"], cwd=musl_source)
        run_checked(["make", "install"], cwd=musl_source)
        require_regular_file(musl_install / "lib/libc.a", "materialized musl libc.a")

        lua_install = stage / "lua"
        prepare_lua(extracted / ARCHIVE_CONTRACT["lua"]["root"], lua_install)
        require_regular_file(lua_install / "lua.h", "materialized Lua header")
        require_regular_file(lua_install / "lapi.c", "materialized Lua API source")
        if sha256_file(lua_install / "linit.c") != PREPARED_LINIT_SHA256:
            raise DependencyError("prepared Lua linit.c identity is unexpected")

        musl_identity = tree_identity(musl_install, "materialized musl tree")
        lua_identity = tree_identity(lua_install, "materialized Lua tree")
        os.replace(musl_install, root / "musl")
        published.append(root / "musl")
        os.replace(lua_install, root / "lua")
        published.append(root / "lua")

        specs = musl_specs(root)
        specs_path = monitor / "musl.specs"
        temporary_specs = monitor / f".musl.specs.tmp-{os.getpid()}"
        descriptor = os.open(
            temporary_specs,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o644,
        )
        with os.fdopen(descriptor, "wb") as output:
            output.write(specs)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_specs, specs_path)
        published.append(specs_path)

        evidence = {
            "schema": MATERIALIZATION_SCHEMA,
            "status": "installed",
            "run_id": args.run_id,
            "evidence_class": args.evidence_class,
            "source_snapshot_sha256": args.source_snapshot_sha256,
            "provision_manifest_sha256": actual_manifest_sha,
            "architecture": ARCHITECTURE,
            "install_layout": "repository-root",
            "inputs": {
                name: {
                    "sha256": item["sha256"],
                    "bytes": item["bytes"],
                }
                for name, item in sorted(build_inputs["archives"].items())
            },
            "recipes": build_inputs["recipes"],
            "outputs": {
                "musl": {
                    **musl_identity,
                    "libc_a_sha256": sha256_file(root / "musl/lib/libc.a"),
                },
                "lua": {
                    **lua_identity,
                    "lua_h_sha256": sha256_file(root / "lua/lua.h"),
                    "lapi_c_sha256": sha256_file(root / "lua/lapi.c"),
                    "linit_c_sha256": sha256_file(root / "lua/linit.c"),
                },
                "musl_specs_sha256": sha256_file(specs_path),
            },
        }
        write_atomic_json(evidence_path, evidence)
    except BaseException:
        for path in reversed(published):
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def validate_materialization(
    *,
    bundle: Path,
    manifest_path: Path,
    root: Path,
    evidence_path: Path,
    run_id: str,
    source_snapshot_sha256: str,
    provision_manifest_sha256: str,
    evidence_class: str,
) -> dict[str, Any]:
    require_real_directory(bundle, "provision bundle")
    require_real_directory(root, "NoDrop source root")
    require_regular_file(evidence_path, "dependency materialization evidence")
    manifest = load_manifest(manifest_path)
    build_inputs = validate_build_inputs(manifest, bundle)
    try:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DependencyError(f"cannot read materialization evidence: {exc}") from exc
    expected_fields = {
        "schema",
        "status",
        "run_id",
        "evidence_class",
        "source_snapshot_sha256",
        "provision_manifest_sha256",
        "architecture",
        "install_layout",
        "inputs",
        "recipes",
        "outputs",
    }
    if not isinstance(evidence, dict) or set(evidence) != expected_fields:
        raise DependencyError("materialization evidence has unexpected fields")
    if (
        evidence.get("schema") != MATERIALIZATION_SCHEMA
        or evidence.get("status") != "installed"
        or evidence.get("run_id") != run_id
        or evidence.get("evidence_class") != evidence_class
        or evidence.get("source_snapshot_sha256") != source_snapshot_sha256
        or evidence.get("provision_manifest_sha256") != provision_manifest_sha256
        or evidence.get("architecture") != ARCHITECTURE
        or evidence.get("install_layout") != "repository-root"
        or evidence.get("recipes") != build_inputs["recipes"]
    ):
        raise DependencyError("materialization evidence identity is stale")
    if sha256_file(manifest_path) != provision_manifest_sha256:
        raise DependencyError("provision manifest changed after materialization")
    expected_inputs = {
        name: {"sha256": item["sha256"], "bytes": item["bytes"]}
        for name, item in sorted(build_inputs["archives"].items())
    }
    if evidence.get("inputs") != expected_inputs:
        raise DependencyError("materialization input evidence is stale")
    outputs = evidence.get("outputs")
    if not isinstance(outputs, dict) or set(outputs) != {
        "musl",
        "lua",
        "musl_specs_sha256",
    }:
        raise DependencyError("materialization output evidence is malformed")
    musl = root / "musl"
    lua = root / "lua"
    specs = root / "monitor/musl.specs"
    musl_identity = tree_identity(musl, "installed musl tree")
    lua_identity = tree_identity(lua, "installed Lua tree")
    require_regular_file(specs, "installed musl specs")
    require_regular_file(musl / "lib/libc.a", "installed musl libc.a")
    for path, label in ((lua / "lua.h", "Lua header"), (lua / "lapi.c", "Lua API"), (lua / "linit.c", "Lua initializer")):
        require_regular_file(path, f"installed {label}")
    expected_musl = {
        **musl_identity,
        "libc_a_sha256": sha256_file(musl / "lib/libc.a"),
    }
    expected_lua = {
        **lua_identity,
        "lua_h_sha256": sha256_file(lua / "lua.h"),
        "lapi_c_sha256": sha256_file(lua / "lapi.c"),
        "linit_c_sha256": sha256_file(lua / "linit.c"),
    }
    if expected_lua["linit_c_sha256"] != PREPARED_LINIT_SHA256:
        raise DependencyError("installed Lua initializer identity is unexpected")
    if outputs.get("musl") != expected_musl or outputs.get("lua") != expected_lua:
        raise DependencyError("installed dependency tree differs from its evidence")
    if outputs.get("musl_specs_sha256") != sha256_file(specs):
        raise DependencyError("installed musl specs differ from their evidence")
    return evidence


def verify_install(args: argparse.Namespace) -> None:
    bundle = Path(args.bundle).resolve(strict=True)
    manifest_path = Path(args.manifest).resolve(strict=True)
    if manifest_path.parent != bundle:
        raise DependencyError("provision manifest must be inside the bundle root")
    root = Path(args.root)
    if not root.is_absolute():
        raise DependencyError("installation root must be absolute")
    root = root.resolve(strict=True)
    validate_materialization(
        bundle=bundle,
        manifest_path=manifest_path,
        root=root,
        evidence_path=Path(args.evidence).resolve(strict=True),
        run_id=args.run_id,
        source_snapshot_sha256=args.source_snapshot_sha256,
        provision_manifest_sha256=args.provision_manifest_sha256,
        evidence_class=args.evidence_class,
    )


def verify(args: argparse.Namespace) -> None:
    bundle = Path(args.bundle).resolve(strict=True)
    require_real_directory(bundle, "provision bundle")
    manifest_path = Path(args.manifest).resolve(strict=True)
    if manifest_path.parent != bundle:
        raise DependencyError("provision manifest must be inside the bundle root")
    manifest = load_manifest(manifest_path)
    validate_build_inputs(manifest, bundle)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser()
    commands = value.add_subparsers(dest="command", required=True)
    verify_parser = commands.add_parser("verify")
    verify_parser.add_argument("--bundle", required=True)
    verify_parser.add_argument("--manifest", required=True)
    verify_parser.set_defaults(handler=verify)
    install_parser = commands.add_parser("install")
    install_parser.add_argument("--bundle", required=True)
    install_parser.add_argument("--manifest", required=True)
    install_parser.add_argument("--root", required=True)
    install_parser.add_argument("--evidence", required=True)
    install_parser.add_argument("--run-id", required=True)
    install_parser.add_argument("--source-snapshot-sha256", required=True)
    install_parser.add_argument("--provision-manifest-sha256", required=True)
    install_parser.add_argument(
        "--evidence-class", choices=("formal", "smoke"), required=True
    )
    install_parser.add_argument("--jobs", type=int, required=True)
    install_parser.set_defaults(handler=install)
    verify_install_parser = commands.add_parser("verify-install")
    verify_install_parser.add_argument("--bundle", required=True)
    verify_install_parser.add_argument("--manifest", required=True)
    verify_install_parser.add_argument("--root", required=True)
    verify_install_parser.add_argument("--evidence", required=True)
    verify_install_parser.add_argument("--run-id", required=True)
    verify_install_parser.add_argument("--source-snapshot-sha256", required=True)
    verify_install_parser.add_argument("--provision-manifest-sha256", required=True)
    verify_install_parser.add_argument(
        "--evidence-class", choices=("formal", "smoke"), required=True
    )
    verify_install_parser.set_defaults(handler=verify_install)
    return value


def main() -> int:
    args = parser().parse_args()
    try:
        args.handler(args)
    except DependencyError as exc:
        print(f"NoDrop build dependency error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
