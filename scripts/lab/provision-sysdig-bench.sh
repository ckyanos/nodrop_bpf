#!/usr/bin/env bash
set -euo pipefail

SYSDIG_VERSION="0.41.4"
SYSDIG_COMMIT="7f09646f010f257f3854bc7a6cfbf432c85897d3"
SYSDIG_REPOSITORY="https://github.com/draios/sysdig.git"
FALCOSECURITY_LIBS_REPOSITORY="https://github.com/falcosecurity/libs"
FALCOSECURITY_LIBS_VERSION="0.21.0"
FALCOSECURITY_LIBS_ARCHIVE_SHA256="9e977001dd42586df42a5dc7e7a948c297124865a233402e44bdec68839d322a"
SYSDIG_DRIVER_VERSION="8.1.0+driver"
SYSDIG_DRIVER_ARCHIVE_SHA256="182e6787bf86249a846a3baeb4dcd31578b76d4a13efa16ce3f44d66b18a77a6"
SYSDIG_DRIVER_API_VERSION="8.0.3"
SYSDIG_DRIVER_SCHEMA_VERSION="3.6.1"
SYSDIG_DRIVER_PATCH_RELATIVE_PATH="scripts/lab/patches/sysdig-driver-8.1.0-flexible-array.patch"
SYSDIG_DRIVER_PATCH_SHA256="7587b84ad4785cc30bc11ec8540707c4eb29aae48fddcdbf9a13f4c476426b48"
SYSDIG_DRIVER_PATCH_UPSTREAM_COMMIT="eb2c1a3146edd68cac9df7939196594b6c4abb5e"
SYSDIG_DRIVER_PATCH_TARGET="driver/ppm_events_public.h"
SYSDIG_DRIVER_PATCH_PREIMAGE_SHA256="9a01a449ef5b4f606093fd46ce4ac1ebc9ce8c787c97da2a90fe56639a9fadb1"
SYSDIG_DRIVER_PATCH_RESULT_SHA256="c8ea4f395af2fd43e993c4c50ccb0f5da289e8d68f7d8e2b1addc6f8bf4c60fe"
MANIFEST_SCHEMA="nodrop.benchmark.sysdig-provision/v2"
NODROP_BUILD_INPUTS_SCHEMA="nodrop.benchmark.nodrop-build-inputs/v1"
NODROP_BUILD_INPUTS_ARCHITECTURE="x86_64"
MUSL_VERSION="1.2.3"
MUSL_ARCHIVE_NAME="musl-${MUSL_VERSION}.tar.gz"
MUSL_ARCHIVE_URL="https://musl.libc.org/releases/${MUSL_ARCHIVE_NAME}"
MUSL_ARCHIVE_SHA256="7d5b0b6062521e4627e099e4c9dc8248d32a30285e959b7eecaa780cf8cfd4a4"
MUSL_ARCHIVE_BYTES="1058642"
MUSL_BUNDLE_PATH="inputs/${MUSL_ARCHIVE_NAME}"
LUA_VERSION="5.4.6"
LUA_ARCHIVE_NAME="lua-${LUA_VERSION}.tar.gz"
LUA_ARCHIVE_URL="https://www.lua.org/ftp/${LUA_ARCHIVE_NAME}"
LUA_ARCHIVE_SHA256="7d5ea1b9cb6aa0b59ca3dde1c6adcb57ef83a1ba8e5432c0ecd06bf439b3ad88"
LUA_ARCHIVE_BYTES="363329"
LUA_BUNDLE_PATH="inputs/${LUA_ARCHIVE_NAME}"
GETMUSL_RECIPE_RELATIVE_PATH="scripts/getmusl.sh"
GETLUA_RECIPE_RELATIVE_PATH="scripts/getlua.sh"
MATERIALIZER_RELATIVE_PATH="scripts/lab/install-nodrop-build-deps.py"
NETWORK_RETRY_ATTEMPTS="3"
NETWORK_RETRY_BACKOFF_SEC="2"
BUILD_WORKDIR=""
BUILD_OUTPUT_STAGE=""
BUILD_NETWORK_LOG_DIR=""
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SYSDIG_DRIVER_PATCH_PATH="${ROOT_DIR}/${SYSDIG_DRIVER_PATCH_RELATIVE_PATH}"
GETMUSL_RECIPE_PATH="${ROOT_DIR}/${GETMUSL_RECIPE_RELATIVE_PATH}"
GETLUA_RECIPE_PATH="${ROOT_DIR}/${GETLUA_RECIPE_RELATIVE_PATH}"
MATERIALIZER_PATH="${ROOT_DIR}/${MATERIALIZER_RELATIVE_PATH}"

cleanup()
{
	if [[ -n "${BUILD_WORKDIR}" && -d "${BUILD_WORKDIR}" ]]; then
		rm -rf -- "${BUILD_WORKDIR}"
	fi
	if [[ -n "${BUILD_OUTPUT_STAGE}" && -d "${BUILD_OUTPUT_STAGE}" ]]; then
		rm -rf -- "${BUILD_OUTPUT_STAGE}"
	fi
	if [[ -n "${BUILD_NETWORK_LOG_DIR}" && -d "${BUILD_NETWORK_LOG_DIR}" ]]; then
		printf 'sysdig benchmark provision: retained failed network attempt logs: %s\n' \
			"${BUILD_NETWORK_LOG_DIR}" >&2
	fi
}
trap cleanup EXIT

usage()
{
	cat >&2 <<'EOF'
usage: provision-sysdig-bench.sh build --output DIR [--jobs N]
       provision-sysdig-bench.sh verify --bundle DIR
EOF
}

die()
{
	printf 'sysdig benchmark provision: %s\n' "$*" >&2
	exit 1
}

require_command()
{
	command -v "$1" >/dev/null 2>&1 || die "missing required command: $1"
}

sha256_file()
{
	sha256sum -- "$1" | awk '{print $1}'
}

require_positive_integer()
{
	local label="$1"
	local value="$2"
	[[ "${value}" =~ ^[1-9][0-9]*$ ]] || die "${label} must be a positive integer"
}

require_regular_recipe()
{
	local label="$1"
	local path="$2"

	[[ -f "${path}" && ! -L "${path}" ]] || \
		die "missing regular ${label} recipe: ${path}"
}

is_retryable_network_failure()
{
	local log_path="$1"

	grep -Eiq -- \
		'curl:[[:space:]]*\((5|6|7|18|28|35|52|55|56|92)\)|status_code[=:][[:space:]]*(5|6|7|18|28|35|52|55|56|92)([^0-9]|$)|status:[[:space:]]*\[(5|6|7|18|28|35|52|55|56|92)(;|\])|SSL connect error|Could not resolve (host|proxy)|Failed to connect|Connection (reset by peer|timed out|refused)|Operation timed out|Timeout was reached|Recv failure|Send failure|Failure when receiving data from the peer|OpenSSL SSL_connect|GnuTLS recv error|RPC failed; (curl|HTTP)|early EOF|remote end hung up unexpectedly|HTTP/2 stream .* was not closed cleanly|The requested URL returned error: (408|425|429|5[0-9][0-9])|HTTP/[0-9.]+ (408|425|429|5[0-9][0-9])' \
		"${log_path}"
}

run_network_retry()
{
	local label="$1"
	local log_dir="$2"
	shift 2
	local attempt command_rc tee_rc log_path
	local -a pipeline_status

	[[ "${label}" =~ ^[a-z0-9-]+$ ]] || die "invalid network retry label: ${label}"
	[[ -d "${log_dir}" && ! -L "${log_dir}" ]] || \
		die "network retry log directory is not a real directory: ${log_dir}"
	(($# > 0)) || die "network retry command is empty"
	for ((attempt = 1; attempt <= NETWORK_RETRY_ATTEMPTS; attempt++)); do
		log_path="${log_dir}/${label}.attempt-${attempt}.log"
		[[ ! -e "${log_path}" ]] || \
			die "network retry log already exists: ${log_path}"
		if {
			printf 'provision-network-step=%s attempt=%d/%d command=' \
				"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}"
			printf '%q ' "$@"
			printf '\n'
			"$@"
		} 2>&1 | tee -- "${log_path}"; then
			pipeline_status=("${PIPESTATUS[@]}")
		else
			pipeline_status=("${PIPESTATUS[@]}")
		fi
		command_rc="${pipeline_status[0]}"
		tee_rc="${pipeline_status[1]}"
		if ((tee_rc != 0)); then
			printf 'provision-network-step=%s attempt=%d/%d log-write-failed rc=%d\n' \
				"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}" \
				"${tee_rc}" >&2
			return "${tee_rc}"
		fi
		if ((command_rc == 0)); then
			printf 'provision-network-step=%s attempt=%d/%d result=success\n' \
				"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}" | \
				tee -a -- "${log_path}" >&2
			return 0
		fi
		printf 'provision-network-step=%s attempt=%d/%d result=failed rc=%d\n' \
			"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}" \
			"${command_rc}" | tee -a -- "${log_path}" >&2
		if ! is_retryable_network_failure "${log_path}"; then
			printf 'provision-network-step=%s attempt=%d/%d retry=no reason=non-network\n' \
				"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}" | \
				tee -a -- "${log_path}" >&2
			return "${command_rc}"
		fi
		if ((attempt == NETWORK_RETRY_ATTEMPTS)); then
			printf 'provision-network-step=%s attempt=%d/%d retry=no reason=exhausted\n' \
				"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}" | \
				tee -a -- "${log_path}" >&2
			return "${command_rc}"
		fi
		printf 'provision-network-step=%s attempt=%d/%d retry=yes backoff_sec=%d\n' \
			"${label}" "${attempt}" "${NETWORK_RETRY_ATTEMPTS}" \
			"${NETWORK_RETRY_BACKOFF_SEC}" | tee -a -- "${log_path}" >&2
		sleep "${NETWORK_RETRY_BACKOFF_SEC}"
	done
	die "network retry loop ended unexpectedly: ${label}"
}

clone_sysdig_source()
{
	local destination="$1"

	[[ -n "${BUILD_WORKDIR}" && "${destination}" == "${BUILD_WORKDIR}/"* ]] || \
		die "refusing to replace Git destination outside the provision workdir"
	if [[ -e "${destination}" || -L "${destination}" ]]; then
		rm -rf -- "${destination}" || return 1
	fi
	[[ ! -e "${destination}" && ! -L "${destination}" ]] || return 1
	git clone --quiet --depth 1 --branch "${SYSDIG_VERSION}" \
		"${SYSDIG_REPOSITORY}" "${destination}"
}

download_archive_once()
{
	local url="$1"
	local output="$2"

	[[ -n "${BUILD_WORKDIR}" && "${output}" == "${BUILD_WORKDIR}/"* ]] || \
		die "refusing to replace an archive outside the provision workdir"
	rm -f -- "${output}" || return 1
	[[ ! -e "${output}" && ! -L "${output}" ]] || return 1
	curl --disable --fail --location --proto '=https' --proto-redir '=https' \
		--tlsv1.2 --silent --show-error \
		--connect-timeout 20 --max-time 180 \
		--output "${output}" "${url}"
}

download_pinned_archive()
{
	local label="$1"
	local url="$2"
	local output="$3"
	local expected_sha256="$4"
	local expected_bytes="$5"
	local actual_sha256 actual_bytes

	[[ ! -e "${output}" ]] || die "${label} archive output already exists: ${output}"
	[[ -n "${BUILD_NETWORK_LOG_DIR}" && -d "${BUILD_NETWORK_LOG_DIR}" ]] || \
		die "network attempt log directory is unavailable for ${label}"
	run_network_retry "${label,,}-archive" "${BUILD_NETWORK_LOG_DIR}" \
		download_archive_once "${url}" "${output}"
	[[ -f "${output}" && ! -L "${output}" ]] || \
		die "downloaded ${label} archive is not a regular file"
	actual_sha256="$(sha256_file "${output}")"
	actual_bytes="$(stat -c '%s' -- "${output}")"
	[[ "${actual_sha256}" == "${expected_sha256}" ]] || \
		die "downloaded ${label} archive digest mismatch"
	[[ "${actual_bytes}" == "${expected_bytes}" ]] || \
		die "downloaded ${label} archive size mismatch"
}

verify_bundle()
{
	local bundle="$1"
	local manifest="${bundle}/manifest.json"
	local getmusl_sha256 getlua_sha256 materializer_sha256

	require_command python3
	require_command sha256sum
	require_command modinfo
	[[ "$(uname -m)" == "${NODROP_BUILD_INPUTS_ARCHITECTURE}" ]] || \
		die "Sysdig provision is supported only on ${NODROP_BUILD_INPUTS_ARCHITECTURE}"
	[[ -f "${SYSDIG_DRIVER_PATCH_PATH}" && ! -L "${SYSDIG_DRIVER_PATCH_PATH}" ]] || \
		die "missing regular Sysdig driver compatibility patch: ${SYSDIG_DRIVER_PATCH_PATH}"
	[[ "$(sha256_file "${SYSDIG_DRIVER_PATCH_PATH}")" == "${SYSDIG_DRIVER_PATCH_SHA256}" ]] || \
		die "Sysdig driver compatibility patch digest mismatch"
	require_regular_recipe "musl bootstrap" "${GETMUSL_RECIPE_PATH}"
	require_regular_recipe "Lua bootstrap" "${GETLUA_RECIPE_PATH}"
	require_regular_recipe "offline build dependency materializer" "${MATERIALIZER_PATH}"
	getmusl_sha256="$(sha256_file "${GETMUSL_RECIPE_PATH}")"
	getlua_sha256="$(sha256_file "${GETLUA_RECIPE_PATH}")"
	materializer_sha256="$(sha256_file "${MATERIALIZER_PATH}")"
	[[ -d "${bundle}" && ! -L "${bundle}" ]] || die "bundle is not a real directory: ${bundle}"
	[[ -f "${manifest}" && ! -L "${manifest}" ]] || die "missing regular manifest: ${manifest}"
	python3 - "${bundle}" "${manifest}" "${MANIFEST_SCHEMA}" \
		"${SYSDIG_VERSION}" "${SYSDIG_COMMIT}" "$(uname -r)" \
		"${FALCOSECURITY_LIBS_REPOSITORY}" \
		"${FALCOSECURITY_LIBS_VERSION}" \
		"${FALCOSECURITY_LIBS_ARCHIVE_SHA256}" \
		"${SYSDIG_DRIVER_VERSION}" \
		"${SYSDIG_DRIVER_ARCHIVE_SHA256}" \
		"${SYSDIG_DRIVER_API_VERSION}" \
		"${SYSDIG_DRIVER_SCHEMA_VERSION}" \
		"${SYSDIG_DRIVER_PATCH_RELATIVE_PATH}" \
		"${SYSDIG_DRIVER_PATCH_SHA256}" \
		"${SYSDIG_DRIVER_PATCH_UPSTREAM_COMMIT}" \
		"${SYSDIG_DRIVER_PATCH_TARGET}" \
		"${SYSDIG_DRIVER_PATCH_PREIMAGE_SHA256}" \
		"${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" \
		"${NODROP_BUILD_INPUTS_SCHEMA}" \
		"${NODROP_BUILD_INPUTS_ARCHITECTURE}" \
		"${MUSL_BUNDLE_PATH}" "${MUSL_VERSION}" \
		"${MUSL_ARCHIVE_URL}" "${MUSL_ARCHIVE_SHA256}" \
		"${MUSL_ARCHIVE_BYTES}" \
		"${LUA_BUNDLE_PATH}" "${LUA_VERSION}" \
		"${LUA_ARCHIVE_URL}" "${LUA_ARCHIVE_SHA256}" \
		"${LUA_ARCHIVE_BYTES}" \
		"${GETMUSL_RECIPE_RELATIVE_PATH}" "${getmusl_sha256}" \
		"${GETLUA_RECIPE_RELATIVE_PATH}" "${getlua_sha256}" \
		"${MATERIALIZER_RELATIVE_PATH}" "${materializer_sha256}" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

(
    bundle_path,
    manifest_path,
    schema,
    version,
    commit,
    kernel,
    libs_repository,
    libs_version,
    libs_archive_sha256,
    driver_version,
    driver_archive_sha256,
    driver_api_version,
    driver_schema_version,
    driver_patch_path,
    driver_patch_sha256,
    driver_patch_upstream_commit,
    driver_patch_target,
    driver_patch_preimage_sha256,
    driver_patch_result_sha256,
    build_inputs_schema,
    build_inputs_architecture,
    musl_path,
    musl_version,
    musl_url,
    musl_sha256,
    musl_bytes,
    lua_path,
    lua_version,
    lua_url,
    lua_sha256,
    lua_bytes,
    getmusl_path,
    getmusl_sha256,
    getlua_path,
    getlua_sha256,
    materializer_path,
    materializer_sha256,
) = sys.argv[1:]
musl_bytes = int(musl_bytes)
lua_bytes = int(lua_bytes)
bundle = Path(bundle_path).resolve(strict=True)
manifest_file = Path(manifest_path)
files = []
directories = []
for child in bundle.rglob("*"):
    relative = str(child.relative_to(bundle))
    if child.is_symlink():
        raise SystemExit(f"Sysdig provision bundle contains a symlink: {relative}")
    if child.is_dir():
        directories.append(relative)
    elif child.is_file():
        files.append(relative)
    else:
        raise SystemExit(
            f"Sysdig provision bundle contains a non-regular entry: {relative}"
        )
files.sort()
directories.sort()
expected_files = [
    lua_path,
    "manifest.json",
    musl_path,
    "scap.ko",
    "sysdig",
    "workloads/nginx",
    "workloads/nginx-html/test.html",
    "workloads/redis-benchmark",
    "workloads/redis-server",
    "workloads/wrk",
]
expected_files.sort()
expected_directories = ["inputs", "workloads", "workloads/nginx-html"]
if files != expected_files or directories != expected_directories:
    raise SystemExit(
        "unexpected Sysdig provision bundle contents: "
        f"files={files} directories={directories}"
    )
try:
    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    raise SystemExit(f"cannot read provision manifest: {exc}")
if not isinstance(manifest, dict) or manifest.get("schema") != schema:
    raise SystemExit("unexpected Sysdig provision manifest schema")
if manifest.get("version") != version or manifest.get("source_commit") != commit:
    raise SystemExit("Sysdig provision version or source commit is not pinned")
if manifest.get("source_repository") != "https://github.com/draios/sysdig.git":
    raise SystemExit("Sysdig provision source repository is not pinned")
if manifest.get("modern_bpf_enabled") is not True:
    raise SystemExit("Sysdig provision bundle was not built with modern BPF enabled")
if manifest.get("kernel_release") != kernel:
    raise SystemExit(
        "Sysdig provision kernel differs from the active Guest: "
        f"{manifest.get('kernel_release')!r} != {kernel!r}"
    )

expected_manifest_fields = {
    "schema", "version", "source_repository", "source_commit",
    "modern_bpf_enabled", "kernel_release", "binary", "kmod", "inputs",
    "workloads", "dependencies", "source_dependencies", "nodrop_build_inputs",
}
if set(manifest) != expected_manifest_fields:
    raise SystemExit("unexpected Sysdig provision manifest field set")
expected_source_dependencies = {
    "falcosecurity-libs": {
        "repository": libs_repository,
        "version": libs_version,
        "archive_url": f"{libs_repository}/archive/{libs_version}.tar.gz",
        "archive_sha256": libs_archive_sha256,
    },
    "driver": {
        "repository": libs_repository,
        "version": driver_version,
        "archive_url": f"{libs_repository}/archive/{driver_version}.tar.gz",
        "archive_sha256": driver_archive_sha256,
        "compatibility_patch_path": driver_patch_path,
        "compatibility_patch_sha256": driver_patch_sha256,
        "compatibility_patch_upstream_commit": driver_patch_upstream_commit,
        "compatibility_patch_target": driver_patch_target,
        "compatibility_patch_preimage_sha256": driver_patch_preimage_sha256,
        "compatibility_patch_result_sha256": driver_patch_result_sha256,
    },
}
if manifest.get("source_dependencies") != expected_source_dependencies:
    raise SystemExit("Sysdig provision source dependency identity is not pinned")
expected_build_inputs = {
    "schema": build_inputs_schema,
    "architecture": build_inputs_architecture,
    "archives": {
        "musl": {
            "path": musl_path,
            "version": musl_version,
            "url": musl_url,
            "sha256": musl_sha256,
            "bytes": musl_bytes,
        },
        "lua": {
            "path": lua_path,
            "version": lua_version,
            "url": lua_url,
            "sha256": lua_sha256,
            "bytes": lua_bytes,
        },
    },
    "recipes": {
        "getmusl": {"path": getmusl_path, "sha256": getmusl_sha256},
        "getlua": {"path": getlua_path, "sha256": getlua_sha256},
        "materializer": {
            "path": materializer_path,
            "sha256": materializer_sha256,
        },
    },
}
if manifest.get("nodrop_build_inputs") != expected_build_inputs:
    raise SystemExit("NoDrop offline build input identity is not pinned")
for label, expected in expected_build_inputs["archives"].items():
    relative = Path(expected["path"])
    if relative.is_absolute() or any(part in ("", ".", "..") for part in relative.parts):
        raise SystemExit(f"NoDrop {label} archive path is unsafe")
    archive = (bundle / relative).resolve(strict=True)
    try:
        archive.relative_to(bundle)
    except ValueError as exc:
        raise SystemExit(f"NoDrop {label} archive escapes the bundle") from exc
    metadata = archive.stat()
    if not archive.is_file() or archive.is_symlink():
        raise SystemExit(f"NoDrop {label} archive is not a regular file")
    if metadata.st_size != expected["bytes"] or metadata.st_size <= 0:
        raise SystemExit(f"NoDrop {label} archive size mismatch")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected["sha256"]:
        raise SystemExit(f"NoDrop {label} archive digest mismatch")
expected_inputs = {
    "nginx_archive": (
        "benchmark/nginx/nginx-1.21.1.tar.gz",
        "68ba0311342115163a0354cad34f90c05a7e8bf689dc498abf07899eda155560",
    ),
    "nginx_data_archive": (
        "benchmark/nginx/http-test-files-1.tar.xz",
        "9d6eace9544c59b910ea403a4693338efc12a6b0915fe227aed86c971b82d3dd",
    ),
    "wrk_archive": (
        "benchmark/nginx/wrk.zip",
        "3576b4b271dbacc0b2c08a15ec210d1f606f538062e2c00d40db2fb09272de5b",
    ),
    "redis_archive": (
        "benchmark/redis/redis-6.0.9.tar.gz",
        "dc2bdcf81c620e9f09cfd12e85d3bc631c897b2db7a55218fd8a65eaa37f86dd",
    ),
}
inputs = manifest.get("inputs")
if not isinstance(inputs, dict) or set(inputs) != set(expected_inputs):
    raise SystemExit("manifest workload input set is incomplete")
for label, (expected_path, expected_sha) in expected_inputs.items():
    value = inputs[label]
    if (
        not isinstance(value, dict)
        or set(value) != {"path", "sha256", "bytes"}
        or value.get("path") != expected_path
        or value.get("sha256") != expected_sha
        or not isinstance(value.get("bytes"), int)
        or value["bytes"] <= 0
    ):
        raise SystemExit(f"manifest workload input is invalid: {label}")
dependencies = manifest.get("dependencies")
if (
    not isinstance(dependencies, dict)
    or set(dependencies) != {"cc", "clang", "cmake", "make", "libc"}
    or any(not isinstance(value, str) or not value for value in dependencies.values())
):
    raise SystemExit("manifest dependency versions are incomplete")

sha_re = re.compile(r"[0-9a-f]{64}")

def artifact(value, section, *, executable):
    if not isinstance(value, dict):
        raise SystemExit(f"manifest {section} section is missing")
    expected_fields = {"path", "sha256", "bytes"}
    if section == "kmod":
        expected_fields.update(
            {"vermagic", "version", "api_version", "schema_version"}
        )
    if set(value) != expected_fields:
        raise SystemExit(f"manifest {section} has an unexpected field set")
    recorded = value.get("path")
    if not isinstance(recorded, str) or not recorded or Path(recorded).is_absolute():
        raise SystemExit(f"manifest {section} path is unsafe")
    relative = Path(recorded)
    if any(part in ("", ".", "..") for part in relative.parts):
        raise SystemExit(f"manifest {section} path is unsafe")
    path = (bundle / relative).resolve(strict=True)
    try:
        path.relative_to(bundle)
    except ValueError as exc:
        raise SystemExit(f"manifest {section} path escapes the bundle") from exc
    metadata = path.stat()
    if not path.is_file() or path.is_symlink():
        raise SystemExit(f"manifest {section} artifact is not a regular file")
    if executable and not os.access(path, os.X_OK):
        raise SystemExit(f"manifest {section} artifact is not executable")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if sha_re.fullmatch(str(value.get("sha256", ""))) is None or digest != value["sha256"]:
        raise SystemExit(f"manifest {section} artifact digest mismatch")
    if value.get("bytes") != metadata.st_size or metadata.st_size <= 0:
        raise SystemExit(f"manifest {section} artifact size mismatch")
    return path, value

binary, _ = artifact(manifest.get("binary"), "binary", executable=True)
kmod, kmod_manifest = artifact(manifest.get("kmod"), "kmod", executable=False)
workloads = manifest.get("workloads")
if not isinstance(workloads, dict) or set(workloads) != {
    "nginx", "nginx_html", "wrk", "redis_server", "redis_benchmark"
}:
    raise SystemExit("manifest workload artifact set is incomplete")
nginx, _ = artifact(workloads["nginx"], "workloads.nginx", executable=True)
nginx_html, _ = artifact(
    workloads["nginx_html"], "workloads.nginx_html", executable=False
)
wrk, _ = artifact(workloads["wrk"], "workloads.wrk", executable=True)
redis_server, _ = artifact(
    workloads["redis_server"], "workloads.redis_server", executable=True
)
redis_benchmark, _ = artifact(
    workloads["redis_benchmark"],
    "workloads.redis_benchmark",
    executable=True,
)
version_result = subprocess.run(
    [str(binary), "--version"],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if version_result.returncode != 0 or version not in version_result.stdout:
    raise SystemExit("pinned Sysdig binary did not report the expected version")
help_result = subprocess.run(
    [str(binary), "--help"],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT,
    check=False,
)
if help_result.returncode != 0 or "--modern-bpf" not in help_result.stdout:
    raise SystemExit("pinned Sysdig binary does not expose --modern-bpf")
for label, executable in (
    ("sysdig", binary),
    ("nginx", nginx),
    ("wrk", wrk),
    ("redis-server", redis_server),
    ("redis-benchmark", redis_benchmark),
):
    ldd = subprocess.run(
        ["ldd", str(executable)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if ldd.returncode != 0 or "not found" in ldd.stdout:
        raise SystemExit(f"{label} has unresolved runtime libraries")
if "nginx/1.21.1" not in subprocess.run(
    [str(nginx), "-v"], text=True, stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT, check=False
).stdout:
    raise SystemExit("Nginx binary version is not 1.21.1")
version_output = subprocess.run(
    [str(redis_server), "--version"], text=True, stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT, check=False
).stdout
if "6.0.9" not in version_output:
    raise SystemExit("redis-server version is not 6.0.9")
if nginx_html.stat().st_size <= 0:
    raise SystemExit("Nginx test document is empty")
expected_kmod_fields = {
    "version": driver_version,
    "api_version": driver_api_version,
    "schema_version": driver_schema_version,
}
for field, expected in expected_kmod_fields.items():
    result = subprocess.run(
        ["modinfo", "-F", field, str(kmod)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    actual = result.stdout.strip()
    if result.returncode != 0 or actual != expected or kmod_manifest.get(field) != expected:
        raise SystemExit(
            f"Sysdig kernel module {field} does not match provision evidence"
        )
vermagic_result = subprocess.run(
    ["modinfo", "-F", "vermagic", str(kmod)],
    text=True,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=False,
)
actual_vermagic = vermagic_result.stdout.strip()
if (
    vermagic_result.returncode != 0
    or not actual_vermagic
    or actual_vermagic != kmod_manifest.get("vermagic")
    or actual_vermagic.split()[0] != kernel
):
    raise SystemExit(
        "Sysdig kernel module vermagic is not valid for the active Guest"
    )
PY
	python3 "${MATERIALIZER_PATH}" verify \
		--bundle "${bundle}" --manifest "${manifest}"
}

build_bundle()
{
	local output="$1"
	local jobs="$2"
	local workdir source build_dir sysdig_bin kmod_file kernel_release stage
	local driver_source_root driver_source_parent driver_header driver_build_header
	local nginx_source nginx_data_source wrk_source redis_source
	local musl_archive lua_archive network_log_dir network_evidence_dir

	require_positive_integer jobs "${jobs}"
	if command -v apt-get >/dev/null 2>&1; then
		DEBIAN_FRONTEND=noninteractive apt-get update
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
			build-essential ca-certificates clang cmake curl git kmod libelf-dev \
			libpcre3-dev libssl-dev libtool linux-headers-"$(uname -r)" perl \
			patch pkg-config unzip xz-utils zlib1g-dev
	fi
	for command in cmake curl git grep install ldd make modinfo patch python3 sha256sum sleep stat tar tee unzip; do
		require_command "${command}"
	done
	[[ "$(uname -m)" == "${NODROP_BUILD_INPUTS_ARCHITECTURE}" ]] || \
		die "Sysdig provision is supported only on ${NODROP_BUILD_INPUTS_ARCHITECTURE}"
	[[ -f "${SYSDIG_DRIVER_PATCH_PATH}" && ! -L "${SYSDIG_DRIVER_PATCH_PATH}" ]] || \
		die "missing regular Sysdig driver compatibility patch: ${SYSDIG_DRIVER_PATCH_PATH}"
	[[ "$(sha256_file "${SYSDIG_DRIVER_PATCH_PATH}")" == "${SYSDIG_DRIVER_PATCH_SHA256}" ]] || \
		die "Sysdig driver compatibility patch digest mismatch"
	require_regular_recipe "musl bootstrap" "${GETMUSL_RECIPE_PATH}"
	require_regular_recipe "Lua bootstrap" "${GETLUA_RECIPE_PATH}"
	require_regular_recipe "offline build dependency materializer" "${MATERIALIZER_PATH}"
	[[ ! -e "${output}" ]] || die "output already exists: ${output}"
	for archive in \
		"${ROOT_DIR}/benchmark/nginx/nginx-1.21.1.tar.gz" \
		"${ROOT_DIR}/benchmark/nginx/http-test-files-1.tar.xz" \
		"${ROOT_DIR}/benchmark/nginx/wrk.zip" \
		"${ROOT_DIR}/benchmark/redis/redis-6.0.9.tar.gz"; do
		[[ -f "${archive}" && ! -L "${archive}" ]] || \
			die "missing repository workload archive: ${archive}"
	done
	workdir="$(mktemp -d -t nodrop-sysdig-provision.XXXXXX)"
	BUILD_WORKDIR="${workdir}"
	source="${workdir}/sysdig"
	build_dir="${workdir}/build"
	musl_archive="${workdir}/${MUSL_ARCHIVE_NAME}"
	lua_archive="${workdir}/${LUA_ARCHIVE_NAME}"
	kernel_release="$(uname -r)"
	stage="$(dirname "${output}")/.$(basename "${output}").pending-$$"
	network_log_dir="$(dirname "${output}")/.$(basename "${output}").network-attempts-$$"
	network_evidence_dir="${output}.network-attempts"
	[[ ! -e "${stage}" ]] || die "output staging path already exists: ${stage}"
	[[ ! -e "${network_log_dir}" ]] || \
		die "network attempt log path already exists: ${network_log_dir}"
	[[ ! -e "${network_evidence_dir}" && ! -L "${network_evidence_dir}" ]] || \
		die "network attempt evidence path already exists: ${network_evidence_dir}"
	mkdir -p -- "${stage}/inputs" "${stage}/workloads/nginx-html"
	mkdir -p -- "${network_log_dir}"
	BUILD_OUTPUT_STAGE="${stage}"
	BUILD_NETWORK_LOG_DIR="${network_log_dir}"

	download_pinned_archive "musl" "${MUSL_ARCHIVE_URL}" \
		"${musl_archive}" "${MUSL_ARCHIVE_SHA256}" "${MUSL_ARCHIVE_BYTES}"
	download_pinned_archive "Lua" "${LUA_ARCHIVE_URL}" \
		"${lua_archive}" "${LUA_ARCHIVE_SHA256}" "${LUA_ARCHIVE_BYTES}"
	install -m 0644 -- "${musl_archive}" "${stage}/${MUSL_BUNDLE_PATH}"
	install -m 0644 -- "${lua_archive}" "${stage}/${LUA_BUNDLE_PATH}"

	run_network_retry "git-clone" "${network_log_dir}" \
		clone_sysdig_source "${source}"
	[[ "$(git -C "${source}" rev-parse HEAD)" == "${SYSDIG_COMMIT}" ]] || \
		die "tag ${SYSDIG_VERSION} did not resolve to ${SYSDIG_COMMIT}"

	run_network_retry "cmake-configure" "${network_log_dir}" \
		cmake -Wno-dev -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
		-S "${source}" -B "${build_dir}" \
		-DCMAKE_BUILD_TYPE=Release \
		-DSYSDIG_VERSION="${SYSDIG_VERSION}" \
		-DUSE_BUNDLED_DEPS=ON \
		-DFALCOSECURITY_LIBS_VERSION="${FALCOSECURITY_LIBS_VERSION}" \
		-DFALCOSECURITY_LIBS_CHECKSUM="SHA256=${FALCOSECURITY_LIBS_ARCHIVE_SHA256}" \
		-DDRIVER_VERSION="${SYSDIG_DRIVER_VERSION}" \
		-DDRIVER_CHECKSUM="SHA256=${SYSDIG_DRIVER_ARCHIVE_SHA256}" \
		-DBUILD_SYSDIG_MODERN_BPF=ON \
		-DBUILD_BPF=OFF \
		-DBUILD_DRIVER=ON \
		-DENABLE_DKMS=OFF
	driver_source_root="${build_dir}/driver-repo/driver-prefix/src/driver"
	driver_source_parent="$(dirname "${driver_source_root}")"
	driver_header="${driver_source_root}/ppm_events_public.h"
	[[ -f "${driver_header}" && ! -L "${driver_header}" ]] || \
		die "downloaded Sysdig driver header is missing: ${driver_header}"
	[[ "$(sha256_file "${driver_header}")" == "${SYSDIG_DRIVER_PATCH_PREIMAGE_SHA256}" ]] || \
		die "Sysdig driver compatibility patch preimage mismatch"
	patch --batch --forward --fuzz=0 -p1 -d "${driver_source_parent}" \
		< "${SYSDIG_DRIVER_PATCH_PATH}"
	[[ "$(sha256_file "${driver_header}")" == "${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" ]] || \
		die "Sysdig driver compatibility patch result mismatch"
	run_network_retry "cmake-reconfigure" "${network_log_dir}" \
		cmake -S "${source}" -B "${build_dir}"
	driver_build_header="${build_dir}/driver/src/ppm_events_public.h"
	[[ -f "${driver_build_header}" && ! -L "${driver_build_header}" ]] || \
		die "configured Sysdig driver header is missing: ${driver_build_header}"
	[[ "$(sha256_file "${driver_build_header}")" == "${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" ]] || \
		die "configured Sysdig driver header did not include the compatibility patch"
	run_network_retry "cmake-build" "${network_log_dir}" \
		cmake --build "${build_dir}" --target sysdig driver -j"${jobs}"
	[[ "$(sha256_file "${driver_build_header}")" == "${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" ]] || \
		die "built Sysdig driver header drifted from the patched source"

	tar -xzf "${ROOT_DIR}/benchmark/nginx/nginx-1.21.1.tar.gz" -C "${workdir}"
	tar -xJf "${ROOT_DIR}/benchmark/nginx/http-test-files-1.tar.xz" -C "${workdir}"
	unzip -q "${ROOT_DIR}/benchmark/nginx/wrk.zip" -d "${workdir}"
	tar -xzf "${ROOT_DIR}/benchmark/redis/redis-6.0.9.tar.gz" -C "${workdir}"
	nginx_source="${workdir}/nginx-1.21.1"
	nginx_data_source="${workdir}/http-test-files/test.html"
	wrk_source="${workdir}/wrk-master"
	redis_source="${workdir}/redis-6.0.9"
	(
		cd "${nginx_source}"
		CFLAGS="-O3 -march=native" CXXFLAGS="-O3 -march=native" \
			./configure --prefix=/var/empty/nodrop-bench-nginx \
				--without-http_rewrite_module --without-http-cache
		make -j"${jobs}"
	)
	make -C "${wrk_source}" -j"${jobs}"
	make -C "${redis_source}" -j"${jobs}" MALLOC=libc \
		redis-server redis-benchmark

	sysdig_bin="${build_dir}/userspace/sysdig/sysdig"
	kmod_file="${build_dir}/driver/scap.ko"
	[[ -x "${sysdig_bin}" ]] || die "Sysdig binary was not built at ${sysdig_bin}"
	[[ -f "${kmod_file}" ]] || die "Sysdig kernel module was not built at ${kmod_file}"
	[[ "$(modinfo -F vermagic "${kmod_file}" | awk '{print $1}')" == "${kernel_release}" ]] || \
		die "built Sysdig module vermagic does not match ${kernel_release}"
	[[ "$(modinfo -F version "${kmod_file}")" == "${SYSDIG_DRIVER_VERSION}" ]] || \
		die "built Sysdig module version does not match ${SYSDIG_DRIVER_VERSION}"
	[[ "$(modinfo -F api_version "${kmod_file}")" == "${SYSDIG_DRIVER_API_VERSION}" ]] || \
		die "built Sysdig module API version does not match ${SYSDIG_DRIVER_API_VERSION}"
	[[ "$(modinfo -F schema_version "${kmod_file}")" == "${SYSDIG_DRIVER_SCHEMA_VERSION}" ]] || \
		die "built Sysdig module schema version does not match ${SYSDIG_DRIVER_SCHEMA_VERSION}"
	"${sysdig_bin}" --version | grep -F -- "${SYSDIG_VERSION}" >/dev/null || \
		die "built Sysdig binary does not report ${SYSDIG_VERSION}"
	"${sysdig_bin}" --help | grep -F -- '--modern-bpf' >/dev/null || \
		die "built Sysdig binary does not expose --modern-bpf"
	if ldd "${sysdig_bin}" | grep -F 'not found' >/dev/null; then
		die "built Sysdig binary has unresolved runtime libraries"
	fi

	install -m 0755 -- "${sysdig_bin}" "${stage}/sysdig"
	install -m 0644 -- "${kmod_file}" "${stage}/scap.ko"
	install -m 0755 -- "${nginx_source}/objs/nginx" "${stage}/workloads/nginx"
	install -m 0644 -- "${nginx_data_source}" \
		"${stage}/workloads/nginx-html/test.html"
	install -m 0755 -- "${wrk_source}/wrk" "${stage}/workloads/wrk"
	install -m 0755 -- "${redis_source}/src/redis-server" \
		"${stage}/workloads/redis-server"
	install -m 0755 -- "${redis_source}/src/redis-benchmark" \
		"${stage}/workloads/redis-benchmark"
	python3 - "${stage}/manifest.json" "${stage}" "${ROOT_DIR}" \
		"${MANIFEST_SCHEMA}" "${SYSDIG_VERSION}" "${SYSDIG_COMMIT}" \
		"${kernel_release}" "${FALCOSECURITY_LIBS_REPOSITORY}" \
		"${FALCOSECURITY_LIBS_VERSION}" \
		"${FALCOSECURITY_LIBS_ARCHIVE_SHA256}" \
		"${SYSDIG_DRIVER_VERSION}" \
		"${SYSDIG_DRIVER_ARCHIVE_SHA256}" \
		"${SYSDIG_DRIVER_API_VERSION}" \
		"${SYSDIG_DRIVER_SCHEMA_VERSION}" \
		"${SYSDIG_DRIVER_PATCH_RELATIVE_PATH}" \
		"${SYSDIG_DRIVER_PATCH_SHA256}" \
		"${SYSDIG_DRIVER_PATCH_UPSTREAM_COMMIT}" \
		"${SYSDIG_DRIVER_PATCH_TARGET}" \
		"${SYSDIG_DRIVER_PATCH_PREIMAGE_SHA256}" \
		"${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" \
		"${NODROP_BUILD_INPUTS_SCHEMA}" \
		"${NODROP_BUILD_INPUTS_ARCHITECTURE}" \
		"${MUSL_BUNDLE_PATH}" "${MUSL_VERSION}" \
		"${MUSL_ARCHIVE_URL}" "${MUSL_ARCHIVE_SHA256}" \
		"${MUSL_ARCHIVE_BYTES}" \
		"${LUA_BUNDLE_PATH}" "${LUA_VERSION}" \
		"${LUA_ARCHIVE_URL}" "${LUA_ARCHIVE_SHA256}" \
		"${LUA_ARCHIVE_BYTES}" \
		"${GETMUSL_RECIPE_RELATIVE_PATH}" \
		"${GETLUA_RECIPE_RELATIVE_PATH}" \
		"${MATERIALIZER_RELATIVE_PATH}" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

(
    output,
    bundle_text,
    root_text,
    schema,
    version,
    commit,
    kernel,
    libs_repository,
    libs_version,
    libs_archive_sha256,
    driver_version,
    driver_archive_sha256,
    driver_api_version,
    driver_schema_version,
    driver_patch_path,
    driver_patch_sha256,
    driver_patch_upstream_commit,
    driver_patch_target,
    driver_patch_preimage_sha256,
    driver_patch_result_sha256,
    build_inputs_schema,
    build_inputs_architecture,
    musl_path,
    musl_version,
    musl_url,
    musl_sha256,
    musl_bytes,
    lua_path,
    lua_version,
    lua_url,
    lua_sha256,
    lua_bytes,
    getmusl_path,
    getlua_path,
    materializer_path,
) = sys.argv[1:]
musl_bytes = int(musl_bytes)
lua_bytes = int(lua_bytes)
path = Path(output)
bundle = Path(bundle_text)
root = Path(root_text)

def sha256_file(value):
    return hashlib.sha256(Path(value).read_bytes()).hexdigest()

def artifact(relative, *, kmod=False):
    candidate = bundle / relative
    value = {
        "path": relative,
        "sha256": sha256_file(candidate),
        "bytes": candidate.stat().st_size,
    }
    if kmod:
        for field in ("vermagic", "version", "api_version", "schema_version"):
            value[field] = subprocess.run(
                ["modinfo", "-F", field, str(candidate)],
                text=True,
                stdout=subprocess.PIPE,
                check=True,
            ).stdout.strip()
    return value

def input_archive(relative, expected_sha):
    candidate = root / relative
    digest = sha256_file(candidate)
    if digest != expected_sha:
        raise SystemExit(
            f"repository workload archive hash mismatch: {relative} {digest}"
        )
    return {
        "path": relative,
        "sha256": digest,
        "bytes": candidate.stat().st_size,
    }

def pinned_build_archive(relative, version, url, expected_sha, expected_bytes):
    candidate = bundle / relative
    if not candidate.is_file() or candidate.is_symlink():
        raise SystemExit(f"NoDrop build archive is not a regular file: {relative}")
    digest = sha256_file(candidate)
    size = candidate.stat().st_size
    if digest != expected_sha or size != expected_bytes:
        raise SystemExit(f"NoDrop build archive identity mismatch: {relative}")
    return {
        "path": relative,
        "version": version,
        "url": url,
        "sha256": digest,
        "bytes": size,
    }

def recipe(relative):
    candidate = root / relative
    if not candidate.is_file() or candidate.is_symlink():
        raise SystemExit(f"NoDrop build recipe is not a regular file: {relative}")
    return {
        "path": relative,
        "sha256": sha256_file(candidate),
    }

def command_version(command):
    result = subprocess.run(
        command,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    lines = result.stdout.strip().splitlines()
    return lines[0] if result.returncode == 0 and lines else "unavailable"

temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
temporary.write_text(
    json.dumps(
        {
            "schema": schema,
            "version": version,
            "source_repository": "https://github.com/draios/sysdig.git",
            "source_commit": commit,
            "modern_bpf_enabled": True,
            "kernel_release": kernel,
            "binary": artifact("sysdig"),
            "kmod": artifact("scap.ko", kmod=True),
            "source_dependencies": {
                "falcosecurity-libs": {
                    "repository": libs_repository,
                    "version": libs_version,
                    "archive_url": (
                        f"{libs_repository}/archive/{libs_version}.tar.gz"
                    ),
                    "archive_sha256": libs_archive_sha256,
                },
                "driver": {
                    "repository": libs_repository,
                    "version": driver_version,
                    "archive_url": (
                        f"{libs_repository}/archive/{driver_version}.tar.gz"
                    ),
                    "archive_sha256": driver_archive_sha256,
                    "compatibility_patch_path": driver_patch_path,
                    "compatibility_patch_sha256": driver_patch_sha256,
                    "compatibility_patch_upstream_commit": (
                        driver_patch_upstream_commit
                    ),
                    "compatibility_patch_target": driver_patch_target,
                    "compatibility_patch_preimage_sha256": (
                        driver_patch_preimage_sha256
                    ),
                    "compatibility_patch_result_sha256": (
                        driver_patch_result_sha256
                    ),
                },
            },
            "nodrop_build_inputs": {
                "schema": build_inputs_schema,
                "architecture": build_inputs_architecture,
                "archives": {
                    "musl": pinned_build_archive(
                        musl_path,
                        musl_version,
                        musl_url,
                        musl_sha256,
                        musl_bytes,
                    ),
                    "lua": pinned_build_archive(
                        lua_path,
                        lua_version,
                        lua_url,
                        lua_sha256,
                        lua_bytes,
                    ),
                },
                "recipes": {
                    "getmusl": recipe(getmusl_path),
                    "getlua": recipe(getlua_path),
                    "materializer": recipe(materializer_path),
                },
            },
            "inputs": {
                "nginx_archive": input_archive(
                    "benchmark/nginx/nginx-1.21.1.tar.gz",
                    "68ba0311342115163a0354cad34f90c05a7e8bf689dc498abf07899eda155560",
                ),
                "nginx_data_archive": input_archive(
                    "benchmark/nginx/http-test-files-1.tar.xz",
                    "9d6eace9544c59b910ea403a4693338efc12a6b0915fe227aed86c971b82d3dd",
                ),
                "wrk_archive": input_archive(
                    "benchmark/nginx/wrk.zip",
                    "3576b4b271dbacc0b2c08a15ec210d1f606f538062e2c00d40db2fb09272de5b",
                ),
                "redis_archive": input_archive(
                    "benchmark/redis/redis-6.0.9.tar.gz",
                    "dc2bdcf81c620e9f09cfd12e85d3bc631c897b2db7a55218fd8a65eaa37f86dd",
                ),
            },
            "workloads": {
                "nginx": artifact("workloads/nginx"),
                "nginx_html": artifact("workloads/nginx-html/test.html"),
                "wrk": artifact("workloads/wrk"),
                "redis_server": artifact("workloads/redis-server"),
                "redis_benchmark": artifact("workloads/redis-benchmark"),
            },
            "dependencies": {
                "cc": command_version(["cc", "--version"]),
                "clang": command_version(["clang", "--version"]),
                "cmake": command_version(["cmake", "--version"]),
                "make": command_version(["make", "--version"]),
                "libc": command_version(["ldd", "--version"]),
            },
        },
        indent=2,
        sort_keys=True,
    )
    + "\n",
    encoding="utf-8",
)
os.replace(temporary, path)
PY
	verify_bundle "${stage}"
	mv -T -- "${network_log_dir}" "${network_evidence_dir}"
	BUILD_NETWORK_LOG_DIR=""
	mv -T -- "${stage}" "${output}"
	BUILD_OUTPUT_STAGE=""
	rm -rf -- "${workdir}"
	BUILD_WORKDIR=""
}

command_name="${1:-}"
shift || true
case "${command_name}" in
build)
	output=""
	jobs="$(nproc)"
	while (($#)); do
		case "$1" in
		--output)
			(($# >= 2)) || { usage; exit 2; }
			output="$2"
			shift 2
			;;
		--jobs)
			(($# >= 2)) || { usage; exit 2; }
			jobs="$2"
			shift 2
			;;
		*)
			usage
			exit 2
			;;
		esac
	done
	[[ -n "${output}" ]] || { usage; exit 2; }
	build_bundle "${output}" "${jobs}"
	;;
verify)
	bundle=""
	while (($#)); do
		case "$1" in
		--bundle)
			(($# >= 2)) || { usage; exit 2; }
			bundle="$2"
			shift 2
			;;
		*)
			usage
			exit 2
			;;
		esac
	done
	[[ -n "${bundle}" ]] || { usage; exit 2; }
	verify_bundle "${bundle}"
	;;
*)
	usage
	exit 2
	;;
esac
