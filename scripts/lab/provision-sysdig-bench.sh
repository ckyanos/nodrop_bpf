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
MANIFEST_SCHEMA="nodrop.benchmark.sysdig-provision/v1"
BUILD_WORKDIR=""
BUILD_OUTPUT_STAGE=""
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SYSDIG_DRIVER_PATCH_PATH="${ROOT_DIR}/${SYSDIG_DRIVER_PATCH_RELATIVE_PATH}"

cleanup()
{
	if [[ -n "${BUILD_WORKDIR}" && -d "${BUILD_WORKDIR}" ]]; then
		rm -rf -- "${BUILD_WORKDIR}"
	fi
	if [[ -n "${BUILD_OUTPUT_STAGE}" && -d "${BUILD_OUTPUT_STAGE}" ]]; then
		rm -rf -- "${BUILD_OUTPUT_STAGE}"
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

verify_bundle()
{
	local bundle="$1"
	local manifest="${bundle}/manifest.json"

	require_command python3
	require_command sha256sum
	require_command modinfo
	[[ -f "${SYSDIG_DRIVER_PATCH_PATH}" && ! -L "${SYSDIG_DRIVER_PATCH_PATH}" ]] || \
		die "missing regular Sysdig driver compatibility patch: ${SYSDIG_DRIVER_PATCH_PATH}"
	[[ "$(sha256_file "${SYSDIG_DRIVER_PATCH_PATH}")" == "${SYSDIG_DRIVER_PATCH_SHA256}" ]] || \
		die "Sysdig driver compatibility patch digest mismatch"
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
		"${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" <<'PY'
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
) = sys.argv[1:]
bundle = Path(bundle_path).resolve(strict=True)
manifest_file = Path(manifest_path)
names = sorted(
    str(child.relative_to(bundle))
    for child in bundle.rglob("*")
    if child.is_file() or child.is_symlink()
)
expected_names = [
    "manifest.json",
    "scap.ko",
    "sysdig",
    "workloads/nginx",
    "workloads/nginx-html/test.html",
    "workloads/redis-benchmark",
    "workloads/redis-server",
    "workloads/wrk",
]
if names != expected_names:
    raise SystemExit(f"unexpected Sysdig provision bundle contents: {names}")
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
    "workloads", "dependencies", "source_dependencies",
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
}

build_bundle()
{
	local output="$1"
	local jobs="$2"
	local workdir source build_dir sysdig_bin kmod_file kernel_release stage
	local driver_source_root driver_source_parent driver_header driver_build_header
	local nginx_source nginx_data_source wrk_source redis_source

	require_positive_integer jobs "${jobs}"
	if command -v apt-get >/dev/null 2>&1; then
		DEBIAN_FRONTEND=noninteractive apt-get update
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
			build-essential ca-certificates clang cmake curl git kmod libelf-dev \
			libpcre3-dev libssl-dev libtool linux-headers-"$(uname -r)" perl \
			patch pkg-config unzip xz-utils zlib1g-dev
	fi
	for command in cmake git install ldd make modinfo patch python3 sha256sum stat tar unzip; do
		require_command "${command}"
	done
	[[ -f "${SYSDIG_DRIVER_PATCH_PATH}" && ! -L "${SYSDIG_DRIVER_PATCH_PATH}" ]] || \
		die "missing regular Sysdig driver compatibility patch: ${SYSDIG_DRIVER_PATCH_PATH}"
	[[ "$(sha256_file "${SYSDIG_DRIVER_PATCH_PATH}")" == "${SYSDIG_DRIVER_PATCH_SHA256}" ]] || \
		die "Sysdig driver compatibility patch digest mismatch"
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
	kernel_release="$(uname -r)"
	stage="$(dirname "${output}")/.$(basename "${output}").pending-$$"
	[[ ! -e "${stage}" ]] || die "output staging path already exists: ${stage}"
	mkdir -p -- "${stage}/workloads/nginx-html"
	BUILD_OUTPUT_STAGE="${stage}"

	git clone --quiet --depth 1 --branch "${SYSDIG_VERSION}" \
		"${SYSDIG_REPOSITORY}" "${source}"
	[[ "$(git -C "${source}" rev-parse HEAD)" == "${SYSDIG_COMMIT}" ]] || \
		die "tag ${SYSDIG_VERSION} did not resolve to ${SYSDIG_COMMIT}"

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
	cmake -S "${source}" -B "${build_dir}"
	driver_build_header="${build_dir}/driver/src/ppm_events_public.h"
	[[ -f "${driver_build_header}" && ! -L "${driver_build_header}" ]] || \
		die "configured Sysdig driver header is missing: ${driver_build_header}"
	[[ "$(sha256_file "${driver_build_header}")" == "${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" ]] || \
		die "configured Sysdig driver header did not include the compatibility patch"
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
		"${SYSDIG_DRIVER_PATCH_RESULT_SHA256}" <<'PY'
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
) = sys.argv[1:]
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
	mv -- "${stage}" "${output}"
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
