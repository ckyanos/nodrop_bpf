#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || "$1" != /* ]]; then
    echo "Usage: $0 <absolute-path-to-NoDrop-BPF>" >&2
    exit 1
fi

ROOT="$1"
VERSION=5.4.6
ARCHIVE="lua-${VERSION}.tar.gz"
SHA256=7d5ea1b9cb6aa0b59ca3dde1c6adcb57ef83a1ba8e5432c0ecd06bf439b3ad88
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

wget -O "${TMP_DIR}/${ARCHIVE}" "https://www.lua.org/ftp/${ARCHIVE}"
printf '%s  %s\n' "${SHA256}" "${TMP_DIR}/${ARCHIVE}" | sha256sum -c -
tar -C "${TMP_DIR}" -xf "${TMP_DIR}/${ARCHIVE}"
rm -rf "${ROOT}/lua"
mv "${TMP_DIR}/lua-${VERSION}/src" "${ROOT}/lua"

# Dynamic module loading is not available in the injected static monitor.
sed -i '/LUA_LOADLIBNAME.*luaopen_package/s/^/\/\// ' "${ROOT}/lua/linit.c"
echo "PASS: Lua ${VERSION} sources prepared"
