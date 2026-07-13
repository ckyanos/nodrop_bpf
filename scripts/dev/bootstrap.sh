#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BOOTSTRAP_MUSL="${BOOTSTRAP_MUSL:-1}"

cd "${ROOT_DIR}"

required=(git cmake make python3 cc clang cargo pkg-config wget tar sha256sum)
for cmd in "${required[@]}"; do
	command -v "${cmd}" >/dev/null 2>&1 || {
		echo "missing required command: ${cmd}" >&2
		exit 1
	}
done

if ! command -v llvm-objcopy >/dev/null 2>&1 &&
   ! command -v llvm-objcopy-18 >/dev/null 2>&1 &&
   ! command -v objcopy >/dev/null 2>&1; then
	echo "missing required command: llvm-objcopy (or objcopy fallback)" >&2
	exit 1
fi

kernel_release="${NODROP_KERNEL_RELEASE:-$(uname -r)}"
kdir="${NODROP_KDIR:-/lib/modules/${kernel_release}/build}"
btf="${NODROP_KBUILD_BTF:-/sys/kernel/btf/vmlinux}"
[[ -f "${kdir}/Makefile" ]] || {
	echo "missing kernel build tree: ${kdir}" >&2
	exit 1
}
[[ -r "${btf}" ]] || {
	echo "missing readable kernel BTF: ${btf}" >&2
	exit 1
}

git submodule update --init --recursive
git submodule status --recursive

if [[ ! -f monitor/musl.specs || ! -f musl/lib/libc.a ]]; then
	if [[ "${BOOTSTRAP_MUSL}" != "1" ]]; then
		echo "musl build files are missing; rerun with BOOTSTRAP_MUSL=1" >&2
		exit 1
	fi
	bash scripts/getmusl.sh "${ROOT_DIR}"
fi

if [[ ! -f lua/lua.h || ! -f lua/lapi.c ]]; then
	bash scripts/getlua.sh "${ROOT_DIR}"
fi

[[ -f monitor/musl.specs ]] || {
	echo "missing generated monitor/musl.specs" >&2
	exit 1
}
[[ -f musl/lib/libc.a ]] || {
	echo "missing musl/lib/libc.a" >&2
	exit 1
}
[[ -f lua/lua.h && -f lua/lapi.c ]] || {
	echo "missing prepared Lua sources under lua/" >&2
	exit 1
}

echo "PASS: NoDrop BPF bootstrap completed"
