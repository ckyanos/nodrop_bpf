#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
NODROP_BIN="${BUILD_DIR}/nodrop"
NODROP_BPF_KO="${BUILD_DIR}/nodrop_bpf.ko"
MONITOR_BIN="${BUILD_DIR}/monitor/monitor"
PASSTHRU_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --classic)
            echo "[ERROR] --classic userspace output mode has been retired" >&2
            exit 2
            ;;
        --nodrop_bpf)
            shift
            ;;
        *)
            PASSTHRU_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ ! -x "${NODROP_BIN}" ]]; then
    echo "[ERROR] ${NODROP_BIN} 不存在或不可执行。请先在 ${ROOT_DIR} 执行: cmake --build build --target bpf -j\"\$(nproc)\"" >&2
    exit 1
fi

if [[ ! -f "${NODROP_BPF_KO}" ]]; then
    echo "[ERROR] ${NODROP_BPF_KO} 不存在。请先在 ${ROOT_DIR} 执行: cmake --build build --target bpf -j\"\$(nproc)\"" >&2
    exit 1
fi

if [[ ! -x "${MONITOR_BIN}" ]]; then
    echo "[ERROR] ${MONITOR_BIN} 不存在或不可执行。nodrop_bpf.ko 加载时会按编译时 MONITOR_PATH 查找 monitor。" >&2
    echo "[ERROR] 请先执行: cmake --build build --target monitor -j\"\$(nproc)\"" >&2
    exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "[ERROR] 需要 root 权限运行。请使用: sudo ./start.sh" >&2
    exit 1
fi

if [[ ! -e /proc/nodrop_bpf ]]; then
    echo "[INFO] /proc/nodrop_bpf 不存在，尝试加载 nodrop_bpf.ko"
    insmod "${NODROP_BPF_KO}" || {
        echo "[ERROR] insmod ${NODROP_BPF_KO} 失败" >&2
        exit 1
    }
fi

if [[ ! -e /proc/nodrop_bpf ]]; then
    echo "[ERROR] /proc/nodrop_bpf 仍不存在，无法启动 nodrop_bpf 模式" >&2
    exit 1
fi

echo "[INFO] starting nodrop eBPF (--live)"

cleanup() {
    local child_pid="${1:-}"
    if [[ -n "${child_pid}" ]] && kill -0 "${child_pid}" 2>/dev/null; then
        kill -INT "${child_pid}" 2>/dev/null || true
        sleep 1
        kill -TERM "${child_pid}" 2>/dev/null || true
        sleep 1
        kill -KILL "${child_pid}" 2>/dev/null || true
    fi
}

"${NODROP_BIN}" --live "${PASSTHRU_ARGS[@]}" &
CHILD_PID=$!
on_signal() {
    cleanup "${CHILD_PID}"
    exit 130
}
trap on_signal INT TERM
wait "${CHILD_PID}" || true
