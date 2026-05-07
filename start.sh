#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${ROOT_DIR}/build"
NODROP_BIN="${BUILD_DIR}/bpf_framework/nodrop"
NODROP_BPF_KO="${BUILD_DIR}/nodrop_bpf.ko"
MODE="nodrop_bpf"
PASSTHRU_ARGS=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --classic)
            MODE="classic"
            shift
            ;;
        --nodrop_bpf)
            MODE="nodrop_bpf"
            shift
            ;;
        *)
            PASSTHRU_ARGS+=("$1")
            shift
            ;;
    esac
done

if [[ ! -x "${NODROP_BIN}" ]]; then
    echo "[ERROR] ${NODROP_BIN} 不存在或不可执行。请先在 ${ROOT_DIR} 执行: make bpf" >&2
    exit 1
fi

if [[ ! -f "${NODROP_BPF_KO}" ]]; then
    echo "[ERROR] ${NODROP_BPF_KO} 不存在。请先在 ${ROOT_DIR} 执行: make bpf" >&2
    exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
    echo "[ERROR] 需要 root 权限运行。请使用: sudo ./start.sh" >&2
    exit 1
fi

if [[ "${MODE}" == "nodrop_bpf" ]]; then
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
fi

EXTRA_ARGS=()
if [[ "${MODE}" == "classic" ]]; then
    EXTRA_ARGS+=(--nodrop-bpf-threadlet-enable 0)
    echo "[INFO] starting nodrop eBPF (--live, classic userspace output mode)"
else
    echo "[INFO] starting nodrop eBPF (--live, default nodrop_bpf_global threadlet mode)"
    echo "[INFO] nodrop_bpf mode默认不走用户态日志落盘；若要直接看到 .buf 日志，请用: sudo ./start.sh --classic"
fi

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

"${NODROP_BIN}" --live "${EXTRA_ARGS[@]}" "${PASSTHRU_ARGS[@]}" &
CHILD_PID=$!
on_signal() {
    cleanup "${CHILD_PID}"
    exit 130
}
trap on_signal INT TERM
wait "${CHILD_PID}" || true
