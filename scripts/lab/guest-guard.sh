#!/usr/bin/env bash
set -euo pipefail

MARKER="${NODROP_BPF_GUEST_MARKER:-/run/nodrop-bpf-lab-guest}"

virt="$(systemd-detect-virt --vm 2>/dev/null || true)"
case "${virt}" in
	kvm|qemu)
		;;
	*)
		echo "refusing kernel runtime action outside a KVM/QEMU guest (detected: ${virt:-none})" >&2
		exit 1
		;;
esac

if [[ ! -f "${MARKER}" ]]; then
	echo "refusing kernel runtime action without lab guest marker: ${MARKER}" >&2
	exit 1
fi

if [[ "$(<"${MARKER}")" != nodrop-bpf-lab:* ]]; then
	echo "invalid lab guest marker: ${MARKER}" >&2
	exit 1
fi
