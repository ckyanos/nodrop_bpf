#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

FALCO_VERSION="${FALCO_VERSION:-0.44.1}"
FALCO_KEY_FINGERPRINT="478B2FBBC75F4237B731DA4365106822B35B1B1F"
key_file=""

cleanup()
{
	[[ -z "${key_file}" ]] || rm -f "${key_file}"
}
trap cleanup EXIT

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

if [[ "$(id -u)" -ne 0 ]]; then
	fail "Falco provisioning requires root inside the Guest"
fi

disable_falco_services()
{
	systemctl disable --now falco-modern-bpf.service falco-kmod.service falco.service \
		falcoctl-artifact-follow.service >/dev/null 2>&1 || true
}

installed_version="$(dpkg-query -W -f='${Version}' falco 2>/dev/null || true)"
if [[ "${installed_version}" == "${FALCO_VERSION}" ]] && command -v go >/dev/null; then
	disable_falco_services
	falco --version
	go version
	echo "PASS: Falco Guest prerequisites already provisioned"
	exit 0
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
command -v curl >/dev/null || fail "curl is required in the Guest"
command -v gpg >/dev/null || fail "gpg is required in the Guest"
apt-get install -y --no-install-recommends golang-go

key_file="$(mktemp)"
curl -fsSL https://falco.org/repo/falcosecurity-packages.asc -o "${key_file}"
fingerprint="$(gpg --show-keys --with-colons "${key_file}" | awk -F: '$1 == "fpr" {print $10; exit}')"
[[ "${fingerprint}" == "${FALCO_KEY_FINGERPRINT}" ]] ||
	fail "unexpected Falco package key fingerprint: ${fingerprint}"
gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg "${key_file}"
printf '%s\n' \
	'deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main' \
	>/etc/apt/sources.list.d/falcosecurity.list
apt-get update

available_version="$(apt-cache madison falco | awk '{print $3}' | grep -Fx "${FALCO_VERSION}" | head -n1 || true)"
[[ -n "${available_version}" ]] ||
	fail "Falco ${FALCO_VERSION} is not present in the stable repository"
FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=none FALCOCTL_ENABLED=no \
	apt-get install -y --no-install-recommends "falco=${FALCO_VERSION}"
disable_falco_services

installed_version="$(dpkg-query -W -f='${Version}' falco 2>/dev/null || true)"
[[ "${installed_version}" == "${FALCO_VERSION}" ]] ||
	fail "installed Falco version is ${installed_version}, expected ${FALCO_VERSION}"
falco --version
go version
echo "PASS: Falco Guest prerequisites provisioned"
