#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
"${ROOT_DIR}/scripts/lab/guest-guard.sh"

fail()
{
	echo "FAIL: $*" >&2
	exit 1
}

[[ "$(id -u)" -eq 0 ]] || fail "observability provisioning requires root inside the Guest"

APT_LOCK_TIMEOUT_SEC="${APT_LOCK_TIMEOUT_SEC:-180}"
[[ "${APT_LOCK_TIMEOUT_SEC}" =~ ^[1-9][0-9]*$ ]] ||
	fail "APT_LOCK_TIMEOUT_SEC must be a positive integer"
apt_lock_option="DPkg::Lock::Timeout=${APT_LOCK_TIMEOUT_SEC}"

state_file=/run/nodrop-bpf-observability-prereqs.state
docker_active_before=0
containerd_active_before=0
systemctl is-active --quiet docker.service && docker_active_before=1
systemctl is-active --quiet containerd.service && containerd_active_before=1
printf 'docker_active_before=%s\ncontainerd_active_before=%s\n' \
	"${docker_active_before}" "${containerd_active_before}" >"${state_file}"

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
	export DEBIAN_FRONTEND=noninteractive
	env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
		-u http_proxy -u https_proxy -u all_proxy \
		apt-get -o "${apt_lock_option}" update
	env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY \
		-u http_proxy -u https_proxy -u all_proxy \
		apt-get -o "${apt_lock_option}" install -y --no-install-recommends \
			docker.io docker-compose-v2
fi

proxy_url="${HTTPS_PROXY:-${https_proxy:-}}"
registry_mirror="${DOCKER_REGISTRY_MIRROR:-https://docker.m.daocloud.io}"
if [[ -n "${proxy_url}" && "${DOCKER_DAEMON_PROXY:-0}" == "1" ]]; then
	case "${proxy_url}" in
	*\"*|*$'\n'*) fail "Docker proxy URL contains unsupported characters" ;;
	esac
	mkdir -p /etc/systemd/system/docker.service.d
	cat >/etc/systemd/system/docker.service.d/nodrop-bpf-proxy.conf <<EOF
[Service]
Environment="HTTP_PROXY=${proxy_url}"
Environment="HTTPS_PROXY=${proxy_url}"
Environment="NO_PROXY=127.0.0.1,localhost"
EOF
	systemctl daemon-reload
fi

case "${registry_mirror}" in
*\"*|*$'\n'*) fail "Docker registry mirror contains unsupported characters" ;;
esac
mkdir -p /etc/docker
python3 - "${registry_mirror}" <<'PY'
import json
import sys
from pathlib import Path

path = Path("/etc/docker/daemon.json")
data = json.loads(path.read_text()) if path.exists() and path.stat().st_size else {}
mirrors = data.setdefault("registry-mirrors", [])
if not isinstance(mirrors, list):
    raise SystemExit("FAIL: Docker registry-mirrors must be a list")
if sys.argv[1] not in mirrors:
    mirrors.append(sys.argv[1])
data.setdefault("max-concurrent-downloads", 2)
path.write_text(json.dumps(data, indent=2) + "\n")
PY

systemctl restart docker
docker info >/dev/null
docker compose version
echo "PASS: observability Guest prerequisites provisioned"
