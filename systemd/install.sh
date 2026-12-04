#!/usr/bin/env bash
# Install birgitte on a Debian/Ubuntu-style host running nginx. Idempotent.
# Run as root:  sudo systemd/install.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

PREFIX=/usr/local
CONFIG_DIR=/etc/birgitte
STATE_DIR=/var/lib/birgitte
SERVICE_USER=birgitte

echo "==> Creating unprivileged user '${SERVICE_USER}'"
if ! id "${SERVICE_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi
usermod -aG adm "${SERVICE_USER}" 2>/dev/null || \
    echo "    warning: could not add ${SERVICE_USER} to adm group (log read access?)"

if ! command -v nft >/dev/null 2>&1; then
    echo "    warning: nft not found; install nftables before enabling enforcement.mode=live"
fi

echo "==> Installing package into ${PREFIX}"
if ! python3 -m pip install --prefix "${PREFIX}" "${REPO_ROOT}"; then
    # PEP 668 externally-managed environments (Debian 12+, Ubuntu 24.04+)
    python3 -m pip install --break-system-packages --prefix "${PREFIX}" "${REPO_ROOT}"
fi

echo "==> Installing config (${CONFIG_DIR}/config.yaml)"
install -d -m 0750 -o root -g "${SERVICE_USER}" "${CONFIG_DIR}"
if [ ! -f "${CONFIG_DIR}/config.yaml" ]; then
    install -m 0640 -o root -g "${SERVICE_USER}" \
        "${REPO_ROOT}/config.example.yaml" "${CONFIG_DIR}/config.yaml"
    echo "    edit ${CONFIG_DIR}/config.yaml before starting the service"
fi

echo "==> Installing sanitizer HMAC key (${CONFIG_DIR}/hmac.key)"
if [ ! -f "${CONFIG_DIR}/hmac.key" ]; then
    ( umask 077
      head -c 32 /dev/urandom | base64 > "${CONFIG_DIR}/hmac.key" )
    chown "${SERVICE_USER}:${SERVICE_USER}" "${CONFIG_DIR}/hmac.key"
    chmod 0600 "${CONFIG_DIR}/hmac.key"
fi

echo "==> Creating state dir ${STATE_DIR}"
install -d -m 0750 -o "${SERVICE_USER}" -g "${SERVICE_USER}" "${STATE_DIR}"

echo "==> Installing systemd unit"
install -m 0644 "${SCRIPT_DIR}/birgitte.service" /etc/systemd/system/birgitte.service
systemctl daemon-reload
systemctl enable birgitte.service

echo "==> Done. Start with:  systemctl start birgitte"
