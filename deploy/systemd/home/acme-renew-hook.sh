#!/usr/bin/env bash
# ACME TLS certificate deploy hook for kaze home node.
# Usage:
#   acme.sh --install-cert -d kaze.example.invalid \
#     --fullchain-file /etc/kaze/tls/fullchain.pem \
#     --key-file /etc/kaze/tls/privkey.pem \
#     --reloadcmd /usr/local/sbin/kaze-acme-renew-hook.sh
set -euo pipefail

TLS_DIR="${KAZE_TLS_DIR:-/etc/kaze/tls}"
TLS_GROUP="${KAZE_TLS_GROUP:-kaze}"

chown "root:${TLS_GROUP}" "${TLS_DIR}/fullchain.pem" "${TLS_DIR}/privkey.pem"
chmod 0640 "${TLS_DIR}/fullchain.pem" "${TLS_DIR}/privkey.pem"

if systemctl is-active --quiet gost.service; then
  systemctl restart gost.service
fi
