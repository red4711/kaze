#!/usr/bin/env bash
# Post-deploy listener assertion for kaze home node.
# Fails non-zero if any TCP listener exists outside the expected addresses:
#   ${AGENT_LISTEN_ADDR:-127.0.0.1:8081} (kaze-agent)
#   ${WG_TUN_IP:-10.200.0.2}:${PROXY_PORT:-8443} (gost TLS-to-proxy)
#   ${WG_TUN_IP:-10.200.0.2}:${PROXY_HTTP_PORT} (optional gost plain HTTP CONNECT when PROXY_HTTP_PORT is set)
set -euo pipefail

AGENT_LISTEN_ADDR="${AGENT_LISTEN_ADDR:-127.0.0.1:8081}"
WG_TUN_IP="${WG_TUN_IP:-10.200.0.2}"
PROXY_PORT="${PROXY_PORT:-8443}"
PROXY_HTTP_PORT="${PROXY_HTTP_PORT:-}"

EXPECTED_LIST=("${WG_TUN_IP}:${PROXY_PORT}" "${AGENT_LISTEN_ADDR}")
if [[ -n "${PROXY_HTTP_PORT}" ]]; then
  EXPECTED_LIST+=("${WG_TUN_IP}:${PROXY_HTTP_PORT}")
fi

EXPECTED=$(printf '%s\n' "${EXPECTED_LIST[@]}" | sort)
ACTUAL=$(ss -H -tlnp | awk '{print $4}' | sort)

if [[ "$ACTUAL" != "$EXPECTED" ]]; then
  echo "FAIL: unexpected TCP listeners detected on kaze node:" >&2
  echo "--- expected ---" >&2
  printf '%s\n' "$EXPECTED" >&2
  echo "--- actual ---" >&2
  ss -tlnp >&2
  exit 1
fi

echo "OK: TCP listeners strictly match expected set ($(IFS=', '; echo "${EXPECTED_LIST[*]}"))"
