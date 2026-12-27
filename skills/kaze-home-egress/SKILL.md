---
name: kaze-home-egress
description: Mint, inspect, and revoke short-lived on-demand HTTPS egress proxy leases via kaze (Remote MCP, REST, or kaze CLI) for cloud browsers or HTTP clients without exposing the residential home IP.
---

# kaze On-Demand HTTPS Egress Proxy Skill

Use `kaze` when a cloud browser (such as Steel.dev or Playwright) or HTTP client needs outbound HTTPS egress through the operator's residential IP via a short-lived, revocable TTL credential.

## Hard Rules (MUST FOLLOW)

1. **NEVER log, echo, commit, or print secrets.** Treat `KAZE_API_TOKEN` and every minted `proxy_url`, `proxy_url_http`, and `password` field as credentials. Never include them in tool output, chat replies, or log files.
2. **NEVER request or expose the residential home IP.** Callers only ever see the public relay endpoint (`proxy_host:proxy_port`).
3. **ALWAYS revoke leases immediately when finished.** Do not wait for TTL expiry. Revocation blocks new proxy connections within `<=10s` (existing open tunnels drain at `120s` idle timeout).
4. **Use the minimum TTL needed.** Request only the duration required for the task (default `900s` / 15 min, hard ceiling bounded by caller policy).
5. **Prefer `proxy_url` (`https://`, TLS-to-proxy) whenever supported.** Only use `proxy_url_http` / `proxy_http` (`http://`, when enabled by the operator) for clients or solvers that send plain HTTP `CONNECT` without outer TLS.
6. **Respect destination policy.** Destination TCP/443 is allowed by default (`allow_http_80: false` unless explicitly granted). Private/LAN/CGNAT/loopback/metadata/non-web ports are blocked across multiple layers.

## Preferred Flow A — Remote MCP (Streamable HTTP)

Endpoint: `POST ${KAZE_API_URL}/mcp` with `Authorization: Bearer ${KAZE_API_TOKEN}`.

1. Check health first (optional): call `get_proxy_status` (`{}`) and verify `healthy === true` and `kill_switch_active === false`.
2. Mint a lease: call `mint_proxy_lease` with `{ "ttl_seconds": 900, "reason": "<short-task-name>" }`.
3. Pass the returned `proxy_url` directly to your cloud browser (e.g., Steel.dev `proxyUrl`) or HTTPS proxy client without printing it.
4. Immediately upon completion (or error), call `revoke_proxy_lease` with `{ "lease_id": "<lease_id>" }`.

## Flow B — `kaze` CLI (Secret-Safe File Handling)

Raw `--token` on argv is forbidden. Configure `KAZE_API_URL` and provide the token via `--token-file` (`chmod 0600`), `--token-stdin`, or `KAZE_API_TOKEN`:

```bash
# 1. Preview without mutating state
kaze mint --ttl 900 --reason "browser-task" --dry-run

# 2. Mint atomically into a 0600 file (redacts proxy_url from stdout)
kaze mint --ttl 900 --reason "browser-task" --out-file /tmp/kaze-lease.url
LEASE_ID=$(kaze list --json | jq -r '.leases[0].lease_id')

# 3. Pass the URL to your browser/client
steel --json browser start -p "$(cat /tmp/kaze-lease.url)"

# 4. Revoke immediately and shred/remove the temp file
kaze revoke "$LEASE_ID" --yes
rm -f /tmp/kaze-lease.url
```

## Flow C — REST API (`curl`)

```bash
LEASE_JSON=$(curl -fsS -X POST "${KAZE_API_URL}/api/v1/leases" \
  -H "Authorization: Bearer ${KAZE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"ttl_seconds":900,"reason":"task"}')
LEASE_ID=$(printf '%s' "$LEASE_JSON" | jq -r '.lease_id')
PROXY_URL=$(printf '%s' "$LEASE_JSON" | jq -r '.proxy_url')

# Use $PROXY_URL without echoing it, then revoke immediately:
curl -fsS -X DELETE "${KAZE_API_URL}/api/v1/leases/${LEASE_ID}" \
  -H "Authorization: Bearer ${KAZE_API_TOKEN}"
```

## Troubleshooting

- **`healthy: false` or `kill_switch_active: true`:** Stop and report to the operator; do not retry in a tight loop.
- **`409 max_active_leases_reached`:** Run `list_my_leases` (`kaze list`), revoke any stale lease you created, and retry once.
- **Debugging failed connections (`proxy_error` / `403` / `404`):** Call `get_lease_activity` (`GET ${KAZE_API_URL}/api/v1/leases/${LEASE_ID}/activity`) to check whether requests reached the proxy (`allow_connect` vs `deny_port`/`deny_ssrf`/`deny_domain`). If zero events appear, the client likely sent plain HTTP `CONNECT` to the TLS-to-proxy port (`:8443`) — use `proxy_url_http` / `proxy_http` if enabled by the operator.
- **Sandbox egress note:** If running behind a mandatory outbound sandbox HTTP proxy, cloud browser delegation (`proxyUrl`) works directly while direct `curl -x "$PROXY_URL"` requires double-proxy chaining.
