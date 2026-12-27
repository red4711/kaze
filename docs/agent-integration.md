# Agent & Client Integration Guide

`kaze` exposes a single canonical operation surface over **Remote MCP (Streamable HTTP)**, **REST + OpenAPI 3.1**, and the **`kaze` CLI**. All examples below use synthetic endpoints (`kaze-api.example.invalid`, `kaze.example.invalid`) — replace them with your own deployment hostnames.

---

## 1. Remote MCP (Streamable HTTP)

Endpoint: `POST https://kaze-api.example.invalid/mcp`  
Auth: `Authorization: Bearer <KAZE_API_TOKEN>`  
Exposed tools (caller-scoped only): `mint_proxy_lease`, `revoke_proxy_lease`, `list_my_leases`, `get_lease_activity`, `get_proxy_status`.

### Claude Code / Generic MCP JSON

```json
{
  "mcpServers": {
    "kaze": {
      "type": "http",
      "url": "https://kaze-api.example.invalid/mcp",
      "headers": {
        "Authorization": "Bearer ${KAZE_API_TOKEN}"
      }
    }
  }
}
```

### OpenAI Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.kaze]
url = "https://kaze-api.example.invalid/mcp"
bearer_token_env_var = "KAZE_API_TOKEN"
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "kaze": {
      "url": "https://kaze-api.example.invalid/mcp",
      "headers": {
        "Authorization": "Bearer ${env:KAZE_API_TOKEN}"
      }
    }
  }
}
```

### OpenCode (`opencode.json`)

```json
{
  "mcp": {
    "kaze": {
      "type": "remote",
      "url": "https://kaze-api.example.invalid/mcp",
      "headers": {
        "Authorization": "Bearer {env:KAZE_API_TOKEN}"
      }
    }
  }
}
```

### Hermes Agent (`config.yaml`)

```yaml
mcp_servers:
  kaze:
    url: "https://kaze-api.example.invalid/mcp"
    headers:
      Authorization: "Bearer ${KAZE_API_TOKEN}"
```

---

## 2. Cloud & Headless Browsers

### Steel.dev (`proxyUrl`)

```bash
# 1. Mint a short-lived lease via kaze CLI (writes proxy_url atomically to 0600 file)
kaze mint --ttl 900 --reason "browser-session" --out-file /tmp/kaze-lease.url
LEASE_ID=$(kaze list --json | jq -r '.leases[0].lease_id')

# 2. Launch a Steel.dev browser session using the TLS-to-proxy URL
steel --json browser start -p "$(cat /tmp/kaze-lease.url)"

# 3. Revoke immediately when finished and delete the temp file
kaze revoke "$LEASE_ID" --yes
rm -f /tmp/kaze-lease.url
```

### Playwright (Node.js)

```ts
import { chromium } from 'playwright';

const proxy = new URL(process.env.KAZE_PROXY_URL!); // https://l_id:token@kaze.example.invalid:8443
const browser = await chromium.launch({
  proxy: {
    server: `${proxy.protocol}//${proxy.host}`,
    username: decodeURIComponent(proxy.username),
    password: decodeURIComponent(proxy.password),
  },
});
```

---

## 3. CLI & HTTP Clients

### Choosing Between `proxy_url` (`https://`) and Optional `proxy_url_http` (`http://`)

- **Prefer `proxy_url` / `proxy` (`https://...:8443`, TLS-to-proxy):** Encrypts `Proxy-Authorization` and `CONNECT` headers in transit. Use for cloud browsers (Steel.dev, Playwright), cURL, Python `httpx`, and Node `undici`.
- **Optional `proxy_url_http` / `proxy_http` (`http://...:3128`, plain HTTP `CONNECT`):** Present only when the operator sets `PROXY_HTTP_PORT` and enables the matching `:3128` relay. Use strictly for third-party clients or captcha/browser solvers that send plain HTTP `CONNECT` even when configured with `scheme: "https"`. Both endpoints share the exact same lease credential, residential exit IP, TTL, revocation, TCP/443-only, and SSRF protections.

### Inspecting Lease Activity (Self-Diagnosis)

Callers can inspect sanitized connection attempts, denials (`deny_port`, `deny_ssrf`, `deny_domain`, `deny_auth`), and 10s incremental byte counters for their own leases via MCP (`get_lease_activity`) or REST (`404` for leases you do not own; zero secrets):

```bash
curl -fsS "https://kaze-api.example.invalid/api/v1/leases/${LEASE_ID}/activity?limit=50" \
  -H "Authorization: Bearer ${KAZE_API_TOKEN}"
```

### cURL (REST mint -> proxy -> revoke)

```bash
LEASE_JSON=$(curl -fsS -X POST https://kaze-api.example.invalid/api/v1/leases \
  -H "Authorization: Bearer ${KAZE_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"ttl_seconds":900,"reason":"curl-check"}')

LEASE_ID=$(printf '%s' "$LEASE_JSON" | jq -r '.lease_id')
PROXY_URL=$(printf '%s' "$LEASE_JSON" | jq -r '.proxy_url')

curl -fsS -x "$PROXY_URL" https://api.ipify.org

curl -fsS -X DELETE "https://kaze-api.example.invalid/api/v1/leases/${LEASE_ID}" \
  -H "Authorization: Bearer ${KAZE_API_TOKEN}"
```

### Python (`httpx`)

```python
import os, httpx

proxy_url = os.environ["KAZE_PROXY_URL"]  # https://l_id:token@kaze.example.invalid:8443
with httpx.Client(proxy=proxy_url, timeout=15.0) as client:
    r = client.get("https://api.ipify.org")
    r.raise_for_status()
```

### Node.js (`undici`)

```ts
import { ProxyAgent, fetch } from 'undici';

const agent = new ProxyAgent(process.env.KAZE_PROXY_URL!);
const res = await fetch('https://api.ipify.org', { dispatcher: agent });
await res.text();
await agent.close();
```

---

## 4. Note for Sandboxed Agents Behind a Mandatory Outbound Proxy

If your AI agent executes inside a restricted container or corporate sandbox that forces all outbound internet traffic through a mandatory local HTTP proxy (`HTTPS_PROXY`), note the difference between the two data-plane flows:

- **Cloud browser delegation (e.g., Steel.dev `proxyUrl`) works out of the box:** The sandboxed agent only calls `https://kaze-api.example.invalid/mcp` (standard HTTPS over `HTTPS_PROXY`) to mint/revoke leases, and passes `proxy_url` to the remote cloud browser service, which dials `kaze.example.invalid:8443` directly.
- **Direct `curl -x "$PROXY_URL"` inside the sandbox:** Passing `-x` overrides `HTTPS_PROXY`, so direct TCP to `kaze.example.invalid:8443` will fail if the sandbox firewall blocks direct egress unless your HTTP client supports double-proxy chaining (`CONNECT` through the sandbox proxy to `kaze.example.invalid:8443`).

---

## 5. Mandatory Secret Hygiene

- Treat `KAZE_API_TOKEN` and every minted `proxy_url` as secrets — never print, commit, or paste them into logs or chat transcripts.
- Always revoke leases immediately on completion instead of waiting for TTL expiry (new connections are blocked within `<=10s`; existing open tunnels drain at `120s` idle timeout).
- When using the `kaze` CLI, pass `--token-file` (`0600`/`0400`), `--token-stdin`, or `KAZE_API_TOKEN` — raw `--token` on argv is intentionally forbidden.
