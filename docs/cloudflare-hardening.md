# Cloudflare Control-Plane Hardening

After running `scripts/bootstrap.sh`, apply two lightweight Cloudflare configurations (both available on the **Free** plan, `$0/mo`) to lock down the control-plane edge.

---

## 1. Bind a Custom Domain to the Worker

Keep `control-plane/wrangler.toml` synthetic in git; add your real custom domain only in your gitignored `control-plane/wrangler.local.toml`:

```toml
name = "kaze-api"
main = "src/index.ts"
compatibility_date = "2026-01-01"

routes = [
  { pattern = "kaze-api.example.invalid", custom_domain = true }
]

[vars]
PROXY_HOST = "kaze.example.invalid"
PROXY_PORT = "8443"
CONTROL_PLANE_URL = "https://kaze-api.example.invalid"

[[d1_databases]]
binding = "DB"
database_name = "kaze-control-plane"
database_id = "<your-d1-uuid>"
migrations_dir = "migrations"
```

Verify that:
- `GET https://kaze-api.example.invalid/healthz` returns `200 {"ok":true}` with `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- Unauthenticated `GET /llms.txt`, `GET /openapi.json`, and `GET /admin` all return uniform `404`.
- Your data-plane DNS record (`kaze.example.invalid`) is a **grey-cloud (DNS-only)** `A` record pointing strictly to your VPS IP (never your home ISP IP).

---

## 2. Add a Free-Tier WAF Rate-Limiting Rule

Cloudflare Free zones include one `http_ratelimit` custom rule. Use it to throttle brute-force or runaway-agent traffic on `/mcp` and `/api/v1/*` before it reaches D1:

### Option A — Cloudflare Dashboard

1. Open your zone -> **Security -> WAF -> Rate limiting rules -> Create rule**.
2. **Rule name:** `kaze control-plane rate limit`
3. **Expression:**
   ```text
   (http.host eq "kaze-api.example.invalid" and (http.request.uri.path eq "/mcp" or starts_with(http.request.uri.path, "/api/v1/")))
   ```
4. **Characteristics:** `IP` (`cf.colo.id`, `ip.src`)
5. **Rate:** `60` requests per `10` seconds -> **Action:** `Block` (`429`) for `10` seconds.

### Option B — Cloudflare Rulesets API (`curl`)

```bash
export CF_ZONE_ID="<your-zone-id>"
export CF_API_TOKEN="<your-waf-edit-token>"

curl -fsS -X PUT \
  "https://api.cloudflare.com/client/v4/zones/${CF_ZONE_ID}/rulesets/phases/http_ratelimit/entrypoint" \
  -H "Authorization: Bearer ${CF_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "rules": [
      {
        "action": "block",
        "description": "kaze control-plane rate limit (60 req / 10s per IP)",
        "enabled": true,
        "expression": "(http.host eq \"kaze-api.example.invalid\" and (http.request.uri.path eq \"/mcp\" or starts_with(http.request.uri.path, \"/api/v1/\")))",
        "ratelimit": {
          "characteristics": ["cf.colo.id", "ip.src"],
          "period": 10,
          "requests_per_period": 60,
          "mitigation_timeout": 10
        }
      }
    ]
  }'
```

---

## 3. Admin Plane Exposure Rule

Never expose `/internal/admin/*` directly to browsers or attach a public Cloudflare Access app to the same hostname if you want zero tenant-name metadata leakage. Run [`admin-ui/`](../admin-ui/) locally (`local-bearer`), over a private tailnet (`tailscale-header`), behind your private reverse proxy (`forward-auth-header`), or behind a separate dedicated domain (`cloudflare-access`).
