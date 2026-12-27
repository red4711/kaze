# kaze

**Self-hosted, on-demand HTTPS egress proxy that lets remote AI agents, cloud browsers, and CLI tools exit through your residential IP using short-lived Ed25519 TTL credentials — without ever exposing your home IP to callers.**

- **Zero inbound ports at home:** Outbound WireGuard tunnel + outbound control-plane sync.
- **Blind L4 relay:** The VPS forwards raw encrypted TLS bytes; TLS private keys, Ed25519 keys, and decrypted credentials never touch the VPS.
- **Defense-in-depth SSRF protection:** Three independent layers (post-DNS resolver plugin, kernel `nftables` inside the proxy netns, optional router VLAN firewall).
- **AI-agent-native:** One canonical typed operation catalog backs Remote MCP (Streamable HTTP), REST + OpenAPI 3.1 + `/llms.txt`, the `kaze` CLI, and a pluggable-auth Admin UI.
- **Low cost:** Control plane runs on Cloudflare Workers + D1 Free tier ($0/mo).

---

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent / CLI<br/>(Remote MCP or REST)"]
    Browser["Cloud Browser / Client<br/>(Steel.dev, Playwright, cURL)"]
    Admin["Operator Browser<br/>(Pluggable Admin UI)"]

    subgraph CF["Cloudflare Workers + D1 ($0/mo) — Control Plane"]
        Worker["Worker: kaze-api.example.invalid<br/>/mcp + /api/v1/* + /internal/*<br/>(Ed25519 Private Key)"]
        D1[("D1 SQLite<br/>callers, leases, revocations,<br/>kill_switch, traffic_events")]
    end

    subgraph Relay["Blind L4 Relay (Profile A VPS)"]
        HAProxy["HAProxy L4 TLS Passthrough<br/>(:8443/tcp, SNI gate)<br/>Zero TLS keys / Zero creds"]
    end

    subgraph Home["Home Node (Docker Compose / Linux / Pi)"]
        WG["Outbound WireGuard wg0<br/>(Zero inbound router ports)"]
        GOST["GOST v3.3.0<br/>TLS-to-Proxy (ACME TLS)<br/>CONNECT + limiters"]
        Sidecar["kaze-agent (127.0.0.1:8081)<br/>Ed25519 pubkey auther +<br/>post-DNS resolver + port bypass +<br/>10s sync + kill-switch + telemetry"]
        NFT["In-netns nftables<br/>OUTPUT deny RFC1918 / CGNAT / IPv6"]
    end

    Target["Target HTTPS Website<br/>(Sees Home Residential IP)"]

    Agent -->|"1. HTTPS Bearer (MCP / REST)"| Worker
    Admin -->|"Local / Tailscale / Forward Auth / CF Access"| Worker
    Worker <--> D1
    Agent -.->|"2. Short-lived proxy_url"| Browser
    Browser -->|"3. TLS-to-Proxy<br/>https://l_id:tok@kaze.example.invalid:8443"| HAProxy
    HAProxy -->|"4. Raw encrypted TLS<br/>over WireGuard"| WG --> GOST
    GOST <-->|"127.0.0.1 HTTP plugins"| Sidecar
    Sidecar -->|"Outbound 10s HTTPS sync"| Worker
    GOST --> NFT -->|"Home WAN Egress"| Target
```

---

## Quickstart (<10 Minutes)

### Prerequisites
- A Cloudflare account (Free tier) with a domain zone and `wrangler login` completed.
- Node.js `>= 26` (or Node `>= 20` for built CLI tarballs) and Docker Compose (Profile A).
- A small Linux VPS (Profile A) **or** Tailscale Funnel (Profile B, zero VPS).

### 1. Bootstrap the Control Plane

```bash
git clone https://github.com/red4711/kaze.git
cd kaze
./scripts/bootstrap.sh \
  --api-domain kaze-api.example.invalid \
  --proxy-host kaze.example.invalid \
  --proxy-port 8443
```

`scripts/bootstrap.sh` (supports `--dry-run`) generates your Ed25519 keypair, pepper, sync secret, and admin secret into gitignored `.kaze-bootstrap/` (`chmod 700`), creates and migrates D1, uploads Worker secrets, deploys the Worker, and mints your first caller token into `~/.config/kaze/token` (`chmod 600`).

### 2. Deploy the Data Plane

Choose one of the three supported deployment profiles:

| Profile | Target Setup | Home IP Hidden? | Custom Domain? | SSRF Defense Layers | Guide |
|---|---|---|---|---|---|
| **Profile A — VPS L4 Relay + Home Docker Compose** *(Recommended)* | Any Linux box, Raspberry Pi (`arm64`), NAS, or mini-PC + any $2–$5/mo VPS | **Strict** (VPS sees ciphertext only) | **Yes** | **2–3 layers:** `kaze-agent` post-DNS resolver + in-netns `nftables` + optional router firewall | [Home](./deploy/docker/home/README.md) · [VPS](./deploy/docker/vps/README.md) |
| **Profile B — Zero-VPS Tailscale Funnel** | No VPS; accepts `*.ts.net` proxy hostname | **Good** (Funnel relay in DNS; exposes tailnet name) | **No** (`*.ts.net`) | **2 layers:** `kaze-agent` + UID-scoped `nftables` blocking RFC1918 & `100.64.0.0/10` | [`deploy/tailscale-funnel/README.md`](./deploy/tailscale-funnel/README.md) |
| **Profile C — Hardened Homelab VLAN** | Dedicated isolated VLAN + bare-metal/LXC systemd + router firewall | **Strict** | **Yes** | **Full 3 layers:** `kaze-agent` + in-guest `nftables` + router L2/L3 VLAN firewall | [`docs/hardened-vlan.md`](./docs/hardened-vlan.md) |

### 3. Mint, Use, and Revoke a Lease

```bash
# Check control-plane and data-plane sync health
./cli/bin/kaze status

# Mint a 15-minute lease and save proxy_url to a 0600 file
./cli/bin/kaze mint --ttl 900 --reason "smoke-test" --out-file /tmp/kaze-lease.url
curl -fsS -x "$(cat /tmp/kaze-lease.url)" https://api.ipify.org

# Revoke immediately when done (blocks new connections within <=10s)
./cli/bin/kaze revoke <lease-id> --yes
rm -f /tmp/kaze-lease.url
```

---

## AI-Agent-Native Interfaces

Every capability is defined once in [`control-plane/src/ops/catalog.ts`](./control-plane/src/ops/catalog.ts):

- **Remote MCP (Streamable HTTP):** `POST /mcp` exposing strictly the 5 caller-safe tools (`mint_proxy_lease`, `revoke_proxy_lease`, `list_my_leases`, `get_lease_activity`, `get_proxy_status`). Admin tools are never exposed to caller tokens.
- **REST + OpenAPI 3.1 + `/llms.txt`:** Authenticated caller discovery (`GET /openapi.json`, `GET /llms.txt` — unauthenticated requests return uniform `404`).
- **CLI (`kaze`):** Auto-JSON on non-TTY, `--dry-run`, deterministic exit codes (`0–5`), and strict secret hygiene (rejects raw `--token` on argv).
- **Admin UI (`admin-ui/`):** Thin proxy to Worker `/internal/admin/*` with per-request nonce CSP (zero `'unsafe-inline'`), strict `Sec-Fetch-Site` + `Origin` CSRF checks, caller/lease CRUD, global kill-switch, and Live Traffic & Denies filtering across 4 pluggable `KAZE_ADMIN_AUTH_MODE` options:
  - `local-bearer` *(standalone default, loopback-only, 12h signed `HttpOnly; SameSite=Strict` cookie + loopback Bearer)*
  - `tailscale-header` *(loopback-only behind `tailscale serve`)*
  - `forward-auth-header` *(Authelia, Authentik, Caddy, Nginx with `KAZE_ADMIN_TRUSTED_PROXY_CIDRS`)*
  - `cloudflare-access` *(RS256/ES256 JWKS verification against `Cf-Access-Jwt-Assertion`)*

See [`docs/agent-integration.md`](./docs/agent-integration.md) for ready-to-paste Claude Code, Codex, Cursor, OpenCode, Hermes, Steel.dev, Playwright, Python, and Node configs, or install the portable Agent Skill at [`skills/kaze-home-egress/SKILL.md`](./skills/kaze-home-egress/SKILL.md).

---

## Security Model Summary

- **Home IP secrecy:** The residential IP never appears in DNS, proxy URLs, TLS cert SANs, HTTP headers (`Via`/`X-Forwarded-For` stripped), API responses, or healthchecks.
- **TLS-to-proxy default (with optional plain HTTP CONNECT compatibility):** Public proxy transport defaults strictly to TLS-to-proxy (`https://user:pass@host:8443`) with a publicly trusted CA cert. Operators who need compatibility with headless-browser or captcha-solver clients that only send plain HTTP `CONNECT` (even when configured with `scheme: "https"`) can optionally enable a dedicated `:3128` plain HTTP `CONNECT` listener (`PROXY_HTTP_PORT = "3128"`) enforcing identical lease auth, TTL, revocation, TCP/443-only, and multi-layer SSRF controls (outer `Proxy-Authorization` travels in cleartext on `:3128`, mitigated by short TTLs and immediate revocation; `socks5://` remains disabled).
- **Asymmetric Ed25519 leases:** Private signing key lives only in Cloudflare Worker Secrets; the home node holds only the Ed25519 public key and fails closed if sync goes stale (`>300s`).
- **Honest revocation semantics:** Single-lease revocation blocks new `CONNECT` tunnels within `<=10s` while existing open tunnels drain at `120s` idle timeout. The global kill-switch blocks all new auth immediately and, when `KAZE_KILL_SWITCH_CMD` is configured (Docker Compose `kill -TERM 1` or Profile C systemd `systemctl stop gost.service` via polkit), immediately severs 100% of active tunnels (without a hook, active tunnels drain at the `120s` idle timeout).
- **Three-layer SSRF & port control:** Destination TCP/443 only by default (`allow_http_80: false`); post-DNS resolver + kernel `nftables` block RFC1918, CGNAT/Tailnet (`100.64.0.0/10`), loopback, link-local, cloud metadata, Teredo/ORCHIDv2/6to4, and DNS rebinding.

Read [`SECURITY.md`](./SECURITY.md) and [`DESIGN.md`](./DESIGN.md) for the complete threat model.

---

## Documentation

- [`DESIGN.md`](./DESIGN.md) — Architecture, threat model, wire contracts, and API/MCP/CLI specs
- [`DECISIONS.md`](./DECISIONS.md) — Architecture Decision Records
- [`docs/agent-integration.md`](./docs/agent-integration.md) — MCP, Steel.dev, Playwright, cURL, Python, and Node examples
- [`docs/tls-automation.md`](./docs/tls-automation.md) — Let's Encrypt TLS automation (DNS-01, HTTP-01, manual zero-token)
- [`docs/cloudflare-hardening.md`](./docs/cloudflare-hardening.md) — Custom domain setup and Free-tier WAF rate-limiting
- [`docs/hardened-vlan.md`](./docs/hardened-vlan.md) — Profile C isolated VLAN deployment reference
- [`CONTRIBUTING.md`](./CONTRIBUTING.md) — Development setup, test commands, and PR checklist

---

## License

Licensed under the **MIT Non-Commercial License** (`LicenseRef-MIT-NC`). See [`LICENSE`](./LICENSE).
