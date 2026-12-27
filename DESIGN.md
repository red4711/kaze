# `kaze` — Architecture & Design Document

**License:** MIT Non-Commercial (`LicenseRef-MIT-NC`, see [`LICENSE`](./LICENSE))  
**Decision Log:** [`DECISIONS.md`](./DECISIONS.md)

---

## 1. Problem Statement & Requirements

External AI agents, cloud browser platforms (such as Steel.dev or Playwright), and remote CLI
workflows occasionally require outbound HTTPS egress from an operator's residential home IP — the
proxy equivalent of a home exit node — without installing VPN client software or disclosing the
home IP to callers.

### Hard Requirements (RFC 2119)

| ID | Requirement | Rationale / Constraint |
|---|---|---|
| **R1** | The control plane **MUST** mint short-lived TTL proxy credentials on demand via an authenticated API using a long-lived, revocable, per-caller API token. | Default TTL `15m` (`900s`), configurable up to caller ceiling (hard cap `2h` / `7200s`). Callers never receive static proxy passwords. |
| **R2** | The proxy endpoint **MUST** hide the home ISP WAN IP from callers at every layer (DNS, proxy URL, TLS cert SANs, HTTP headers, error bodies, API responses, healthchecks). | Target websites see the residential IP as intended; callers see only the relay endpoint (`kaze.example.invalid:8443`). |
| **R3** | Public client-to-proxy transport **MUST** use TLS-to-proxy (`https://user:pass@host:8443`) by default with a publicly trusted CA certificate; an optional dedicated plain HTTP `CONNECT` compatibility listener (`:3128`, ADR-007) **MAY** be enabled strictly for clients or solvers that cannot speak TLS-to-proxy while enforcing identical lease auth, TTL, revocation, TCP/443-only, and multi-layer SSRF controls. | Plaintext `http://` exposes `Proxy-Authorization` credentials on the wire (mitigated on `:3128` by short TTLs and `<=10s` revocation); unencrypted `socks5://` remains disabled in v1. |
| **R4** | The proxy **MUST** enforce defense-in-depth SSRF, private-network, tailnet (`100.64.0.0/10`), and DNS-rebinding prevention across independent layers (post-DNS resolver plugin, kernel `nftables`, and optional router VLAN firewall). | A compromised caller or malicious domain resolving to RFC1918 / `100.64.0.0/10` / `127.0.0.0/8` / metadata IPs MUST NEVER reach local LAN services. |
| **R5** | Control plane **SHOULD** run on Cloudflare Workers + D1 Free tier (`$0/mo`) and **MUST** reuse an existing proxy engine (`GOST v3`) rather than implementing a custom HTTP `CONNECT` proxy. | Minimal maintenance and zero incremental control-plane cost. |
| **R6** | Every control-plane capability **MUST** be backed by one canonical typed operation registry (`control-plane/src/ops/catalog.ts`) exposing Remote MCP (Streamable HTTP), caller-authenticated REST + OpenAPI 3.1 + `/llms.txt`, CLI (`kaze`), and a decoupled Admin UI (`admin-ui/`). | AI-agent-native first; strict privilege separation between caller tokens (mint/revoke own leases only) and admin operations (`/internal/admin/*` gated by dedicated `ADMIN_SECRET`). |

### Explicit Non-Goals (v1)
- No MITM / TLS interception of target HTTPS traffic (inner TLS remains end-to-end encrypted).
- No public SOCKS5 listener in v1.
- No direct inbound ports opened on the home residential ISP router.

---

## 2. Architecture

### 2.1 Split Control Plane + Blind L4 Relay + Isolated Home Proxy

Because Cloudflare's Free-tier HTTP proxy, `cloudflared` HTTP ingress, and Workers do not accept
standard forward-proxy HTTP `CONNECT` tunnels, `kaze` splits **Control Plane** (Cloudflare Workers
+ D1 HTTPS) from **Data Plane** (blind L4 TLS passthrough over dedicated WireGuard to an isolated
home node running GOST v3 + `kaze-agent`).

```mermaid
flowchart LR
    Caller["AI Agent / CLI"]
    Browser["Cloud Browser / HTTPS Client"]
    Admin["Operator Browser"]

    subgraph CF["Cloudflare Workers + D1 ($0/mo) — Control Plane"]
        Worker["Worker: kaze-api.example.invalid<br/>MCP + REST + /internal/*<br/>(Ed25519 Private Key)"]
        D1[("D1 SQLite<br/>callers, leases, revocations,<br/>kill_switch, traffic_events")]
    end

    subgraph VPS["VPS Relay (Profile A) — Blind L4 Passthrough"]
        Relay["HAProxy L4 TLS Passthrough (:8443/tcp, SNI gate)<br/>Zero TLS keys / Zero creds"]
    end

    subgraph Home["Home Node (Docker Compose or Isolated VLAN)"]
        WG["Outbound WireGuard wg0 (10.200.0.2/30)<br/>Zero inbound router ports"]
        GOST["GOST v3.3.0<br/>TLS-to-Proxy (ACME TLS)<br/>CONNECT + limiters"]
        Sidecar["kaze-agent (127.0.0.1:8081)<br/>Ed25519 pubkey auther + post-DNS resolver +<br/>port/domain bypass + 10s sync + telemetry"]
        NFT["Kernel nftables<br/>OUTPUT deny RFC1918 / CGNAT / IPv6"]
    end

    Target["Target HTTPS Website<br/>(Sees Home Residential IP)"]

    Caller -->|"1. HTTPS Bearer (MCP / REST)"| Worker
    Admin -->|"Pluggable Admin UI"| Worker
    Worker <--> D1
    Caller -.->|"2. Short-lived proxy_url"| Browser
    Browser -->|"3. TLS-to-Proxy<br/>https://l_id:tok@kaze.example.invalid:8443"| Relay
    Relay -->|"4. Raw encrypted TLS<br/>over WireGuard"| WG --> GOST
    GOST <-->|"127.0.0.1 HTTP plugins"| Sidecar
    Sidecar -->|"Outbound 10s HTTPS poll"| Worker
    GOST --> NFT -->|"Home WAN Egress"| Target
```

#### Deployment Profiles
- **Profile A (Recommended default):** VPS blind L4 HAProxy + Home Docker Compose (`deploy/docker/{home,vps}/`), using a one-shot `netfilter-init` container for in-netns Layer-2 `nftables` and `pid: "service:gost"` for native `kill -TERM 1` tunnel severing without `/bin/sh` or `docker.sock`.
- **Profile B (Zero VPS):** Tailscale Funnel (`--tls-terminated-tcp=443`) forwarding to loopback `gost` (`deploy/tailscale-funnel/`) with UID-scoped `nftables` blocking LAN and `100.64.0.0/10`.
- **Profile C (Hardened VLAN):** Bare-metal/LXC systemd (`deploy/systemd/`) on an isolated router VLAN (`docs/hardened-vlan.md`) adding Layer-3 router firewall isolation.

### 2.2 Component Responsibilities

| Component | Implementation | Responsibility |
|---|---|---|
| **Proxy engine** | GOST v3 (`v3.3.0`) | Outer TLS termination (`listener.type: tls`), service-level `bypass` + `resolver` + `observer` plugins, HTTP `CONNECT`, `climiter`/`rlimiter`/`limiter`, `probeResist: "code:404"`. |
| **Blind L4 relay** | HAProxy + WireGuard | Listen on `:8443/tcp`, gate by TLS SNI, forward raw opaque TLS bytes over WireGuard (`10.200.0.0/30`). Holds zero private keys or credentials. |
| **Control plane** | `control-plane/` (Cloudflare Worker + D1, TS) | Canonical operation registry (`src/ops/catalog.ts`), Remote MCP (`/mcp`), caller REST (`/api/v1/*`), authenticated discovery (`/openapi.json`, `/llms.txt`), node sync/telemetry (`/internal/sync`, `/internal/events`), and secret-gated admin API (`/internal/admin/*`). |
| **Local sidecar** | `agent/` (Go static binary `kaze-agent`, stdlib only) | Loopback-only (`127.0.0.1:8081`) GOST HTTP `auther`, post-DNS `resolver`, port/domain `bypass`, `observer` collector, 10s sync loop (fail-closed if stale `>300s`), kill-switch severing, and optional HTTPS Healthchecks.io pings. |
| **CLI** | `cli/` (Node TS `kaze`) | Auto-JSON on non-TTY, `--dry-run`, secret-safe file/stdin inputs (forbids `--token` argv), deterministic exit codes `0–5`. |
| **Admin UI** | `admin-ui/` (Node TS) | Thin proxy to `/internal/admin/*` with 4 pluggable `KAZE_ADMIN_AUTH_MODE` options (`local-bearer`, `tailscale-header`, `forward-auth-header`, `cloudflare-access`), per-request nonce CSP, strict CSRF checks, Caller/Lease CRUD, kill-switch, and Live Traffic & Denies filtering. |

---

## 3. Threat Model & Cryptographic Contracts

### 3.1 Credential Formats

- **Caller API tokens:** `kz_<8-hex-id>.<32-byte-base64url>` (shown once on creation). Stored in D1 as `HMAC-SHA256(HKDF(MASTER_PEPPER, id), secret)` and verified in constant time.
- **Short-lived proxy leases (Ed25519):**
  - Username: `l_<12-char-base64url-lease-id>`
  - Password: `v1.<payload_b64url>.<ed25519_sig_b64url>` (strictly `[A-Za-z0-9_-]`)
  - Signed payload: `{"lid":"...","cid":"...","iat":...,"exp":...,"p80":0|1,"dom":[...]}`
  - Verified on the home node using ONLY the Ed25519 public key (`KAZE_ED25519_PUBKEY_B64`), alongside synced `kill_switch`, `revoked_leases`, `revoked_callers`, and fail-closed staleness (`>300s`).

### 3.2 Verified GOST v3.3.0 Plugin Polarity & Placement

- `bypass` MUST be placed at `services[0]` top level (sibling of `resolver`, not nested inside `handler`).
- With GOST default `whitelist: false`, `POST /gost/bypass` returns `{"ok": true}` to **BLOCK (`403`)** and `{"ok": false}` to **ALLOW**; HTTP/plugin errors fail closed to `403`.
- `POST /gost/resolver` resolves via upstream DNS and rejects the **entire** lookup if any returned IP falls into RFC1918, CGNAT/Tailnet (`100.64.0.0/10`), loopback, link-local, metadata (`169.254.169.254`), NAT64, Teredo (`2001::/32`), ORCHIDv2 (`2001:20::/28`), 6to4 (`2002::/16`), ULA (`fc00::/7`), or IPv4-mapped private IPv6 (`::ffff:`).

### 3.3 Revocation & Active-Tunnel Semantics

- `kaze-agent` polls `GET /internal/sync?since_version=<N>` every `10s` (`304 Not Modified` when unchanged).
- **Single-lease revocation:** Blocks all new `CONNECT` connections within `<=10s`; existing open TCP tunnels drain at GOST's `120s` idle timeout.
- **Global kill-switch:** Blocks all new auth immediately and, when `KAZE_KILL_SWITCH_CMD` is configured (`kill -TERM 1` in Docker Compose or `systemctl stop gost.service` via polkit in Profile C), immediately severs 100% of active tunnels (without a configured hook, open tunnels drain at the `120s` idle timeout).

### 3.4 Telemetry & Audit Privacy

- `kaze-agent` flushes sanitized `allow_connect`, `deny_*`, and `observer_stats` (10s incremental per-caller+lease byte/connection deltas from GOST `handler.observer`) to `POST /internal/events` every `10s` only when non-empty (zero idle D1 writes; 7-day / 5,000-row retention).
- Secrets (`Authorization`, `Proxy-Authorization`, `kz_...`, `v1....`, inline URL credentials) are scrubbed at both `kaze-agent` and Worker ingress and are never logged or stored.

---

## 4. Interface Specification

### 4.1 Canonical Operation Registry (`control-plane/src/ops/catalog.ts`)

| Operation ID | Auth Boundary | Mutating | Dry-Run | HTTP Route | MCP Tool Name |
|---|---|---|---|---|---|
| `lease.mint` | Caller Bearer | Yes | Yes | `POST /api/v1/leases` | `mint_proxy_lease` |
| `lease.revoke` | Caller Bearer (own) or Admin | Yes | Yes | `DELETE /api/v1/leases/:leaseId` | `revoke_proxy_lease` |
| `lease.list` | Caller Bearer (own) or Admin (all) | No | No | `GET /api/v1/leases` | `list_my_leases` |
| `lease.activity` | Caller Bearer (own, 404 otherwise) or Admin | No | No | `GET /api/v1/leases/:leaseId/activity` | `get_lease_activity` |
| `proxy.status` | Caller Bearer or Admin | No | No | `GET /api/v1/status` | `get_proxy_status` |
| `admin.caller.create` | Admin (`ADMIN_SECRET`) ONLY | Yes | Yes | `POST /internal/admin/callers` | *(hidden)* |
| `admin.caller.list` | Admin (`ADMIN_SECRET`) ONLY | No | No | `GET /internal/admin/callers` | *(hidden)* |
| `admin.caller.update` | Admin (`ADMIN_SECRET`) ONLY | Yes | Yes | `PATCH /internal/admin/callers/:callerId` | *(hidden)* |
| `admin.caller.revoke` | Admin (`ADMIN_SECRET`) ONLY | Yes | Yes | `DELETE /internal/admin/callers/:callerId` | *(hidden)* |
| `admin.kill_switch.set` | Admin (`ADMIN_SECRET`) ONLY | Yes | Yes | `PUT /internal/admin/kill-switch` | *(hidden)* |
| `admin.audit.list` | Admin (`ADMIN_SECRET`) ONLY | No | No | `GET /internal/admin/audit` | *(hidden)* |
| `admin.traffic.list` | Admin (`ADMIN_SECRET`) ONLY | No | No | `GET /internal/admin/traffic` | *(hidden)* |

### 4.2 Discovery, Path Normalization & Hardening

- `GET /healthz` returns minimal `200 {"ok":true}` with `Strict-Transport-Security`.
- `GET /openapi.json` and `GET /llms.txt` require valid caller Bearer auth (unauthenticated -> uniform `404`) and omit all admin routes/schemes.
- Pre-routing path normalization rejects `%2f`, `%5c`, `%00`, `..`, duplicate slashes, and retired public `/admin` routes with uniform `404` and zero path echo.
- All unauthenticated/invalid/disabled/expired caller requests collapse to uniform `401 invalid_credentials`.
- Lease minting uses an atomic conditional SQL `INSERT ... SELECT ... WHERE` in D1 (`meta.changes === 1`) so concurrent mints cannot exceed `max_active_leases` or `max_mints_per_hour`.
