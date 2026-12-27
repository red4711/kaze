# DECISIONS.md — Architecture Decision Record Log

Append-only log of architectural decisions for `kaze`. Do not edit historical entries; supersede
with a new dated ADR naming the entry it replaces.

---

## 2026-12-26 — ADR-001: Split Cloudflare Control Plane + Blind L4 TLS-Passthrough Data Plane

- **Decision:** Host the control plane (caller auth, TTL lease minting, Remote MCP Streamable HTTP,
  REST/OpenAPI, node sync, telemetry) on Cloudflare Workers + D1 (Free tier, `$0/mo`). Host the data
  plane as a blind L4 TLS-passthrough relay (HAProxy on a VPS, or optional Tailscale Funnel)
  forwarding raw encrypted TLS over a dedicated outbound WireGuard tunnel to an isolated home proxy
  node.
- **Rationale:** Standard Cloudflare Free-tier HTTP proxying, `cloudflared` HTTP ingress, and
  Workers (`fetch`/`connect()`) cannot proxy forward HTTP `CONNECT` requests, and Cloudflare
  Spectrum arbitrary TCP requires Enterprise. Blind L4 passthrough ensures the VPS never holds TLS
  private keys, Ed25519 keys, or decrypted credentials, while outbound WireGuard opens zero inbound
  ports on the home ISP router.
- **Revisit if:** Cloudflare introduces Free/low-cost arbitrary TCP edge proxying to Tunnels with
  custom-domain TLS.

---

## 2026-12-26 — ADR-002: TLS-to-Proxy (`https://`) as the Sole Public Proxy Wire Contract

- **Decision:** Require `https://user:pass@<host>:<port>` (outer TLS carrying `Proxy-Authorization`
  + `CONNECT`, inner end-to-end TLS to target) with a publicly trusted Let's Encrypt certificate.
  Reject plaintext `http://` and unencrypted `socks5://` on the public internet.
- **Rationale:** Plaintext `http://` and RFC 1929 `socks5://` expose credentials in cleartext, and
  Chromium lacks inline `socks5://` auth support. `https://` TLS-to-proxy works natively across
  cloud browsers (Steel.dev, Playwright/Chromium), cURL, Python `httpx`/`requests`, and Node
  `undici`.
- **Revisit if:** A target browser runtime drops `https://` proxy support.

---

## 2026-12-26 — ADR-003: Reuse GOST v3 + Minimal Go Loopback Sidecar + Multi-Layer SSRF Defense

- **Decision:** Reuse **GOST v3 (`v3.3.0`)** as the proxy engine paired with a small loopback-only
  Go static binary (`kaze-agent`, `CGO_ENABLED=0`, Go stdlib only, `127.0.0.1:8081`) implementing
  GOST HTTP `auther`, post-DNS `resolver`, port/domain `bypass`, and `observer` plugins, backed by
  kernel `nftables` `OUTPUT` rules and optional router VLAN isolation.
- **Rationale:** GOST v3's built-in `bypass` does NOT resolve hostnames before evaluating CIDR
  rules. Pairing a post-DNS `resolver` plugin with kernel `nftables` (blocking RFC1918, CGNAT
  `100.64.0.0/10`, loopback, link-local, metadata, NAT64, Teredo `2001::/32`, ORCHIDv2
  `2001:20::/28`, and 6to4 `2002::/16`) closes both direct SSRF and TOCTOU DNS rebinding.
  Direct source inspection of GOST v3.3.0 confirmed that `bypass` MUST be placed at service top
  level and uses `whitelist: false` polarity (`{"ok": true}` = block `403`, `{"ok": false}` = allow).
- **Revisit if:** GOST deprecates HTTP plugins or mid-stream single-lease TCP tear-down becomes
  mandatory.

---

## 2026-12-26 — ADR-004: Asymmetric Ed25519 Leases, Fail-Closed Sync & Strict Caller/Admin Boundary

- **Decision:** Mint short-lived URL-safe proxy credentials (`l_<id>` / `v1.<payload>.<sig>`) signed
  with Ed25519 (private key ONLY in Cloudflare Worker Secrets; public key ONLY on the home node),
  verified alongside a `10s` outbound-synced revocation/kill-switch state (fail-closed if stale
  `>300s`). Restrict caller API tokens (`kz_<id>.<secret>`, HKDF-salted HMAC-SHA256 in D1) strictly
  to minting/listing/revoking their own leases via atomic conditional SQL quotas. Isolate all admin
  operations under `/internal/admin/*` gated by dedicated `ADMIN_SECRET` (uniform `404` on auth
  miss; `kz_` tokens always rejected).
- **Rationale:** Prevents a compromised home node from forging leases, prevents a prompt-injected
  caller from widening policy or disabling the kill-switch, eliminates concurrent mint quota races,
  and keeps public control-plane endpoints free of admin login redirects or identity metadata.
- **Revisit if:** Sub-second single-lease revocation becomes mandatory.

---

## 2026-12-26 — ADR-005: Canonical Typed Operation Registry & MIT-NC License

- **Decision:** Back Remote MCP (Streamable HTTP `/mcp`), caller-authenticated REST + OpenAPI 3.1 +
  `/llms.txt`, CLI (`kaze`), and `admin-ui/` from one canonical typed operation catalog
  (`control-plane/src/ops/catalog.ts`). Enforce `--json` default on non-TTY, `--dry-run`, forbidden
  raw `--token` argv, and deterministic exit codes `0–5`. License the repository under MIT
  Non-Commercial (`MIT-NC` / `LicenseRef-MIT-NC`).
- **Rationale:** Guarantees 1:1 parity across AI agent and human interfaces while keeping docs and
  schemas generated from a single source of truth.
- **Revisit if:** The maintainer explicitly adopts a different license.

---

## 2026-12-26 — ADR-006: Decoupled Pluggable-Auth Admin UI & Container-Native Deployment Profiles

- **Decision:**
  1. Host the Admin UI as a decoupled thin proxy (`admin-ui/`) enforcing per-request cryptographic
     nonce CSP (zero `'unsafe-inline'`, zero inline `style=`/`on*=`), strict `Sec-Fetch-Site:
     same-origin` + `Origin` + `Content-Type: application/json` CSRF guards, and 4 pluggable
     `KAZE_ADMIN_AUTH_MODE` options: `local-bearer` (standalone loopback default with 12h signed
     `HttpOnly; SameSite=Strict` cookie), `tailscale-header`, `forward-auth-header` (with
     `KAZE_ADMIN_TRUSTED_PROXY_CIDRS`), and `cloudflare-access` (RS256/ES256 JWKS verification).
  2. Ship three self-hoster data-plane profiles: Profile A (VPS L4 relay + Home Docker Compose with
     one-shot `netfilter-init` Layer-2 `nftables` and `pid: "service:gost"` native Go `kill -TERM 1`
     tunnel severing without `/bin/sh` or `docker.sock`), Profile B (zero-VPS Tailscale Funnel with
     UID-scoped `nftables`), and Profile C (optional isolated VLAN + systemd reference).
  3. Support `KAZE_NODE_SYNC_SECRET_FILE` (`0600`/`0400` or `/run/secrets/*`) in `kaze-agent` and
     automated CI/release workflows publishing multi-arch `ghcr.io/red4711/kaze-agent` OCI images,
     static binaries, and a built Node 20+ CLI tarball.
- **Rationale:** Lets any self-hoster deploy `kaze` in `<10` minutes on Docker, Raspberry Pi, or a
  hardened VLAN with their preferred identity provider, without relaxing any security invariant.
- **Revisit if:** Additional identity providers or orchestrator targets (e.g., Kubernetes/Helm) are
  added.

---

## 2026-12-27 — ADR-007: Optional Plain HTTP `CONNECT` Compatibility Port (`:3128`) & Caller-Scoped Lease Activity API

- **Decision:**
  1. **Optional plain HTTP `CONNECT` listener (`PROXY_HTTP_PORT`, e.g. `:3128`):** Narrowly amend
     ADR-002 to support an opt-in plain HTTP `CONNECT` compatibility listener on a separate port
     alongside the default TLS-to-proxy listener (`:8443`). Default templates keep `:3128` disabled
     (commented out in `wrangler.toml`, `gost.yml.tmpl`, `nftables.conf.tmpl`, and `haproxy.cfg.tmpl`)
     so fresh deployments remain strictly TLS-to-proxy unless the operator opts in.
     - When `PROXY_HTTP_PORT` is set on the Worker, `lease.mint` returns backwards-compatible
       `proxy_url` (`https://...`) plus `proxy_url_http` (`http://...`), `http_port`, `proxy`, and
       `proxy_http` (`{ host, port, scheme: "http", username, password }`), and `proxy.status`
       includes `proxy_http_port`. One minted lease works on both `:8443` and `:3128`.
     - `kaze-http-proxy` (`listener.type: tcp`) shares the exact same GOST `kaze-auther`,
       `kaze-bypass`, `kaze-resolver`, `kaze-observer`, limiters, `enableUDP: false`,
       `probeResist: "code:404"`, and kernel `nftables` rules as `:8443`.
     - **Security tradeoff:** Outer `Proxy-Authorization` and `CONNECT host:443` headers travel in
       cleartext on `:3128` (inner target HTTPS remains end-to-end TLS). Mitigated by short TTLs,
       single-lease scoping, `<=10s` revocation, global kill-switch severing both listeners, and
       clear guidance to prefer `:8443` (`proxy_url`) whenever supported.
  2. **Enable HAProxy `local0 info` logging:** Change VPS `haproxy.cfg.tmpl` /
     `haproxy-kaze.cfg.tmpl` log level from `notice` to `info` so `option tcplog` connection logs
     appear in container stdout / `journald`.
  3. **Caller-scoped lease activity API (`lease.activity`):** Add canonical operation
     `lease.activity` exposed at `GET /api/v1/leases/{leaseId}/activity`, admin mirror
     `GET /internal/admin/leases/{leaseId}/activity`, and Remote MCP tool `get_lease_activity`.
     Returns sanitized per-connection allow/deny decisions (`allow_connect`, `deny_port`,
     `deny_ssrf` with `resolved_ip`, `deny_domain`, `deny_auth`) and 10s incremental
     `observer_stats` byte deltas with zero secrets, strictly returning `404` for unknown leases or
     leases owned by another caller (zero existence oracle). Honestly documents that `source_ip` is
     omitted because the blind TCP relay does not wrap traffic in PROXY protocol v2.
- **Rationale:** Several browser-backed automation tools and captcha solvers emit plain HTTP
  `CONNECT` on the wire even when configured with `scheme: "https"`, causing SNI-gated TLS-to-proxy
  relays to drop connections before reaching GOST. Providing an opt-in `:3128` compatibility port
  and caller-scoped `/activity` endpoint lets agents share a single residential exit lease across
  HTTPS-capable browsers and plain-CONNECT solvers and self-diagnose connection/policy denials
  without weakening auth, port-443, or SSRF invariants.
- **Revisit if:** Ecosystem clients universally adopt genuine TLS-to-proxy (`https://`) `CONNECT`
  or per-caller `allow_plain_http` policy gating is needed.
