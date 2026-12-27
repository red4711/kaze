# AGENTS.md — Agent Contract

This file is the **single source of agent rules for this repository**. Any AI agent or contributor
working here reads this first, then [`DESIGN.md`](./DESIGN.md). Do not create a second rules file
that can drift from this one — amend this file instead.

## What This Project Is

**`kaze`** is a self-hosted, on-demand HTTPS egress proxy that lets external AI agents, cloud
browsers (such as Steel.dev or Playwright), and CLI callers exit through an operator's residential
home IP using short-lived Ed25519 TTL credentials without ever exposing the home IP to callers. It
pairs a Cloudflare Workers + D1 control plane (Remote MCP Streamable HTTP, REST + OpenAPI 3.1 +
`/llms.txt`, CLI `kaze`, and pluggable-auth `admin-ui`) with a blind L4 TLS-passthrough relay
fronting an isolated home proxy node running GOST v3 + the Go loopback sidecar (`kaze-agent`).

## Source of Truth (Highest First)

1. [`DESIGN.md`](./DESIGN.md) — authoritative architecture, threat model, and API/MCP/CLI spec.
2. [`DECISIONS.md`](./DECISIONS.md) — append-only architectural decisions with rationale and revisit conditions.
3. [`SECURITY.md`](./SECURITY.md) — threat model summary, non-goals, and vulnerability reporting.

If code and `DESIGN.md` disagree, that is a defect in one of them: fix it deliberately and record
which changed in the same commit.

## Hard Invariants (Violating These Is a Defect)

- **Never expose the home IP to callers.** The residential home IP MUST NOT appear in public DNS
  records, proxy URLs, TLS certificate SANs, HTTP `Via`/`X-Forwarded-For`/`Forwarded` headers, error
  responses, MCP tool outputs, REST API payloads, or healthcheck bodies. Target websites see the
  home IP as intended; callers see only the public relay endpoint.
- **Never open plaintext `http://` or unencrypted `socks5://` on the public internet.** Public proxy
  transport MUST be TLS-to-proxy (`https://user:pass@host:port`) with a publicly trusted CA
  certificate so `Proxy-Authorization` credentials and `CONNECT` hostnames are encrypted in transit.
- **Never rely on a single layer for SSRF protection.** GOST v3's built-in `bypass` does NOT resolve
  hostnames before evaluating CIDR rules. SSRF, LAN, tailnet (`100.64.0.0/10`), loopback,
  link-local, cloud metadata, Teredo/ORCHIDv2/6to4, and DNS-rebinding prevention MUST be enforced
  across independent layers: (1) post-DNS `resolver` + `bypass` sidecar plugin (`kaze-agent`),
  (2) kernel `nftables` `OUTPUT` rules inside the proxy network namespace (or UID-scoped on Funnel),
  and (3) optional router VLAN firewall isolation.
- **Never weaken the privilege boundary between callers and admins.** Caller API tokens (`kz_...`)
  MUST ONLY mint, inspect, and revoke their own short-lived TTL leases (capped by per-caller TTL,
  concurrency, port, and domain ceilings). Caller CRUD, policy updates, traffic inspection, and the
  global kill-switch MUST remain strictly behind `/internal/admin/*` authenticated by dedicated
  `ADMIN_SECRET` (uniform `404` on auth miss; `kz_` tokens always rejected) and fronted by
  `admin-ui/` with nonce CSP and strict CSRF guards.
- **Never put TLS private keys, Ed25519 signing keys, or plaintext credentials on the VPS relay.**
  The VPS relay MUST operate as a blind L4 TLS passthrough forwarder over dedicated WireGuard. The
  Ed25519 private signing key lives ONLY in Cloudflare Worker Secrets; the home node holds ONLY the
  Ed25519 public key.
- **Never log or commit credentials.** No API tokens, lease passwords, `Proxy-Authorization`
  headers, signing keys, or secrets in logs, errors, tests, fixtures, or commits. CLI commands MUST
  reject raw `--token` on argv (accept only `--token-file`, `--token-stdin`, or env vars).
- **Keep code, tests, fixtures, and examples synthetic.** All code, tests, OpenAPI examples, and
  deployment templates MUST use `*.example.invalid` / `example.com` hostnames, `192.0.2.0/24`
  (TEST-NET-1) synthetic public IPs, and documented example subnets (`192.168.100.0/24`,
  `10.200.0.0/30`). Run `python3 scripts/check-hygiene.py` before pushing.
- **AI-agent-native first.** One canonical typed operation registry
  (`control-plane/src/ops/catalog.ts`) MUST back Remote MCP (Streamable HTTP), REST + OpenAPI 3.1 +
  `/llms.txt`, CLI (`--json` default on non-TTY, `--dry-run`, deterministic exit codes), and the
  Admin UI with 1:1 parity.
- **License is MIT-NC (`LicenseRef-MIT-NC`).** Top-level [`LICENSE`](./LICENSE) holds MIT-NC text;
  every `package.json` MUST use `"license": "SEE LICENSE IN LICENSE"` and OCI image labels MUST set
  `LicenseRef-MIT-NC`.
- **Phase boundary (v1):** No TLS MITM/interception, no public SOCKS5 listener, and no direct
  inbound ports on the home residential ISP router.

## Working Rules

- **Write incrementally and commit per logical unit** (conventional commits, clean working tree).
- **Verify with tests, never with a claim.** Every behavior change adds or updates real tests (and
  D1 schema changes add a migration plus a test applying it to an empty database).
- **Update docs in the same commit as code.** Keep `DESIGN.md` and `DECISIONS.md` in sync.
- **Prefer boring technology.** Reuse GOST v3, Cloudflare Workers + D1, WireGuard, HAProxy, and
  `nftables` with minimal dependencies (Go stdlib only in `agent/`).

## Repository Map

| Path | What |
|---|---|
| `AGENTS.md` | This file — single agent contract |
| `DESIGN.md` | Authoritative architecture, threat model, API/MCP/CLI spec |
| `DECISIONS.md` | Append-only architecture decision record log |
| `SECURITY.md` | Threat model summary, non-goals, vulnerability reporting |
| `LICENSE` | MIT Non-Commercial License (`MIT-NC` / `LicenseRef-MIT-NC`) |
| `control-plane/` | Cloudflare Worker + D1 control plane (`src/ops/catalog.ts`, MCP, REST, OpenAPI, `/llms.txt`) |
| `agent/` | Go static binary (`kaze-agent`) serving GOST v3 HTTP plugins, sync loop, kill-switch & telemetry |
| `admin-ui/` | Thin Admin UI proxy with 4 pluggable `KAZE_ADMIN_AUTH_MODE` options, nonce CSP & CSRF guards |
| `cli/` | Node TypeScript CLI (`kaze`) |
| `deploy/` | Profile A Docker Compose (`docker/`), Profile B Tailscale Funnel (`tailscale-funnel/`), Profile C systemd (`systemd/`) |
| `docs/` | Integration, TLS automation, Cloudflare hardening, and hardened VLAN guides |
| `scripts/` | Quickstart bootstrapper (`bootstrap.sh`) and PII/secret hygiene gate (`check-hygiene.py`) |
| `skills/` | Portable Agent Skill (`skills/kaze-home-egress/SKILL.md`) |
