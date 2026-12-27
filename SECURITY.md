# Security Policy

## Threat Model & Core Invariants

`kaze` is designed around explicit, testable security boundaries:

1. **Home IP Secrecy:** The residential egress IP MUST NEVER appear in public DNS, proxy URLs, TLS certificate SANs, HTTP `Via`/`X-Forwarded-For`/`Forwarded` headers, error responses, MCP outputs, REST payloads, or healthcheck pings.
2. **Encrypted Proxy Transport Only:** Public proxy transport is strictly TLS-to-proxy (`https://user:pass@host:port`) with a publicly trusted CA certificate. Plaintext `http://` and unencrypted `socks5://` are never exposed publicly.
3. **Blind L4 Relay (Profile A):** The public VPS relay forwards raw encrypted TLS bytes over WireGuard. It holds zero TLS private keys, zero Ed25519 keys, zero caller tokens, and zero decrypted credentials.
4. **Three-Layer SSRF & DNS-Rebinding Defense:**
   - Layer 1: `kaze-agent` post-DNS resolver + bypass plugin (`agent/internal/ssrf/ssrf.go`) rejecting RFC1918, CGNAT/Tailnet (`100.64.0.0/10`), loopback, link-local, cloud metadata, Teredo (`2001::/32`), ORCHIDv2 (`2001:20::/28`), 6to4 (`2002::/16`), NAT64, and mixed public+private DNS answers.
   - Layer 2: Kernel `nftables` `OUTPUT` rules inside the proxy network namespace (or UID-scoped on Tailscale Funnel) dropping all private/special CIDRs and non-`443`/`80` destination ports even if DNS rebinds between resolve and dial.
   - Layer 3: Optional router VLAN firewall isolation (Profile C).
5. **Asymmetric Ed25519 Leases & Fail-Closed Staleness:** The Ed25519 private signing key lives exclusively in Cloudflare Worker Secrets. `kaze-agent` holds only the public key and fails closed if control-plane sync is stale (`>300s`).
6. **Strict Caller vs. Admin Privilege Boundary:** Caller Bearer tokens (`kz_...`) can only mint, list, and revoke their own leases within D1 policy ceilings. Admin operations live under `/internal/admin/*` gated by dedicated `ADMIN_SECRET` (uniform `404` on auth miss; `kz_` tokens always rejected) and surfaced through `admin-ui/` with nonce CSP and strict CSRF guards.

## Explicit Non-Goals (v1)

- **No TLS MITM / interception:** Inner HTTPS traffic between clients and target websites remains end-to-end encrypted.
- **No mid-stream single-lease TCP tear-down:** Revoking a single lease blocks new `CONNECT` tunnels within `<=10s`; existing already-open tunnels drain at the `120s` idle timeout. Use the **global kill-switch** for immediate termination of 100% of active tunnels.
- **Not an anonymization network:** Target websites intentionally observe the home residential IP.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** (`https://github.com/red4711/kaze/security/advisories/new`).

Include:
- Affected component (`control-plane`, `agent`, `admin-ui`, `cli`, or `deploy`) and commit/tag.
- Clear reproduction steps or proof-of-concept using synthetic targets (`*.example.invalid`, `192.0.2.0/24`).
- Impact assessment against the invariants above.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
