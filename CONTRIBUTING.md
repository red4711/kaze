# Contributing to kaze

Thank you for contributing to `kaze`. Please read [`AGENTS.md`](./AGENTS.md) and [`DESIGN.md`](./DESIGN.md) before opening a pull request.

## Development Prerequisites

- **Node.js `>= 26`** (native TypeScript execution for `control-plane/`, `cli/`, `admin-ui/`)
- **Go `>= 1.24`** (`agent/`, Go stdlib only, zero third-party modules)
- **Python `3.10+`** (hygiene gate `scripts/check-hygiene.py`)
- **Docker + Compose** (optional locally; required for Compose & Dockerfile validation)

## Local Verification Commands

Run every check below before submitting a PR:

```bash
# 1. Control Plane (Cloudflare Worker + D1)
npm --prefix control-plane ci --ignore-scripts
npm --prefix control-plane run typecheck
npm --prefix control-plane test
npm --prefix control-plane run build:check

# 2. Go Sidecar Agent (unit tests with race detector + cross-compile)
(cd agent && go vet ./... && go test -race -v ./...)
(cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build ./cmd/kaze-agent)
(cd agent && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build ./cmd/kaze-agent)

# 3. Real Cross-Runtime TS Worker <-> Compiled Go kaze-agent Ed25519 Interop
(cd control-plane && REQUIRE_INTEROP=1 node --test tests/cross-interop.test.ts)

# 4. CLI
npm --prefix cli ci --ignore-scripts
npm --prefix cli run typecheck
npm --prefix cli run build
npm --prefix cli test

# 5. Admin UI (all 4 KAZE_ADMIN_AUTH_MODE modes + headless Chromium E2E if installed)
npm --prefix admin-ui ci --ignore-scripts
npm --prefix admin-ui run typecheck
npm --prefix admin-ui test

# 6. Deploy templates, scripts & PII/secret hygiene gate
bash -n scripts/bootstrap.sh deploy/systemd/home/*.sh
./scripts/bootstrap.sh --dry-run --api-domain kaze-api.example.invalid --proxy-host kaze.example.invalid
docker compose --env-file deploy/docker/home/.env.example -f deploy/docker/home/docker-compose.yml config -q
docker compose --env-file deploy/docker/vps/.env.example -f deploy/docker/vps/docker-compose.yml config -q
docker compose --env-file deploy/docker/admin-ui/.env.example -f deploy/docker/admin-ui/docker-compose.yml config -q
python3 scripts/check-hygiene.py
```

## Security & Hygiene PR Checklist

Every PR MUST satisfy these invariants:

1. **Zero real secrets or personal infrastructure:** All examples, tests, and templates MUST use `*.example.invalid` / `example.com` domains, `192.0.2.0/24` (TEST-NET-1) public IPs, and synthetic tokens. Never commit `.env`, `*.secret`, `*.pem`, `*.key`, or `wrangler.local.toml`.
2. **Never expose the home IP:** No API payload, error message, header, or healthcheck body may leak the egress WAN IP.
3. **Preserve 3-layer SSRF defense:** Any SSRF range added to `agent/internal/ssrf/ssrf.go` MUST be mirrored in `deploy/docker/home/nftables.conf.tmpl` and `deploy/tailscale-funnel/nftables-uid.conf.tmpl`.
4. **Preserve caller-vs-admin privilege boundary:** Caller tokens (`kz_...`) MUST NEVER access `/internal/admin/*` or modify caller policy/kill-switch state.
5. **Preserve Admin UI hardening:** Maintain per-request cryptographic nonce CSP (zero `'unsafe-inline'`, zero inline `style=` or `on*=` handlers) and strict `Sec-Fetch-Site: same-origin` + `Origin` + `Content-Type: application/json` CSRF guards across all 4 auth modes.
6. **Keep docs & ADRs in sync:** Update [`DESIGN.md`](./DESIGN.md) and append to [`DECISIONS.md`](./DECISIONS.md) in the same commit as any behavioral or architectural change.
7. **License:** All code is contributed under the MIT Non-Commercial License (`LicenseRef-MIT-NC`, see [`LICENSE`](./LICENSE)).
