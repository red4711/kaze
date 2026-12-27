#!/usr/bin/env bash
# kaze quickstart bootstrapper (<10 min setup for Cloudflare Workers + D1 + data-plane .env)
# Supports --dry-run and non-interactive flags for idempotent execution and CI verification.
set -euo pipefail
umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DRY_RUN=0
API_DOMAIN=""
PROXY_HOST=""
PROXY_PORT="8443"
WORKER_NAME="kaze-api"
D1_NAME="kaze-control-plane"
D1_ID=""
CALLER_NAME="default-agent"
BOOTSTRAP_DIR="${REPO_ROOT}/.kaze-bootstrap"

usage() {
  cat <<'EOF'
Usage: scripts/bootstrap.sh [options]

Options:
  --api-domain <host>    Control-plane custom domain (e.g. kaze-api.example.invalid)
  --proxy-host <host>    Data-plane relay hostname (e.g. kaze.example.invalid)
  --proxy-port <port>    Data-plane relay port (default: 8443)
  --worker-name <name>   Cloudflare Worker script name (default: kaze-api)
  --d1-name <name>       Cloudflare D1 database name (default: kaze-control-plane)
  --d1-id <uuid>         Reuse an existing D1 database UUID instead of creating one
  --caller-name <name>   Initial caller name to seed (default: default-agent)
  --output-dir <dir>     Local secret output directory (default: ./.kaze-bootstrap)
  --dry-run              Validate inputs and print planned actions without mutating anything
  -h, --help             Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --api-domain) API_DOMAIN="${2:-}"; shift 2 ;;
    --proxy-host) PROXY_HOST="${2:-}"; shift 2 ;;
    --proxy-port) PROXY_PORT="${2:-}"; shift 2 ;;
    --worker-name) WORKER_NAME="${2:-}"; shift 2 ;;
    --d1-name) D1_NAME="${2:-}"; shift 2 ;;
    --d1-id) D1_ID="${2:-}"; shift 2 ;;
    --caller-name) CALLER_NAME="${2:-}"; shift 2 ;;
    --output-dir) BOOTSTRAP_DIR="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$API_DOMAIN" && -t 0 && "$DRY_RUN" -eq 0 ]]; then
  read -r -p "Control-plane domain (e.g. kaze-api.example.com): " API_DOMAIN
fi
if [[ -z "$PROXY_HOST" && -t 0 && "$DRY_RUN" -eq 0 ]]; then
  read -r -p "Data-plane proxy hostname (e.g. kaze.example.com): " PROXY_HOST
fi

if [[ -z "$API_DOMAIN" || -z "$PROXY_HOST" ]]; then
  echo "Error: --api-domain and --proxy-host are required." >&2
  exit 2
fi

if ! [[ "$PROXY_PORT" =~ ^[0-9]+$ ]] || (( PROXY_PORT < 1 || PROXY_PORT > 65535 )); then
  echo "Error: --proxy-port must be an integer between 1 and 65535." >&2
  exit 2
fi

if ! [[ "$API_DOMAIN" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]] || ! [[ "$PROXY_HOST" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$ ]]; then
  echo "Error: hostnames must contain only letters, digits, dots, and hyphens." >&2
  exit 2
fi

if ! [[ "$WORKER_NAME" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then
  echo "Error: --worker-name must match ^[a-z0-9][a-z0-9-]{0,62}$." >&2
  exit 2
fi

if ! [[ "$D1_NAME" =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
  echo "Error: --d1-name must match ^[A-Za-z0-9._-]{1,64}$." >&2
  exit 2
fi

if [[ -n "$D1_ID" ]] && ! [[ "$D1_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$ ]]; then
  echo "Error: --d1-id must be a valid UUID." >&2
  exit 2
fi

if ! [[ "$CALLER_NAME" =~ ^[A-Za-z0-9._-]{2,64}$ ]]; then
  echo "Error: --caller-name must match ^[A-Za-z0-9._-]{2,64}$." >&2
  exit 2
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Error: node (>=26 recommended) is required." >&2
  exit 1
fi

CONTROL_PLANE_URL="https://${API_DOMAIN}"
WRANGLER_LOCAL="${REPO_ROOT}/control-plane/wrangler.local.toml"

if [[ "$DRY_RUN" -eq 1 ]]; then
  cat <<EOF
[dry-run] kaze bootstrap plan:
  1. Preflight: verify node ($(node -v)), wrangler login, and curl (umask 077).
  2. Keygen (idempotent, chmod 700/600, never printed; fails if Ed25519 keypair is half-missing):
     - ${BOOTSTRAP_DIR}/ed25519-private.b64 (PKCS#8 -> Worker secret ED25519_PRIVATE_KEY_B64)
     - ${BOOTSTRAP_DIR}/ed25519-public.b64  (32-byte raw -> home node KAZE_ED25519_PUBKEY_B64)
     - ${BOOTSTRAP_DIR}/master-pepper.secret
     - ${BOOTSTRAP_DIR}/node-sync.secret
     - ${BOOTSTRAP_DIR}/admin.secret
     - ${BOOTSTRAP_DIR}/admin-ui.password
  3. Cloudflare D1: create or reuse "${D1_NAME}"${D1_ID:+ (id=${D1_ID})}, write gitignored ${WRANGLER_LOCAL}, apply migrations (0001_init.sql, 0002_traffic_events.sql).
  4. Cloudflare Worker "${WORKER_NAME}": upload 4 secrets via stdin (wrangler secret put) and deploy to ${CONTROL_PLANE_URL}.
  5. Seed initial caller "${CALLER_NAME}" via POST ${CONTROL_PLANE_URL}/internal/admin/callers (curl -K temp 0600 header file, zero argv secrets) -> save token to ~/.config/kaze/token (0600) and ~/.config/kaze/config.json (0600).
  6. Generate deploy/docker/home/.env and deploy/docker/vps/.env for relay ${PROXY_HOST}:${PROXY_PORT}.
  7. Smoke check: ${REPO_ROOT}/cli/bin/kaze status.
[dry-run] Complete — zero files written and zero remote changes made.
EOF
  exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
  echo "Error: curl is required." >&2
  exit 1
fi

WRANGLER_CMD=(npx --prefix "${REPO_ROOT}/control-plane" wrangler)
if ! "${WRANGLER_CMD[@]}" whoami >/dev/null 2>&1; then
  echo "Error: wrangler is not authenticated. Run 'npx --prefix control-plane wrangler login' first." >&2
  exit 1
fi

mkdir -p "$BOOTSTRAP_DIR"
chmod 700 "$BOOTSTRAP_DIR"

# Idempotent secret & Ed25519 key generation (never overwrites existing files, never prints secrets)
node - "$BOOTSTRAP_DIR" <<'NODE_EOF'
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const dir = process.argv[2];

function ensureFile(name, producer) {
  const full = path.join(dir, name);
  if (fs.existsSync(full)) return;
  const value = producer();
  fs.writeFileSync(full, `${value}\n`, { mode: 0o600 });
  fs.chmodSync(full, 0o600);
}

const privPath = path.join(dir, 'ed25519-private.b64');
const pubPath = path.join(dir, 'ed25519-public.b64');
const hasPriv = fs.existsSync(privPath);
const hasPub = fs.existsSync(pubPath);
if (hasPriv !== hasPub) {
  console.error(
    `Error: partial Ed25519 keypair in ${dir} (private=${hasPriv}, public=${hasPub}). Refusing to regenerate and orphan deployed keys.`,
  );
  process.exit(1);
}
if (!hasPriv && !hasPub) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32);
  fs.writeFileSync(privPath, `${Buffer.from(pkcs8).toString('base64')}\n`, { mode: 0o600 });
  fs.writeFileSync(pubPath, `${Buffer.from(rawPub).toString('base64url')}\n`, { mode: 0o600 });
  fs.chmodSync(privPath, 0o600);
  fs.chmodSync(pubPath, 0o600);
}

for (const file of ['master-pepper.secret', 'node-sync.secret', 'admin.secret', 'admin-ui.password']) {
  ensureFile(file, () => crypto.randomBytes(32).toString('base64url'));
}
NODE_EOF

if [[ -z "$D1_ID" ]]; then
  echo "Creating Cloudflare D1 database '${D1_NAME}'..."
  D1_OUT=$("${WRANGLER_CMD[@]}" d1 create "$D1_NAME" 2>&1 || true)
  D1_ID=$(printf '%s\n' "$D1_OUT" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n1 || true)
  if [[ -z "$D1_ID" ]]; then
    echo "Could not parse D1 UUID automatically. Pass --d1-id <uuid> from 'wrangler d1 list'." >&2
    exit 1
  fi
fi

cat > "$WRANGLER_LOCAL" <<EOF
name = "${WORKER_NAME}"
main = "src/index.ts"
compatibility_date = "2026-01-01"

routes = [
  { pattern = "${API_DOMAIN}", custom_domain = true }
]

[vars]
PROXY_HOST = "${PROXY_HOST}"
PROXY_PORT = "${PROXY_PORT}"
CONTROL_PLANE_URL = "${CONTROL_PLANE_URL}"

[[d1_databases]]
binding = "DB"
database_name = "${D1_NAME}"
database_id = "${D1_ID}"
migrations_dir = "migrations"
EOF
chmod 600 "$WRANGLER_LOCAL"

echo "Applying D1 migrations..."
(cd "${REPO_ROOT}/control-plane" && npx wrangler d1 migrations apply "$D1_NAME" --remote --config "$WRANGLER_LOCAL")

echo "Deploying Worker '${WORKER_NAME}'..."
(cd "${REPO_ROOT}/control-plane" && npx wrangler deploy --config "$WRANGLER_LOCAL")

echo "Uploading 4 Worker secrets via stdin..."
put_secret() {
  local name="$1"
  local file="$2"
  tr -d '\r\n' < "$file" | (cd "${REPO_ROOT}/control-plane" && npx wrangler secret put "$name" --config "$WRANGLER_LOCAL")
}
put_secret ED25519_PRIVATE_KEY_B64 "${BOOTSTRAP_DIR}/ed25519-private.b64"
put_secret MASTER_PEPPER "${BOOTSTRAP_DIR}/master-pepper.secret"
put_secret NODE_SYNC_SECRET "${BOOTSTRAP_DIR}/node-sync.secret"
put_secret ADMIN_SECRET "${BOOTSTRAP_DIR}/admin.secret"

echo "Seeding initial caller '${CALLER_NAME}'..."
KAZE_CFG_DIR="${HOME}/.config/kaze"
mkdir -p "$KAZE_CFG_DIR"
chmod 700 "$KAZE_CFG_DIR"

CURL_CFG="$(mktemp "${BOOTSTRAP_DIR}/.curl-auth.XXXXXX")"
trap 'rm -f "$CURL_CFG"' EXIT
chmod 600 "$CURL_CFG"
printf 'header = "Authorization: Bearer %s"\n' "$(tr -d '\r\n' < "${BOOTSTRAP_DIR}/admin.secret")" > "$CURL_CFG"

SEED_BODY="$(node -e 'process.stdout.write(JSON.stringify({ name: process.argv[1] }))' "$CALLER_NAME")"
SEED_RESP=$(curl -fsS -K "$CURL_CFG" -X POST "${CONTROL_PLANE_URL}/internal/admin/callers" \
  -H "Content-Type: application/json" \
  --data-raw "$SEED_BODY")
rm -f "$CURL_CFG"

TOKEN_VAL=$(printf '%s' "$SEED_RESP" | node -e 'const d=JSON.parse(require("fs").readFileSync(0,"utf8")); if(!d.api_token) process.exit(1); process.stdout.write(d.api_token);')
printf '%s\n' "$TOKEN_VAL" > "${KAZE_CFG_DIR}/token"
chmod 600 "${KAZE_CFG_DIR}/token"
unset TOKEN_VAL SEED_RESP

cat > "${KAZE_CFG_DIR}/config.json" <<EOF
{
  "api_url": "${CONTROL_PLANE_URL}",
  "token_file": "${KAZE_CFG_DIR}/token"
}
EOF
chmod 600 "${KAZE_CFG_DIR}/config.json"

PUBKEY_VAL="$(tr -d '\r\n' < "${BOOTSTRAP_DIR}/ed25519-public.b64")"
cat > "${REPO_ROOT}/deploy/docker/home/.env" <<EOF
KAZE_AGENT_IMAGE=ghcr.io/red4711/kaze-agent:latest
KAZE_CONTROL_PLANE_URL=${CONTROL_PLANE_URL}
KAZE_ED25519_PUBKEY_B64=${PUBKEY_VAL}
KAZE_NODE_SYNC_SECRET_HOST_FILE=${BOOTSTRAP_DIR}/node-sync.secret
KAZE_TLS_DIR=./tls
KAZE_UPSTREAM_DNS=1.1.1.1:53
KAZE_SYNC_INTERVAL_SEC=10
KAZE_MAX_STALE_SEC=300
EOF
chmod 600 "${REPO_ROOT}/deploy/docker/home/.env"

cat > "${REPO_ROOT}/deploy/docker/vps/.env" <<EOF
KAZE_PROXY_HOST=${PROXY_HOST}
KAZE_PROXY_PORT=${PROXY_PORT}
KAZE_WG_PORT=51890
EOF
chmod 600 "${REPO_ROOT}/deploy/docker/vps/.env"

echo "Running kaze status smoke check..."
"${REPO_ROOT}/cli/bin/kaze" status || true

cat <<EOF

Bootstrap complete!
  - Local secrets saved in: ${BOOTSTRAP_DIR} (chmod 700)
  - Caller CLI config saved in: ${KAZE_CFG_DIR}/config.json (chmod 600)
  - Next steps:
      1. Point DNS-only (grey-cloud) A record ${PROXY_HOST} -> your VPS IP.
      2. On VPS (see deploy/docker/vps/README.md):
         cd deploy/docker/vps
         cp haproxy.cfg.tmpl haproxy.cfg
         cp wg-kaze.conf.tmpl wg-kaze.conf && chmod 600 wg-kaze.conf
         # Fill WireGuard keys in wg-kaze.conf, keep generated .env, then:
         docker compose up -d
      3. On Home node (see deploy/docker/home/README.md and docs/tls-automation.md):
         cd deploy/docker/home
         cp gost.yml.tmpl gost.yml
         cp nftables.conf.tmpl nftables.conf
         cp wg0.conf.tmpl wg0.conf && chmod 600 wg0.conf
         # Fill WireGuard keys/VPS IP + TLS cert in ./tls/, keep generated .env, then:
         docker compose up -d
EOF
