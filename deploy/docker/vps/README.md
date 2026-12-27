# Profile A — VPS Blind L4 Relay (Docker Compose)

Runs a dedicated `wireguard` server (`10.200.0.1/30`, `:51890/udp`) and `haproxy:2.8-alpine` (`:8443/tcp`, TLS SNI passthrough) on any small Linux VPS. The VPS forwards raw encrypted TLS bytes to the home node and holds **zero TLS private keys, zero Ed25519 keys, and zero proxy credentials**.

## Quick Setup

1. Copy the shipped templates on your VPS (if `scripts/bootstrap.sh` already generated `.env`, keep it instead of overwriting):
   ```bash
   [ -f .env ] || { cp .env.example .env && chmod 600 .env; }
   cp haproxy.cfg.tmpl haproxy.cfg
   cp wg-kaze.conf.tmpl wg-kaze.conf && chmod 600 wg-kaze.conf
   ```
2. Edit `.env` (`KAZE_PROXY_HOST`, `KAZE_PROXY_PORT`, `KAZE_WG_PORT`) and `wg-kaze.conf` (VPS private key, home node public key, and shared preshared key).
3. Open only `${KAZE_PROXY_PORT:-8443}/tcp` and `${KAZE_WG_PORT:-51890}/udp` in your VPS firewall, and point a **DNS-only (grey-cloud)** `A` record for `${KAZE_PROXY_HOST}` to your VPS IPv4.
4. Validate HAProxy configuration syntax before starting:
   ```bash
   docker compose run --rm --no-deps haproxy haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg
   ```
5. Start the relay:
   ```bash
   docker compose up -d
   docker compose logs -f haproxy
   ```
