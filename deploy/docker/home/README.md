# Profile A — Home Node (Docker Compose)

Runs `wireguard`, a one-shot `netfilter-init` container (`nftables` Layer-2 SSRF block inside the shared container netns), `gost` v3.3.0, and `kaze-agent` on any Linux host, Raspberry Pi (`arm64`), NAS, or mini-PC with **zero inbound router ports**.

## Quick Setup

1. Prepare local config files (never commit them). If `scripts/bootstrap.sh` already generated `.env`, **do not overwrite it**:
   ```bash
   [ -f .env ] || { cp .env.example .env && chmod 600 .env; }
   cp gost.yml.tmpl gost.yml
   cp nftables.conf.tmpl nftables.conf
   cp wg0.conf.tmpl wg0.conf && chmod 600 wg0.conf
   ```
2. Place `NODE_SYNC_SECRET` in `./node-sync.secret` (`chmod 600`), or keep the path generated in `.env` by `scripts/bootstrap.sh`.
3. Obtain a Let's Encrypt certificate for your proxy hostname (see `../../../docs/tls-automation.md`) and place `fullchain.pem` + `privkey.pem` in `./tls/` readable by UID `65532` (never copy private keys to the VPS).
4. Edit `.env`, `nftables.conf` (`UPSTREAM_DNS_IP`, `VPS_PUBLIC_IP`, `WG_UDP_PORT`), and `wg0.conf`.
5. Launch the stack:
   ```bash
   docker compose up -d
   docker compose logs -f kaze-agent
   ```

## Security Properties & Operational Notes

- **Zero host firewall mutation:** `netfilter-init` runs once with `NET_ADMIN` inside the `wireguard` container network namespace, scoped strictly to `table inet kaze_filter` (without flushing WireGuard rules), and allows Docker's embedded resolver (`127.0.0.11:53`) for `kaze-agent` while blocking all RFC1918/CGNAT/loopback/metadata/IPv6 SSRF destinations.
- **Zero Docker socket:** `kaze-agent` shares `pid: "service:gost"` as non-root UID `65532` and sends `SIGTERM` directly to PID 1 (`gost`) on kill-switch activation, severing active tunnels while Docker restarts `gost` cleanly and `kaze-agent` blocks all new auth until `kill_switch` is cleared.
- **Container recreation & kill-switch recovery caveat:**
  - If the `wireguard` container is recreated (creating a fresh network namespace), run `docker compose up -d --force-recreate netfilter-init gost kaze-agent` so `nftables` rules and shared namespaces re-attach cleanly.
  - After a global kill-switch restarts `gost` (creating a fresh PID namespace), run `docker compose restart kaze-agent` once `kill_switch` is disabled so future kill-switch signals target the new `gost` PID 1.
- **Loopback plugin isolation:** `kaze-agent` binds strictly `127.0.0.1:8081` inside the shared netns.
- **Optional plain HTTP CONNECT listener (`:3128`):** TLS-to-proxy (`:8443`) is the default and preferred transport. If you have a client or solver that only sends plain HTTP `CONNECT` (without outer TLS), uncomment `kaze-http-proxy` in `gost.yml`, allow `tcp dport { 8443, 3128 }` in `nftables.conf`, enable the matching `:3128` relay on the VPS, and set `PROXY_HTTP_PORT = "3128"` in your Worker config. It enforces identical lease auth, TTL, revocation, kill-switch, port-443, and SSRF controls; outer `Proxy-Authorization` headers travel in cleartext on `:3128`, mitigated by short TTLs and immediate revocation.
