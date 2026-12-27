# Profile B — Zero-VPS Tailscale Funnel

If you do not want to rent a VPS and accept a `*.ts.net` proxy hostname, you can expose `kaze` publicly over Tailscale Funnel using `--tls-terminated-tcp=443`.

## Trade-Offs vs. Profile A (VPS L4 Relay)

| Property | Profile A (VPS L4 Relay) | Profile B (Tailscale Funnel) |
|---|---|---|
| Custom domain | Yes (`proxy.example.com:8443`) | No (`<node>.example.ts.net:443`) |
| Tailnet name visibility | Hidden | Visible in proxy URL (`*.ts.net`) |
| Bandwidth caps | VPS quota (e.g., 1–10 TiB/mo) | Subject to unpublished Funnel throttling |
| Tailnet air-gap | Strict (`tailscaled` absent) | Weaker (`tailscaled` co-located; mitigated by UID `nftables`) |
| Extra VPS cost | ~$2–$5/mo | $0 |

## Setup

1. Create a dedicated system user `kaze` (`useradd --system --no-create-home --shell /usr/sbin/nologin kaze`).
2. Install `gost` v3.3.0 and `kaze-agent` (see `../systemd/home/`).
3. Copy `gost-funnel.yml.tmpl` to `/etc/gost/gost.yml` (binds `127.0.0.1:8443` with `listener.type: tcp`).
4. Load the UID-scoped Layer-2 `nftables` SSRF filter (`nftables-uid.conf.tmpl`) so the `kaze` user cannot dial RFC1918 or Tailnet (`100.64.0.0/10`) addresses even on DNS rebinding:
   ```bash
   sudo nft -f /etc/nftables.d/kaze-uid.conf
   ```
5. Enable Tailscale Funnel on your tailnet ACLs for this node, then publish TCP 443 with TLS terminated by Funnel:
   ```bash
   sudo tailscale funnel --bg --tls-terminated-tcp=443 tcp://127.0.0.1:8443
   ```
6. Set `PROXY_HOST = "<node>.example.ts.net"` and `PROXY_PORT = "443"` in your Cloudflare Worker (`wrangler.local.toml`) and redeploy.
