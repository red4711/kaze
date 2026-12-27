# TLS Certificate Automation (Profile A & Profile C)

Public proxy transport in `kaze` is strictly **TLS-to-proxy (`https://user:pass@host:port`)** with a publicly trusted Let's Encrypt certificate.

**Hard invariant:** TLS private keys (`privkey.pem`) MUST live **exclusively on the home node** and NEVER be copied to the VPS relay. Choose one of the three methods below.

---

## Method 1 — Automated DNS-01 via `acme.sh` (Recommended Default)

Works even when port `:80` on your VPS is occupied by another reverse proxy or closed, and supports 150+ DNS providers (Cloudflare, Route 53, DigitalOcean, Porkbun, etc.).

1. Create a tightly scoped DNS API token limited strictly to **one zone** (`Zone:DNS:Edit` on `example.com` only — never an account-wide token).
2. Store the token in a `0600` file on the home node (or `systemd-creds` / Docker secret).
3. Issue an EC-384 certificate and install the reload hook:

```bash
export CF_Token="$(cat /etc/kaze/cf-dns.token)"
acme.sh --issue --dns dns_cf --keylength ec-384 -d kaze.example.invalid

# Systemd home node:
acme.sh --install-cert -d kaze.example.invalid --ecc \
  --fullchain-file /etc/kaze/tls/fullchain.pem \
  --key-file /etc/kaze/tls/privkey.pem \
  --reloadcmd "/usr/local/sbin/kaze-acme-renew-hook.sh"

# Docker Compose home node:
acme.sh --install-cert -d kaze.example.invalid --ecc \
  --fullchain-file /path/to/kaze/deploy/docker/home/tls/fullchain.pem \
  --key-file /path/to/kaze/deploy/docker/home/tls/privkey.pem \
  --reloadcmd "chown 65532:65532 /path/to/kaze/deploy/docker/home/tls/*.pem && chmod 0640 /path/to/kaze/deploy/docker/home/tls/*.pem && docker compose -f /path/to/kaze/deploy/docker/home/docker-compose.yml restart gost"
```

---

## Method 2 — Automated HTTP-01 via VPS `:80` (Zero DNS API Tokens)

If port `80/tcp` on your VPS is free (not used by another ACME terminator), you can forward only `/.well-known/acme-challenge/` over WireGuard to the home node so **zero DNS API tokens** exist on the home node.

1. Add an HTTP-01 frontend/backend on VPS HAProxy forwarding `path_beg /.well-known/acme-challenge/` to `10.200.0.2:8080` over WireGuard.
2. Allow `10.200.0.1 -> 10.200.0.2:8080` in the home node's `nftables` `input` chain.
3. Run `acme.sh --issue --standalone --httpport 8080 --keylength ec-384 -d kaze.example.invalid` on the home node with the same `--install-cert` + `--reloadcmd` hook as Method 1.

*(Note: If another reverse proxy on your VPS already owns `/.well-known/acme-challenge/` on `:80`, use Method 1 or Method 3 instead.)*

---

## Method 3 — Manual Zero-Token DNS-01 + Expiry Monitoring

If you prefer **zero long-lived DNS API tokens** on the home node and VPS `:80` is unavailable:

1. Request a manual DNS-01 challenge:
   ```bash
   acme.sh --issue --dns --yes-I-know-dns-manual-mode-enough-go-ahead-please \
     --keylength ec-384 -d kaze.example.invalid
   ```
2. Add the printed `_acme-challenge.kaze.example.invalid` `TXT` record in your DNS console, wait for propagation, and complete issuance:
   ```bash
   acme.sh --renew --yes-I-know-dns-manual-mode-enough-go-ahead-please \
     --ecc -d kaze.example.invalid
   ```
3. Delete the temporary `_acme-challenge` `TXT` record immediately after issuance.
4. Pair with a calendar reminder or cron check (`openssl x509 -checkend 1209600 -noout -in /etc/kaze/tls/fullchain.pem`) pinging `KAZE_HC_DRIFT_URL/fail` when `<14` days remain.
