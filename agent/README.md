# `kaze-agent`

Loopback-only Go static sidecar (`CGO_ENABLED=0`, Go stdlib only) implementing the GOST v3.3.0
HTTP plugin contracts for `kaze`:

- `POST /gost/auth` — Ed25519 v1 short-lived lease verification, revocation check, fail-closed staleness & kill-switch enforcement, bounded TTL policy cache.
- `POST /gost/resolver` — post-DNS SSRF filter rejecting all private/CGNAT/loopback/link-local/ULA/NAT64/IPv4-mapped ranges with strict all-clean DNS-rebinding rejection.
- `POST /gost/bypass` — per-lease port (`443` default, optional `80`) and domain allowlist enforcement using GOST v3.3.0 default `whitelist: false` polarity (`{"ok": true}` = block, `{"ok": false}` = allow).
- `GET /healthz` — scrubbed JSON status (`ok`, `kill_switch`, `sync_version`, `sync_age_seconds`, `stale`, `cached_leases`).
- Control-plane sync loop (`GET /internal/sync?since_version=<N>`) with `304 Not Modified` support and rising/falling-edge kill-switch shell hooks.
- Optional HTTPS-only two-URL `healthchecks.io` reporter (scrubbed counters only, zero IPs or secrets).

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `KAZE_LISTEN_ADDR` | `127.0.0.1:8081` | Loopback HTTP bind address (refuses non-loopback unless `KAZE_ALLOW_NON_LOOPBACK=1`) |
| `KAZE_CONTROL_PLANE_URL` | *(required)* | Control-plane base URL (e.g. `https://kaze-api.example.invalid`) |
| `KAZE_NODE_SYNC_SECRET` | *(required*)* | Bearer secret for `GET /internal/sync` (or use `KAZE_NODE_SYNC_SECRET_FILE`) |
| `KAZE_NODE_SYNC_SECRET_FILE` | *(optional)* | Path to secret file (`0600`/`0400`, or `/run/secrets/*`); preferred over env |
| `KAZE_ED25519_PUBKEY_B64` | *(required)* | 32-byte raw or 44-byte SPKI DER Ed25519 public key (base64 or base64url) |
| `KAZE_SYNC_INTERVAL_SEC` | `10` | Sync poll interval in seconds |
| `KAZE_MAX_STALE_SEC` | `300` | Maximum sync age before failing closed |
| `KAZE_UPSTREAM_DNS` | *(system)* | Optional upstream DNS resolver (`host:port`, e.g. `192.0.2.53:53`) |
| `KAZE_KILL_SWITCH_CMD` | *(none)* | Optional `sh -c` command run on `kill_switch` `false -> true` |
| `KAZE_KILL_SWITCH_RECOVER_CMD` | *(none)* | Optional `sh -c` command run on `kill_switch` `true -> false` |
| `KAZE_HC_LIVENESS_URL` | *(none)* | Optional `https://` Healthchecks.io liveness ping URL |
| `KAZE_HC_DRIFT_URL` | *(none)* | Optional `https://` Healthchecks.io drift URL (appends `/fail` on stale sync) |
| `KAZE_HC_INTERVAL_SEC` | `300` | Healthchecks.io ping interval in seconds |

## Build & Test

```bash
go test -race -v ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o /tmp/kaze-agent ./cmd/kaze-agent
```
