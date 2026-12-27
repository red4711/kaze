# Profile C — Hardened Homelab VLAN Isolation (Reference Guide)

Profile C is an optional, maximum-isolation topology for operators running a hypervisor (such as Proxmox VE) and a VLAN-capable router/firewall (such as OPNsense or pfSense). It adds a **Layer-3 router firewall** on top of `kaze-agent` (Layer 1) and in-guest `nftables` (Layer 2) so even a compromised proxy guest has zero L2 adjacency to your management LAN.

---

## Topology Summary

- **Dedicated unprivileged guest (LXC or VM):** 1 vCPU, 512 MB RAM, 4 GiB disk, **no `tailscaled` installed**, **no SSH daemon required** (manage via hypervisor console/exec).
- **Isolated VLAN subnet (example: `192.168.100.0/24`, gateway `192.168.100.1`, guest `192.168.100.10/24`):**
  - Eliminates flat-LAN L2 bypass where guests on your primary LAN can reach your hypervisor, router GUI, or NAS without traversing router firewall rules.
  - Exits directly via home WAN outbound SNAT (do not place `kaze` behind a commercial VPN gateway).
- **Dedicated WireGuard tunnel (`wg0`, `10.200.0.2/30 <-> 10.200.0.1/30`):** Outbound `PersistentKeepalive = 25` to your VPS relay (`192.0.2.10:51890/udp`), `Table = off` so target traffic exits through the VLAN default route (home WAN).

---

## Router Firewall Policy (OPNsense / pfSense)

Create an explicit, fail-closed rule set on the isolated VLAN interface (evaluated top-down, `quick` / first-match, `keep state`):

| Order | Action | Proto | Source | Destination | Port | Purpose |
|---|---|---|---|---|---|---|
| 1 | **Pass** | UDP/TCP | VLAN net | `192.168.100.1` (VLAN gw) | `53` | Local DNS resolution only |
| 2 | **Pass** | UDP | VLAN net | `192.0.2.10` (VPS public IP) | `51890` | Outbound WireGuard tunnel to VPS relay |
| 3 | **Block + Log** | Any | VLAN net | RFC1918 + `100.64.0.0/10` alias | Any | Block all LAN & Tailnet/CGNAT destinations |
| 4 | **Block + Log** | Any | VLAN net | `(self)` / This Firewall | Any | Block router management GUI/SSH/API |
| 5 | **Block + Log** | Any | VLAN net | `169.254.0.0/16` | Any | Block link-local / cloud metadata |
| 6 | **Block + Log** | Any | VLAN net | Special-use IPv4 alias (`0/8`, `127/8`, `192.0.0/24`, `192.0.2/24`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`) | Any | Mirror Layer-1/Layer-2 special-use IPv4 blocks |
| 7 | **Pass** | TCP | VLAN net | `!RFC1918_CGNAT` | `443` | Public HTTPS egress (plus `kaze-api` sync) |
| 8 | **Pass** *(optional)* | TCP | VLAN net | `!RFC1918_CGNAT` | `80` | Public HTTP egress (gated per-lease by `kaze-agent`) |
| 9 | **Block + Log** | IPv6 Any | VLAN net | Any | Any | Block IPv6 egress if operating IPv4-only |
| 10 | **Block + Log** | Any | VLAN net | Any | Any | Fail-closed catch-all (blocks SMTP/SSH/RDP/arbitrary ports) |

*(Tip: If your router has floating rules evaluated ahead of interface rules, place rules 1–6 ahead of any broad allow rules, and flush existing firewall states for the VLAN subnet after rule edits.)*

---

## Guest Services & Polkit Kill-Switch

1. Install systemd units and scripts from [`../deploy/systemd/home/`](../deploy/systemd/home/):
   - `/etc/systemd/system/gost.service`
   - `/etc/systemd/system/kaze-agent.service`
   - `/usr/local/sbin/kaze-acme-renew-hook.sh`
   - `/usr/local/bin/verify-listeners.sh`
2. Configure `KAZE_NODE_SYNC_SECRET_FILE=/etc/kaze/node-sync.secret` (`chmod 0400`, owned by `kaze:kaze`) rather than putting the sync secret directly into environment files.
3. Grant the unprivileged `kaze` user narrow polkit permission to stop/start **only** `gost.service` when `kill_switch` transitions (`/etc/polkit-1/rules.d/50-kaze-gost.rules`):

```javascript
polkit.addRule(function(action, subject) {
  if (
    action.id === "org.freedesktop.systemd1.manage-units" &&
    action.lookup("unit") === "gost.service" &&
    subject.user === "kaze"
  ) {
    return polkit.Result.YES;
  }
});
```

4. Set `KAZE_KILL_SWITCH_CMD="systemctl stop gost.service"` and `KAZE_KILL_SWITCH_RECOVER_CMD="systemctl start gost.service"` in `/etc/kaze/agent.env`.
5. Run the post-deploy listener check on the guest to prove zero extra sockets are exposed:

```bash
WG_TUN_IP=10.200.0.2 PROXY_PORT=8443 /usr/local/bin/verify-listeners.sh
```
