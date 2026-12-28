# VexTunnel Domain, SSL & Access Setup Guide

VexTunnel keeps its Subscription Portal strictly bound to `127.0.0.1:8088` (returning `404` on `/`) so your portal is never exposed on `0.0.0.0:8088`. Run `sudo vex` → Option **15 (`Domain, SSL & Access Setup`)** to inspect all listeners (`WSS`, `WS`, `DirectSSH`), switch access modes, change ports in 1 step, or rotate certificates with live port-conflict checks and crash-proof health-verified rollback.

---

## 1. Option 15 Flat Menu Overview

```text
1. Setup / Switch Access Mode (Direct IP, Let's Encrypt, Cloudflare CDN, Zero Trust)
2. Change Listener Ports (1-Step WS / WSS Port Editor & 3X-UI Co-existence)
3. Update Domain or Sub Link URL Only
4. Update SSL Certificates (Let's Encrypt / Cloudflare Origin / Disk)
5. Configure VLESS Engine (Enable / WS Path / Transports)
6. Manage Cloudflare Tunnel (Install / Replace Token / Uninstall)
7. Manage Named Inbounds (Add / Edit / Protocols / Toggle / Delete Multi-Port)
0. Back
```

All prompts support **`0` / `q` / `cancel`** to abort cleanly, auto-normalize pasted domains (`https://vpn.example.com/` → `vpn.example.com`) and URLs (`sub.example.com` → `https://sub.example.com`), and verify daemon health (`systemctl show` + `/v1/health` over `admin.sock`) with automatic rollback and exact `journalctl` error reporting if a restart ever fails.

---

## 2. Access Modes (`Option 15 -> 1`)

| Mode | Choice | Sub Link Path | Portal Exposure | Best For |
| :--- | :--- | :--- | :--- | :--- |
| **Domain + Let's Encrypt** | `15 -> 1 -> 1` | `https://<domain>[:port]/sub/<token>` | In-process `/sub/` on `wss` (`expose_via_ingress: true`) | Direct VPS HTTPS on `:443` or custom port |
| **Cloudflare CDN (Orange Cloud)** | `15 -> 1 -> 2` | `https://<domain>[:port]/sub/<token>` | In-process `/sub/` on `wss` (`expose_via_ingress: true`) | Proxied WSS on `443/2053/2083/2087/2096/8443` + Origin Cert |
| **Cloudflare Zero Trust Tunnel** | `15 -> 1 -> 3` | `https://sub.<domain>/sub/<token>` | Loopback `127.0.0.1:8088` via `cloudflared` (`expose_via_ingress: false`) | Decoupled `/sub/` portal + dedicated WS/WSS port for VPN |
| **Direct IP Only (No Domain)** | `15 -> 1 -> 4` | `http://<VPS_IP>[:port]/sub/<token>` or `127.0.0.1:8088` | Plain WS port or localhost-only | Testing or IP-only servers without a domain |

- **Live Pre-Flight Port Conflict Checks:** Modes `1` & `2` probe your chosen WSS port via `ss` (with pure-Go TCP4 fallback) **before** asking for SSL certificates. If another service (e.g. `xray`, `nginx`, `caddy`) owns `:443`, VexTunnel reports the owning process/PID and suggests immediately usable free Cloudflare HTTPS ports (`2053`, `2083`, `2087`, `2096`, `8443`).
- **Zero-Listener Guard:** VexTunnel refuses to save a configuration with `0` enabled VPN listeners. In Zero Trust mode (`15 -> 1 -> 3`), `cloudflared` serves `/sub/` links only, so VexTunnel prompts to enable HTTPS/WSS (`[Y/n]`, default Yes) or requires an active WS port with an explicit confirmation warning.

---

## 3. 1-Step Port Editing & 3X-UI / Nginx Co-existence (`Option 15 -> 2`)

Use `sudo vex` → **15** → **2 (`Change Listener Ports`)** without re-entering domains or SSL certificates:

1. **Change WSS (HTTPS/TLS) Port (`15 -> 2 -> 1`):**
   - Updates only the primary `wss` listener non-destructively (preserving any secondary named inbounds), keeps your existing `TLSCertFile` and `TLSKeyFile`, checks port availability live (suggesting free Cloudflare ports on conflict), updates `portal.public_port`, automatically rewrites `portal.public_base_url` in Single-Domain mode (`https://<host>` for `:443`, `https://<host>:<port>` for non-443), and syncs Fail2ban + Firewall (`ufw` auto-synced when active, otherwise prompted `[Y/n]`).
2. **Change or Toggle Plain WS (HTTP) Port (`15 -> 2 -> 2`):**
   - Updates or toggles the primary `ws` listener off `:80` to `:8080`/`:8880` (with live conflict check) or disables Plain WS completely to free `:80` for 3X-UI/Nginx when an active WSS listener is already running, without touching secondary named inbounds. Disabling the last active VPN listener is hard-blocked.

---

## 4. Named Multi-Port Inbounds & Per-User Binding (`Option 15 -> 7` & CLI)

VexTunnel `v2.9.0+` supports up to `32` named ingress listeners (`wss`, `ws`, `direct_ssh`) managed via `sudo vex` → **15 → 7 (`Manage Named Inbounds`)** or the scriptable root CLI (`vextunnel cli inbounds`):

- **Per-Inbound Overrides & Shared TLS:** Each inbound can define `id` (slug matching `^[a-z0-9][a-z0-9_-]{0,31}$`), `label`, `protocols`, `ws_path`, `public_host`, and `sni`. Secondary `wss` inbounds that omit `tls_cert_file`/`tls_key_file` automatically inherit the primary `wss` keypair via a deduplicated `certReloader`. Setting `protocols: ["vless_ws"]` explicitly on a `ws` inbound enables plain VLESS WS on that port without turning on global `vless.allow_ws_plain`.
- **Stealth Control-Plane Isolation:** `expose_web_admin` is valid only on `wss` and defaults to `true` strictly on the single primary `wss` inbound (`portal.public_port`, else first enabled `wss`). Secondary inbounds added via CLI/TUI default to stealth `404` for both WebAdmin secret paths and `/sub/<token>` unless explicitly enabled with `-expose-portal` / `-expose-webadmin`.
- **Fail-Closed Per-User & Per-Plan Binding:** Bind users or saved plans to specific inbound IDs (`""` = All Enabled Inbounds; non-empty = strictly fail-closed anti-port-hopping enforcement across VLESS and SSH). Rejected hops on disallowed inbounds do not trigger `fail2ban` bans (`event=ssh_session_denied` / `event=vless_session_denied`), do not consume `start_after_first_use`, and narrowing a user's `allowed_inbounds` selectively kicks only disallowed live sessions (`KickDisallowedInbounds`). `/sub/<token>` endpoints, Telegram Bot configs, and CLI copy blocks filter strictly to each user's allowed inbounds.

```bash
# List named inbounds (with live session & bound-user counts when daemon is running)
sudo vextunnel cli inbounds list

# Add a secondary Cloudflare CDN WSS inbound (inherits primary WSS cert, stealth 404 for portal/WebAdmin)
sudo vextunnel cli inbounds add \
  -id cf-2053 -port 2053 -mode wss -label "CF CDN 2053" \
  -protocols vless_ws -ws-path /cf-ws -sync-firewall

# Move an inbound port and prune the vacated TCP port on UFW-active hosts (no-op on iptables-only hosts)
sudo vextunnel cli inbounds update cf-2053 -port 2083 -sync-firewall -prune-ufw

# Disable, re-enable, or remove an inbound
sudo vextunnel cli inbounds disable cf-2053
sudo vextunnel cli inbounds enable cf-2053
sudo vextunnel cli inbounds remove cf-2053 -sync-firewall -prune-ufw

# Bind users to specific inbounds (or "all" to restore unrestricted access)
sudo vextunnel cli users create -username alice -protocols vless_ws -inbounds cf-2053 -quota-gb 50 -days 30
sudo vextunnel cli users update alice -inbounds wss-443,cf-2053
sudo vextunnel cli users update alice -inbounds all

# Audit per-inbound TLS certs, SNI SAN coverage, and orphaned/disabled user & plan bindings
sudo vextunnel doctor
```

> **Zero-Breakage `v2.8.0 → v2.9.0` Upgrade:** Existing `config.json` listeners without an explicit `id` automatically derive deterministic `<mode>-<port>` slugs (e.g. `wss-443`, `ws-80`, `ssh-2222`), SQLite auto-migrates to Schema `v5`, and all existing users and saved plans default to `allowed_inbounds = ""` (All Enabled Inbounds) while primary `ModeWSS` keeps existing WebAdmin/portal ingress behavior.

---

## 5. Day-2 Maintenance (`Option 15 -> 3 / 4 / 5 / 6`)

- **Update Domain or Sub Link URL Only (`15 -> 3`):** Change `VPN Host` or `Sub Link URL` without touching `cloudflared` or certificates. If the active WSS cert does not cover the new host, Option `15` prints `[WARN]` (Cloudflare Full Strict Error 526 guard).
- **Update SSL Certificates (`15 -> 4`):** Rotate or install Let's Encrypt, Cloudflare Origin PEM, or disk keypairs while keeping your existing active WSS port untouched.
- **Configure VLESS Engine (`15 -> 5`):** Enable/disable VLESS, customize `ws_path`, and toggle `TCP+TLS`, `WS+TLS`, or `Allow Plain WS` (warns upfront if no active WSS listener is present).
- **Manage Cloudflare Tunnel (`15 -> 6`):** Install/replace a `cloudflared` tunnel token (automatically uninstalling any previous service first, redacting tokens in all error paths) or uninstall `cloudflared` cleanly.

---

## 6. Direct Reverse Proxy Rate-Limit Hardening (Nginx / Caddy without Cloudflare)

Because the Subscription Portal trusts `CF-Connecting-IP` on loopback connections from `cloudflared`, any direct reverse proxy on the same host (Nginx or Caddy **not** fronted by Cloudflare) MUST overwrite `CF-Connecting-IP` with the verified peer IP so untrusted clients cannot spoof the header or collide in a single `127.0.0.1` rate-limit bucket:

- **Nginx:** `proxy_set_header CF-Connecting-IP $remote_addr;`
- **Caddy:** `header_up CF-Connecting-IP {remote_host}`
