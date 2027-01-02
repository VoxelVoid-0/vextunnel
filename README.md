# VexTunnel v2

[![VexTunnel CI](https://github.com/VoxelVoid-0/vextunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/VoxelVoid-0/vextunnel/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/VoxelVoid-0/vextunnel?color=06b6d4)](https://github.com/VoxelVoid-0/vextunnel/releases/latest)
[![Latest Downloads](https://img.shields.io/github/downloads/VoxelVoid-0/vextunnel/latest/total?label=latest%20downloads)](https://github.com/VoxelVoid-0/vextunnel/releases/latest)
[![Total Downloads](https://img.shields.io/github/downloads/VoxelVoid-0/vextunnel/total?label=total%20downloads)](https://github.com/VoxelVoid-0/vextunnel/releases)
[![License](https://img.shields.io/github/license/VoxelVoid-0/vextunnel?color=22c55e)](LICENSE)
![Architecture](https://img.shields.io/badge/Architecture-x86__64%20%7C%20ARM64-64748b)
[![Go Version](https://img.shields.io/github/go-mod/go-version/VoxelVoid-0/vextunnel?color=00add8)](go.mod)

**Single-binary, non-root, Pure-Go SSH-over-WebSocket & Native VLESS VPN core with exact TCP+UDP hard-cap accounting, embedded Full-Cone NAT UDPGW, embedded Web Admin Panel, and Zero-Trust smart subscription portal.**

VexTunnel v2 replaces fragile OS-user, `iptables`, and multi-stack Xray/Nginx/Node setups with a single static `CGO_ENABLED=0` Go binary (`~4–5 MB` idle RAM, `linux/amd64` & `linux/arm64`). VPN clients live strictly in SQLite, SSH and VLESS share unified atomic bandwidth accounting and hard caps, and the 24/7 daemon runs unprivileged with zero `os/exec` calls.

---

## Key Highlights

- **Multi-Protocol Single-Binary Engine (Zero Xray/Nginx/Node Bloat):** Built with `CGO_ENABLED=0` (`modernc.org/sqlite`) for `linux/amd64` and `linux/arm64` with `~4–5 MB` idle RAM and zero external runtime dependencies.
  - **Virtual SSH-2 Core (`zero os/exec`):** Powered by `golang.org/x/crypto/ssh` with zero Linux OS users (`/etc/passwd`), zero PAM, and no shell, SFTP, X11, or reverse-tunnel (`-R`) access — full zero-regression support for SSH-WS, SSH-WSS, Direct SSL→SSH, split mobile payloads (`100-continue`, `GET-`, relaxed HTTP-101/unmasked WS framing), and embedded Full-Cone NAT UDPGW (`badvpn-udpgw` over unconnected `udp4` sockets).
  - **Native Pure-Go VLESS v0 Engine:** Supports **VLESS TCP+TLS**, **VLESS WS+TLS** (`?ed=2048` 0-RTT Early Data via `Sec-WebSocket-Protocol`, compatible with both Direct Gray-Cloud custom SNI/Bug-Host and Cloudflare Orange-Cloud CDN), optional opt-in plain WS (global or per-inbound `protocols: ["vless_ws"]`), SSRF-safe **Unconnected `CmdUDP`**, and native **XUDP Full-Cone NAT (`CmdMux = 0x03`)** over `udp4`.
  - **Named Multi-Port Inbounds & Stealth Control-Plane Isolation:** Configure up to `32` named listeners (`id`, `label`, `ws_path`, `public_host`, `sni`, `protocols`, `expose_portal`, `expose_web_admin`, `egress`: `"direct"` or `"warp"`) so `:443`, Cloudflare CDN ports (`:2053`, `:2083`, `:2087`, `:2096`, `:8443`), plain `:80`/`:8080`, and `direct_ssh` ports coexist cleanly. Secondary `ModeWSS` inbounds automatically inherit the primary WSS certificate via a deduplicated `certReloader` and default to stealth `404` for both WebAdmin secret paths (primary `ModeWSS`-only by default) and `/sub/`. Every listener enforces `SetMultipathTCP(false)`, strict IPv4 (`tcp4`/`udp4`), and bounded pre-auth admission caps.
  - **Cloudflare WARP Userspace Egress, Per-User/Plan Egress & Custom/Exclude Domain Split-Routing:** Optional pure-Go userspace WireGuard + IPv4-only gVisor `netstack` outbound (`0 MiB` RAM & `0` sockets when disabled; zero `/dev/net/tun`, zero `CAP_NET_ADMIN`, zero changes to hardened `vextunnel.service`) with custom IPv4-only `reserved` (`client_id`) wire-header stamping, dual-host 1-click Cloudflare registration / WARP+ license / live IP rotation / manual import, parallel Direct vs WARP `1.1.1.1/cdn-cgi/trace` health comparison, in-tunnel IPv4 DNS, hot-reloaded zero-regex `custom_domains` & `exclude_domains` (`<= 150` each, `0 allocs/op` label-boundary matching across `inbounds`, `ai_streaming`, `custom`, and `all` modes where `exclude_domains` always wins first), per-user and per-plan `egress_mode` (`inherit|direct|warp|ai_streaming`) over a single shared `:443` inbound with live zero-disconnect updates, strict fail-closed leak protection, and pre-disable/pre-delete impact warnings.
- **Embedded Web Admin Panel (`127.0.0.1:8089`) & Private Admin Telegram Bot:** Zero-CDN, strict nonce-CSP 5-view dark/light dashboard (`embed.FS`, zero Node.js/npm) with live CPU/RAM/Disk/Speed gauges, read-only **Named Inbounds** Inventory (`DIRECT`/`WARP` badges), **Settings → Cloudflare WARP** control center (including `Custom Domains Only` mode, live-validated Custom/Exclude domain editors, fail-closed `WARP Users` counter, and pre-disable/delete impact confirmation modals), per-user/plan `Egress Mode` controls & compact `WARP`/`AI`/`DIRECT` badges, inbound selector chips (Create/Edit User, Plans, Bulk `Change Inbounds`, `?inbound=` filter), 1-click VLESS/SSH quick-create + QR share modal, live session kick, backup/restore manager, TOTP 2FA, and an opt-in outbound IPv4 private-DM Admin Telegram Bot (`/new`, `/online`, `/users`, `/backup`). Supports **Loopback Only** (Cloudflare Zero Trust / SSH Tunnel) or **Single-Domain HTTPS Secret Path** (`/vt-panel-<12hex>/` on primary `ModeWSS` ingress) with fail-closed Argon2id credentials, SHA-256 cookie sessions, 2-layer CSRF protection, and Fail2ban (`event=webadmin_auth_failed`).
- **Unified Accounting, Per-User Speed Caps, Recurring Quota Auto-Reset & SQLite `v7`:** Pure-Go SQLite WAL with dedicated single-writer/multi-reader pools, Argon2id + v1 PBKDF2 dual verification, and `CountingConn` exact atomic TCP + UDP byte accounting shared across SSH and VLESS. Includes a lock-free per-user/per-plan GCRA bandwidth speed limiter (`max_speed_mbps` `0..10000`, shared across parallel VLESS/SSH/UDPGW streams with live rate updates and zero disconnects), atomic live per-user `egress_mode` (`inherit|direct|warp|ai_streaming`) updates without session kicks, race-safe 60s recurring quota auto-reset (`weekly` `7d` / `monthly` `30d`, preserving `expires_at` and `expired`/`locked` accounts), shared hard-cap quotas with async instant session cutoff, `start_after_first_use` activation, saved user plans, strict fail-closed per-user/per-plan `allowed_inbounds` anti-port-hopping enforcement (with selective live revocation via `KickDisallowedInbounds`), unique-IP logical `max_devices` limiting + `max_streams_per_user` caps, and lock-free live speed telemetry.
- **Smart Subscription Portal (`/sub/<token>`):** Loopback-bound (`127.0.0.1:8088`, stealth `404` on `/`) protocol- and inbound-scoped dark-slate HTML dashboard (`embed.FS`, strict CSP, zero external CDNs/fonts) featuring **inline pure-Go SVG QR codes**, live RAM + DB stats, conditional `Speed Limit` & `Quota Reset` tiles/JSON metadata, `?format=json`, and automatic native client profile delivery for **Sing-box** (`SFA`/`SFI`/`SFM`/`sing-box` JSON with `xudp`, `chrome` uTLS, split `?ed=2048`, and offline `ip_is_private` routing), **Clash Meta / Mihomo** (`Clash`/`mihomo`/`Stash` zero-dep offline YAML with zero `GEOIP`/`GEOSITE`), and **V2RayNG / Hiddify / Shadowrocket / NekoBox** (Base64 `vless://` URIs) via `User-Agent` auto-detection or `?format=singbox|clash|v2ray|base64|raw`, with all 5 universal subscription headers (`Subscription-Userinfo`, `Profile-Title`, `Profile-Update-Interval: 12`, config-derived `Profile-Web-Page-Url`, sanitized `Content-Disposition`) strictly filtered to each user's `allowed_inbounds`.
- **SSRF, Abuse & BitTorrent Guard + Pluggable Egress Seam (`"direct"` & `"warp"`):** IPv4-only DNS + `Dialer.Control` anti-rebinding shield (and pre-dial in-tunnel IPv4 DNS + `security.IsBlockedIP` validation above WARP `netstack`) blocking private/loopback/link-local/cloud-metadata/WARP-peer CIDRs, abuse ports (`25`, `465`, `587`, `2525`, `23`, `135-139`, `445`), configurable `extra_blocked_ports`, per-datagram UDPGW/VLESS UDP/XUDP SSRF & amplification-port blocking, TCP BitTorrent peer-wire + HTTP `/announce?info_hash=` & `/scrape?info_hash=` sniffing, and zero-alloc deterministic UDP BitTorrent protection (BEP-15 tracker connect, BEP-5 KRPC DHT, BEP-14 LSD) routed uniformly through `router.Outbound` across both `"direct"` and `"warp"`.
- **Reseller Webhooks & Offline Expiry Sweep:** Live-reload Telegram HTML, Discord embed, and signed generic webhooks (`X-VexTunnel-Event`, `X-VexTunnel-Timestamp`, `X-VexTunnel-Signature`) with enriched user metadata (`group_name`, `used_bytes`, `quota_bytes`, `expires_at_unix`), async `1s`+`3s` retries on `5xx`/transient failures (zero retry on `4xx`/SSRF), and an exact-once 60s offline `user_expired` sweep coordinated with live sessions via `users.alert_flags`.
- **CLI-Only Adaptive SysOps, Multi-Port & WARP Management:** Interactive terminal UI (`sudo vex`, options `1–17`) and scriptable `vex` / `vextunnel cli` (`warp`, `inbounds`, `users`, `webadmin`, `sysops`) / `vextunnel doctor` (including per-inbound TLS/SAN, `inbound_bindings`, and fail-closed `warp_egress` audits) over `/run/vextunnel/admin.sock` (`0660`), Option **15** (with Option `15 → 7` multi-inbound manager, live TCP4 port-conflict detection, and health-verified atomic rollback), Option **16** Web Admin Panel wizard, Option **17** Cloudflare WARP Egress manager, plus on-demand root `BBR+FQ` / `BBR+CAKE` tuning, `ufw`/`iptables` management, and Cloudflare-aware `fail2ban` setup (`event=(?:ssh|vless|webadmin)_auth_failed`).

---

## Installation

### One-Line Install (Latest Release)

```bash
curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/install.sh | sudo bash
```

### Pinned Version or Pre-Release / Local Binary

Install a specific release tag:

```bash
curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/install.sh | sudo bash -s -- --version v2.13.0
```

Install from a locally built binary (for offline or pre-release VPS testing):

```bash
sudo bash scripts/install.sh --local-bin ./vextunnel-linux-amd64
```

Pass `--no-start` to install the binary, FHS directories, default config, and systemd unit without starting `vextunnel.service` immediately.

### Upgrade & Rollback

- **Built-in Crash-Safe Self-Update & Rollback (`sudo vex`):**
  - Open `sudo vex` → Option **13 (`Service Control & Updates`)** → **7 (`Update VexTunnel`)** or **8 (`Rollback to Previous Version`)**, or run scriptably:
    ```bash
    sudo vextunnel cli sysops update -version latest
    sudo vextunnel cli sysops rollback
    ```
  - Downloads `vextunnel-linux-<arch>` and `checksums.txt`, verifies SHA-256 before modifying `/usr/local/bin/vextunnel`, takes a best-effort SQLite hot backup, backs up the existing binary to `/var/lib/vextunnel/backups/vextunnel.prev`, atomically swaps the binary, restarts `vextunnel.service`, and **automatically rolls back** if the service fails to stay active.
- **Installer Upgrade & `--rollback`:**
  - Re-running `install.sh` performs the same atomic backup to `/var/lib/vextunnel/backups/vextunnel.prev`, SHA-256 verification, config/DB preservation, and automatic rollback if `vextunnel.service` fails after restart.
  - **Zero-Breakage `v2.12.0 → v2.13.0` Upgrade:** SQLite automatically runs atomic Migration `v7` (`users.egress_mode`, `user_plans.egress_mode`, and partial index `idx_users_egress_mode`), defaulting all existing users and plans to `egress_mode = 'inherit'` while preserving 100% of existing WARP settings, backups (`v1..v7`), and `vextunnel.service` hardening.
  - **Zero-Breakage `v2.11.0 → v2.12.0` Upgrade:** SQLite stays at Schema `v6` and `vextunnel.service` is 100% unchanged; Cloudflare WARP egress defaults to unconfigured/disabled (`0 MiB` RAM & `0` extra sockets) until explicitly enabled via `sudo vex warp register`, `sudo vex` Option **17**, or WebAdmin **Settings → Cloudflare WARP**.
  - **Zero-Breakage `v2.10.0 → v2.11.0` Upgrade:** SQLite automatically runs atomic Migration `v6`, preserving all existing users and plans with `max_speed_mbps = 0` (unlimited), `quota_reset_cycle = 'none'`, and `next_quota_reset_at = 0` with zero config or systemd unit changes.
  - **Zero-Breakage `v2.8.0 → v2.9.0` Upgrade:** Existing `/etc/vextunnel/config.json` listeners without an explicit `id` deterministically receive `<mode>-<port>` IDs (`wss-443`, `ws-80`, `ssh-2222`), SQLite automatically migrates to Schema `v5`, existing users and plans default to `allowed_inbounds = ""` (**All Enabled Inbounds**), and the primary `ModeWSS` inbound retains existing WebAdmin/portal ingress behavior while secondary ports default to stealth `404`.
  - To manually roll back via the installer script:
    ```bash
    curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/install.sh | sudo bash -s -- --rollback
    ```

### Uninstall

Remove the binary and systemd units while keeping `/etc/vextunnel` and `/var/lib/vextunnel`:

```bash
curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/uninstall.sh | sudo bash
```

Remove everything including configuration, SQLite database, hostkeys, sysops drop-ins, and the `vextunnel` system user:

```bash
curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/uninstall.sh | sudo bash -s -- --purge
```

---

## Quick Start

`/etc/vextunnel/config.json` is used automatically by default (override anytime with `-config` or the `VEXTUNNEL_CONFIG` environment variable).

1. **Launch the interactive management CLI (or run `sudo vextunnel`):**

   ```bash
   sudo vex
   ```

2. **Run the self-audit (`doctor`):**

   ```bash
   sudo vextunnel doctor
   ```

3. **Create VPN users via scriptable CLI (SSH, VLESS, or SSH + VLESS combo):**

   ```bash
   # Create a standard SSH user (auto-generates password if omitted)
   sudo vex users create \
     -username bob \
     -quota-gb 50 \
     -days 30 \
     -max-devices 2

   # Create a VLESS user (passwordless UUID account for TCP+TLS & WS+TLS)
   sudo vex users create \
     -username alice \
     -protocols vless_tcp,vless_ws \
     -quota-gb 50 \
     -days 30 \
     -max-devices 2

   # Create an SSH + VLESS combo user with per-user WARP/AI split egress, speed cap, monthly auto-reset, and inbound binding
   sudo vex users create \
     -username carol \
     -protocols ssh,vless_tcp,vless_ws \
     -inbounds wss-443,cf-2053 \
     -egress ai_streaming \
     -group vip \
     -quota-gb 100 \
     -speed 50 \
     -reset-cycle monthly \
     -days 90 \
     -max-devices 3

   # Live-update a user's egress mode (inherit|direct|warp|ai_streaming), speed cap, or reset cycle with zero disconnects
   sudo vex users update -egress warp -speed 25 -reset-cycle weekly carol
   ```

4. **Manage named multi-port inbounds & Cloudflare WARP egress (`v2.9.0+` / `v2.12.0+` / `v2.13.0+`):**

   ```bash
   # List configured inbounds with live session/user telemetry & EGRESS column
   sudo vex inbounds list

   # Add a secondary Cloudflare CDN WSS inbound (inherits primary WSS cert, stealth 404 for portal/WebAdmin)
   sudo vex inbounds add \
     -id cf-2053 -port 2053 -mode wss -label "CF CDN 2053" \
     -protocols vless_ws -ws-path /cf-ws -sync-firewall

   # Register pure-Go userspace Cloudflare WARP egress & compare Direct vs WARP exit IPs
   sudo vex warp register
   sudo vex warp test

   # Route AI & Streaming + custom domains via WARP while keeping excluded subdomains Direct,
   # use custom-only split routing, OR dedicate a specific fail-closed inbound exclusively to WARP egress:
   sudo vex warp config -routing ai_streaming \
     -custom-domains "example-ai.org,region-locked.tv" \
     -exclude-domains "drive.google.com,mail.google.com"
   sudo vex warp config -routing custom -custom-domains "example-ai.org" -exclude-domains ""
   sudo vex inbounds add \
     -id warp-8443 -port 8443 -mode wss -label "WARP Exit 8443" \
     -protocols ssh,vless_tcp,vless_ws -ws-path /warp-ws -egress warp -sync-firewall

   # Optional: apply WARP+ license, live-rotate WARP IP/keys, or disable/delete (warns if warp users/inbounds will fail closed)
   sudo vex warp license -key "<WARP_PLUS_LICENSE_KEY>"
   sudo vex warp rotate
   sudo vex warp disable

   # Restrict an existing user to specific inbounds (or "all" to unrestrict)
   sudo vex users update -inbounds cf-2053 carol
   ```

5. **Inspect active sessions, recent daemon logs, and systemd journal:**

   ```bash
   sudo vextunnel cli sessions
   sudo vextunnel cli logs -limit 50
   sudo journalctl -u vextunnel.service -f
   ```

---

## Domain, SSL, Access Setup & Subscription Portal

The built-in Subscription Portal binds strictly to `127.0.0.1:8088` and serves `404` on `/`. Valid `/sub/<32-hex>` tokens render a protocol-scoped dark-slate HTML dashboard with inline SVG QR codes for browsers, return JSON on `?format=json`, and automatically serve native **Sing-box JSON** (`SFA`/`SFI`/`SFM`/`sing-box`), **Clash Meta / Mihomo YAML** (`Clash`/`mihomo`/`Stash`), or **Base64 `vless://` URIs** (`v2rayNG`/`Hiddify`/`Shadowrocket`/`NekoBox`) via `User-Agent` detection or `?format=singbox|clash|v2ray|base64|raw`, complete with universal `Subscription-Userinfo`, `Profile-Title`, `Profile-Update-Interval`, `Profile-Web-Page-Url`, and `Content-Disposition` headers. Never expose port `8088` directly on `0.0.0.0`.

See the full step-by-step operator guide in [docs/ACCESS_GUIDE.md](docs/ACCESS_GUIDE.md) (including initial Zero Trust setup, wildcard certs, 1-step port changes, and switching modes).

Run `sudo vex` → Option **15 (`Domain, SSL & Access Setup`)** for a flat 7-option menu with an all-listeners status header (`WSS`/`WS`/`DirectSSH`), universal `0`/`q`/`cancel`, and domain/URL auto-normalization:

```text
1. Setup / Switch Access Mode (Direct IP, Let's Encrypt, Cloudflare CDN, Zero Trust)
2. Change Listener Ports (1-Step WS / WSS Port Editor & 3X-UI Co-existence)
3. Update Domain or Sub Link URL Only
4. Update SSL Certificates (Let's Encrypt / Cloudflare Origin / Disk)
5. Configure VLESS Engine (Enable / WS Path / Transports)
6. Manage Cloudflare Tunnel (Install / Replace Token / Uninstall)
7. Manage Named Inbounds (Add / Edit / Protocols / Toggle / Delete Multi-Port)
```

- **Named Multi-Port Inbounds (`15 → 7` & `vextunnel cli inbounds`):** Add, edit, enable/disable, or remove named `wss`, `ws`, and `direct_ssh` inbounds (`list|add|update|enable|disable|remove`) with per-inbound `id`, `label`, `ws_path`, `public_host`, `sni`, shared primary-WSS TLS inheritance, explicit `ModeWS` `protocols: ["vless_ws"]` opt-in, `-sync-firewall`, and UFW-safe `-prune-ufw` port cleanup. Secondary user ports default to stealth `404` for `/sub/` and WebAdmin unless explicitly opted in. Primary port/SSL edits in Option `15` preserve secondary named inbounds non-destructively.

- **3X-UI / Xray / Nginx Co-existence & Live Port-Conflict Detection:** Modes `1`/`2` and Option `15 → 2` probe TCP4 ports live (via `ss` with a pure-Go `tcp4` fallback) before touching certificates or configs. If another service (such as `xray`, `nginx`, or `caddy`) already owns `:443` or `:80`, VexTunnel reports the owning process/PID, suggests free Cloudflare HTTPS ports (`2053`, `2083`, `2087`, `2096`, `8443`), and lets you move `WSS`/`WS` ports (or disable plain `:80`) in 1 step while syncing `portal.public_base_url`, firewall, and `fail2ban`.
- **Health-Verified Atomic Config Rollback:** Every Option 15 change writes config atomically, verifies daemon startup via `systemctl show` + `/v1/health` over `admin.sock` + stable `MainPID`, extracts exact `journalctl` bind errors on failure, and automatically rolls back to the previous known-good config.

### Option 1: Cloudflare Zero Trust Tunnel (`cloudflared`) [Recommended]

Set `portal.public_host` to your VPN host (e.g. `vpn.example.com`), `portal.public_base_url` to your Zero Trust portal URL (e.g. `https://sub.example.com`), and keep `portal.expose_via_ingress: false`. Option `15 → 1 → 3` (or `15 → 6`) installs `cloudflared` on demand, cleanly replaces any prior `cloudflared` service without printing the token, or preserves the existing tunnel when the token prompt is left blank.

If configuring `/etc/cloudflared/config.yml` manually, point your hostname at `http://127.0.0.1:8088`:

```yaml
tunnel: <YOUR_TUNNEL_ID>
credentials-file: /etc/cloudflared/<YOUR_TUNNEL_ID>.json

ingress:
  - hostname: sub.example.com
    service: http://127.0.0.1:8088
  - service: http_status:404
```

### Option 2: Single-Domain All-in-One (HTTPS VPN + Public Sub Link)

Enable `wss` on `:443` (or Cloudflare CDN ports `2053`, `2083`, `2087`, `2096`, `8443`) and `portal.expose_via_ingress: true` so browsers and VLESS clients requesting `GET /sub/<token>` over HTTPS are dispatched in-process to the loopback portal while `/` returns a stealth `404` and SSH + VLESS clients share the same domain and port. Option `15 → 1` / `15 → 4` supports:
- **Auto Let's Encrypt (`certbot --standalone`)** with automatic `vextunnel` group key sync (`/etc/letsencrypt/renewal-hooks/deploy/vextunnel-cert-sync.sh`).
- **Cloudflare Origin Certificate PEM** paste (validated via `tls.X509KeyPair` before saving to `/etc/vextunnel/certs/`).
- **Existing certificate & key paths** on disk.

### Option 3: No-Domain / IP-Only or External Reverse Proxy (Caddy / Nginx)

For IP-only deployments, Option `15 → 1 → 4` can enable Direct HTTP Sub Links on your WS port (`expose_via_ingress: true`, `http://<VPS_IP>/sub/<token>`), keep the portal strictly on `127.0.0.1:8088` (with temporary `cloudflared tunnel --url http://127.0.0.1:8088` support), or you can front `127.0.0.1:8088` with Caddy or Nginx:

**Caddy (`/etc/caddy/Caddyfile`):**

```caddyfile
sub.example.com {
    reverse_proxy 127.0.0.1:8088 {
        # Required when NOT behind Cloudflare so untrusted clients cannot spoof
        # CF-Connecting-IP or collide into a single 127.0.0.1 rate-limit bucket:
        header_up CF-Connecting-IP {remote_host}
    }
}
```

**Nginx (`/etc/nginx/sites-available/vextunnel-portal.conf`):**

```nginx
server {
    listen 443 ssl http2;
    server_name sub.example.com;

    ssl_certificate     /etc/letsencrypt/live/sub.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/sub.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8088;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        # Required when NOT behind Cloudflare so untrusted clients cannot spoof
        # CF-Connecting-IP or collide into a single 127.0.0.1 rate-limit bucket:
        proxy_set_header CF-Connecting-IP $remote_addr;
    }
}
```

---

## Embedded Web Admin Panel

VexTunnel includes a lightweight embedded 5-view Web Admin Panel (`Overview`, `Users`, `Live Sessions`, `Logs & Audit`, `Settings & Security`) compiled directly into the single binary with zero external CDNs, zero Node.js runtime, and zero `os/exec` daemon calls.

- **Security Guarantees:** Fail-closed Argon2id credentials stored in SQLite `settings` (no default password), SHA-256 hashed `admin_sessions` cookies (`HttpOnly`, `SameSite=Strict`, `Secure`, `Path=<base_path>`), 2-layer CSRF protection (`Sec-Fetch-Site` + `Origin` + session-bound HMAC `X-Vex-CSRF`), per-request nonce CSP (`default-src 'none'`), stealth unauthenticated login screen, and Fail2ban integration (`event=webadmin_auth_failed`).
- **Dual Exposure Modes:**
  1. **Loopback Only (`127.0.0.1:8089`, Recommended):** Route via Cloudflare Zero Trust (`panel.example.com -> http://127.0.0.1:8089`, optionally behind Cloudflare Access OTP) or SSH port forwarding (`ssh -L 8089:127.0.0.1:8089 root@<server>`). Public VPN `:80`/`:443` mounts zero admin routes.
  2. **Single-Domain HTTPS Secret Path (`https://vpn.example.com/vt-panel-<12hex>/`):** Dispatched strictly over TLS (`ModeWSS`) via the 6-way `:443` ingress mux; probes to `/`, `/admin`, or plain `:80` return silent `404`.
- **Interactive & Scriptable Setup:** Launch `sudo vex` → **Option 16 (`Web Admin Panel Setup`)**, or configure via CLI:

```bash
# Enable in Loopback mode (Cloudflare Zero Trust / SSH Tunnel)
printf '%s\n' 'YourStrongAdminPass!' | sudo vextunnel cli webadmin setup \
  -username admin -password-stdin -mode loopback

# Enable in Single-Domain HTTPS Secret Path mode (requires enabled WSS listener)
printf '%s\n' 'YourStrongAdminPass!' | sudo vextunnel cli webadmin setup \
  -username admin -password-stdin -mode ingress

# Inspect status, active browser sessions, and Panel URL
sudo vextunnel cli webadmin status

# Reset password & revoke all active browser sessions immediately (zero restart)
printf '%s\n' 'NewStrongAdminPass!' | sudo vextunnel cli webadmin reset-password -password-stdin

# Disable panel & purge all browser sessions
sudo vextunnel cli webadmin disable
```

---

## Configuration Reference

`scripts/install.sh` creates `/etc/vextunnel/config.json` on first install (never overwritten on upgrades):

```json
{
  "listeners": [
    {
      "addr": ":80",
      "mode": "ws",
      "enabled": true
    }
  ],
  "max_concurrent_conns": 4096,
  "max_conns_per_ip": 64,
  "allow_non_ws_payloads": true,
  "send_100_continue": true,
  "legacy_ssh_compat": false,
  "hostkey_dir": "/var/lib/vextunnel/hostkeys",
  "db_path": "/var/lib/vextunnel/vextunnel.db",
  "accounting_flush_sec": 15,
  "auth_max_failures": 10,
  "auth_ban_sec": 300,
  "block_torrent": true,
  "udpgw_enabled": true,
  "udpgw_port": 7300,
  "udpgw_max_conns_per_client": 512,
  "udpgw_idle_timeout_sec": 90,
  "udpgw_dns_timeout_sec": 15,
  "admin_api": {
    "enabled": true,
    "socket_path": "/run/vextunnel/admin.sock",
    "socket_mode": "0660",
    "backup_dir": "/var/lib/vextunnel/backups"
  },
  "portal": {
    "enabled": true,
    "listen_addr": "127.0.0.1:8088",
    "title": "VexTunnel",
    "rate_limit_per_min": 30,
    "public_port": 80
  },
  "notify": {
    "enabled": false,
    "timeout_sec": 10,
    "cooldown_sec": 300,
    "queue_size": 64,
    "events": {
      "daemon_lifecycle": true,
      "brute_force_ban": true,
      "quota_alerts": true,
      "user_expired": true
    }
  },
  "vless": {
    "enabled": false,
    "ws_path": "/vless",
    "allow_ws_tls": true,
    "allow_tcp_tls": true,
    "allow_ws_plain": false,
    "udp_enabled": true,
    "max_streams_per_user": 128
  },
  "web_admin": {
    "enabled": false,
    "listen_addr": "127.0.0.1:8089",
    "base_path": "/",
    "expose_via_ingress": false,
    "session_ttl_hours": 24,
    "max_sessions": 10
  }
}
```

To enable TLS (`wss`) on `:443` (or another free HTTPS port), turn on the native VLESS engine, or add extra named inbounds, run `sudo vex` → Option **15 (`Domain, SSL & Access Setup`)** (`15 → 1` / `15 → 5` / `15 → 7`) or `sudo vextunnel cli inbounds add`. Optionally set top-level `"extra_blocked_ports": [...]` (up to `256` ports in `1..65535`) to block additional outbound TCP/UDP ports globally alongside the built-in SMTP/Telnet/SMB/BitTorrent guards. Each `listeners` entry supports optional `id` (defaults to `<mode>-<port>`), `label`, `protocols` (`["ssh"]`, `["vless_tcp", "vless_ws"]`, etc. — explicit `["vless_ws"]` on a `ws` inbound enables plain VLESS WS on that port without global `vless.allow_ws_plain`), `ws_path`, `public_host`, `sni`, `tls_cert_file`/`tls_key_file` (secondary `wss` inbounds inherit the primary `wss` keypair automatically via a deduplicated `certReloader`), `expose_portal` (`false` by default on newly added secondary ports), `expose_web_admin` (`wss`-only; defaults to `true` only on the primary `wss` inbound), and `egress` (`"direct"` default or `"warp"` fail-closed userspace Cloudflare WARP egress). Set `portal.public_host`, `portal.public_port`, and optionally `portal.public_base_url` (which overrides host/port when generating `/sub/<token>` links) plus `portal.expose_via_ingress` (to dispatch `GET /sub/<token>` directly on allowed `ws`/`wss` listeners while keeping `/` as `404`). If `admin_api.listen_addr` is configured on any TCP address (including loopback), a non-empty `admin_api.auth_token` is required.

### Production Filesystem Layout

| Path | Owner / Mode | Purpose |
| :--- | :--- | :--- |
| `/usr/local/bin/vextunnel` | `root:root` `0755` | Static binary (`serve`, `cli`, `doctor`, `version`) |
| `/usr/local/bin/vex` | symlink | Shortcut symlink to `/usr/local/bin/vextunnel` (opens interactive CLI) |
| `/etc/vextunnel/` | `root:vextunnel` `0750` | Read-only configuration directory (`config.json` `0640`) |
| `/etc/vextunnel/certs/` | `root:vextunnel` `0750` | Managed TLS certificates (`*.crt` `0644`, `*.key` `0640` `root:vextunnel`) |
| `/var/lib/vextunnel/` | `vextunnel:vextunnel` `0700` | SQLite WAL database, `hostkeys/` (`0700`), and `backups/` |
| `/run/vextunnel/admin.sock` | `vextunnel:vextunnel` `0660` | Daemon-to-CLI Unix domain socket (`RuntimeDirectory=vextunnel`) |
| `/etc/systemd/system/vextunnel.service` | `root:root` `0644` | Hardened non-root systemd service with dynamic `GOMEMLIMIT` |

---

## Build from Source

Requires Go `1.27.5+` (`go.mod`). No C compiler is needed for release builds (`CGO_ENABLED=0`).

```bash
# Build static Linux amd64 binary
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=v2.13.0" -o bin/vextunnel-linux-amd64 ./cmd/vextunnel

# Build static Linux arm64 binary (Oracle Cloud ARM64 / Raspberry Pi / AWS Graviton)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.version=v2.13.0" -o bin/vextunnel-linux-arm64 ./cmd/vextunnel
```

Or using `Makefile`:

```bash
make vet
make test
make build-linux-amd64
make build-linux-arm64
```

---

## Security Architecture

- **Daemon Isolation:** `vextunnel.service` runs as unprivileged `vextunnel:vextunnel` with `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `SystemCallFilter=@system-service`, and only `CAP_NET_BIND_SERVICE`.
- **Privilege Separation:** `internal/sysops` (BBR/CAKE, `tc`, `ufw`/`iptables`, `fail2ban`) is strictly CLI-only and never imported by daemon packet paths.
- **Full Threat Model & Hardening Details:** See [SECURITY.md](SECURITY.md) and [docs/SPEC.md](docs/SPEC.md).

---

## License

VexTunnel v2 is licensed under the **GNU General Public License v3.0**. See [LICENSE](LICENSE) for full terms.
