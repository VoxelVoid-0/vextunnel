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
  - **Native Pure-Go VLESS v0 Engine:** Supports **VLESS TCP+TLS**, **VLESS WS+TLS** (`?ed=2048` 0-RTT Early Data via `Sec-WebSocket-Protocol`, compatible with both Direct Gray-Cloud custom SNI/Bug-Host and Cloudflare Orange-Cloud CDN), optional opt-in plain WS (`:80`), and SSRF-safe **Connected UDP** over `udp4`.
  - **6-Way Shared TLS Ingress Mux + Split-Port Listeners:** Multiplexes Direct SSL→SSH, raw VLESS TCP+TLS, in-process `/sub/` portal requests, VLESS WS+TLS (`vless.ws_path`), optional TLS-only secret-path Web Admin Panel (`/vt-panel-<12hex>/`), and SSH-WS/mobile payloads on a single TLS port (`:443`, `:8443`, `:2053`, `:2083`, `:2087`, or `:2096`), or isolates transports onto dedicated ports via per-listener `protocols` allowlists. Every listener enforces `SetMultipathTCP(false)`, strict IPv4 (`tcp4`/`udp4`), bounded pre-auth admission caps (`max_concurrent_conns: 4096`, `max_conns_per_ip: 64`), and mtime/size-checked TLS `GetCertificate` auto-reload.
- **Embedded Web Admin Panel (`127.0.0.1:8089`):** Zero-CDN, strict nonce-CSP 5-view dark/light dashboard (`embed.FS`, zero Node.js/npm) with live CPU/RAM/Disk/Speed gauges, 1-click VLESS/SSH quick-create + instant QR share modal, live session kick, logs/audit/backup viewer, and live portal branding. Supports **Loopback Only** (Cloudflare Zero Trust / SSH Tunnel) or **Single-Domain HTTPS Secret Path** (`/vt-panel-<12hex>/` on `:443` TLS ingress) with fail-closed Argon2id credentials, SHA-256 cookie sessions, 2-layer CSRF protection, and Fail2ban (`event=webadmin_auth_failed`).
- **Unified Accounting & SQLite `v2`:** Pure-Go SQLite WAL with dedicated single-writer/multi-reader pools, Argon2id + v1 PBKDF2 dual verification, and `CountingConn` exact atomic TCP + UDP byte accounting shared across SSH and VLESS. Supports shared quotas with async instant session cutoff, expiry, `start_after_first_use` activation, user groups, real-time session kick, unique-IP logical `max_devices` limiting for multi-stream VLESS + `max_streams_per_user` DoS caps, and lock-free live speed telemetry.
- **Smart Subscription Portal (`/sub/<token>`):** Loopback-bound (`127.0.0.1:8088`, stealth `404` on `/`) protocol-scoped dark-slate HTML dashboard (`embed.FS`, strict CSP, zero external CDNs/fonts) featuring **inline pure-Go SVG QR codes**, live RAM + DB stats, `?format=json`, and a native auto-import feed (`Subscription-Userinfo` quota/expiry & `Profile-Title` headers) for **v2rayNG, Hiddify, Shadowrocket, and Clash/sing-box** (`?format=v2ray|base64|raw` or automatic client `User-Agent` detection).
- **SSRF, Abuse & BitTorrent Guard:** IPv4-only DNS + `Dialer.Control` anti-rebinding shield blocking private/loopback/link-local/cloud-metadata CIDRs, abuse ports (`25`, `465`, `587`, `2525`, `23`, `135-139`, `445`), per-datagram UDPGW/VLESS UDP SSRF & amplification-port blocking, and optional BitTorrent peer-wire handshake + best-effort HTTP tracker (`/announce?info_hash=`) sniffing.
- **CLI-Only Adaptive SysOps & 3X-UI Co-existence:** Interactive terminal UI (`sudo vex`, options `1–16`) and scriptable `vextunnel cli` / `vextunnel doctor` over `/run/vextunnel/admin.sock` (`0660`), redesigned flat Option **15** with live TCP4 port-conflict detection and health-verified atomic config rollback, Option **16** Web Admin Panel wizard, plus on-demand root `BBR+FQ` / `BBR+CAKE` tuning, `ufw`/`iptables` management, and Cloudflare-aware `fail2ban` setup (`event=(?:ssh|vless|webadmin)_auth_failed`).

---

## Installation

### One-Line Install (Latest Release)

```bash
curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/install.sh | sudo bash
```

### Pinned Version or Pre-Release / Local Binary

Install a specific release tag:

```bash
curl -fsSL https://raw.githubusercontent.com/VoxelVoid-0/vextunnel/main/scripts/install.sh | sudo bash -s -- --version v2.3.0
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
   sudo vextunnel cli users create \
     -username bob \
     -quota-gb 50 \
     -days 30 \
     -max-devices 2

   # Create a VLESS user (passwordless UUID account for TCP+TLS & WS+TLS)
   sudo vextunnel cli users create \
     -username alice \
     -protocols vless_tcp,vless_ws \
     -quota-gb 50 \
     -days 30 \
     -max-devices 2

   # Create an SSH + VLESS combo user assigned to a group
   sudo vextunnel cli users create \
     -username carol \
     -protocols ssh,vless_tcp,vless_ws \
     -group vip \
     -quota-gb 100 \
     -days 30 \
     -max-devices 3
   ```

4. **Inspect active sessions, recent daemon logs, and systemd journal:**

   ```bash
   sudo vextunnel cli sessions
   sudo vextunnel cli logs -limit 50
   sudo journalctl -u vextunnel.service -f
   ```

---

## Domain, SSL, Access Setup & Subscription Portal

The built-in Subscription Portal binds strictly to `127.0.0.1:8088` and serves `404` on `/`. Valid `/sub/<32-hex>` tokens render a protocol-scoped dark-slate HTML dashboard with inline SVG QR codes for browsers, return JSON on `?format=json`, and automatically deliver a Base64 `vless://` auto-import feed with `Subscription-Userinfo` headers to **v2rayNG, Hiddify, Shadowrocket, and Clash/sing-box** (`?format=v2ray|base64|raw`). Never expose port `8088` directly on `0.0.0.0`.

See the full step-by-step operator guide in [docs/ACCESS_GUIDE.md](docs/ACCESS_GUIDE.md) (including initial Zero Trust setup, wildcard certs, 1-step port changes, and switching modes).

Run `sudo vex` → Option **15 (`Domain, SSL & Access Setup`)** for a flat 6-option menu with an all-listeners status header (`WSS`/`WS`/`DirectSSH`), universal `0`/`q`/`cancel`, and domain/URL auto-normalization:

```text
1. Setup / Switch Access Mode (Direct IP, Let's Encrypt, Cloudflare CDN, Zero Trust)
2. 1-Step Change Listener Ports (WS / WSS Port Editor & 3X-UI Co-existence)
3. Update Domain or Sub Link URL Only
4. Update SSL Certificates (Let's Encrypt / Cloudflare Origin / Disk)
5. Configure VLESS Engine (Enable / WS Path / Transports)
6. Manage Cloudflare Tunnel (Install / Replace Token / Uninstall)
```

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

VexTunnel `v2.3.0` includes a lightweight embedded 5-view Web Admin Panel (`Overview`, `Users`, `Live Sessions`, `Logs & Audit`, `Settings & Security`) compiled directly into the single binary with zero external CDNs, zero Node.js runtime, and zero `os/exec` daemon calls.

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

To enable TLS (`wss`) on `:443` (or another free HTTPS port) and turn on the native VLESS engine, run `sudo vex` → Option **15 (`Domain, SSL & Access Setup`)** (`15 → 1` / `15 → 5`), or add a `listeners` entry with `"mode": "wss"`, `"tls_cert_file"`, `"tls_key_file"`, and an optional `"protocols"` allowlist (`["ssh"]`, `["vless_tcp", "vless_ws"]`, etc.) for split-port layouts (certificates auto-reload on disk changes via `GetCertificate`). Set `portal.public_host`, `portal.public_port`, and optionally `portal.public_base_url` (which overrides host/port when generating `/sub/<token>` links) plus `portal.expose_via_ingress` (to dispatch `GET /sub/<token>` directly on `ws`/`wss` listeners while keeping `/` as `404`). If `admin_api.listen_addr` is configured on any TCP address (including loopback), a non-empty `admin_api.auth_token` is required.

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
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w -X main.version=v2.3.0" -o bin/vextunnel-linux-amd64 ./cmd/vextunnel

# Build static Linux arm64 binary (Oracle Cloud ARM64 / Raspberry Pi / AWS Graviton)
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w -X main.version=v2.3.0" -o bin/vextunnel-linux-arm64 ./cmd/vextunnel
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
