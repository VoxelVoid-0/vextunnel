# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.x` | Yes |
| `< 2.0` | No (legacy Python v1) |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, exploit chains, or bypasses.

1. Use GitHub **Private Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability`) in the `VoxelVoid-0/vextunnel` repository.
2. Include as much detail as possible:
   - Affected component (e.g., `internal/ingress`, `internal/router`, `internal/udpgw`, `internal/portal`, `scripts/install.sh`)
   - VexTunnel version (`vextunnel version`) and OS/architecture
   - Minimal reproduction steps or proof-of-concept
   - Expected vs. actual security behavior
3. We aim to acknowledge reports within 48 hours and coordinate a verified fix and release before public disclosure.

---

## Built-In Security Architecture & Hardening

VexTunnel v2 is engineered with defense-in-depth across the network, runtime, and OS layers:

- **Privilege Separation & Systemd Sandbox:**
  - The 24/7 daemon (`vextunnel serve`) runs as unprivileged `vextunnel:vextunnel` with `CAP_NET_BIND_SERVICE` only (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `MemoryDenyWriteExecute=yes`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `SystemCallFilter=@system-service`).
  - OS-level tuning (`internal/sysops`) runs exclusively on-demand via `sudo vextunnel cli`, never from the daemon.
- **Zero OS Users & Zero Daemon Exec:**
  - VPN clients exist solely in SQLite (`modernc.org/sqlite` WAL mode).
  - The daemon never imports or invokes `os/exec` on client paths; shell, `exec`, SFTP, X11, agent forwarding, and reverse tunneling (`-R`) are rejected.
- **SSRF, DNS-Rebinding, Abuse & Amplification Guard:**
  - Outbound TCP uses IPv4-only DNS (`udp4`) and dials with `"tcp4"` plus `Dialer.Control`, unmapping IPv4-mapped IPv6 addresses (`Unmap()`) and blocking private, loopback, link-local, cloud-metadata (`169.254.0.0/16`), multicast, and reserved CIDRs.
  - Abuse-prone outbound TCP ports (`25`, `465`, `587`, `2525`, `23`, `135-139`, `445`) are blocked pre-dial.
  - Unconnected Full-Cone UDPGW (`ListenUDP("udp4")`) validates every destination IP against blocked CIDRs and blocks amplification ports (`19`, `161`, `1900`, `11211`) before every `WriteToUDP`.
- **Optional BitTorrent Guard:**
  - Inspects initial outbound channel bytes for `\x13BitTorrent protocol` and HTTP `/announce?info_hash=` signatures when `block_torrent` is enabled.
- **Authentication, Constant-Time Verification & Brute-Force Protection:**
  - Passwords use Argon2id (and constant-time dual verification for migrated v1 PBKDF2-SHA256 hashes), with dummy Argon2id work on unknown usernames to mitigate timing enumeration.
  - Real client IP resolution trusts `CF-Connecting-IP` only when the peer IP falls inside official Cloudflare IPv4 CIDRs.
  - Failed authentications trigger in-memory sliding-window bans and structured `event=(?:ssh|vless|webadmin)_auth_failed` logs for `fail2ban` (`nftables-multiport`) with Cloudflare edge IPs ignored.
- **VLESS Protocol Guardrails (`internal/vless`, `internal/ingress`):**
  - Constant-time UUID authentication enforces per-user `protocols`, expiry, quota hard caps, logical device limits, and `max_streams_per_user` ceilings.
  - VLESS WebSocket uses strict RFC 6455 masking, post-close frame rejection (`NewStrictWSConn`), a `1 MiB` frame cap, and resumable mid-frame deadline state (`wsframe.go`); unconnected source-filtered `CmdUDP` (`udp4`) applies pre-send CIDR and amplification-port validation before every datagram.
  - VLESS XUDP (`CmdMux = 0x03`, `udp4`) isolates `GlobalID` Full-Cone NAT tables strictly per authenticated username (preventing cross-user port/packet hijacking), rejects `MuxNetTCP` and non-IPv4 sub-sessions (`End | OptError`), enforces per-packet SSRF CIDR and amplification-port (`19`, `161`, `1900`, `11211`) validation on both `New` and mid-stream `Keep` target updates (plus inbound loopback/LAN reflection filtering), bounds resources (`128` `GlobalID`s/user, `128` sub-sessions/stream, `4,096` global VLESS UDP sockets, `1,024`-entry IPv4 DNS cache), and performs synchronous `0ms` socket/goroutine teardown on last-stream disconnect, kick, or quota cut.
- **WebAdmin Strict-CSP, 2-Layer CSRF & TOTP 2FA (`internal/webadmin`, `internal/security`):**
  - Binds to IPv4 loopback (`127.0.0.1:8089`, or optional TLS-only `:443` 48-bit CSPRNG secret path), starts fail-closed with zero default password, stores only `SHA-256(token)` session hashes (`HttpOnly`, `SameSite=Strict`, `Secure`) with hard session TTLs, and ships zero-CDN embedded assets under per-request CSPRNG nonce CSP (`default-src 'none'`).
  - Protects all mutations with 2-layer CSRF (`Sec-Fetch-Site` + `Origin` + media-type enforcement + session-bound HMAC `X-Vex-CSRF`) and supports pure-Go RFC 6238 TOTP 2FA with one-time SHA-256 recovery codes and local CLI/TUI rescue (`vextunnel admin reset-2fa`).
- **Validated Stage-and-Restart Web Restore (`internal/store`, `internal/adminapi`):**
  - Rejects symlinks, files exceeding `64 MiB`, non-SQLite headers, `PRAGMA integrity_check` failures, missing core tables, and unsupported schema versions; requires explicit `RESTORE` confirmation and creates a `pre-restore-*.db` `VACUUM INTO` snapshot before staging.
  - Atomically stages `.pending_restore` inside `/var/lib/vextunnel` (avoiding `PrivateTmp` and `os/exec`), preserves operator WebAdmin/2FA credentials on legacy `v1`/`v2`/`v3` restores, and automatically rolls back via `.rollback_restore` if startup validation fails.
- **SSRF-Protected Outbound Notification Webhooks (`internal/notify`, `internal/security`):**
  - Outbound Telegram, Discord, and generic HMAC-SHA256 webhook deliveries dial strictly over `"tcp4"` through `SafeDialer`'s `Dialer.Control` IPv4 CIDR shield, preventing operator-configured endpoints from probing loopback, RFC1918, CGNAT, link-local, or cloud metadata (`169.254.0.0/16`) addresses while masking stored secrets in API responses and redacting tokens in logs.
- **Private Admin Telegram Bot (`internal/tgbot`, `internal/notify`):**
  - Enforces a fail-closed pre-dispatch gate requiring `chat.type == "private"`, `chat.id == admin_chat_id`, and `from.id == admin_chat_id` (`admin_chat_id > 0`), silently dropping all unauthorized, group, and channel updates with zero outbound replies.
  - Operates strictly via outbound IPv4 `"tcp4"` long-polling through `SafeDialer` (SSRF CIDR shield, `SetMultipathTCP(false)`, redirects disabled, zero inbound listening ports), protects single-user deletion with 2-step `60s` single-use CSPRNG nonces, records all bot actions under actor `"tgbot"` in `audit_logs`, and explicitly excludes DB restore, bulk delete, WebAdmin password/2FA changes, and shell/config/firewall mutations.
- **Loopback-Only Zero-Trust Portal & Socket Admin API:**
  - The subscription portal binds strictly to IPv4 loopback (`127.0.0.1:8088`), returns `404` on `/`, validates 32-hex tokens pre-DB, enforces per-IP rate limits, and sets `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`, and strict nonce-based CSP.
  - Local administration binds to `/run/vextunnel/admin.sock` (`0660`).
- **Transport Safety:**
  - Every TCP listener disables Multipath TCP (`SetMultipathTCP(false)`) and uses `"tcp4"` to prevent MPTCP session drops and enforce systemd address-family restrictions.
