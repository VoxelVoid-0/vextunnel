# Changelog

All notable changes to VexTunnel are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-12-10

Complete ground-up Go rewrite of VexTunnel as a single static `CGO_ENABLED=0` binary (`vextunnel`).

### Added

- **Ingress Engine (`internal/ingress`):**
  - Multi-listener TCP4 configuration (`ws`, `wss`, `direct_ssh`) with `SetMultipathTCP(false)`.
  - Custom payload parser supporting split HTTP headers, `Expect: 100-continue`, `GET-`, non-Upgrade legacy mobile payloads, and ACME HTTP-01 challenge serving.
  - Deadlock-safe `bufio.Reader` auto-detection between RFC 6455 WebSocket binary frames and raw SSH-2 streams.
  - TLS listener with zero-downtime certificate hot-reload (`GetCertificate`) and Direct SSL-to-SSH bypass.
- **Virtual SSH-2 Server (`internal/sshserver`):**
  - Pure-Go `golang.org/x/crypto/ssh` server with zero Linux OS users and zero `os/exec` calls.
  - Persistent `ed25519` and `rsa-3072` hostkeys stored in `/var/lib/vextunnel/hostkeys`.
  - Dummy `session` channel support for mobile VPN keepalive while prohibiting `exec`, SFTP, X11, agent forwarding, and `-R` reverse tunnels.
  - Mobile dead-peer detection keepalives (`30s` interval).
- **Security & Routing (`internal/security`, `internal/router`):**
  - Argon2id password hashing with constant-time v1 PBKDF2-SHA256 migration compatibility and timing-attack mitigation.
  - Pre-auth rate limiting, Cloudflare IPv4 CIDR-aware real IP resolution, and brute-force banning with `event=ssh_auth_failed` `journald` logging.
  - IPv4-only DNS + `Dialer.Control` SSRF shield blocking loopback, private, link-local, multicast, and cloud metadata (`169.254.0.0/16`) CIDRs, plus abuse ports and optional BitTorrent protocol sniffing.
- **Embedded Full-Cone NAT UDPGW (`internal/udpgw`):**
  - Native `badvpn-udpgw` binary protocol parser (fuzz-tested) with `KEEPALIVE` and `REBIND` support.
  - Unconnected `ListenUDP("udp4")` NAT mapping with per-datagram pre-send SSRF and amplification-port validation.
- **Pure-Go SQLite WAL Store & Exact Accounting (`internal/store`, `internal/accounting`):**
  - `modernc.org/sqlite` WAL database with dedicated single-connection writer and read-only reader pools, versioned migrations, `daily_usage`, `audit_logs`, and `VACUUM INTO` hot backups.
  - `CountingConn` atomic TCP + UDP byte accounting with async hard-cap session termination and 15-second + `SIGTERM` batch flusher.
- **Admin API, Web Portal & Async Alerts (`internal/adminapi`, `internal/portal`, `internal/notify`):**
  - Unix domain socket (`/run/vextunnel/admin.sock`, `0660`) REST API with live daemon log ring buffer and hot backup endpoint.
  - Loopback-only (`127.0.0.1:8088`) embedded dark-slate Subscription Portal (`404` root, `/sub/<32-hex>`, `?format=json`, live RAM + DB usage, strict CSP).
  - Asynchronous Telegram and Webhook alert dispatcher with per-event cooldowns.
- **Administrative CLI, Doctor & SysOps (`internal/cli`, `internal/sysops`):**
  - Stdlib `flag` interactive terminal menu and scriptable commands (`health`, `logs`, `sessions`, `users`, `usage`, `audit`, `backup`, `sysops`).
  - `vextunnel doctor` self-audit across config, SQLite WAL, hostkeys, TLS certs, Admin API, portal isolation, MPTCP, BBR, `RLIMIT_NOFILE`, and systemd status.
  - CLI-only root SysOps for adaptive `BBR+FQ` / `BBR+CAKE` (`vextunnel-qdisc.service`), `ufw`/`iptables` firewall rules, and Cloudflare-safe `fail2ban` setup.
- **Packaging, CI & Release Automation:**
  - Hardened `deploy/vextunnel.service`, `deploy/vextunnel-qdisc.service`, and `deploy/fail2ban/*` templates.
  - Idempotent `scripts/install.sh` (SHA-256 verified, dynamic `GOMEMLIMIT`, config preservation) and `scripts/uninstall.sh` (`--purge` support).
  - GitHub Actions CI (`.github/workflows/ci.yml`) and tag-driven multi-arch static release workflow (`.github/workflows/release.yml`).
