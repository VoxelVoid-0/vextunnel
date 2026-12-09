# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `2.0.x` | Yes |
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
  - Failed authentications trigger in-memory sliding-window bans and structured `event=ssh_auth_failed` logs for `fail2ban` (`nftables-multiport`) with Cloudflare edge IPs ignored.
- **Loopback-Only Zero-Trust Portal & Socket Admin API:**
  - The subscription portal binds strictly to IPv4 loopback (`127.0.0.1:8088`), returns `404` on `/`, validates 32-hex tokens pre-DB, enforces per-IP rate limits, and sets `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`, and strict nonce-based CSP.
  - Local administration binds to `/run/vextunnel/admin.sock` (`0660`).
- **Transport Safety:**
  - Every TCP listener disables Multipath TCP (`SetMultipathTCP(false)`) and uses `"tcp4"` to prevent MPTCP session drops and enforce systemd address-family restrictions.
