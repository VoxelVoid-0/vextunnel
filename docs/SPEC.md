# VexTunnel v2 — Technical Specification & Engineering Plan

> **Document Purpose:** Single Source of Truth for AI coding agents and human maintainers.
> **Target System:** Single-binary, non-root, Go-based SSH-over-WebSocket & Native VLESS VPN Core (`vextunnel`) with Xray/3x-ui-grade isolation, exact TCP+UDP hard-cap accounting, embedded Full-Cone UDPGW & VLESS Connected UDP, Zero-Trust dual-format subscription portal, embedded strict-CSP Web Admin Panel, and CLI-managed OS tuning (`bbr+fq` / `bbr+cake`, firewall adapter, `fail2ban`).

## 1. Non-Negotiable Architecture Rules

Every implementation MUST strictly obey these invariants:

1. **Zero OS User Pollution:** VPN clients MUST exist ONLY in SQLite. NEVER invoke `useradd`, `passwd`, `/etc/shadow`, or PAM for VPN users.
2. **Zero `iptables` Accounting:** NEVER use `mangle`/`CONNMARK` or `iptables -nvx` parsing for bandwidth accounting. All accounting MUST happen in-memory via `CountingConn`.
3. **Zero Shell Execution:** The `vextunnel serve` daemon MUST NOT import or invoke `os/exec` for any client session. Shell, `exec`, SFTP, X11, agent forwarding, and reverse tunneling (`-R`) MUST be impossible.
4. **Privilege Separation (Install/CLI vs Runtime):**
   * `vextunnel serve` (24/7 daemon) MUST run as unprivileged user `vextunnel` with ONLY `CAP_NET_BIND_SERVICE` inside a strict systemd sandbox.
   * OS-level operations (`internal/sysops`: BBR/CAKE, `tc`, `ufw`/`iptables`, `fail2ban`) MUST ONLY run on-demand via `sudo vextunnel cli` (or `install.sh`), NEVER from the 24/7 daemon.
5. **Network Exposure Split:**
   * VPN Ingress uses a configurable `listeners` array (e.g., `:80/tcp`, optional `:443/tcp`, optional `:8880/tcp`, optional raw SSH for 3x-ui/Nginx co-existence).
   * Client Subscription Portal (`127.0.0.1:8088`) and Embedded Web Admin Panel (`127.0.0.1:8089`) MUST bind strictly to IPv4 loopback; expose via Cloudflare Zero Trust Tunnel (`cloudflared`) / SSH tunnel, or optionally via TLS-only ingress (`/sub/` for portal; 48-bit CSPRNG `/vt-panel-<12hex>` secret path on `ModeWSS` for Web Admin).
   * Admin API defaults to Unix domain socket `/run/vextunnel/admin.sock` (`0660`); any optional TCP `listen_addr` (including loopback) MUST require a non-empty `auth_token`.
6. **MPTCP-Off & Strict IPv4 (`tcp4`/`udp4`):** All public Go listeners MUST call `SetMultipathTCP(false)`. Because systemd enforces `RestrictAddressFamilies=AF_INET AF_UNIX`, EVERY Go `Listen`, `Dial`, and `ListenUDP` call MUST explicitly use `"tcp4"` or `"udp4"` (never dual-stack `"tcp"`/`"udp"`).
7. **Exact Hard Cap:** Bandwidth quota enforcement MUST count both TCP and UDPGW traffic and terminate active sessions immediately (via async goroutine) upon reaching `quota_bytes`.

## 2. Target Architecture

```mermaid
flowchart TD
    CLI_APP["Client Apps (NetMod / HTTP Custom / DarkTunnel / NapsternetV)"] -->|":80 / :443 / :8880 (Configurable)"| CORE
    ADMIN_CLI["sudo vextunnel cli (SSH Admin)"] -->|"/run/vextunnel/admin.sock (0660)"| ADM_API
    ADMIN_CLI -->|"On-demand Root"| SYSOPS["internal/sysops (BBR+FQ / BBR+CAKE · Firewall · Fail2ban)"]
    SUB_USER["Client Browser"] -->|"Cloudflare Zero Trust Tunnel"| PORTAL

    subgraph CORE ["Single Static Binary: /usr/local/bin/vextunnel (Daemon User: vextunnel)"]
        ING["1. Ingress Engine<br/>(MPTCP Off · tcp4 · Payload Parser · Auto-Detect)"]
        SSH["2. Virtual SSH-2 Server<br/>(golang.org/x/crypto/ssh · Zero os/exec)"]
        SESS["Session & Multi-Login Registry<br/>(Real IP / CF CIDR · context.CancelFunc)"]
        RTR{"3. In-Memory Router<br/>(direct-tcpip · Channel Cap)"}
        UDPGW["4. Embedded Full-Cone UDPGW<br/>(ListenUDP udp4 · NAT Map · Janitor)"]
        GUARD["5. SSRF & Anti-Abuse Shield<br/>(Dialer.Control + WriteToUDP Check)"]
        CNT["6. CountingConn<br/>(atomic.Int64 TCP+UDP · Async Hard Cap)"]
        FLUSH["Batch Flusher (15s + SIGTERM)"]
        PORTAL["Sub Portal (127.0.0.1:8088)<br/>(embed.FS · Live RAM + DB Stats)"]
        ADM_API["Local Admin HTTP API"]
        ALERT["Async Telegram Alert Worker"]
    end

    DB[("SQLite DB (WAL Mode)<br/>/var/lib/vextunnel/vextunnel.db")]
    JRN["systemd journald"] --> F2B["fail2ban (nftables-multiport)"]

    ING -->|"In-memory net.Conn"| CNT
    CNT --> SSH
    SSH <--> DB
    SSH <--> SESS
    SSH -.->|"event=ssh_auth_failed"| JRN
    SSH --> RTR
    RTR -->|"127.0.0.1:7100-7300"| UDPGW
    RTR -->|"Normal TCP Host:Port"| GUARD
    UDPGW --> GUARD
    GUARD -->|"Blocked"| DROP["Instant Reject"]
    GUARD -->|"Clean IPv4"| NET["Internet"]
    CNT -.-> FLUSH
    FLUSH --> DB
    FLUSH -.->|"80% / 90% / 100%"| ALERT
    PORTAL -.->|"RO Query + Live Pending"| DB
    ADM_API <--> SESS
    ADM_API <--> DB
```

## 3. Technology Stack & Minimal Dependencies

Keep dependencies minimal to reduce supply-chain risk and simplify auditing.

| Component | Library / Tech | Requirement / Rationale |
| :--- | :--- | :--- |
| **Language** | Go `1.27.5+` (`CGO_ENABLED=0` for builds) | Static cross-compilation for `linux/amd64` and `linux/arm64` (Oracle ARM64). |
| **SSH-2 Core** | `golang.org/x/crypto/ssh` | Official battle-tested SSH-2 handshake, KEX, ciphers, and channel mux. |
| **VLESS Core** | Native Pure-Go (`internal/vless`) | Zero-dependency VLESS v0 TCP+TLS, WS+TLS (`?ed=2048`), `CmdUDP (0x02)`, and UDP-only XUDP Full-Cone NAT (`CmdMux = 0x03`, `udp4`). |
| **WARP Egress** | `golang.zx2c4.com/wireguard` + `gvisor.dev/gvisor@go` | Optional pure-Go userspace WireGuard + IPv4-only gVisor `netstack` (`0 MiB` idle when disabled, zero `/dev/net/tun` or `CAP_NET_ADMIN`). |
| **Database** | `modernc.org/sqlite` + stdlib `database/sql` | Pure Go SQLite (no CGO, no `sqlx`/`pgx`/ORMs). |
| **Password Hash** | `golang.org/x/crypto/argon2` (+ `pbkdf2`) | Argon2id for new users; PBKDF2-SHA256 (200k) dual-verify for v1 migration. |
| **WebSocket** | Custom RFC 6455 raw adapter | Required because stdlib `net/http` rejects non-standard `GET-` and split `100-continue` payloads. |
| **CLI** | Go stdlib `flag` + `os.Args` | Minimal binary size and zero CLI framework bloat (no Cobra/Viper/Bubbletea). |
| **TLS** | Go stdlib `crypto/tls` | Zero-downtime certificate hot-reload via `GetCertificate`. |
| **Logging** | Go stdlib `log/slog` | Structured logs directly to `journald` (zero disk log files). |
| **Sub Portal UI** | Go `embed.FS` | Single-file embedded dark slate dashboard (`#0b0f19`), zero external CDN/fonts. |

## 4. Repository & Linux Filesystem Layout

Enforce strict package boundaries. Keep files focused (`< 350` lines per file where practical).

```text
vextunnel-v2/
├── .github/workflows/
│   ├── ci.yml                 # go vet, go test -race, govulncheck, gosec
│   └── release.yml            # Cross-compile amd64/arm64 + SHA256SUMS
├── cmd/
│   └── vextunnel/
│       └── main.go            # Subcommands: serve | cli | users | warp | inbounds | admin | doctor | version
├── internal/
│   ├── config/                # JSON config loader (listeners array), defaults & validation
│   ├── ingress/
│   │   ├── admission.go       # Bounded global (4096) & per-IP (64) conn admission caps
│   │   ├── listener.go        # MPTCP-off tcp4 & WSS TLS listeners
│   │   ├── payload.go         # Split HTTP / 100-continue / GET- / relaxed 101 parser
│   │   ├── tls_reload.go      # mtime/size-checked GetCertificate reloader
│   │   ├── wsframe.go         # WebSocket binary frame reader/writer (1 MiB frame limit)
│   │   └── autodetect.go      # Deadlock-safe Raw SSH vs WS frame detector (bufio.Reader)
│   ├── security/
│   │   ├── ratelimit.go       # Pre-auth per-IP conn cap & token bucket (CF CIDR aware)
│   │   ├── bruteforce.go      # In-memory failed SSH auth sliding window ban
│   │   └── password.go        # Argon2id + legacy v1 PBKDF2 constant-time verify
│   ├── sshserver/
│   │   ├── server.go          # ssh.ServerConfig, hostkeys, PasswordCallback
│   │   ├── channels.go        # direct-tcpip + dummy session + reject exec/sftp/-R
│   │   └── keepalive.go       # Mobile 4G dead-peer detection (30s x 3)
│   ├── vless/                 # Native pure-Go VLESS v0 (TCP+TLS, WS+TLS ?ed=2048, Connected UDP)
│   ├── telemetry/             # Shared Linux /proc host CPU/RAM/disk/net collector (250ms cache)
│   ├── router/
│   │   ├── dialer.go          # IPv4-only (tcp4/udp4) DNS + Dialer.Control SSRF shield
│   │   ├── outbound.go        # Pluggable Outbound & UDPConn seam ("direct" | "warp")
│   │   ├── router.go          # Outbound dispatch, ResolveEgress host hook & Relay
│   │   ├── policy.go          # Blocked CIDRs, abuse ports, UDPGW intercept list
│   │   └── sniffer.go         # Deterministic TCP BitTorrent protocol & tracker byte peek
│   ├── warp/                  # Pure-Go Cloudflare WARP userspace WireGuard + gVisor netstack egress
│   │   ├── bind.go            # Custom IPv4-only conn.Bind (udp4, 3-byte reserved pkt[1:4] stamp/zero)
│   │   ├── nettun.go          # IPv4-only gVisor netstack tun.Device (MTU 1280..1420, race-free close)
│   │   ├── outbound.go        # WarpOutbound + warpUDPConn with in-tunnel IPv4 DNS & pre-dial SSRF guard
│   │   ├── manager.go         # Lazy singleton lifecycle (0 MiB disabled), policy hot-reload & hot-swap
│   │   ├── egress.go          # SQLite SettingStore persistence & inbound x user x host ResolveUserEgress
│   │   ├── domain_rules.go    # Zero-regex custom/exclude domain validator (<=150) & compiled rule sets
│   │   ├── domains.go         # Zero-alloc label-boundary AI/Streaming & custom/exclude domain matcher
│   │   ├── cfapi.go           # Dual-host SSRF-safe Cloudflare registration, WARP+ license & rotation
│   │   ├── trace.go           # Parallel Direct vs WARP 1.1.1.1/1.0.0.1 /cdn-cgi/trace health probe
│   │   ├── config.go          # Config validation, normalization, secret masking & LogValue()
│   │   ├── status.go          # Secret-safe Status, DualTraceResult & ManualImportRequest DTOs
│   │   └── keys.go            # Curve25519 keygen & public-key derivation
│   ├── udpgw/
│   │   ├── protocol.go        # Binary frame encoder/decoder (fuzz-tested)
│   │   └── engine.go          # Full-Cone NAT (ListenUDP udp4) + idle timeout janitor
│   ├── accounting/
│   │   ├── counter.go         # CountingConn + atomic.Int64/Int32 user quota & egressMode + sub-chunk pacing
│   │   ├── limiter.go         # Lock-free per-user GCRA speed limiter + live speed/egressMode updates
│   │   ├── quota_scheduler.go # Race-safe 60s recurring weekly/monthly quota auto-reset sweep
│   │   ├── sessions.go        # Active session registry + multi-login policies
│   │   └── flusher.go         # 15s batch SQLite writer + 60s reset ticker + SIGTERM sync flush
│   ├── store/
│   │   ├── sqlite.go          # WAL init, separate read/write pools, VACUUM INTO
│   │   ├── migrations.go      # Versioned embedded SQLite schema upgrades (v1–v7)
│   │   ├── egress_mode.go     # Per-user/plan egress_mode validator & ListActiveWARPEgressUsers audit
│   │   ├── quota_cycle.go     # Speed/cycle validators, fixed 7d/30d reset math & batch auto-reset
│   │   └── users.go           # User & audit CRUD queries
│   ├── portal/
│   │   ├── server.go          # 127.0.0.1:8088 HTTP server + rate limit
│   │   └── static/            # Embedded single-file dark slate dashboard
│   ├── webadmin/              # Embedded strict-CSP Web Admin Panel (127.0.0.1:8089 + optional TLS secret path)
│   │   ├── server.go          # Argon2id auth, SHA-256 admin_sessions, 2-layer CSRF, /api/v1/* bridge
│   │   └── static/            # Zero-CDN embedded 5-view SPA + stealth login
│   ├── adminapi/
│   │   ├── server.go          # HTTP over /run/vextunnel/admin.sock
│   │   ├── handlers_warp.go   # Serialized /v1/warp/* lifecycle, dual-trace & secret-masked handlers
│   │   ├── client.go          # Client for `vextunnel cli` & `vextunnel doctor`
│   │   └── client_warp.go     # Typed Go client & DTOs for /v1/warp/*
│   ├── notify/
│   │   ├── telegram.go        # Async HTML Telegram, Discord & HMAC webhook dispatcher
│   │   └── telegram_html.go   # Escaped HTML alert formatter & BotStatus state model
│   ├── tgbot/                 # Opt-in private-admin outbound long-polling Telegram bot (zero inbound ports, zero os/exec)
│   ├── sysops/                # CLI-ONLY (on-demand root); NEVER imported by serve
│   │   ├── detect.go          # Detect vCPU, RAM, NIC, kernel, sch_cake, ufw/iptables
│   │   ├── net_tuner.go       # BBR+FQ & BBR+CAKE profiles, sysctl drop-in, tc qdisc
│   │   ├── firewall.go        # Auto-detect ufw vs iptables/nftables adapter
│   │   └── fail2ban.go        # systemd journald jail & filter generator
│   └── cli/
│       ├── menu.go            # Interactive terminal management menu (Options 1–17)
│       ├── warp_cmd.go        # `vex warp` scriptable CLI commands
│       ├── menu_warp.go       # Option 17 Cloudflare WARP Egress TUI & formatters
│       └── doctor.go          # Deep self-audit & socket/security verifier
├── deploy/
│   ├── vextunnel.service      # Hardened daemon systemd unit
│   ├── vextunnel-qdisc.service# Persistent tc CAKE/FQ oneshot systemd unit
│   ├── fail2ban/              # vextunnel.conf filter & jail templates
│   ├── install.sh             # Idempotent installer (calculates dynamic GOMEMLIMIT)
│   ├── update.sh              # SHA-256 verified atomic binary updater + rollback
│   └── uninstall.sh           # Clean removal leaving zero OS trace
├── docs/
│   └── SPEC.md                # This file
├── Makefile
├── .gitignore                 # MUST ignore /vextunnel, *.key, *.pem, id_rsa*, *.db, .ai/
└── LICENSE                    # GPL-3.0
```

### Linux Production Paths (FHS)

| Path | Owner / Mode | Purpose |
| :--- | :--- | :--- |
| `/usr/local/bin/vextunnel` | `root:root` `0755` | Static binary (`serve`, `cli`, `doctor`, `version`) |
| `/etc/vextunnel/` | `root:vextunnel` `0750` | Read-only configs: `config.json`, `certs/` (`0640`), `cf_tunnel.env` (`0600`) |
| `/var/lib/vextunnel/` | `vextunnel:vextunnel` `0700` | Writable data dir: `vextunnel.db` (`-wal`, `-shm`), **`hostkeys/`** (`0700`), `backups/` |
| `/run/vextunnel/admin.sock` | `root:vextunnel` `0660` | Daemon ↔ CLI Unix socket (`RuntimeDirectory=vextunnel`) |
| `/etc/sysctl.d/99-vextunnel-tuning.conf` | `root:root` `0644` | Managed BBR / MPTCP / TCP tuning drop-in |

## 5. Module-by-Module Technical Specification

### 5.1 Ingress, Payload Parser & Auto-Detect (`internal/ingress`)

* **Named Multi-Port Inbounds (`config.json` `listeners` — `v2.9.0+`):** Configure up to `32` named ingress listeners (`id`, `label`, `addr`, `mode`: `ws|wss|direct_ssh`, `enabled`, `protocols`, `ws_path`, `public_host`, `sni`, `tls_cert_file`, `tls_key_file`, `expose_portal`, `expose_web_admin`, `egress`: `"direct"` default or `"warp"` userspace Cloudflare WARP egress in `v2.12.0+`) so `:80`, `:443`, Cloudflare CDN ports (`:2053`, `:2083`, `:2087`, `:2096`, `:8443`), plain HTTP WS (`:8080`), or raw SSH ports can coexist and be isolated cleanly:
  * **Canonical IDs & Validation:** Explicit `id` matches `^[a-z0-9][a-z0-9_-]{0,31}$` (excluding `"all"`/`"*"`); omitted `id` deterministically derives `<mode>-<port>` (`wss-443`, `ws-80`, `ssh-2222`). `Config.Validate()` rejects duplicate effective IDs, duplicate enabled listener ports, and collisions against enabled loopback `portal`/`web_admin`/`admin_api` listen addresses.
  * **Shared TLS Inheritance & Control-Plane Isolation:** Secondary `ModeWSS` inbounds may omit `tls_cert_file`/`tls_key_file` to inherit the primary `ModeWSS` keypair (deduplicated into a shared per-keypair `certReloader`). `expose_web_admin` (`*bool`) is valid only on `ModeWSS` and defaults when omitted (`nil`) to `true` **only on the single primary `ModeWSS` inbound** (matching `portal.public_port`, else first enabled `ModeWSS`) and `false` on all secondary `ModeWSS` inbounds; `expose_portal` (`*bool`) is disallowed on `direct_ssh` and defaults to explicit `false` on newly added inbounds via `vextunnel cli inbounds add`. Non-exposed ports return stealth `404` for `/sub/` and WebAdmin paths.
  * **Per-Inbound Overrides & Plain WS VLESS:** Each inbound may override `ws_path`, `public_host`, and `sni`, and a `ModeWS` inbound with explicit `protocols: ["vless_ws"]` serves plain VLESS WS without requiring global `vless.allow_ws_plain: true` (keeping legacy `:80` untouched).
  * **Modes:**
    * `ws`: Plain TCP4 HTTP/WebSocket upgrade + `AutoDetect` between WebSocket frames and raw SSH-2 (plus VLESS WS when allowed).
    * `wss`: TLS termination with shared `GetCertificate` auto-reload, Direct SSL→SSH `"SSH-"` peek bypass, VLESS TCP+TLS / WS+TLS, gated `/sub/` & WebAdmin dispatch, or HTTP/WebSocket upgrade + `AutoDetect`.
    * `direct_ssh`: Immediate raw SSH-2 handoff directly on TCP4 with zero HTTP/WebSocket framing.
  * **Anti-Port-Hopping Enforcement:** `ConnMeta` propagates `InboundID` and `InboundEgress` into `sshserver.HandleConnWithInboundAndEgress` and `vless.HandleStreamWithInboundAndEgress`. After verifying credentials, both auth paths enforce `user.AllowsInbound(inboundID)`: valid credentials on a disallowed inbound call `rateLimiter.RecordSuccess(clientIP)` (preventing `fail2ban` false bans across allowed ports), emit structured `event=ssh_session_denied` / `event=vless_session_denied` (`inbound=<id>`) to `journald` and in-memory `LogBuffer`, perform zero SQLite writes, skip `start_after_first_use` activation, and close immediately with 0 tunnel bytes. Active sessions track `InboundID`, and narrowing `allowed_inbounds` selectively disconnects only revoked inbounds via `accounting.Manager.KickDisallowedInbounds`.
* **MPTCP Disable & `tcp4`:**
  ```go
  lc := net.ListenConfig{KeepAlive: 30 * time.Second}
  lc.SetMultipathTCP(false)
  ln, err := lc.Listen(ctx, "tcp4", addr)
  ```
* **Pre-Auth Shield & Cloudflare CDN Real IP:**
  * Enforce bounded pre-goroutine connection admission caps: global concurrent connections (`max_concurrent_conns`, default `4096`) and per-IP concurrent connections (`max_conns_per_ip`, default `64`), closing excess connections immediately with rate-limited logging.
  * Apply `SetReadDeadline(10s)` immediately on `Accept()`.
  * Cap HTTP header read buffer at **8 KiB**; close immediately if exceeded.
  * **Real IP Resolution:** On public ingress (`:80`/`:443`), trust `CF-Connecting-IP` ONLY if `conn.RemoteAddr()` falls inside the official Cloudflare IPv4 CIDR list; otherwise use `RemoteAddr()` directly. This prevents both IP spoofing and accidental Cloudflare Edge IP bans.
* **Custom Payload State Machine (`payload.go` & `wsframe.go`):**
  * Wrap the accepted `net.Conn` in a buffered `net.Conn` backed by `*bufio.Reader` so pipelined bytes sent immediately after HTTP headers are NEVER lost.
  * **Direct SSL→SSH (`:443` `wss`):** After TLS handshake, peek initial bytes; if they start with `"SSH-"`, bypass HTTP parsing and hand off directly to `sshserver`.
  * Read `\r\n\r\n`-delimited HTTP header blocks in a loop to support split payloads (e.g., `GET / HTTP/1.1` + `Host: www.zoom.us` + `Expect: 100-continue` followed by `GET- / HTTP/1.1` + `Upgrade: Websocket`).
  * **`100-continue`:** If `Expect: 100-continue` is present and `Upgrade:` is not yet seen, optionally write `HTTP/1.1 100 Continue\r\n\r\n` (config toggle, default `true`) and continue reading the next block.
  * **Intentional Relaxed HTTP-101 / WebSocket Framing:** Mobile SSH-WS payload clients frequently omit `Sec-WebSocket-Key` or send unmasked client frames; `payload.go` accepts `Upgrade: websocket` without requiring `Sec-WebSocket-Key`, and `wsframe.go` accepts both masked and unmasked frames with a `1 MiB` frame cap (bounding memory via admission caps instead).
  * **Non-Upgrade Payloads (`allow_non_ws_payloads` toggle, default `true`):** Support legacy mobile VPN payloads that send `GET`, `GET-`, or `CONNECT` without `Upgrade: websocket` by responding `101 Switching Protocols` (or `200 Connection Established`) and proceeding to SSH auto-detect while keeping pre-auth timeouts and admission caps active.
* **Deadlock-Safe Mode Auto-Detect (`autodetect.go`):**
  1. After sending `101`/`200`, set a `300ms` read deadline and `Peek(2)` via the `bufio.Reader` wrapper.
  2. If bytes arrive:
     * `"SS"` (verify `Peek(4) == "SSH-"`) → **Raw SSH Mode**.
     * Masked WS frame (`(b[1] & 0x80) != 0` and opcode in `{0x01, 0x02, 0x08, 0x09}`) → **WebSocket Frame Mode**.
  3. On `300ms` timeout (client waiting for server SSH banner): select **WS Frame Mode** if `Sec-WebSocket-Key` or `CF-Ray` was present, else **Raw SSH Mode**. Clear deadline and hand `net.Conn` to `sshserver`.
* **TLS Listener (`:443` `wss` — 6-Way Zero-Regression Mux):** `MinVersion: tls.VersionTLS12`, `SessionTicketsDisabled: true`, mtime/size-checked mutex-cached `GetCertificate` loader (`tls_reload.go`). After TLS handshake, `:443` inspects initial bytes cleanly without breaking existing SSH clients:
  1. `"SSH-"` prefix → Direct SSL→SSH (`sshserver`).
  2. Raw VLESS v0 binary header (`version == 0x00` + 16-byte UUID) when `vless.allow_tcp_tls: true` → `internal/vless`.
  3. HTTP `GET/HEAD /sub/<token>` (when `portal.expose_via_ingress: true`) → in-process Subscription Portal dispatch.
  4. HTTP `Upgrade: websocket` matching `vless.ws_path` (supporting `?ed=2048` early data via `Sec-WebSocket-Protocol` and strict RFC 6455 masking + post-close frame guard in `NewStrictWSConn`) → `internal/vless`.
  5. TLS-only HTTP (`GET/HEAD/POST/PUT/PATCH/DELETE`) matching configured `web_admin.base_path` (when `web_admin.enabled && web_admin.expose_via_ingress`) → in-process `internal/webadmin` with `WithIngressTLS` context and unread JSON body preservation (never mounted on plain `:80`; `/`, `/admin`, and prefix collisions return silent `404`).
  6. Any other HTTP/payload request → SSH-WS / legacy mobile payload parser + `AutoDetect`.
* **Native Pure-Go VLESS Engine (`internal/vless`):**
  * Authenticates active users via constant-time UUID lookup (`store.GetUserByUUID`), enforcing per-user `protocols` (`vless_tcp`, `vless_ws`), expiry (including atomic `start_after_first_use` activation), quota hard cap, logical device limits, and `max_streams_per_user`.
  * Emits `event=vless_auth_failed ip=<real_ip>` to `journald` and shares `internal/security` brute-force protection.
  * Routes TCP targets through `internal/router` (`DialTCPForUser` single-pass user+host egress resolution + `Dialer.Control` SSRF, abuse ports & `extra_blocked_ports` shield), `CmdUDP (0x02)` over unconnected source-filtered `router.UDPConn` (`ResolveUserEgress` + `ListenUDPResolved` over `udp4`), and UDP-only XUDP Full-Cone NAT (`CmdMux = 0x03` / `mux.cool` `GlobalID` per-user ref-counted NAT pools lazily partitioned per stream into `ms.pools` by `{username, egress}`, passing `AtypDomain` hostnames directly to `ResolveUserEgress` with zero QUIC Initial decryption, reading live `sess.EgressMode()`, and tearing down all acquired pools in `0ms` on last-stream exit) under the same `vless.udp_enabled` gate; cleanly rejects `MuxNetTCP` and pure IPv6 sub-sessions with `MuxStatusEnd | MuxOptError` while validating every `New` and mid-stream `Keep` destination against blocked CIDRs, amplification ports, `extra_blocked_ports`, and UDP BitTorrent payloads (BEP-15/5/14); wraps every stream in `CountingConn`.

### 5.2 Virtual SSH-2 Server (`internal/sshserver`)

* **Host Keys:** Auto-generate persistent `ed25519` and `rsa-3072` keys in **`/var/lib/vextunnel/hostkeys/`** (`0700` dir, `0600` files) on first start (inside the writable `ReadWritePaths` sandbox).
* **Ciphers & KEX (Android VPN App Compatible):**
  * Default safe set: `curve25519-sha256`, `ecdh-sha2-nistp256`, `diffie-hellman-group14-sha256`; ciphers `chacha20-poly1305@openssh.com`, `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`, `aes128-ctr`, `aes256-ctr`; MACs `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-256`.
  * Keep genuinely weak algorithms (`sha1`, `3des`) behind `legacy_ssh_compat: false`.
* **v1 Password Migration (`internal/security/password.go`):**
  * New users use Argon2id (`argon2id$...`).
  * Legacy v1 `pbkdf2_sha256$<salt>$<digest>` (200,000 iterations) MUST pass the salt as **UTF-8 bytes of the hex string (`[]byte(saltHex)`)**, NOT hex-decoded bytes, to match v1 `user_manager.py`.
* **`PasswordCallback` & `fail2ban` Log Contract:**
  1. Reject immediately if real client IP is in `bruteforce` ban map.
  2. Lookup user; if missing, run dummy Argon2id verification (timing-attack mitigation).
  3. Verify password in constant time. On failure:
     * Record in `bruteforce` map.
     * Emit structured `slog.Warn` to `journald`:
       ```text
       msg="ssh auth failed" event=ssh_auth_failed ip=<real_ip> username=<user>
       ```
  4. Verify `status == "active"`, `expires_at > now`, and `(used_bytes + pending_bytes) < quota_bytes`.
  5. Attach `CountingConn` to `UserQuotaState` and register session.
* **Channel Policy:**
  * `direct-tcpip`: **Allow** (max `256` concurrent channels per session).
  * `session` (`shell`, `pty-req`, `env`): **Dummy No-Op** (never spawn OS process; keep channel open for mobile app keepalive).
  * `exec`, `subsystem` (SFTP), `x11`, `auth-agent`: **Reject (`Prohibited`)**.
  * Global `tcpip-forward` (`-R`): **Reply `false`**.
* **Mobile 4G Dead-Peer Detection:** Send `keepalive@vextunnel` every `30s` with `10s` timeout; force-close session after `3` consecutive failures.

### 5.3 Multi-Login & Session Registry (`internal/accounting/sessions.go`)

* Track active sessions/streams with real client IP, protocol (`ssh`, `vless_tcp`, `vless_ws`), live throughput speed, and `context.CancelFunc`.
* Unified logical device slots (`internal/accounting/slots.go`): all VLESS streams sharing a `ClientIP` count as 1 logical device slot (and share an active SSH slot from that same `ClientIP`), bounded by `vless.max_streams_per_user`.
* Configurable policies: `kick_oldest` (default for 4G reconnects), `strict_reject`, `unique_ip` (at most 1 logical slot per unique `ClientIP` across multiple SSH/VLESS connections).
* `KillUser(userID)` MUST copy session pointers, release mutex, then invoke `cancel()` and `rawConn.Close()` to prevent deadlocks.

### 5.4 In-Memory Router, Egress Seam, SSRF Shield & Anti-Abuse (`internal/router`)

* **Shared `router.Outbound`, `router.UDPConn` & Single-Pass User/Host Egress Seam (`outbound.go`, `router.go`):**
  * `router.UDPConn` abstracts an unconnected IPv4 UDP socket using `netip.AddrPort` (`ReadFromUDPAddrPort` / `WriteToUDPAddrPort` — satisfied directly by `*net.UDPConn` with zero wrapper overhead on `"direct"` egress).
  * `router.Outbound` (`Name()`, `DialTCP(ctx, addr)`, `ListenUDP(ctx)`) abstracts pluggable egress network stacks (`EgressDirect = "direct"` via `DirectOutbound`; `EgressWARP = "warp"` via `warp.WarpOutbound`). `Router` exposes both backward-compatible host hooks (`SetHostRouter`, `ResolveEgress`, `DialTCP`, `ListenUDP`) and single-pass user+host resolution (`SetUserHostRouter(fn func(inboundEgress, userEgressMode, host string) string)`, `ResolveUserEgress`, `DialTCPForUser`, `ListenUDPForUser`, and `ListenUDPResolved`). `DialTCPForUser` (used by VLESS `CmdTCP` and SSH `direct-tcpip`) resolves `effectiveEgress` once and invokes `ob.DialTCP` directly, while `ListenUDPResolved` (wired into BadVPN UDPGW `Options.ListenUDP`, VLESS `CmdUDP`, and XUDP `xudpUserPool`) binds directly on the pre-resolved outbound without re-running `hostRouter` (preventing global `routing_mode == "all"` from overriding `user.egress_mode == "direct"` or `exclude_domains` targets), returning `ErrUnsupportedEgress` for unregistered egresses while enforcing all port, SSRF, and P2P policies uniformly above every outbound.
* **Cloudflare WARP Userspace Egress, Per-User/Plan Egress & Domain Rules (`internal/warp` — `v2.12.0+` / `v2.13.0`, `vextunnel.service` Unchanged):**
  * **Zero-Root Sandbox Compatibility (`bind.go`, `nettun.go`):** Runs 100% pure-Go (`CGO_ENABLED=0`) inside the unchanged `deploy/vextunnel.service` sandbox (`User=vextunnel`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `SystemCallErrorNumber=EPERM`) with zero `/dev/net/tun`, zero `CAP_NET_ADMIN`, zero `os/exec`, and zero fork of `wireguard-go`. `ipv4ReservedBind` implements `conn.Bind` strictly over `net.ListenUDP("udp4", :0)` (avoiding `StdNetBind`'s fatal `AF_INET6`, `AF_NETLINK`, and `SO_MARK` syscalls), stamps Cloudflare's 3-byte `reserved` (`client_id`) wire header into `pkt[1:4]` on `Send`, zeroes `pkt[1:4]` on `ReceiveFunc` (`n >= 4 && pkt[0] in 1..4`) before `mac1` validation, and guards outer WireGuard peer IPs with `!security.IsBlockedIP`. `ipv4NetTUN` bridges `wireguard-go` to an IPv4-only `gvisor.dev/gvisor@go` `stack.Stack` (`MTU` `1280..1420`, default `1280`, TCP SACK enabled, race-free `closeOnce` teardown).
  * **Lazy Singleton Lifecycle & Hot Policy Reload (`manager.go`):** When `"warp.config"` is absent or `enabled == false`, `Manager` holds `active == nil` (`0 MiB` extra heap, `0` background goroutines, `0` UDP sockets) while still pre-compiling `custom_domains` / `exclude_domains` onto `m.rules` so per-user `ai_streaming` fail-closed domain checks remain accurate. When enabled, all WARP-routed inbounds, users, and domain rules share a single `(device.Device, ipv4NetTUN, ipv4ReservedBind)` instance. Policy-only updates (`routing_mode`, `custom_domains`, `exclude_domains` with `sameTunnelParams == true`) atomically update `m.cfg` and `m.rules` in-place while keeping `m.active` alive (zero broken user streams and zero WireGuard handshake flood); transport/credential changes (`Register`, `ApplyLicense`, `Rotate`, `ManualImport`, `Endpoint`, `MTU`), disables, and daemon shutdown atomically swap `active` and tear down prior instances via `dev.Close()` + `<-dev.Wait()`.
  * **Pre-Dial In-Tunnel DNS & SSRF/Abuse/BitTorrent Shield (`outbound.go`):** Because `gvisor` `gonet` dials bypass host `net.Dialer.Control`, `WarpOutbound.DialTCP` re-verifies `!security.IsBlockedPort(port)`, resolves domain names to IPv4 **inside the WARP tunnel** (`1.1.1.1:53` / `1.0.0.1:53` over `tnet.DialContext("udp4", ...)` with `3s` timeout — zero DNS leak to VPS ISP), rejects non-IPv4 or `security.IsBlockedIP(ip)` (blocking `169.254.169.254`, `127.0.0.1`, RFC1918, and `172.16.0.0/12` including WARP peer `172.16.0.1` and local `netstack` `172.16.0.2`), and dials only the validated literal `ip:port` (eliminating DNS-rebinding TOCTOU). `warpUDPConn` enforces `security.ValidateUDPTarget` on every `WriteToUDPAddrPort` and drops blocked/non-IPv4 sources on `ReadFromUDPAddrPort`, while `Router.Relay` and `ValidateUDPPayload` enforce TCP/UDP BitTorrent blocking identically to `"direct"`.
  * **Zero-Regex Validated `custom_domains` & `exclude_domains` + `"custom"` Routing Mode (`domain_rules.go`, `domains.go` — `v2.13.0`):** `warp.config` supports `routing_mode` in `"inbounds" | "ai_streaming" | "custom" | "all"` plus `custom_domains` (`<= 150`) and `exclude_domains` (`<= 150`), preserved across `Register`, `Rotate`, `ApplyLicense`, and `ManualImport`. Validation uses a deterministic zero-regex single-pass ASCII scanner rejecting empty strings, non-ASCII/whitespace, URL schemes (`://`), wildcards (`*`), paths/queries/fragments, ports/IPv6 colons/brackets, raw IPv4 literals, total length `> 253`, leading dots, `localhost`/`local`/`internal` zones, `< 2` DNS labels (single-label TLDs like `com`), labels outside `1..63` `[a-z0-9-]` or leading/trailing `-`, and all-numeric TLDs (`999.999.999.999`), deduplicating deterministically and returning `ErrInvalidConfig` naming the exact offending token. `ApplyConfig` pre-compiles `map[string]struct{}` rule sets probed via stack-allocated (`[253]byte`, `0 allocs/op`) label-boundary walks; `exclude_domains` is always evaluated first whenever a hostname is present (`ai_streaming` = `(AI ∪ custom) \ exclude`; `custom` = `custom \ exclude`; `all` = `all \ exclude`).
  * **Per-User / Per-Plan Egress Precedence & Fail-Closed Matrix (`egress.go` — `v2.13.0`):**

    | Inbound Egress | `user.egress_mode` | WARP `enabled` | Global `routing_mode` | Effective Outbound | Behavior if WARP Disabled / Unhealthy |
    | :--- | :--- | :--- | :--- | :--- | :--- |
    | `"warp"` | *any* (`inherit`/`direct`/`warp`/`ai_streaming`) | *any* | *any* | **`"warp"`** | **Fail-closed (`warp.ErrUnavailable`)** — user setting or `exclude_domains` never downgrades a WARP inbound. |
    | `"direct"` / `""` | `"direct"` | *any* | *any* (even `"all"`) | **`"direct"`** | Always Direct (e.g. low-ping gaming accounts sharing `:443`). |
    | `"direct"` / `""` | `"warp"` | *any* | *any* (even `"inbounds"`) | **`"warp"`** | **Strict fail-closed (`warp.ErrUnavailable`)** — never leaks VPS origin IP (ignores `exclude_domains`). |
    | `"direct"` / `""` | `"ai_streaming"` | *any* | *any* (even `"inbounds"`) | Matched: **`"warp"`**; Unmatched/Excluded: **`"direct"`** | **Strict fail-closed on matched `(AI ∪ custom) \ exclude` domains**; unmatched & `exclude_domains` stay `"direct"`. |
    | `"direct"` / `""` | `"inherit"` / `""` | `false` | *any* | **`"direct"`** | Global master switch OFF disables global WARP split cleanly. |
    | `"direct"` / `""` | `"inherit"` / `""` | `true` | `"inbounds"` | **`"direct"`** | Per-inbound / per-user overrides only. |
    | `"direct"` / `""` | `"inherit"` / `""` | `true` | `"ai_streaming"` | `(AI ∪ custom) \ exclude` → **`"warp"`**; else **`"direct"`** | Fail-closed on matched domains if tunnel unavailable. |
    | `"direct"` / `""` | `"inherit"` / `""` | `true` | `"custom"` | `custom \ exclude` → **`"warp"`**; else **`"direct"`** | Fail-closed on matched domains if tunnel unavailable. |
    | `"direct"` / `""` | `"inherit"` / `""` | `true` | `"all"` | `exclude` → **`"direct"`**; else **`"warp"`** | Fail-closed on non-excluded traffic if tunnel unavailable. |

  * **Dual-Host Cloudflare API & Live Dual Trace (`cfapi.go`, `trace.go`):** SSRF-safe `"tcp4"` HTTPS client (`SafeDialer`, no redirects, `64 KiB` cap) with automatic fallback (`https://api.devices.cloudflare.com/v0a2158` → `https://api.cloudflareclient.com/v0a2158`) supporting `Register` (`POST /reg` + `PATCH /reg/{id}`), `ApplyLicense` (`PUT /reg/{id}/account` + `GET /reg/{id}`), and `Rotate` (preserving preferences including `custom_domains`/`exclude_domains`, best-effort license re-apply, and normalizing unlicensed `account_type == "free"` feature-flag `warp_plus` responses to `false`). `RunDualTrace` runs parallel `6s` Direct vs WARP HTTPS probes to `https://1.1.1.1/cdn-cgi/trace` (fallback `1.0.0.1`, X.509 IP SAN verified) reporting `ip`, `country`, `colo`, `warp` (`off|on|plus`), `latency_ms`, and `ip_changed`.
* **Pre-Dial Policy (`policy.go`):**
  * Target `127.0.0.1` on configured UDPGW ports (`7100`, `7200`, `7300`) → dispatch to `internal/udpgw` (`ServeChannelWithEgress`).
  * Block outbound TCP ports: SMTP (`25, 465, 587, 2525`), Telnet (`23`), SMB/NetBIOS (`135-139, 445`), BitTorrent (`6881-6889, 6969` when `block_torrent: true`), plus user-configured `extra_blocked_ports` (`config.json`, up to `256` ports in `1..65535`, enforced on both TCP dials and UDP targets).
* **DNS-Rebinding / TOCTOU Shield (`net.Dialer.Control`):**
  * Resolve DNS via explicit `"udp4"` fast resolvers (`1.1.1.1:53`, `8.8.8.8:53`, `3s` timeout) and dial using `"tcp4"`.
  * Inside `Dialer.Control`, parse `netip.ParseAddrPort(address)`, call `ip := ap.Addr().Unmap()` (blocks `::ffff:127.0.0.1` bypass), reject non-IPv4, and reject all blocked CIDRs:
    `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16` (Cloud Metadata), `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`.
* **Optional TCP & UDP BitTorrent Guard (`sniffer.go`, `internal/security/bittorrent_udp.go`):**
  * **TCP:** Peek initial outbound bytes; drop channel and log `event=torrent_blocked` if `\x13BitTorrent protocol` peer-wire handshake is detected or (best-effort on initial chunk) HTTP `GET .../announce?info_hash=` or `GET .../scrape?info_hash=` tracker request is observed.
  * **UDP (Zero-Alloc Deterministic Signatures, `0` Statistical/uTP Heuristics):** When `block_torrent: true`, `Router.ValidateUDPPayload` (`security.IsBitTorrentUDPPayload`) inspects outbound UDP datagrams across VLESS `CmdUDP`, VLESS XUDP, and SSH-UDPGW for BEP-15 UDP tracker connect (`0x0000041727101980` + action `0`, `>=16B`), BEP-5 Mainline DHT bencoded KRPC (`d...1:ad2:id20:` or `d...1:rd2:id20:` within first `512B`), and BEP-14 Local Service Discovery (`BT-SEARCH * HTTP/1.1`), while UDP torrent-port blocks (`6881-6889`, `6969`) return a pre-allocated joined `ErrBlockedPort`/`ErrBlockedTorrent` sentinel. Multiplexed XUDP and UDPGW channels drop offending datagrams without killing co-hosted DNS/QUIC flows and throttle `slog.Warn` `event=torrent_blocked` to at most `1` warning per `10s` per session/stream.
* **Half-Closed TCP Relay (`relay.go`):** Use `sync.Pool` 32 KiB buffers, propagate `CloseWrite()` on `EOF`, enforce `300s` idle deadline.

### 5.5 Embedded Full-Cone UDPGW Engine (`internal/udpgw`)

* Parse standard `badvpn-udpgw` binary frames (`2B LE length` excluding the 2B length field itself, `1B flags`, `2B LE conID`, optional `4B/16B addr`, `2B BE port`, `payload`; cap frame length at `4096` bytes).
* Handle `KEEPALIVE` (`0x01`, 3-byte frame) safely without out-of-bounds panic, and handle `REBIND` (`0x02`) by closing the old socket and binding a fresh one.
* **Full-Cone NAT (Mandatory for WhatsApp Calls / STUN / Gaming):** MUST bind unconnected IPv4 sockets via `Router.ListenUDP(ctx, egress)` (`router.UDPConn`, backed by **`net.ListenUDP("udp4", &net.UDPAddr{Port: 0})`** on `"direct"` egress — NEVER `net.DialUDP`).
* **Explicit Pre-Send SSRF & P2P Guard:** Because `Dialer.Control` does not run on unconnected `WriteToUDPAddrPort`, EVERY outbound datagram MUST pass `ValidateTarget` (`isBlockedCIDR(dstIP)`, UDP amplification ports `19, 161, 1900, 11211`, BitTorrent ports, and `extra_blocked_ports`) and `ValidatePayload` (BEP-15/5/14 UDP BitTorrent guard when `block_torrent: true`, dropping offending datagrams with `10s`-throttled `event=torrent_blocked` warnings) BEFORE sending. Drop `IPV6` (`0x08`) frames silently.
* Cap at `512` concurrent UDP sockets per SSH session (evict oldest idle).
* Idle timeouts: `15s` for DNS (`0x04` or port `53`), `60s` for gaming/VoIP.
* Serialize writes back to `ssh.Channel` via a dedicated mutex/write channel to prevent frame corruption.
* Close all UDP sockets in `defer` on session exit. MUST include `go test -fuzz` coverage for frame decoding.

### 5.6 Exact Atomic Accounting, Lock-Free Speed Limiter & Recurring Quota Auto-Reset (`internal/accounting`)

* Wrap the post-`101` outer `net.Conn` with `CountingConn` (counts TCP + UDPGW + SSH + VLESS TCP/UDP/XUDP overhead together across a shared per-user `UserState`).
* Maintain `UserState` with `atomic.Int64` (`QuotaBytes`, `PersistedBytes`, `PendingUp`, `PendingDown`, `rateBytesPerSec`, `nextUpFreeNano`, `nextDownFreeNano`), `atomic.Int32` (`egressMode`: `0=inherit, 1=direct, 2=warp, 3=ai_streaming`), and `atomic.Bool` (`CutTriggered`).
* **Live Atomic `egress_mode` Updates (`counter.go`, `limiter.go` — `v2.13.0`):** `Session.EgressMode()` reads `UserState.egressMode` atomically, and `Manager.SetUserEgressMode(username, mode)` (plus `SyncUser`) updates `egressMode` in RAM with **zero session kicks**. In-flight TCP relays finish naturally while every new SSH `direct-tcpip` / BadVPN UDPGW channel, new VLESS stream, and new XUDP `MuxStatusNew` sub-session immediately uses the updated egress policy.
* **Deadlock-Free Hard Cap:** On `Read`/`Write`, atomically increment pending counters; if `Persisted + PendingUp + PendingDown >= QuotaBytes` (when `QuotaBytes > 0`), trigger `HandleQuotaExceeded(userID)` **asynchronously in a new goroutine** (`if u.CutTriggered.CompareAndSwap(false, true) { go manager.HandleQuotaExceeded(u.UserID) }`) and immediately return `n, ErrQuotaExceeded`. NEVER call `KillUser` synchronously inside `Read`/`Write`.
* **Lock-Free Per-User GCRA Bandwidth Speed Limiter (`limiter.go`, `counter.go` — `v2.11.0`):**
  * Enforces `max_speed_mbps` (`0` = unlimited, `1..10000` Mbps; `125,000 B/s` per Mbps) uniformly across every protocol and transport traversing `CountingConn` / `CountingRWC` (SSH `direct-tcpip`, SSH BadVPN UDPGW, VLESS `CmdTCP`, VLESS `CmdUDP`, and VLESS XUDP `CmdMux` across rotated `GlobalID` streams) with zero `0`-alloc overhead (`1` atomic load) when unlimited.
  * **Per-Direction Virtual-Time Slots & Monotonic Clock:** Maintains independent `nextUpFreeNano` and `nextDownFreeNano` GCRA theoretical arrival time (TAT) slots anchored to a process-local monotonic epoch (`time.Since(paceEpoch)`) so NTP/wall-clock jumps never skew pacing and saturated uploads never starve download TCP ACKs or SSH keepalives.
  * **Sub-Chunk Quantum Clamping & Bounded Backpressure:** Clamps reads and internal write sub-chunks via `paceQuantumBytes` (`~50ms` of bytes bounded to `[4096, 32768]`), looping internal `Write` sub-chunks so `CountingConn.Write` never triggers `io.ErrShortWrite` while `err == nil`. Uses `50ms` burst allowance (`paceBurstNano`), `500ms` max debt horizon (`paceMaxDebtNano`), and pooled `*time.Timer` (`paceTimerPool`); under high multi-stream contention exceeding `500ms` debt, goroutines sleep bounded backpressure without advancing `slot` or minting free tokens.
  * **Instant Cancellation & Live Dynamic Updates:** `Session.Done()` closes once in `Session.close()` so paced goroutines wake immediately (`<1µs`) on `KickUser` or daemon shutdown. `Manager.SetUserSpeedLimit(username, mbps)` updates `rateBytesPerSec` and clears virtual-time debt live without disconnecting active sessions, guarded by `configUpdatedUnix` so concurrent stale auth snapshots cannot revert a live speed change.
* **Race-Safe 60s Recurring Quota Auto-Reset Scheduler (`quota_scheduler.go`, `flusher.go` — `v2.11.0`):**
  * Runs once immediately at `backgroundLoop` startup (downtime catch-up) and on a `60s` ticker (`defaultQuotaResetInterval`), querying the SQLite read pool via `QuotaResetStore.ListDueQuotaResetCandidates(ctx, now, 100)` (`0` write locks and `0` `flushMu` contention when idle).
  * When due users exist, acquires `flushMu` before `mu` (strict lock ordering matching `Flush` / `ResetUsersQuotaBatch`), executes `ApplyDueQuotaResets` in one SQLite write transaction, and while still holding `flushMu` atomically zeroes `PersistedBytes`, `PendingUp`, `PendingDown`, per-session byte counters, and `CutTriggered` (when `!uState.IsExpired(now)`) — eliminating any race with concurrent 15s flushes or session disconnects.
  * Emits structured `slog.Info` (`event=quota_auto_reset`) and records one `audit_logs` entry (`event = "quota_auto_reset"`) per reset user.
* **Flusher:** Every `15s`, `Swap(0)` pending deltas and batch-commit in a single SQLite transaction (restore deltas on error). On `SIGINT`/`SIGTERM`: close listeners → close sessions → final sync flush → `PRAGMA wal_checkpoint(TRUNCATE)`.

### 5.7 SQLite WAL Schema (`internal/store`)

* **Driver & DSN (`modernc.org/sqlite`):** Use stdlib `database/sql` with `modernc.org/sqlite` pragma DSN syntax:
  * Write pool (`SetMaxOpenConns(1)`): `file:/var/lib/vextunnel/vextunnel.db?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)`
  * Read pool (`SetMaxOpenConns(4)`): `file:/var/lib/vextunnel/vextunnel.db?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)`
* Tables (managed via embedded versioned SQL in `internal/store/migrations.go`, currently **Schema v7**):
  * `users` (v1 + **Migration v2** + **Migration v5** + **Migration v6** + **Migration v7**): `id`, `username` (UNIQUE), `password_hash`, `sub_token` (32-hex UNIQUE), `uuid` (RFC 4122 v4 UNIQUE via `idx_users_uuid`, auto-backfilled on v1→v2 upgrade), `protocols` (CSV of `ssh`, `vless_tcp`, `vless_ws`), `allowed_inbounds` (**Migration v5**: canonical sorted CSV of up to `16` inbound IDs; `""` = unrestricted All Enabled Inbounds; non-empty = strictly fail-closed), `egress_mode` (**Migration v7**: `TEXT NOT NULL DEFAULT 'inherit'`, `inherit|direct|warp|ai_streaming`, indexed by partial index `idx_users_egress_mode ON users(egress_mode, username) WHERE egress_mode != 'inherit'`), `group_name`, `status` (`active|locked|expired|exhausted`), `locked`, `max_devices`, `max_speed_mbps` (**Migration v6**: `INTEGER NOT NULL DEFAULT 0`, `0 = unlimited`, `1..10000` Mbps), `quota_bytes`, `quota_reset_cycle` (**Migration v6**: `TEXT NOT NULL DEFAULT 'none'`, `none|weekly|monthly`), `next_quota_reset_at` (**Migration v6**: `INTEGER NOT NULL DEFAULT 0`, Unix UTC timestamp indexed by partial index `idx_users_next_quota_reset ON users(next_quota_reset_at) WHERE next_quota_reset_at > 0`), `used_up_bytes`, `used_down_bytes`, `used_bytes`, `alert_flags` (bitmask `1=80%, 2=90%, 4=100%, 8=AlertFlagExpired (1<<3)`), `expires_at`, `start_after_first_use`, `expiry_days`, `last_connected_at`, `last_client_ip`, `created_at`, `updated_at`, `note`. `ListActiveWARPEgressUsers` (`egress_mode.go`) queries `readDB` inside a read-only transaction using `idx_users_egress_mode` to return snapshot-consistent active `egress_mode = 'warp'` counts + alphabetical username previews (up to `5`) and active `egress_mode = 'ai_streaming'` counts.
  * **Recurring Quota Cycle Semantics (`quota_cycle.go` — Migration `v6`):** Fixed cycle durations (`weekly = 7d = 604,800s`, `monthly = 30d = 2,592,000s`, never `time.AddDate`). Unactivated `start_after_first_use` users store `next_quota_reset_at = 0` until `ActivateFirstUseExpiry` arms `now + cycleDuration` on first connect. `UpdateUserAtomic` clears `next_quota_reset_at` on `* → none`, re-arms on cycle changes or turning off `start_after_first_use`, and **preserves** existing `next_quota_reset_at` on unrelated edits (e.g. `note`, `max_speed_mbps`); manual `ResetUserQuota`/`BulkResetTraffic` preserve recurring cadence. `ApplyDueQuotaResets` advances phase-anchored `next_quota_reset_at` cleanly past `now` in a single reset even after multi-cycle downtime (`cyclesElapsed = ((now - next)/cycleSec) + 1`), zeroes `used_*_bytes`, clears only quota alert flags (`AlertFlag80|90|100`) while strictly preserving `AlertFlagExpired` (`alert_flags & 8`), `expires_at`, and `expired`/`locked` statuses (restoring only `exhausted → active`), and inserts `audit_logs` (`event = "quota_auto_reset"`).
  * **Atomic Expiry Sweep Helpers (`expiry_sweep.go`):** `ListExpiredSweepCandidates` queries the read pool for up to `limit` unlocked expired users needing status transition or `AlertFlagExpired`; `ExpireUserNow` atomically sets `status = 'expired'`, writes a single `user_expired` `audit_logs` row on new status transition, and conditionally claims `AlertFlagExpired` (`0 -> 1`) only when expiry notifications are enabled (preventing duplicate alerts across online and offline sweeps without burning the bit while disabled). `UpdateUserAtomic`, `UpdateExpiry`, `BulkExtendExpiry`, and `ActivateFirstUseExpiry` clear `AlertFlagExpired` whenever expiry is cleared or extended; `ResetUserQuota` and `BulkResetTraffic` preserve `AlertFlagExpired` on still-expired users.
  * `daily_usage`: `(user_id, day_utc)` PK, `up_bytes`, `down_bytes`.
  * `audit_logs`: `id`, `ts`, `event`, `username`, `client_ip`, `detail`.
  * `settings` & `admin_sessions` (Migration `v2`, **Schema `v6` unchanged in `v2.12.0`**): stores live Web Admin Argon2id credentials & policy (`webadmin.username`, `webadmin.password_hash`, `webadmin.password_changed_at`, `webadmin.csrf_secret`, `webadmin.session_ttl_hours`), runtime portal branding overrides (`portal.title`, `portal.notice`), auto-backup scheduler state (`backup.auto_enabled`, `backup.interval_hours`, `backup.retention_count`, `backup.last_auto_at`), live-reload notification configuration (`notify.config`, `notify.last_digest_day`), Cloudflare WARP runtime state & credentials (`warp.config`, automatically included in `VACUUM INTO` backups/restores with `slog.LogValuer` redaction and zero raw secret serialization), and SHA-256 hashed browser session tokens (`admin_sessions`) with atomic `max_sessions` eviction.
  * `admin_2fa` & `admin_2fa_recovery_codes` (**Migration v3**): singleton (`id = 1`) RFC 6238 TOTP state (`totp_enabled`, `totp_secret`, `totp_last_step`, `totp_enabled_at`, `updated_at`) and SHA-256 hashed one-time recovery codes (`code_hash`, `created_at`, `used_at`).
  * `user_plans` (**Migration v4** + **Migration v5** + **Migration v6** + **Migration v7**): reusable user preset templates (`id`, `name` UNIQUE `COLLATE NOCASE`, `quota_bytes`, `expiry_days`, `start_after_first_use`, `max_devices`, `max_speed_mbps`, `quota_reset_cycle`, `protocols`, `allowed_inbounds`, `egress_mode` (`TEXT NOT NULL DEFAULT 'inherit'`), `group_name`, `note`, `created_at`, `updated_at`).
  * Live status & inbound filters (`ListUsersFiltered`) evaluate `locked`, `expired`, `exhausted`, `active`, and `depleting` from live fields, plus `inbound` (`""` = all users, `"*"` = unrestricted only, `"<inbound_id>"` = users allowed on that inbound). `store.AuditOrphanedInbounds` detects users or plans bound to nonexistent or all-disabled inbound IDs.
* Backups & Safe Restore: Use `VACUUM INTO` for online consistent snapshots (`vextunnel-*.db` manual, `auto-vextunnel-*.db` scheduled/pruned, `pre-restore-*.db` safety snapshots). Web restore validates candidate `.db` files (`<=64 MiB`, SQLite magic, `PRAGMA integrity_check`, schema `v1..v7` bounds via `LatestSchemaVersion()`), stages atomically to `<db_path>.pending_restore` inside `/var/lib/vextunnel/`, swaps on restart with post-migration operator credential & 2FA preservation for legacy `v1`/`v2`/`v3` backups, and self-heals via `<db_path>.rollback_restore` if startup fails.

### 5.8 Subscription Portal, Embedded Web Admin Panel & Admin API (`internal/portal`, `internal/webadmin`, `internal/adminapi`)

* **Sub Portal (`127.0.0.1:8088` — Zero Trust Only, optional `/sub/` ingress dispatch):**
  * **Multi-Format `/sub/<32-hex>` Contract (`vless_sub.go`, `sub_singbox.go`, `sub_clash.go`):**
    * **Browser HTML (default):** Single-file embedded dark-slate dashboard (`embed.FS`), zero external CDNs/Google Fonts, inline pure-Go ISO/IEC 18004 SVG QR codes (`qr.go`/`qr_tables.go`) for VLESS URIs, SSR `PublicBaseURL` subscription URL, live RAM + DB usage, conditional `Speed Limit` (`#speed-cap-tile`) & `Quota Reset` (`#quota-reset-tile`) tiles (`is-hidden` when `max_speed_mbps == 0` / `quota_reset_cycle == "none"`, synced on live Refresh), and empty-state rendering (`200 OK`) when a user has `0` allowed VLESS endpoints.
    * **JSON (`?format=json`):** Structured account metrics, optional `max_speed_mbps`, `speed_cap_text`, `quota_reset_cycle`, `next_quota_reset_at`, `quota_reset_text` (omitted when unconfigured), endpoints, VLESS links, and 14-day daily usage (`200 OK` even with `0` VLESS links), with all 5 universal subscription headers.
    * **Native Client Auto-Format (`?format=` always overrides `Accept`/`User-Agent`; Base64 URI wrappers checked before core names):**
      * **Sing-box JSON (`?format=singbox|sing-box` or `SFA`/`SFI`/`SFM`/`sing-box` UA):** Valid Sing-box JSON (`log`, IPv4-only `dns`, `mixed` inbound, `selector` + `urltest` + `vless` outbounds with `packet_encoding: "xudp"`, `alpn: ["http/1.1"]`, `utls.fingerprint: "chrome"`, split WS `max_early_data: 2048` + `early_data_header_name: "Sec-WebSocket-Protocol"`, and offline `ip_is_private` direct route).
      * **Clash Meta / Mihomo YAML (`?format=clash|mihomo` or `Clash`/`mihomo`/`Stash` UA):** Zero-dependency YAML (`strconv.Quote` on every dynamic string to prevent YAML injection) with `udp: true`, `packet-encoding: "xudp"`, `client-fingerprint: "chrome"`, split `ws-opts` early data, `PROXY`/`AUTO` groups, and offline RFC1918/loopback/CGNAT `IP-CIDR` bypass + `MATCH,PROXY` (zero `GEOIP`/`GEOSITE`).
      * **V2Ray Base64 / Raw (`?format=v2ray|base64|raw` or `v2rayNG`/`v2rayN`/`Hiddify`/`Shadowrocket`/`Streisand`/`NekoBox`/`NekoRay`/`V2Box`/`Karing`/`FoXray`/`Quantumult`/`Loon`/`Surfboard` UA):** Base64-encoded (or raw newline) `vless://` URIs.
      * **Strict `AllowedInbounds` & Zero-VLESS Guard:** Machine proxy feeds (`singbox`, `clash`, `base64`, `raw`) strictly filter endpoints by `u.AllowsInbound` and return `404 Not Found` when `0` VLESS links are allowed (e.g., SSH-only or orphaned inbound users).
    * **5 Universal Subscription Headers (all machine formats: `singbox`, `clash`, `base64`, `raw`, `json`):** `Subscription-Userinfo` (`upload=...; download=...[; total=...][; expire=...]`), `Profile-Title` (`base64:<title - username>`), `Profile-Update-Interval: 12`, config-derived `Profile-Web-Page-Url` (strictly from trusted `PublicBaseURL`/`PublicHost` config, never `r.Host`), and ASCII-sanitized `Content-Disposition: attachment; filename="<slug>.<ext>"`.
  * Pre-DB regex `^[a-f0-9]{32}$`, rate limit `30 req/min` per `CF-Connecting-IP` (trusted ONLY from `127.0.0.1` or Cloudflare IPv4 CIDRs on ingress), headers: `X-Robots-Tag: noindex, nofollow`, `X-Content-Type-Options: nosniff`, strict `CSP`.
* **Embedded Web Admin Panel (`127.0.0.1:8089` — Dual Exposure: Zero Trust Loopback or `:443` TLS Secret Path):**
  * **Zero-Duplication In-Memory Bridge:** Wraps `adminapi.Server.CoreHandler()` under `<base_path>/api/v1/*` (automatically bridging `/api/v1/warp/*` with zero `webadmin/server.go` edits) with `WithAuditClientIP`, plus dedicated auth/session/2FA (`/api/auth/login/2fa`, `/api/settings/security`, `/api/settings/session-policy`, `/api/settings/2fa/*`), live portal branding (`GET/PUT /api/settings/portal`), telemetry history (`GET /api/metrics/history`), and SVG QR (`GET /api/users/{name}/qr`) endpoints. Strict-CSP SPA includes `max_speed_mbps` (`0..10000` + quick-pick chips), `quota_reset_cycle` (`none|weekly|monthly` + next-reset UTC hint), and `egress_mode` (`#cu-egress-mode`, `#eu-egress-mode`, `#plan-egress-mode`: `inherit|direct|warp|ai_streaming`) controls across Create User, Edit User, and Plans modals (with plan auto-fill, "Save current as plan", and non-`inherit` plan card pills), compact `.cap-pill` / `.cycle-pill` / egress (`WARP`/`AI`/`DIRECT` when `!== 'inherit'`) badges in Users table and Subscriber Info, a **Cloudflare WARP** Settings subtab (`data-settings-tab="warp"`, `#panel-settings-warp`, live `#settings-warp-pill` status badge, `#warp-routing-select` including `value="custom"`, `#warp-custom-domains` & `#warp-exclude-domains` multiline editors with `N / 150` counters and CSP-safe client-side validation, `#warp-meta-users` fail-closed user counter tile, `#modal-confirm` pre-disable/pre-delete impact confirmations when `warp_inbounds` or `warp_users_count > 0`, Direct vs WARP dual-trace comparison tiles, 1-click Register / WARP+ License / Rotate / Delete controls, and collapsible manual WireGuard credentials import), and `DIRECT` / `WARP` egress pills in Overview's `Named Inbounds` table. Zero `os/exec` calls; OS operations remain strictly CLI-only (Option 14/15).
  * **Fail-Closed Auth, TOTP 2FA & Sessions:** Requires initialized Argon2id credentials in SQLite `settings` (refuses daemon start if uninitialized; never ships a default password), reads credentials live from SQLite (`reset-password` applies with zero restart), supports pure-Go RFC 6238 TOTP 2FA with one-time recovery codes (`admin_2fa`, `admin_2fa_recovery_codes`) and configurable hard session TTLs, stores only `SHA-256(token)` in `admin_sessions` (`HttpOnly`, `SameSite=Strict`, `Secure`, `Path=<base_path>`), enforces 2-layer CSRF (`Sec-Fetch-Site`/`Origin`/JSON media type — with `application/octet-stream` allowlisted strictly for `POST /api/v1/backups/restore/upload` — + session-bound HMAC `X-Vex-CSRF`), per-request 16-byte CSPRNG nonce CSP (`default-src 'none'`), and emits `event=webadmin_auth_failed ip=<real_ip>` to `journald`.
  * **CLI / TUI / Doctor:** Managed via `vextunnel cli webadmin {setup|status|reset-password|disable}`, `vextunnel admin {reset-2fa|2fa-status}`, or `sudo vex` **Option 16 (`Web Admin Panel Setup`)**, and audited by `vextunnel doctor` (`webadmin_config`, masking secret tails as `ingress=/vt-panel-***`).
* **Admin API (`/run/vextunnel/admin.sock` default, optional TCP `listen_addr`):**
  * Endpoints:
    * Inbounds Inventory: `GET /v1/inbounds` (configured named inbounds with resolved IDs, ports, modes, effective `ws_path`/`public_host`/`sni`, `expose_portal`/`expose_web_admin`, `egress`, live `active_sessions`/`online_users`, and `bound_users_count`).
    * Users & Plans: `/v1/users` (CRUD + query/group/status/protocol/inbound pagination, `allowed_inbounds` validated against configured listeners, `orphaned_inbounds` surfacing, `egress_mode` `inherit|direct|warp|ai_streaming`, `max_speed_mbps` `0..10000`, `quota_reset_cycle` `none|weekly|monthly`, `next_quota_reset_at`; `PATCH /v1/users/{name}` applies `SetUserSpeedLimit` and `SetUserEgressMode` live without kicking active sessions), `POST /v1/users/bulk` (atomic batch `enable`, `disable`, `extend_expiry`, `reset_traffic`, `change_group`, `change_inbounds`, `kick`, `delete` up to `200` users), `/v1/users/{name}/kick`, `/v1/users/{name}/reset-quota`, `/v1/users/{name}/rotate-token`, `/v1/users/{name}/rotate-uuid`, `/v1/groups`, `GET/POST /v1/plans`, `PUT/PATCH/DELETE /v1/plans/{id}` (with per-plan `allowed_inbounds`, `egress_mode`, `max_speed_mbps`, and `quota_reset_cycle`, plus typed Plan CRUD methods on `adminapi.Client`).
    * Sessions, Telemetry & Logs: `/v1/sessions` (with `inbound_id`), `DELETE /v1/sessions/{id}`, `/v1/usage/daily`, `/v1/system` (host telemetry via `internal/telemetry` + DB/VLESS/inbound stats), `/v1/health`, `/v1/logs`, `/v1/audit`.
    * CLI Inbound, User & WARP Management & Doctor Audit: Inbound listener topology stays in `/etc/vextunnel/config.json` and is managed as root via `vex inbounds {list|add|update|enable|disable|remove}` / `vextunnel cli inbounds ...` (with `-egress direct|warp`, `EGRESS` table column, `-sync-firewall`, `-prune-ufw`, port-conflict probing via `sysops.CheckInboundPortAvailable`, and atomic rollback via `ApplyConfigWithRollbackOptions`) and `sudo vex` Option `15 → 7`; Cloudflare WARP egress is managed live over `admin.sock` via `vex warp {status|register|license|rotate|manual|enable|disable|config|test|delete}` (`-json` on all subcommands, `-routing inbounds|ai_streaming|custom|all`, `-custom-domains`, `-exclude-domains`, and fail-closed impact warnings on `disable`/`delete`) and `sudo vex` **Option 17 (`Cloudflare WARP Egress`)** (including interactive Custom & Exclude Domains management and pre-disable/pre-delete confirmation prompts); `vex users {create|update}` / `vextunnel cli users {create|update}` supports `-inbounds`, `-egress inherit|direct|warp|ai_streaming`, `-speed`, and `-reset-cycle` (plus `Egress Mode` in `WriteUserDetail` & TUI user update), and `vextunnel doctor` audits per-inbound TLS (`tls_inbound_<id>`), per-inbound SNI SAN coverage, SQLite `inbound_bindings`, and `warp_egress` (`FAIL` when an enabled `egress: "warp"` listener or active `egress_mode == "warp"` user is fail-closed because WARP is unconfigured/disabled/errored, `WARN` when active `egress_mode == "ai_streaming"` users have matched domains fail-closed while WARP is off, `PASS` with masked metadata, `warp_users`, and custom/exclude domain counts when healthy).
    * Cloudflare WARP Egress (`/v1/warp/*`, serialized under `warpMu` with `admin_warp_*` audit logs and zero raw `private_key`, `access_token`, or `license_key` serialization): `GET /v1/warp/status` (including `custom_domains`, `exclude_domains`, `warp_users_count`, and `warp_users_preview` capped at `5`), `POST /v1/warp/register`, `POST /v1/warp/license`, `POST /v1/warp/rotate`, `POST /v1/warp/manual` (preserving domain lists), `PATCH /v1/warp/config` (`400 Bad Request` naming exact offending domain entry on validation failure), `DELETE /v1/warp/account` (surfacing `warp_inbounds_affected` and `warp_users_affected`), and `POST /v1/warp/test` (parallel Direct vs WARP `/cdn-cgi/trace`).
    * Backups & Restore: `POST /v1/backup`, `GET /v1/backups`, `GET /v1/backups/{name}/download`, `DELETE /v1/backups/{name}`, `PUT /v1/backups/schedule`, `POST /v1/backups/restore`, `POST /v1/backups/restore/upload`.
    * Live-Reload Notifications, Reseller Webhooks & Admin Bot Settings: `GET/PUT /v1/settings/notifications` (masked secrets, positive private-DM `admin_chat_id`, optional `telegram_chat_id` alert override with deduplicated `effective_alert_chat_id`, opt-in `bot_enabled`, `auto_backup_telegram`, live `bot_status` `{state, bot_username, last_error, last_poll_at}`, rich HTML Telegram alerts with `400` plain-text fallback, Discord embed auto-detection, generic reseller webhooks with `X-VexTunnel-Event`, `X-VexTunnel-Timestamp`, backward-compatible `X-VexTunnel-Signature` (`sha256=<HMAC-SHA256(secret, body)>`), enriched user `Event.Metadata` (`username`, `group_name`, `used_bytes`, `quota_bytes`, `expires_at_unix`) across `user_expired`/`quota_exceeded`/`quota_warning`/`device_evicted`, shutdown-safe async `1s`+`3s` retries on HTTP `5xx`/transient network failures with zero retry on `4xx` or `SafeDialer` SSRF blocks, event toggles including opt-in `device_evicted`, Daily Digest, Disk/RAM monitors, and 60s offline `user_expired` sweep capped at `32` users/tick coordinated exact-once with online `accounting.sweepExpired()` via `ExpireUserNow` + `AlertFlagExpired`), `POST /v1/notifications/test` (synchronous single-attempt rate-limited delivery test).
  * Any TCP `listen_addr` bind (including loopback TCP) MUST require a non-empty Bearer `auth_token`.
  * Multi-field updates + audit entry run atomically in one SQLite transaction (`UpdateUserAtomic`, rejecting `start_after_first_use=true` with `expiry_days=0` when unactivated); revoking any protocol disconnects active sessions via `KickUser`; single and bulk quota resets coordinate with `acctMgr.flushMu` so SQLite persistence completes before zeroing in-memory/session counters; unlocking/expiry/quota updates recompute `expired`/`exhausted`/`active` state.
* **Private Admin Telegram Bot (`internal/tgbot` — Outbound-Only, Schema `v4` Unchanged):**
  * **Zero Inbound Ports & Live Reload:** Opt-in (`bot_enabled`, default `false`) outbound IPv4 `"tcp4"` long-polling (`getUpdates?timeout=25`) via `security.NewSafeDialer` (SSRF CIDR shield, `SetMultipathTCP(false)`, redirects disabled) reusing the `notify.config` SQLite setting row (**Schema `v4` unchanged**). Generation-serialized `Reconfigure(...)` waits for any prior poller goroutine to exit before starting a new generation, skips pre-boot queued updates (`offset=-1`), and backs off exponentially on `409 Conflict` while reporting live `bot_status`.
  * **Fail-Closed Private-DM Gate & Scope:** Every `message` and `callback_query` MUST satisfy `admin_chat_id > 0`, `chat.type == "private"`, `chat.id == admin_chat_id`, and `from.id == admin_chat_id` prior to dispatch (unauthorized, group, and channel updates are silently dropped). Supports `/start`, `/menu`, `/status`, `/online` (1-tap kick), `/expiring`, paginated `/users` & `/user <name>` (displays configured speed cap, recurring reset schedule, and non-`inherit` `Egress Mode`; toggle, `+7d`/`+30d` extend, race-safe traffic reset, kick, get config, 2-step `60s` CSPRNG nonce delete using numeric user IDs for `<= 64B` `callback_data`), `/new` saved `user_plans` wizard (displays & propagates plan `max_speed_mbps`, `quota_reset_cycle`, `allowed_inbounds`, and `egress_mode`; CSPRNG Argon2id SSH password + VLESS/Sub config card), and `/backup` + optional `auto_backup_telegram` push (`FlushNow` + `VACUUM INTO` + `io.Pipe` streaming `sendDocument` capped at `48 MiB`). All mutations log to `audit_logs` with `client_ip = "tgbot"`. Explicitly excludes DB restore, bulk delete, WebAdmin password/2FA changes, and `os/exec` / `internal/sysops` mutations.

### 5.9 OS Tuning, Firewall & Fail2ban (`internal/sysops` — CLI-Only Root)

> **Strict Boundary:** `internal/sysops` MUST ONLY be invoked by `sudo vextunnel cli` or `install.sh`.

#### A. Adaptive Network Tuner (`bbr + fq` vs `bbr + cake`)

Detect host vCPU count, RAM, default egress NIC, kernel version, and `sch_cake` availability (`modprobe -n sch_cake`).

| Measured / Declared Port Speed | vCPU | Recommended Profile | `tc` Bandwidth Ceiling | Fallback (`sch_cake` unavailable) |
| :--- | :--- | :--- | :--- | :--- |
| **50 – 500 Mbps** (capped/small ports) | Any | **`bbr` + `cake`** *(optional `cubic + cake`)* | **88–92%** of port limit | `bbr` + `fq_codel` |
| **500 Mbps – 1 Gbps** | 2+ vCPU | **`bbr` + `cake`** (low-latency priority) | **90–92%** of port limit | `bbr` + `fq_codel` |
| **500 Mbps – 1 Gbps** | 1 vCPU | **`bbr` + `fq_codel`** or **`bbr` + `fq`** | Unshaped (save CPU) | `bbr` + `fq` |
| **1.5 Gbps+** (e.g., Oracle ARM64 2+ OCPU) | 2+ vCPU | **`bbr` + `fq`** | Unshaped | `bbr` + `fq` |

* **Anti-Self-Throttling Rule:** NEVER trust `ethtool` virtual NIC speed, and NEVER auto-apply a CAKE cap from a single blind speedtest. Run multi-stream test as a **recommendation only**, and require admin confirmation or manual port speed input (e.g., `200mbit`).
* **Single-NIC Proxy CAKE Flags:**
  ```bash
  tc qdisc replace dev <iface> root cake bandwidth <rate> besteffort triple-isolate rtt <50ms|100ms> memlimit 32Mb
  ```
  *(Persist across reboots via `vextunnel-qdisc.service` oneshot unit; provide 1-click rollback to `fq`.)*
* **Sysctl Drop-In (`/etc/sysctl.d/99-vextunnel-tuning.conf`):**
  * Manage `net.ipv4.tcp_congestion_control`, `net.core.default_qdisc`, `net.mptcp.enabled = 0`, `net.ipv4.tcp_slow_start_after_idle = 0`, and safe RAM-scaled buffer caps.
  * Warn before touching if another custom tuning file (e.g., `99-oracle-gaming.conf`) already exists.

#### B. Firewall Auto-Detect Adapter (`firewall.go`)

* Detect active firewall before applying rules:
  * If `ufw` is active → manage configured listener ports strictly via `ufw`.
  * Otherwise → manage via dedicated `VEXTUNNEL_IN` / `VEXTUNNEL_OUT` chains (idempotent `-C || -A`).
* NEVER run `netfilter-persistent save` (prevents freezing ephemeral `fail2ban` chains).
* Add defense-in-depth metadata drop rule:
  `iptables -A VEXTUNNEL_OUT -m owner --uid-owner vextunnel -d 169.254.0.0/16 -j DROP`.

#### C. `fail2ban` Integration (`fail2ban.go`)

* Generate `/etc/fail2ban/filter.d/vextunnel.conf` matching `event=(?:ssh|vless|webadmin)_auth_failed` with `ip=<HOST>`.
* Generate `/etc/fail2ban/jail.d/vextunnel.conf` using `backend = systemd`, `journalmatch = _SYSTEMD_UNIT=vextunnel.service`, `banaction = nftables-multiport` (fallback `iptables-multiport`), `maxretry = 5`, `findtime = 10m`, `bantime = 6h`.
* **Cloudflare Proxy Safety:** Automatically ignore Cloudflare IP ranges (or disable kernel ban for proxied ingress) so Cloudflare Edge IPs are NEVER banned.

## 6. Hardened Systemd Units

### `/etc/systemd/system/vextunnel.service`

```ini
[Unit]
Description=VexTunnel v2 SSH-over-WebSocket Core
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=vextunnel
Group=vextunnel
ExecStart=/usr/local/bin/vextunnel serve --config /etc/vextunnel/config.json
RuntimeDirectory=vextunnel
RuntimeDirectoryMode=0750

AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

ProtectSystem=strict
ReadWritePaths=/var/lib/vextunnel /run/vextunnel
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_UNIX
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

# Dynamic GOMEMLIMIT (~70% of host RAM, templated by install.sh; e.g., 512MiB..8GiB)
Environment=GOMEMLIMIT=__AUTO_GOMEMLIMIT__
LimitNOFILE=1000000
LimitNPROC=65535
Restart=always
RestartSec=3s
TimeoutStopSec=15s

[Install]
WantedBy=multi-user.target
```

## 7. Phased Implementation Roadmap

Implement strictly one phase per session. Do not advance until Exit Criteria pass.

| Phase | Scope | Modules | Exit Criteria (Done-When) |
| :--- | :--- | :--- | :--- |
| **0** | Foundation | Repo layout, `go.mod`, `Makefile`, `docs/SPEC.md`, `.gitignore`, CI workflow | `go build`, `go vet`, `go test` pass cleanly |
| **1** | Wire PoC | `ingress/` (`payload.go`, `wsframe.go`, `autodetect.go`) + minimal `sshserver/` (1 static user) + basic `direct-tcpip` | Real phone NetMod/HTTP Custom connects via `www.zoom.us` `100-continue` + `GET-` payload and loads YouTube; raw payload saved as unit test |
| **2** | Security Core | `router/` (`Dialer.Control` SSRF, abuse ports, IPv4 DNS, `relay.go`) + `security/` (rate limit, CF CIDR Real IP, bruteforce, `event=ssh_auth_failed` log) + hostkeys in `/var/lib/vextunnel/hostkeys/` + MPTCP off + dummy shell + block `-R` | Unit + SSH `-D` tests confirm `169.254.169.254`, `127.0.0.1`, `10.0.0.1`, `smtp:25`, `-R`, `exec` are all rejected |
| **3** | DB & Hard Cap | `store/` (SQLite WAL `modernc` DSN, migrations) + Argon2id/v1-PBKDF2 + `accounting/` (`CountingConn` async cut, `sessions.go`, `flusher.go`) + 4G keepalive | 10 MB quota user cut off instantly during 20 MB download; `SIGTERM` restart preserves exact bytes; v1 PBKDF2 hash verifies cleanly |
| **4** | Embedded UDPGW | `udpgw/` (`protocol.go` + fuzz test, `engine.go` Full-Cone `ListenUDP("udp4")` + `REBIND` + pre-send SSRF/amp port block + janitor) | WhatsApp call, gaming ping, UDP DNS work; goroutines & FDs return to baseline after abrupt disconnect |
| **5** | CLI, Portal & SysOps | `adminapi/` (Unix socket) + `cli/` (stdlib `flag` menu + `vextunnel doctor`) + `portal/` (`127.0.0.1:8088` single-file UI) + `notify/` (Telegram) + `sysops/` (BBR+FQ / BBR+CAKE, firewall adapter, `fail2ban`) | CLI kick/reset syncs live; Sub Portal shows live RAM+DB stats via `cloudflared`; `sysops` toggles & rolls back cleanly; `doctor` all-green |
| **6** | TLS & Packaging | `:443` TLS auto-reload + Direct SSL→SSH + `vextunnel.service` (dynamic `GOMEMLIMIT`) + `vextunnel-qdisc.service` + `install.sh` / `update.sh` (SHA-256 + rollback) / `uninstall.sh` | Clean Debian/Ubuntu ARM64 VM: install → upgrade → rollback → uninstall leaves zero leftovers |
| **7** | Soak & Audit | 72h isolated VPS soak test + `pprof` leak profiling + `govulncheck` + `gosec` + 4-app QA matrix | Zero panics, flat RAM/goroutine graph over 72h, <2% delta vs `vnstat` |

## 8. Security Penetration & QA Checklist

Before tagging `v2.0.0`, verify every item:

1. **Metadata SSRF:** `curl -m 3 http://169.254.169.254/opc/v2/instance/` via tunnel → **FAIL**.
2. **Loopback SSRF:** `curl -m 3 http://127.0.0.1:8088/` via tunnel → **FAIL**.
3. **DNS Rebinding:** `curl -m 3 http://127.0.0.1.nip.io:8088/` & `http://169.254.169.254.nip.io/` → **FAIL**.
4. **IPv4-Mapped IPv6:** `[::ffff:127.0.0.1]:8088` → **FAIL**.
5. **Abuse Ports:** `nc -zv smtp.gmail.com 25` & `587` → **FAIL**.
6. **Shell / SFTP / `-R`:** `ssh user@host "id"`, `sftp`, `ssh -R 9999:127.0.0.1:80` → **FAIL**.
7. **MPTCP Check:** `sudo ss -Mlpn | grep vextunnel` → **0 lines**.
8. **UDPGW Fuzzing:** `go test -fuzz=FuzzDecodeFrame ./internal/udpgw -fuzztime=60s` → **0 panics**.
9. **Leak Test:** 50x rapid connect + abrupt airplane-mode drop → goroutines and `/proc/<pid>/fd` return to baseline within 2 minutes.
10. **Client Matrix:** Verify NetMod, HTTP Custom, DarkTunnel, NapsternetV across Port 80 direct, Port 443 TLS / Direct SSL-SSH, Cloudflare CDN WS, and Full-Cone UDPGW.

## 9. AI Agent Execution Rules

* **Strict Phase Scope:** Implement ONLY the requested phase. Do not refactor unrelated packages.
* **Modular Files:** Keep Go files focused and `< 350` lines where practical.
* **Mandatory Gate:** Run `go vet ./...`, `CGO_ENABLED=0 go build ./...`, and `go test -race -count=1 ./...` (or `go test -count=1 ./...` on local machines without `gcc`, verifying `-race` in Linux CI).
* **Regression Lock:** Once Phase 1 passes on a real phone, freeze the exact raw payload bytes as a unit test in `internal/ingress/payload_test.go`.
* **Secret Hygiene:** NEVER commit or embed real VPS IPs, SSH private keys (`id_rsa`), TLS private keys, Telegram tokens, or Cloudflare tokens in the repository.