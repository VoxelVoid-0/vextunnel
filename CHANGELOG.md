# Changelog

All notable changes to VexTunnel are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).


## [2.13.0] - 2027-01-02

### Added & Improved

- **Per-User & Per-Plan WARP Egress Over Shared `:443` — SQLite Schema `v7` (`internal/store`, `internal/accounting`, `internal/router`, `internal/vless`, `internal/sshserver`):**
  - Added atomic SQLite **Migration `v7`** (`v6 → v7`, zero-breakage in-place upgrade) introducing `users.egress_mode` and `user_plans.egress_mode` (`inherit|direct|warp|ai_streaming`, defaulting existing users and plans to `'inherit'`), partial index `idx_users_egress_mode` (`WHERE egress_mode != 'inherit'`), snapshot-consistent read-only `ListActiveWARPEgressUsers` auditing, and automatic `v1..v7` `ValidateBackupFile` restore compatibility (`+92.00 KiB` stripped `linux/amd64` static binary delta with zero `go.mod` or `deploy/vextunnel.service` changes).
  - Enforced the full `(inbound.egress × user.egress_mode × warp.enabled × routing_mode)` precedence matrix (`internal/warp/egress.go`): `inbound.egress == "warp"` remains a hard fail-closed override; on `"direct"` inbounds (such as a single shared `:443`), `direct` users always exit via Direct IP (bypassing global `routing_mode = "all"`), `warp` users always exit via Cloudflare WARP with strict fail-closed leak protection (`warp.ErrUnavailable`), and `ai_streaming` users split-route matched `(builtInAIStreaming ∪ custom_domains) \ exclude_domains` traffic via WARP (failing closed strictly on matched domains when WARP is off while keeping unmatched and excluded targets Direct).
  - Added atomic `egressMode` on `accounting.UserState` (`Session.EgressMode()`, `Manager.SetUserEgressMode`) enabling live per-user egress updates with **zero session kicks**, single-pass `Router` dispatch (`SetUserHostRouter`, `ResolveUserEgress`, `DialTCPForUser`, `ListenUDPForUser`, `ListenUDPResolved`) eliminating double-resolution across SSH `direct-tcpip`/BadVPN UDPGW and VLESS `CmdTCP`/`CmdUDP`, and lazy per-egress `ms.pools` (`{username, egress}`) partitioning in VLESS XUDP (`CmdMux`) with `AtypDomain` host evaluation (`0` QUIC Initial decryption).
- **Zero-Regex Validated `custom_domains` & `exclude_domains` + `"custom"` Routing Mode (`internal/warp`):**
  - Extended `warp.config` with `"custom"` routing mode (`inbounds | ai_streaming | custom | all`), `custom_domains` (`<= 150`), and `exclude_domains` (`<= 150`), preserved automatically across `Register`, `Rotate`, `ApplyLicense`, and `ManualImport`.
  - Implemented a crash-proof zero-regex single-pass ASCII domain validator (`internal/warp/domain_rules.go`) rejecting URL schemes, ports, IPv6/IPv4 literals, wildcards, paths, single-label TLDs, numeric TLDs, and `localhost`/`local`/`internal` zones while naming the exact offending token, paired with pre-compiled `map[string]struct{}` sets and stack-allocated (`0 allocs/op`) label-boundary matching where `exclude_domains` always takes precedence first.
  - Optimized `warp.Manager.ApplyConfig` to hot-reload policy-only updates (`routing_mode`, `custom_domains`, `exclude_domains`) in-place without tearing down the active userspace WireGuard tunnel or re-handshaking with Cloudflare.
- **Pre-Disable / Delete Impact Warnings, Admin API, CLI (`vex users` / `vex warp`), `doctor`, Telegram Bot & Strict-CSP WebAdmin (`internal/adminapi`, `internal/cli`, `internal/tgbot`, `internal/webadmin`):**
  - Extended `/v1/users` (live `SetUserEgressMode` on `PATCH`), `/v1/plans`, `GET /v1/warp/status` (`custom_domains`, `exclude_domains`, `warp_users_count`, `warp_users_preview`), `PATCH /v1/warp/config` (`400 Bad Request` on invalid domain tokens), and `DELETE /v1/warp/account` (`warp_users_affected`).
  - Added top-level `vex users` CLI alias (`cmd/vextunnel/main.go`), `-egress inherit|direct|warp|ai_streaming` on `vex users {create|update}`, `-routing custom` / `-custom-domains` / `-exclude-domains` on `vex warp config`, pre-disable/delete fail-closed impact warnings in `vex warp {disable|delete}` and interactive `sudo vex` **Option 17** (including a Custom & Exclude Domains editor), `vextunnel doctor` `warp_egress` user-impact auditing (`FAIL` on stranded `warp` users, `WARN` on `ai_streaming` users when WARP is off), and Telegram Bot `/new` & `/user` egress support.
  - Updated strict-CSP WebAdmin SPA with `Egress Mode` selectors across Create User, Edit User, and Plans modals (with plan auto-fill and compact `WARP`/`AI`/`DIRECT` badges), `Custom Domains Only` routing mode, multiline Custom & Exclude Domains editors (`N / 150` counters + live CSP-safe validation), `#warp-meta-users` fail-closed user counter tile, and `#modal-confirm` pre-disable/pre-delete impact confirmations (`0` external CDNs, `0` unsafe DOM sinks).


## [2.12.0] - 2026-12-31

### Added & Improved

- **Pure-Go Cloudflare WARP Userspace Egress Engine (`internal/warp`, `go.mod`):**
  - Added pure-Go `CGO_ENABLED=0` userspace WireGuard + gVisor `netstack` Cloudflare WARP egress (`golang.zx2c4.com/wireguard` + `gvisor.dev/gvisor@go`, `+4.18 MiB` stripped `linux/amd64` static binary delta with zero `-checklinkname=0` overrides) running inside the **100% unchanged** hardened `deploy/vextunnel.service` sandbox (`User=vextunnel`, `ProtectSystem=strict`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `SystemCallErrorNumber=EPERM`) with zero `/dev/net/tun`, zero `CAP_NET_ADMIN`, zero `os/exec`, and **SQLite Schema `v6` unchanged** (`settings` key `"warp.config"`).
  - Implemented custom IPv4-only `ipv4ReservedBind` (`internal/warp/bind.go`) over `net.ListenUDP("udp4", :0)` (avoiding upstream `StdNetBind`'s `AF_INET6`, `AF_NETLINK`, and `SO_MARK` syscalls) that stamps Cloudflare's 3-byte `reserved` (`client_id`) wire header into `pkt[1:4]` on `Send` and zeroes `pkt[1:4]` on `ReceiveFunc` without forking `wireguard-go`, paired with an IPv4-only `ipv4NetTUN` (`internal/warp/nettun.go`, `MTU` `1280..1420`, default `1280`) with TCP SACK and race-free teardown.
  - Implemented lazy singleton lifecycle management (`internal/warp/manager.go`) keeping `active == nil` (`0 MiB` extra heap, `0` background goroutines, `0` UDP sockets) whenever WARP is unconfigured or disabled, and atomically hot-swapping active tunnels (`dev.Close()` + `<-dev.Wait()`) across live registration, WARP+ license updates, credential rotation, config edits, and daemon shutdown.
  - Enforced pre-dial in-tunnel IPv4 DNS resolution (`1.1.1.1:53` / `1.0.0.1:53` over `tnet.DialContext`) and full SSRF, abuse-port (`25`, `465`, `587`, etc.), `extra_blocked_ports`, and TCP/UDP BitTorrent protection above `gVisor` `netstack` (`internal/warp/outbound.go`), deterministically blocking private/loopback/metadata targets (`169.254.169.254`, `127.0.0.1`, and WARP internal `172.16.0.0/12` peers) prior to `tnet` dial.
  - Added dual-host SSRF-safe Cloudflare device registration, WARP+ license binding, and rotation (`internal/warp/cfapi.go`: `api.devices.cloudflare.com/v0a2158` → `api.cloudflareclient.com/v0a2158`, normalizing unlicensed `account_type: "free"` `warp_plus` feature flags), manual WireGuard credentials import, `slog.LogValuer` secret redaction, and parallel `6s` Direct vs WARP `https://1.1.1.1/cdn-cgi/trace` (fallback `1.0.0.1`) dual-trace probing (`internal/warp/trace.go`).
- **Fail-Closed `egress: "warp"` Inbounds & `ai_streaming` Split-Routing (`internal/config`, `internal/router`, `internal/vless`, `cmd/vextunnel`):**
  - Unlocked `egress: "warp"` on named inbounds (`internal/config/inbounds_validate.go`) with strict fail-closed semantics (`warp.ErrUnavailable` with zero silent fallback to the VPS origin IP when WARP is disabled or unconfigured, and instant zero-restart self-healing upon `vex warp enable`).
  - Added atomic `Router.SetHostRouter` / `ResolveEgress` dispatch (`internal/router/router.go` + domain-addressed VLESS `CmdUDP` in `internal/vless/udp.go`) supporting 3 global WARP routing modes (`inbounds` default, `all`, and `ai_streaming` backed by zero-alloc label-boundary `warp.MatchesAIStreamingDomain` for OpenAI/ChatGPT, Anthropic/Claude, Google Gemini/AI Studio/`google.com`, Perplexity, Grok/xAI, Copilot, Netflix, Disney+, Spotify, and YouTube).
- **Admin API, CLI (`vex warp` & `inbounds -egress`), Doctor & Strict-CSP WebAdmin (`internal/adminapi`, `internal/cli`, `internal/webadmin`):**
  - Added 8 serialized `/v1/warp/*` Admin API endpoints (`status`, `register`, `license`, `rotate`, `manual`, `config`, `account`, `test`) + typed `adminapi.Client` methods (`handlers_warp.go`, `client_warp.go`) with `admin_warp_*` audit logs, zero raw secret serialization, and automatic WebAdmin `/api/v1/warp/*` bridging with zero `internal/webadmin/server.go` modifications.
  - Added top-level `vex warp` / `vex inbounds` CLI shortcuts (`cmd/vextunnel/main.go`), `vex warp {status|register|license|rotate|manual|enable|disable|config|test|delete}` (`-json` on all subcommands), `-egress direct|warp` + `EGRESS` column on `inbounds`, interactive `sudo vex` **Option 17 (`Cloudflare WARP Egress`)** + Option `15 → 7` egress prompts, and `vextunnel doctor` `warp_egress` auditing.
  - Added the strict-CSP WebAdmin **Settings → Cloudflare WARP** subtab (`#panel-settings-warp`, live `#settings-warp-pill` status badge, Direct vs WARP dual-trace comparison cards, 1-click Register / WARP+ License / Rotate / Delete actions, and collapsible manual WireGuard import) plus `DIRECT` / `WARP` badges in Overview's `Named Inbounds` table (`0` external CDNs, `0` unsafe DOM sinks).


## [2.11.0] - 2026-12-30

### Added & Improved

- **Lock-Free Per-User / Per-Plan Bandwidth Speed Caps (`internal/accounting`):**
  - Added a lock-free GCRA virtual-time bandwidth pacer (`internal/accounting/limiter.go`) attached to each user's shared `accounting.UserState` (`0` = unlimited, `1..10000` Mbps at `125,000 B/s` per Mbps), enforcing shared aggregate speed caps uniformly across SSH (`direct-tcpip` + BadVPN UDPGW), VLESS `CmdTCP`, VLESS `CmdUDP`, and VLESS XUDP (`CmdMux` across rotated `GlobalID` streams) through `CountingConn` and `CountingRWC` with zero extra `go.mod` dependencies and zero protocol datapath changes.
  - Separated upload and download GCRA slots (`nextUpFreeNano`, `nextDownFreeNano`) anchored to a monotonic process epoch (`time.Since(paceEpoch)`) so saturated uploads never starve download ACKs or SSH keepalives and NTP jumps cannot skew pacing.
  - Implemented `~50ms` sub-chunk quantum clamping (`[4096, 32768]` bytes) with internal `Write` sub-chunk looping (zero `io.ErrShortWrite`), `50ms` burst allowance, `500ms` bounded backpressure using pooled `*time.Timer` (`paceTimerPool`) without minting free tokens under parallel-stream contention, instant `<1µs` wakeup via `Session.Done()` on `KickUser`/`Shutdown`, and live dynamic rate shifts (`Manager.SetUserSpeedLimit`) on active connections with zero disconnects.
- **SQLite Schema Migration `v6` & Race-Safe Recurring Quota Auto-Reset (`internal/store`, `internal/accounting`):**
  - Added atomic SQLite **Migration `v6`** (`v5 → v6`, zero-breakage in-place upgrade) adding `users.max_speed_mbps`, `users.quota_reset_cycle` (`none|weekly|monthly`), `users.next_quota_reset_at`, partial index `idx_users_next_quota_reset` (`WHERE next_quota_reset_at > 0`), and `user_plans.max_speed_mbps` / `user_plans.quota_reset_cycle` while preserving existing users and plans at `0` / `'none'` / `0` and keeping `ValidateBackupFile` compatible across `v1..v6` backups.
  - Implemented fixed-duration recurring quota cycles (`weekly = 7d = 604,800s`, `monthly = 30d = 2,592,000s`, `internal/store/quota_cycle.go`) with `start_after_first_use` first-connect arming in `ActivateFirstUseExpiry`, non-destructive `next_quota_reset_at` preservation across unrelated user edits and manual traffic resets, and single-reset phase-anchored downtime catch-up.
  - Added the 60s recurring quota auto-reset scheduler (`internal/accounting/quota_scheduler.go`, wired into `flusher.go` with startup catch-up): queries the SQLite read pool when idle (`0` write locks), serializes due resets under `flushMu` before `mu` to atomically zero SQLite and in-memory RAM/session accounting counters without flush races, clears quota alert flags (`80%|90%|100%`), restores `exhausted → active`, strictly preserves `expires_at`, `expired`/`locked` status, and `AlertFlagExpired` (`alert_flags & 8`) without re-firing `user_expired`, and writes `audit_logs` (`event = "quota_auto_reset"`).
- **Admin API, CLI (`vex`), Telegram Bot, Subscription Portal & Strict-CSP WebAdmin (`internal/adminapi`, `internal/cli`, `internal/tgbot`, `internal/portal`, `internal/webadmin`):**
  - Extended `/v1/users` and `/v1/plans` with validated `max_speed_mbps` (`0..10000`), `quota_reset_cycle` (`none|weekly|monthly`), and `next_quota_reset_at` (with live `SetUserSpeedLimit` on `PATCH /v1/users/{name}`), and added typed Plan CRUD helpers (`ListPlans`, `CreatePlan`, `ReplacePlan`, `PatchPlan`, `DeletePlan`) to `adminapi.Client`.
  - Added `-speed` and `-reset-cycle` flags to `vextunnel cli users {create|update}` and rendered `Speed Cap` & `Quota Reset` in `users get` / TUI `WriteUserDetail`.
  - Updated Telegram Bot `/new` wizard to preview and propagate plan `max_speed_mbps` & `quota_reset_cycle` and `/user` cards to display active speed caps and recurring reset schedules.
  - Updated Subscription Portal `/sub/<token>` HTML and `?format=json` with conditional `Speed Limit` and `Quota Reset` tiles/fields (`is-hidden` / omitted for `0` / `'none'` accounts, synced on live Refresh).
  - Updated strict-CSP WebAdmin SPA with Speed Cap (`0..10000` + quick-pick chips) and Quota Auto-Reset inputs across Create User, Edit User (with next UTC reset hint), and Plans modals (including plan auto-fill and "Save current as plan"), plus compact `.cap-pill` / `.cycle-pill` badges in the Users table and Subscriber Info modal.


## [2.10.0] - 2026-12-30

### Added & Improved

- **Native Sing-box JSON & Clash Meta YAML `/sub/<token>` Auto-Format (`internal/portal`):**
  - Added automatic native client profile generation on `/sub/<token>` with explicit query override precedence (`?format=singbox|sing-box|clash|mihomo|v2ray|base64|raw|json|html`) and `User-Agent` auto-detection (checking Base64 URI wrappers such as `v2rayNG`, `Hiddify`, `Shadowrocket`, and `NekoBox (sing-box)` before core names `Clash`/`mihomo`/`Stash` and `SFA`/`SFI`/`SFM`/`sing-box`).
  - Added minimal Sing-box JSON output (`sub_singbox.go`) with IPv4-only DoH/direct `dns`, `mixed` inbound, `selector` + `urltest` + `vless` outbounds (`packet_encoding: "xudp"`, `alpn: ["http/1.1"]`, `utls.fingerprint: "chrome"`, split WS `max_early_data: 2048` + `early_data_header_name: "Sec-WebSocket-Protocol"`), and offline `ip_is_private` direct routing.
  - Added zero-dependency Clash Meta / Mihomo YAML output (`sub_clash.go`) formatting every dynamic string via `strconv.Quote` (preventing YAML injection) with `udp: true`, `packet-encoding: "xudp"`, `client-fingerprint: "chrome"`, split `ws-opts` early data, `PROXY`/`AUTO` groups, and offline RFC1918/loopback/CGNAT `IP-CIDR` bypass + `MATCH,PROXY` (zero `GEOIP`/`GEOSITE`).
  - Standardized all 5 universal subscription headers (`Subscription-Userinfo`, `Profile-Title`, `Profile-Update-Interval: 12`, config-derived `Profile-Web-Page-Url` immune to `Host` header injection, and ASCII-sanitized `Content-Disposition`) across `singbox`, `clash`, `base64`, `raw`, and `?format=json`, strictly honoring `AllowedInbounds` and returning `404` on proxy feeds when a user has `0` allowed VLESS endpoints while preserving `200 OK` empty-state HTML and `?format=json`.
- **UDP BitTorrent Guard, HTTP `/scrape?info_hash=`, `extra_blocked_ports` & Shared `router.Outbound` Seam (`internal/security`, `internal/config`, `internal/router`, `internal/udpgw`, `internal/vless`, `internal/sshserver`, `cmd/vextunnel`):**
  - Added zero-allocation deterministic UDP BitTorrent payload detection (`internal/security/bittorrent_udp.go`) matching BEP-15 UDP tracker connect (`0x0000041727101980` action `0`), BEP-5 Mainline DHT KRPC (`1:ad2:id20:` / `1:rd2:id20:`), and BEP-14 Local Service Discovery (`BT-SEARCH * HTTP/1.1`) with zero statistical/uTP heuristics, enforced across VLESS `CmdUDP`, VLESS XUDP, and SSH-UDPGW without dropping co-hosted DNS/QUIC flows and with `10s`-throttled `event=torrent_blocked` warnings on multiplexed channels.
  - Extended TCP BitTorrent sniffing (`internal/router/sniffer.go`) to block HTTP `GET /scrape?info_hash=` alongside `/announce?info_hash=`, and added configurable `extra_blocked_ports` (`config.json`, up to `256` ports `1..65535`) enforced uniformly across TCP dials and UDP targets.
  - Introduced the shared `router.Outbound` and `router.UDPConn` egress abstraction (`internal/router/outbound.go`, `EgressDirect = "direct"`, reserved `EgressWARP = "warp"` for `v2.12.0+`), plumbed `ConnMeta.InboundEgress` through SSH (`HandleConnWithInboundAndEgress`), UDPGW (`ServeChannelWithEgress`), and VLESS (`HandleStreamWithInboundAndEgress`), and partitioned `xudpRegistry` NAT pools by `{username, egress}`.
- **Reseller Webhook Polish & 60s Offline `user_expired` Sweep (`internal/store`, `internal/notify`, `cmd/vextunnel`):**
  - Added `AlertFlagExpired = 1 << 3` (reusing existing `users.alert_flags` bit `8` with **SQLite Schema `v5` unchanged**) and atomic `ExpireUserNow` / `ListExpiredSweepCandidates` / `ClearAlertFlag` helpers (`internal/store/expiry_sweep.go`) coordinated exact-once between the 60s `notify.Monitor` offline sweep (`LIMIT 32`/tick) and online `accounting.sweepExpired()` while clearing `AlertFlagExpired` on expiry extensions/clears/first-use activation and preserving it on still-expired quota resets.
  - Enhanced generic reseller webhooks (`internal/notify/webhook.go`) with `X-VexTunnel-Event`, `X-VexTunnel-Timestamp`, backward-compatible `X-VexTunnel-Signature`, enriched user `Event.Metadata` (`username`, `group_name`, `used_bytes`, `quota_bytes`, `expires_at_unix`) across `user_expired`, `quota_exceeded`, `quota_warning`, and `device_evicted`, and shutdown-safe async `1s` + `3s` retries (max 3 attempts) on HTTP `5xx` and transient network errors while never retrying `4xx` or `SafeDialer` SSRF blocks.

### Fixed

- **Router WebSocket Close-Race Flake (`internal/router/router_test.go`):** Eliminated `-race` scheduling flakiness in `TestRelayStrictWSConnMidFrameStaleReadDeadline` by deterministically draining the downlink completion channel before writing the client WebSocket Close frame.

## [2.9.1] - 2026-12-30

### Fixed
- **WebAdmin Overview Layout:** Fixed `OVERALL SPEED` card footer (`SENT / RECEIVED / PEAK`) overflowing below the card border on desktop viewports when the `Named Inbounds` card is rendered, and aligned the `Named Inbounds` card header typography (`.bento-kicker`) with other Overview cards.

## [2.9.0] - 2026-12-28

### Added & Improved

- **Named Multi-Port Inbounds (`internal/config`, `internal/ingress`):**
  - Extended `config.json` `listeners` (up to `32` inbounds) with per-inbound `id` (`^[a-z0-9][a-z0-9_-]{0,31}$`, excluding `"all"`/`"*"`, with deterministic `<mode>-<port>` fallback for legacy listeners without `id`), `label`, `ws_path`, `public_host`, `sni`, and a reserved `egress` hook (`"direct"` default; `"warp"` reserved for `v2.10.0+` WARP foundation).
  - Added primary-WSS TLS certificate inheritance for secondary `ModeWSS` inbounds that omit `tls_cert_file`/`tls_key_file`, deduplicated into a shared per-keypair `certReloader`, plus explicit `ModeWS` `protocols: ["vless_ws"]` opt-in (allowing plain VLESS WS on a dedicated WS inbound without enabling global `vless.allow_ws_plain`).
  - Added strict validation guards rejecting duplicate effective IDs, duplicate enabled listener ports, and port collisions against enabled loopback `portal`, `web_admin`, and `admin_api` listen addresses.
- **Per-Inbound Control-Plane Stealth Isolation (`internal/config`, `internal/ingress`):**
  - Added per-inbound `expose_portal` (`*bool`, disallowed on `direct_ssh`) and `expose_web_admin` (`*bool`, `ModeWSS`-only) controls.
  - Restricted omitted (`nil`) `expose_web_admin` defaults strictly to the single primary `ModeWSS` inbound (matching `portal.public_port`, else the first enabled `ModeWSS`), while newly added secondary user ports default to stealth `404` for both WebAdmin secret paths and `/sub/<token>`.
- **Strict Per-User & Per-Plan Inbound Binding — SQLite Schema `v5` (`internal/store`, `internal/vless`, `internal/sshserver`, `internal/accounting`):**
  - Added SQLite **Migration `v5`** introducing `users.allowed_inbounds` and `user_plans.allowed_inbounds` (`""` = All Enabled Inbounds for zero-breakage `v2.8.0` upgrades; non-empty = up to `16` bound inbound IDs), alongside `store.AuditOrphanedInbounds`.
  - Propagated `ConnMeta.InboundID` and `InboundEgress` into `vless.HandleStreamWithInbound` and `sshserver.HandleConnWithInbound`, enforcing strictly fail-closed anti-port-hopping checks (`user.AllowsInbound`) after credential verification.
  - Prevented `fail2ban` false bans on disallowed-inbound attempts by calling `rateLimiter.RecordSuccess`, emitting structured `event=ssh_session_denied` / `event=vless_session_denied` (`inbound=<id>`) logs, performing zero SQLite writes, and skipping `start_after_first_use` activation on rejected hops.
  - Tracked `InboundID` on active sessions and added selective live session revocation (`accounting.Manager.KickDisallowedInbounds`) so narrowing `allowed_inbounds` disconnects only newly disallowed inbound sessions without dropping allowed ports.
- **Portal, Admin API, WebAdmin & Telegram Bot (`internal/portal`, `internal/adminapi`, `internal/webadmin`, `internal/tgbot`):**
  - Filtered `/sub/<token>` HTML, `?format=json`, and VLESS auto-import feeds strictly to each user's `allowed_inbounds` with per-inbound `host`/`sni`/`ws_path`/payload rendering and a panic-free empty state when all bound inbounds are disabled or orphaned.
  - Added `GET /v1/inbounds` live telemetry (resolved IDs, modes, ports, effective overrides, control-plane exposure flags, `egress`, live `active_sessions`/`online_users`, and `bound_users_count`), `?inbound=` filtering (`""` = all, `"*"` = unrestricted, `"<id>"` = allowed on inbound), `orphaned_inbounds` surfacing, `inbound_id` on `/v1/sessions`, per-plan `allowed_inbounds`, and atomic bulk `change_inbounds` via `POST /v1/users/bulk`.
  - Added a read-only **Named Inbounds** Inventory panel on WebAdmin Overview (with copyable CLI hint), an inbound filter dropdown in Users, and `All Active Inbounds` / `Restrict to Specific` inbound selector chips across Create/Edit User, Plans, and Bulk `Change Inbounds`.
  - Updated Telegram Bot `/new` to display and inherit plan `allowed_inbounds`, `/online` to show per-session inbound IDs, and `/user` config exports to filter VLESS/SSH endpoints strictly by `allowed_inbounds`.
- **CLI, TUI & SysOps (`internal/cli`, `internal/sysops`, `docs/SPEC.md`):**
  - Added scriptable `vextunnel cli inbounds {list|add|update|enable|disable|remove}` (with `-json`, `-sync-firewall`, `-prune-ufw`, and health-verified atomic config rollback) plus `sudo vex` **Option `15 → 7`** (`Manage Named Inbounds`) multi-port TUI manager.
  - Made `upsertWSSListener` and `upsertWSListener` non-destructive so editing primary ports or SSL certificates in Option `15` preserves secondary named inbounds.
  - Added `-inbounds` support to `vextunnel cli users {create|update}` and filtered `WriteClientCopyBlock` / `WriteUserDetail` outputs strictly to each user's allowed inbounds.
  - Added self-excluding `sysops.CheckInboundPortAvailable`, `iptables`-vs-`ufw` safe `-prune-ufw` separation (`sysops.PruneUFWPorts`, a strict no-op on `iptables`-only/firewall-less hosts that never deletes SSH port `22`), and `vextunnel doctor` per-inbound TLS (`tls_inbound_<id>`), per-inbound SNI SAN (`tls_hostname`), and SQLite `inbound_bindings` audits.

## [2.8.0] - 2026-12-27

### Added

- **Native Pure-Go VLESS XUDP Full-Cone NAT (`CmdMux = 0x03`) (`internal/vless`):**
  - Added full `mux.cool` / XUDP (`CmdMux = 0x03`) wire framing (`protocol.go`, `xudp_proto.go`, `xudp_stream.go`) compatible with Xray-core (`v2rayNG`, `v2rayN`, `Happ`, `Streisand`) and `sing-box` (`Hiddify`, `NekoBox`, `Karing`) defaults over both VLESS-TCP+TLS and VLESS-WS+TLS (`?ed=2048`), including `SessionID` `0..65535`, `KeepAlive | OptData` padding consumption, and clean sub-session-level rejection (`MuxStatusEnd | MuxOptError`) of `MuxNetTCP` and non-IPv4 targets without disrupting sibling UDP flows. Governed by existing `vless.udp_enabled` with zero database schema, config, or Subscription Portal URI changes.
  - Added strictly per-user, ref-counted `GlobalID` Full-Cone NAT engine (`xudp_nat.go`, `xudp_entry.go`) with Endpoint-Independent Mapping/Filtering (`udp4`), zero-`GlobalID` isolated-socket fallback, per-user LRU eviction (`128` `GlobalID`s/user, `128` sub-sessions/stream, `4,096` global VLESS UDP sockets), `15s` DNS / `90s` general idle socket GC, and synchronous `0ms` teardown of all user UDP sockets and goroutines on last-stream exit, `KickUser`, or quota hard cut.
  - Added bounded, request-coalesced SSRF-safe IPv4 UDP DNS cache (`dns_cache.go`: `1,024` entries, `60s` positive / `5s` negative TTL, `2s` lookup timeout) delegating to `SafeDialer.LookupIPv4`.
  - Enforced per-packet SSRF CIDR, amplification-port (`19`, `161`, `1900`, `11211`), abuse-port, and BitTorrent-port validation on both `MuxStatusNew` and mid-stream `MuxStatusKeep` destination switches plus inbound loopback/LAN peer reflection filtering.
  - Verified end-to-end on hardened `systemd` staging (`User=vextunnel`, `RestrictAddressFamilies=AF_INET AF_UNIX`, `ProtectSystem=strict`) over both VLESS-TCP+TLS and VLESS-WS+TLS (`?ed=2048`): live UDP DNS (`1.1.1.1:53`, `8.8.8.8:53`), STUN Full-Cone NAT1 Endpoint-Independent Mapping across multiple STUN servers, `KeepAlive | OptData` + `MuxNetTCP` handling, live `New`/`Keep` SSRF & amplification blocks, and immediate zero-leak FD/socket/goroutine teardown on user kick.

## [2.7.1] - 2026-12-27

### Fixed & Improved

- **WebAdmin UI Layout Polish (`internal/webadmin/static/styles.css` — Strict CSP):**
  - Widened `#modal-plans` and enabled `flex-wrap: wrap` with `min-width: 0` on `.quick-picks` and `.form-row` so `Validity days` and `Traffic quota` quick chips stay cleanly within their own columns without overlapping the adjacent `Activation timing` card, vertically aligned `Traffic quota` and `Max devices` inputs, and equalized `Protocols` preset button heights.
  - Enabled compact wrapping on `.users-table .proto-inline` badges and added right-side padding on the `EXPIRY` column so 3-protocol rows (`SSH`, `VLESS-TCP`, `VLESS-WS`) no longer push `EXPIRY` under the sticky `ACTIONS` column on `1280px–1440px` viewports.
- **Telegram Bot UX Polish (`internal/tgbot`, `internal/notify`):**
  - Deduplicated `/backup` confirmation alerts when `EffectiveAlertChatID()` routes to the same Admin DM that received the `.db` snapshot while keeping `admin_backup` audit logging, webhook/Discord notifications, and separate Alert Chat ID alerts intact.
  - Matched WebAdmin remaining-days ceiling rounding (`math.Ceil(remaining.Hours() / 24)` clamped to `>= 1`) in `formatExpirySummary`.
  - Split the `/new` created-user inline keyboard into 2 rows (`[👤 Manage User, ✨ New User]` and `[🏠 Menu]`) to prevent mobile button clipping, replaced dim `➕`/`✖` dark-mode icons with high-contrast icons (`✨`, `📅`, `❌`), formatted protocol lists as `SSH · VLESS-TCP · VLESS-WS`, and fixed singular/plural wording in `/status` and `/online`.
- **CI Stability (`cmd/vextunnel`, `.github/workflows/ci.yml`):**
  - Widened daemon startup wait deadlines in `serve_webadmin_test.go` and `main_test.go` to `15s` and bounded CI race test parallelism with `-p 4` to prevent false timeouts under Argon2id/key-gen contention.

## [2.7.0] - 2026-12-27

### Added & Fixed

- **Private Admin Telegram Bot (`internal/tgbot`, `internal/store`, `internal/adminapi`, `cmd/vextunnel`):**
  - Added an opt-in outbound IPv4 `SafeDialer` (`"tcp4"`, redirects disabled) long-polling admin bot requiring zero inbound ports, guarded by a strict fail-closed private-DM `Admin Chat ID` gate (`chat.type == "private"`, `chat.id == admin_chat_id`, `from.id == admin_chat_id`) that silently drops unauthorized, group, and channel updates.
  - Added generation-serialized live reload (`Reconfigure` waiting for prior poller exit with zero goroutine leaks), pre-boot stale update skipping (`offset=-1`), `409 Conflict` exponential backoff, and live `BotStatus` tracking (`off` / `active` / `conflict` / `error`).
  - Implemented `/start`, `/menu`, `/status`, `/online` (1-tap session/user kick), `/expiring` (`<= 3d` or `>= 80%` quota), paginated `/users` & `/user <name>` (enable/disable toggle, `+7d`/`+30d` extend, race-safe traffic reset, kick, get VLESS/Sub/SSH config, and 2-step `60s` single-use CSPRNG nonce delete using numeric user IDs via `GetUserByID` for `<= 64B` `callback_data`), `/new` Plan Wizard (saved `user_plans` picker, CSPRNG Argon2id SSH credentials, exact first-use/fixed expiry semantics, and ready-to-forward VLESS/Sub config card), and `/backup` + optional `auto_backup_telegram` push streaming `VACUUM INTO` snapshots via `io.Pipe` `sendDocument` (`<= 48 MiB` cap) with actor `"tgbot"` audit logging.
- **Rich HTML Outbound Alerts & Deduplicated Routing (`internal/notify`, `internal/config`):**
  - Upgraded outbound Telegram alerts and Daily Digest cards to `parse_mode: "HTML"` with strict `html.EscapeString` escaping, rune-safe pre-escape truncation, and automatic plain-text retry fallback on HTTP `400` entity-parse errors.
  - Added positive `Admin Chat ID` (`admin_chat_id`) alongside optional `Alert Chat ID` (`telegram_chat_id`) override via `EffectiveAlertChatID()` for single-delivery deduplicated alert routing with full backwards compatibility for existing `v2.6.0` configs.
- **WebAdmin UI Polish & Bot Settings (`internal/webadmin`, `internal/adminapi`):**
  - Fixed responsive `Users` table right-edge `ACTIONS` column clipping (sticky right-pinned actions with theme-aware backgrounds and flex viewport containment) and `#users-bulk-bar` right-edge `Delete` button clipping across laptop/desktop viewports.
  - Extended `GET/PUT /v1/settings/notifications` and `Settings → Alerts & Notifications` under Strict CSP with `Admin Chat ID`, optional `Alert Chat ID`, interactive bot toggle (`bot_enabled`), auto-backup Telegram push toggle (`auto_backup_telegram`), and live `Bot Status` pill.

## [2.6.0] - 2026-12-27

### Added & Fixed

- **WebSocket Mid-Frame `ReadDeadline` Resumable State Machine (`internal/ingress/wsframe.go`, `internal/router`):**
  - Replaced ephemeral stack-buffer `io.ReadFull` frame parsing in `WSConn` with an inline resumable `wsReadState` state machine preserving partial header, extended length, mask key, and payload progress across `os.ErrDeadlineExceeded` retries when downlink activity keeps a relay alive, eliminating mid-frame stream desync on `vless_ws` and `ssh_ws` while latching fatal protocol errors closed.
- **Web Backup Manager, Auto-Backup Scheduler & Validated Stage-and-Restart Restore (`internal/store`, `internal/accounting`, `internal/adminapi`, `internal/webadmin`, `cmd/vextunnel`):**
  - Added Backup Manager REST endpoints (`GET /v1/backups`, `GET /v1/backups/{name}/download`, `DELETE /v1/backups/{name}`, `PUT /v1/backups/schedule`, `POST /v1/backups/restore`, `POST /v1/backups/restore/upload`) with `2m` per-transfer deadlines, `64 MiB` upload cap, and `application/octet-stream` CSRF Layer 1 allowlisting strictly for the restore upload route.
  - Added a background auto-backup scheduler persisted in SQLite `settings` (`backup.auto_enabled`, `backup.interval_hours`, `backup.retention_count`, `backup.last_auto_at`) using prefix-isolated `auto-vextunnel-*.db` snapshots so retention pruning never deletes manual or `pre-restore-*.db` backups.
  - Added pure-Go backup validation (`SQLite format 3\x00` header, `PRAGMA integrity_check`, required tables, schema version bounds), pre-restore `FlushNow` + `VACUUM INTO` safety snapshotting, atomic `.pending_restore` staging inside `/var/lib/vextunnel`, graceful `systemd` restart without `os/exec`, post-migration operator credential & TOTP 2FA preservation for legacy `v1`/`v2`/`v3` backups, and automatic `.rollback_restore` self-healing rollback on startup failure.
  - Reorganized WebAdmin **Settings** into a 3-way segmented bar (`Security & Portal`, `Backups & Restore`, `Alerts & Notifications`) with backup snapshot management, `.db` upload restore, `RESTORE` confirmation modal, and post-restart reconnect polling.
- **Migration `v4` User Plans & Atomic Bulk User Actions (`internal/store`, `internal/accounting`, `internal/adminapi`, `internal/webadmin`):**
  - Added SQLite **Migration `v4`** creating `user_plans` and full CRUD endpoints (`/v1/plans`, `/v1/plans/{id}`) with WebAdmin `#modal-plans` management and 1-click preset auto-fill / "Save current as plan" in the user creation modal.
  - Added atomic `POST /v1/users/bulk` (up to `200` deduplicated usernames per request) supporting `enable`, `disable`, `extend_expiry`, `reset_traffic` (serialized under `acctMgr.flushMu` via `ResetUsersQuotaBatch` to prevent flusher races), `change_group`, `kick`, and `delete`, paired with multi-select checkboxes, sticky bulk action bar, and target-pill delete confirmation in the Users tab.
- **Live-Reload Alerts & Notifications UI + Smart Monitors (`internal/notify`, `internal/accounting`, `internal/adminapi`, `internal/webadmin`, `cmd/vextunnel`):**
  - Unconditionally instantiated `notify.Dispatcher` with `RWMutex`-guarded live `RuntimeConfig` persisted in SQLite `settings` (`notify.config`), adding `GET/PUT /v1/settings/notifications` (masked secrets & pointer-patch updates) and rate-limited synchronous `POST /v1/notifications/test`.
  - Added automatic Discord embed formatting alongside generic HMAC-SHA256 webhooks (`X-VexTunnel-Signature`), wired `security.SafeDialer` (`tcp4` + `Dialer.Control`) into outbound notification HTTP clients to block SSRF/metadata probing, added opt-in `kick_oldest` `device_evicted` alerts (`false` by default, `300s` per-user cooldown), restart-safe UTC Daily Digest (`notify.last_digest_day`), and Disk/RAM threshold monitors with 2-sample hysteresis and `6h` cooldown.

## [2.5.5] - 2026-12-22

### Fixed & Improved

- **Gaming Idle Timeouts & Half-Close Uplink Grace (`internal/router`, `internal/vless`, `cmd/vextunnel`):**
  - Raised default TCP and UDP stream idle timeouts to `300s` for long-lived gaming and interactive sessions and fixed half-close uplink grace handling in `internal/router/relay.go` to prevent premature teardown on asymmetric traffic.
- **Unconnected Source-Filtered `CmdUDP` with ICMP Resilience (`internal/vless/udp.go`):**
  - Switched VLESS `CmdUDP` (`cmd == 0x02`) from connected UDP sockets to unconnected `ListenUDP("udp4")` with destination source-filtering, pre-send CIDR + amplification-port validation, and transient ICMP `ECONNREFUSED` resilience so game servers and NATed peers do not abort active UDP relays.
- **Tuned TCP KeepAlive & `TCP_USER_TIMEOUT` (`internal/ingress`, `internal/security`):**
  - Relaxed dead-peer detection on ingress listeners, accepted TCP sockets, and outbound `SafeDialer` to **`30s`/`15s`/`4` TCP KeepAlive** (`Idle: 30s`, `Interval: 15s`, `Count: 4`) paired with **`95s` `TCP_USER_TIMEOUT`** (`95000ms` on Linux) to survive transient mobile packet loss without dropping healthy connections.
- **`kick_oldest` Eviction IP Diagnostics (`internal/accounting`):**
  - Recorded evicted vs incoming client IP diagnostics during `kick_oldest` device slot eviction (`internal/accounting/sessions.go`, `slots.go`).

## [2.5.4] - 2026-12-20

### Added & Improved

- **Live Sessions Throughput & Kick UX (`internal/webadmin`, `internal/adminapi`):**
  - Added aggregate Live Throughput summary, per-user `LIVE SPEED` columns, and improved Kick button states and tooltips in the WebAdmin Live Sessions view.
- **CI Stability (`cmd/vextunnel`):**
  - Widened `serve` startup test deadlines to `20s` to prevent race-detector CI flakes.

## [2.5.3] - 2026-12-15

### Added

- **Telemetry History & Interactive SVG Charts (`internal/webadmin`):**
  - Added an in-memory dual-ring telemetry history sampler (`GET /api/metrics/history`) covering `2m`, `15m`, `1h`, and `6h` windows and upgraded Overview traffic charts with monotone cubic SVG curves and interactive hover crosshairs.

## [2.5.2] - 2026-12-15

### Improved

- **WebAdmin Visual Polish (`internal/webadmin`):**
  - Refined Overview KPI `<progress>` bars, Users table action button layout, active sidebar navigation pill, and right-aligned speed chart labels.

## [2.5.1] - 2026-12-15

### Improved

- **WebAdmin Login Ergonomics & Stealth Polish (`internal/webadmin`):**
  - Polished login form browser autofill hints, light-theme button contrast, password visibility/input ergonomics, and zero-leak neutral favicon in `static/login.html`.

## [2.5.0] - 2026-12-15

### Added

- **Pure-Go TOTP 2FA Engine, Migration `v3` & Hard Session Expiry (`internal/security`, `internal/store`, `internal/webadmin`):**
  - Added pure-Go RFC 6238 TOTP generation/verification (`internal/security/totp.go`) with replay-step tracking and one-time SHA-256 recovery codes backed by SQLite **Migration `v3`** (`admin_2fa`, `admin_2fa_recovery_codes`).
  - Added configurable hard session TTL policy (`GET /api/settings/security`, `PUT /api/settings/session-policy`), 2-step login challenge APIs (`/api/auth/login/2fa`), and 2FA enrollment/confirmation/recovery-code endpoints (`/api/settings/2fa/{setup,confirm,recovery-codes}`).
- **2-Step Login & 2FA Settings UI (`internal/webadmin`):**
  - Added interactive 2-step TOTP / recovery-code verification in `login.html` and QR-based 2FA enrollment, recovery code regeneration, and session TTL controls in Settings.
- **CLI & TUI 2FA Rescue (`cmd/vextunnel/admin.go`, `internal/cli`):**
  - Added `vextunnel admin reset-2fa` (`-yes`) and `vextunnel admin 2fa-status` CLI rescue commands plus TUI Option `16` Web Admin 2FA reset flow to disable 2FA, wipe recovery codes, and revoke active browser sessions locally.

## [2.4.0] - 2026-12-14

### Added & Improved

- **WebAdmin Redesign Waves 1–4 (`internal/webadmin`, `internal/adminapi`, `internal/telemetry`, `internal/portal`):**
  - **Wave 1 (Shell, Theme, Overview & Public IPv4):** Replaced top navigation with a collapsible icon rail, introduced a deep midnight / neutral graphite palette synced with the Subscription Portal, redesigned Overview into a 4-row zero-scroll bento grid, and added a zero-phone-home Linux public IPv4 resolver with `/proc/net/fib_trie` fallback (`internal/telemetry/publicip.go`, `hostmeta.go`).
  - **Wave 2 (Users & Subscriber Info):** Upgraded the Users tab to a high-density table with an inline Subscriber Info modal and collapsed-rail badge polish.
  - **Wave 3 (Sessions, Logs & Audit):** Added grouped Live Sessions view, color-coded Logs & Audit console, and online-users sidebar badge.
  - **Wave 4 (Settings & Branding Preview):** Added live Subscription Portal branding preview (preferring configured `portal_base_url`), parsed session metadata display, and Settings & Security polish.

## [2.3.1] - 2026-12-14

### Fixed & Improved

- **VLESS/SSH Relay Fast-Reap & Bidirectional Deadlines (`internal/router`):**
  - Split relay lifecycle into `internal/router/relay.go` (`< 220` lines) alongside BitTorrent/tracker inspection in `internal/router/sniffer.go`.
  - Lowered default stream `idleTimeout` from `300s` to `120s` with monotonic bidirectional activity tracking (preventing unidirectional stream starvation), added `writeTimeout = 30s` via SSH-safe `SetWriteDeadline` interface checks so blackholed TLS/WS clients cannot stall `SO_SNDBUF`, added symmetric half-close drain timers (`downlinkOnlyTimeout = 5s` on client `EOF`, `uplinkOnlyTimeout = 2s` on target `EOF`), and enforced immediate full teardown on any non-`EOF` uplink error.
- **Kernel Dead-Peer Detection (`internal/ingress`, `internal/security`):**
  - Configured Go stdlib `net.KeepAliveConfig{Enable: true, Idle: 15s, Interval: 5s, Count: 3}` (`30s` dead-peer detection) across ingress `net.ListenConfig`, accepted `*net.TCPConn`, and outbound `SafeDialer`.
  - Added Linux `TCP_USER_TIMEOUT = 30000` (`30s`) on accepted ingress TCP sockets (`internal/ingress/tcp_tune_linux.go`) to abort sockets with un-ACKed TX segments in `30s` instead of `15.4m`.
- **CGNAT Ingress & VLESS Concurrency Defaults (`internal/config`, `internal/ingress`, `internal/vless`, `internal/accounting`):**
  - Raised defaults for modern mobile CGNAT and multi-tab VLESS workloads: `max_conns_per_ip` `64` -> `512`, `max_concurrent_conns` `4096` -> `8192`, `vless.max_streams_per_user` `128` -> `512`, and per-user VLESS UDP stream ceiling `64` -> `128`.
- **PMTUD & Kernel Backlog Hardening (`internal/sysops`):**
  - Added `net.ipv4.tcp_mtu_probing = 1`, `net.core.somaxconn = 4096`, `net.ipv4.tcp_max_syn_backlog = 4096`, `net.core.netdev_max_backlog = 16384`, `net.ipv4.tcp_fin_timeout = 15`, and `30s`/`5s`/`3` kernel TCP keepalive tuning to `RenderSysctlConf`.
  - Prepended `-p icmp --icmp-type fragmentation-needed -j ACCEPT` to `VEXTUNNEL_IN` in `applyIPTables` so hardened firewalls never blackhole Path MTU Discovery packets.
- **Web Admin Sidebar `Live Sessions` Badge Sync (`internal/adminapi`, `internal/webadmin`):**
  - Added `active_sessions` to `GET /v1/system` (`SystemResponse`) matching `len(GET /v1/sessions)` `1:1` and synced `#nav-sessions-count` on every 3s Overview poll in `internal/webadmin/static/app.js`.

## [2.3.0] - 2026-12-13

### Added & Improved

- **Wave 1 — Web Admin Config, Auth/Session/CSRF Backend, Zero-Duplication API Bridge & Fail2ban (`internal/config`, `internal/store`, `internal/portal`, `internal/adminapi`, `internal/webadmin`, `internal/sysops`, `deploy/fail2ban`):**
  - Added `web_admin` configuration (`enabled`, loopback-only `listen_addr` defaulting to `127.0.0.1:8089`, `base_path`, `expose_via_ingress`, `session_ttl_hours`, `max_sessions`) with strict IPv4 loopback enforcement, portal port-collision checks, `/vt-panel-<12hex>` CSPRNG secret path generation, and WSS listener requirements for ingress exposure.
  - Implemented Argon2id admin credentials stored live in existing SQLite `settings` (zero schema migration; fail-closed with zero default password), SHA-256 hashed `admin_sessions` cookies (`HttpOnly`, `SameSite=Strict`, `Secure`, `Path=<base_path>`) with atomic `CreateAdminSessionWithCap` eviction, two-layer CSRF protection (`Sec-Fetch-Site` + `Origin` + JSON media type + session-bound HMAC `X-Vex-CSRF`), pre-hash brute-force banning, and Fail2ban regex updates matching `event=(?:ssh|vless|webadmin)_auth_failed`.
  - Exposed in-memory `adminapi.Server.CoreHandler()` + `WithAuditClientIP` bridge (zero duplicated `/v1/*` logic), `GET /v1/groups`, runtime `Listeners` summary in `GET /v1/system`, live SQLite `portal.title`/`portal.notice` branding overrides (`internal/portal/branding.go`), and on-demand SVG QR data-URI generation (`GET /api/users/{name}/qr`).
- **Wave 2 — Embedded Zero-CDN Strict-CSP 5-View UI, 6-Way `:443` TLS Secret-Path Mux & Daemon Wiring (`internal/webadmin`, `internal/ingress`, `cmd/vextunnel`):**
  - Built embedded dark/light-slate 5-view Web Admin SPA (`embed.FS`, zero Node/CDN, per-request 16-byte CSPRNG nonce CSP `default-src 'none'`, zero inline `style=`/`onclick=`, unauthenticated stealth login screen leaking zero branding/version) featuring **Overview** (live CPU/RAM/Disk SVG ring gauges, tunnel/NIC speed, 1-click user health filter cards), **Users** (search/status/protocol/group filters, 1-click VLESS/SSH/Combo quick-create, instant Share & QR modal), **Live Sessions** (3s visibility-paused polling + 1-click kick), **Logs & Audit** (daemon logs, audit viewer, SQLite hot backup), and **Settings & Security** (password rotation, active browser session manager, live portal branding).
  - Upgraded `:443` `wss` ingress to a zero-regression **6-way mux** dispatching TLS-only secret-path Web Admin HTTP requests (`GET/HEAD/POST/PUT/PATCH/DELETE`) with `WithIngressTLS` propagation and unread JSON body preservation while returning silent `404` on `/`, `/admin`, prefix collisions, and plain `:80`.
  - Wired fail-closed `webadmin.IsInitialized` startup guard, shared `*adminapi.Server` / `*telemetry.Collector`, masked secret-path startup logging, and graceful shutdown in `cmd/vextunnel/serve.go`.
- **Wave 3 — Scriptable `webadmin` CLI, TUI Option 16, `vextunnel doctor` Audit & Release Docs (`internal/cli`, `docs/SPEC.md`, `README.md`, `CHANGELOG.md`):**
  - Added scriptable `vextunnel cli webadmin` subcommands: `setup` (`-username`, `-password-stdin`, `-mode loopback|ingress`, `-listen`, `-base-path`, `-regenerate-path`), `status [-json]` (with live active browser session count & Panel URL), `reset-password` (live SQLite update + session revocation with zero daemon restart), and `disable`.
  - Added symmetrically balanced **Option 16 (`Web Admin Panel Setup`)** to `sudo vex` TUI (`1..8` Users, `9..16` Monitor & Operations) for guided exposure-mode switching, secret-path rotation, live password resets, and disabling.
  - Added `webadmin_config` audit to `vextunnel doctor` verifying loopback binding, portal port isolation, read-only SQLite Argon2id initialization, WSS/path/length/diversity guards, and masked secret-path output (`ingress=/vt-panel-***`).

## [2.2.0] - 2026-12-13

### Added & Improved

- **Wave 1 — Native Pure-Go VLESS Engine & 5-Way `:443` Ingress Mux (`internal/vless`, `internal/ingress`, `internal/config`, `internal/store`, `internal/accounting`):**
  - Added native pure-Go VLESS v0 server supporting **TCP+TLS**, **WS+TLS** (with `?ed=2048` 0-RTT early data via `Sec-WebSocket-Protocol` and strict RFC 6455 framing with post-close frame guard), optional plain WS (`allow_ws_plain`), and **Connected UDP** over `udp4` with full SSRF and amplification-port validation.
  - Upgraded `:443` `wss` ingress to a zero-regression **5-way mux** dispatching Direct SSL→SSH (`SSH-`), in-process `/sub/` portal requests, VLESS WS Upgrade (`vless.ws_path`), SSH-WS/legacy mobile payloads, and raw VLESS TCP+TLS binary handshakes without disturbing existing SSH clients.
  - Added SQLite **Migration `v2`** (`uuid` RFC 4122 v4 with `idx_users_uuid`, `protocols`, `group_name`, `start_after_first_use`, `expiry_days`, `last_connected_at`, `last_client_ip`), live-computed status filters, and consistent status recomputation on `UpdateExpiry`/`UpdateQuota`.
  - Unified multi-stream accounting (`internal/accounting`) with logical per-IP device slot tracking for VLESS and SSH+VLESS combos, `PolicyUniqueIP` per-IP deduplication, `max_streams_per_user` caps, live speed metrics, and race-free `start_after_first_use` expiry activation.
- **Wave 2 — Dual-Format `/sub/` Auto-Import, Pure-Go SVG QR & Admin API v1 Extensions (`internal/portal`, `internal/telemetry`, `internal/adminapi`):**
  - Upgraded `/sub/<32-hex>` to a dual-format subscription endpoint serving the embedded dark-slate HTML portal (with inline pure-Go ISO/IEC 18004 SVG QR codes and SSR `PublicBaseURL` links), `?format=json`, and **v2rayNG / Hiddify / Shadowrocket** auto-import (`Subscription-Userinfo` & `Profile-Title` headers via client User-Agent or `?format=v2ray|base64|raw`).
  - Added shared non-blocking Linux host telemetry collector (`internal/telemetry`) with mutex-serialized `250ms` snapshot caching for stable CPU% and network BPS readings under concurrent polling.
  - Extended Admin API v1 with `GET /v1/system`, filtered/paginated `GET /v1/users`, `POST /v1/users/{name}/rotate-token`, `POST /v1/users/{name}/rotate-uuid`, `DELETE /v1/sessions/{id}`, VLESS-only passwordless user creation, `start_after_first_use` validation, and automatic session kick when protocols are revoked.
- **Wave 3 — CLI, TUI, Doctor, Fail2ban & Go `1.27.5` Security Bump (`internal/cli`, `internal/sysops`, `deploy/fail2ban`, `go.mod`):**
  - Added interactive VLESS configuration menu (`Option 15 -> 5`), `-protocols`/`-group` CLI user flags, accurate `ActiveDevices` + `(streams: N)` detail output, and `1st-use (<N>d)` expiry display in plain & TUI tables.
  - Added `vextunnel doctor` VLESS transport/listener audit (including plain-WS warnings), aligned packaged `deploy/fail2ban/filter.d/vextunnel.conf` with `event=(?:ssh|vless)_auth_failed`, and bumped Go toolchain to **`1.27.5`** for stdlib security fixes.
- **Wave 4 — Flat Option 15 UX Redesign, Live Port-Conflict Detection & Crash-Proof Health-Verified Rollback (`internal/sysops`, `internal/cli`, `internal/config`, `cmd/vextunnel`, `docs/ACCESS_GUIDE.md`):**
  - Redesigned `Option 15 (Domain, SSL & Access Setup)` into a flat 6-option menu (`1` Setup/Switch Access Mode, `2` 1-Step Change Listener Ports, `3` Update Domain/Sub Link URL Only, `4` Update SSL Certificates, `5` Configure VLESS Engine, `6` Manage Cloudflare Tunnel) with an all-listeners status header (`WSS`/`WS`/`DirectSSH`), universal `0`/`q`/`cancel`, and domain/URL auto-normalization.
  - Added live TCP4 port-conflict detector (`internal/sysops/port_check.go`) querying `ss -H -ltnp` (with pure-Go `tcp4` MPTCP-disabled fallback), free Cloudflare HTTPS port suggestions (`2053, 2083, 2087, 2096, 8443`), pre-flight port checks before SSL/Certbot prompts, and 1-step WS/WSS port editing (`menu_access_ports.go`) for 3X-UI/Nginx coexistence with automatic Single-Domain `PublicBaseURL` and firewall syncing.
  - Upgraded `ApplyConfigWithRollbackOptions` with `systemctl show` fast-fail crash-loop detection (`auto-restart`/`failed`/`NRestarts`/`ExecMainStatus`), `/v1/health` over `admin.sock` + stable `MainPID` verification, `journalctl` exact bind-error extraction, `systemctl reset-failed` + verified rollback restore (stopping on double-fault), `20s` `systemctl` timeout, bounded `3s` TUI API timeouts, Option `10` offline `journalctl` fallback, and zero-listener TUI recovery mode.

## [2.1.3] - 2026-12-11

### Fixed & Improved

- **Wave 1 — Core VPN, Ingress & Accounting Hardening (`internal/ingress`, `internal/sshserver`, `internal/accounting`, `internal/udpgw`, `internal/config`):**
  - Hardened ingress admission limits, listener lifecycle, and clean shutdown ordering across TCP4/WS/WSS/Direct SSH connections.
  - Hardened exact live accounting flush ordering, hard-cap quota cutoffs, expiry enforcement, and embedded UDPGW safety checks.
- **Wave 2 — Reboot-Safe SysOps, Security & Restore (`internal/sysops`, `internal/cli`, `scripts/`):**
  - Added persistent systemd unit installation for firewall rules (`vextunnel-firewall.service`) and CAKE qdisc tuning (`vextunnel-qdisc.service`) with clean rollback on `rollback-fq`.
  - Added `restore-db` CLI command and interactive Option `12 -> 2` SQLite restore flow, SSL Method 3 managed keypair import with automatic Fail2ban port sync, self-update same-version guard (`-force`), offline daemon friendly menu errors, and Wave 2 `doctor` audits (pre-first-start DB `[WARN]`, TLS SAN hostname mismatch, and Zero Trust `cloudflared` health).
- **Wave 3 — Portal TLS/HTTP Compatibility, Live Status & TUI UX Polish (`internal/store`, `internal/adminapi`, `internal/portal`, `internal/cli`, `cmd/vextunnel`, `README.md`, `docs/ACCESS_GUIDE.md`):**
  - Added live `User.EffectiveStatus(now, pendingBytes)` (`locked` > `expired` > `exhausted` > `active`) across Admin API, Subscription Portal, and TUI user table, plus accurate `DBStats.ActiveUsers` and `DBStats.ExpiredUsers`.
  - Upgraded the Subscription Portal with multi-endpoint selector pills (`WSS :443 · TLS/SNI`, `WS :80 · HTTP`, `SSH`), dynamic TLS/SNI client guides, top status/near-quota callout banner, muted Password tile, `"Copy All"` summary button, plain-HTTP synchronous mobile clipboard fallback (`window.isSecureContext` gating), and `--danger` error toast styling.
  - Documented direct Nginx (`proxy_set_header CF-Connecting-IP $remote_addr;`) and Caddy (`header_up CF-Connecting-IP {remote_host}`) rate-limit hardening when fronting `127.0.0.1:8088` without Cloudflare.
  - Lowered the TUI dashboard 2-column threshold to `>= 72` columns (fitting cleanly in `80x24`), added compact `<= 78`-column user tables, fixed `WriteUserDetail` endpoint formatting via `net.SplitHostPort`/`net.JoinHostPort`, and removed redundant `ListUsers` calls from telemetry collection.
  - Added universal `0`/`q`/`cancel` form cancellation (`ErrCancelled` returns immediately to dashboard), upfront username validation and `GetUser` lookup, `+N` relative expiry extension, `[y/N]` confirmations for Reset Quota and Kick Sessions, bordered **Client Copy Block** on create/password-reset, First-Time Setup banner, Option `15 -> 1` optional WSS + direct firewall apply chaining, synced `portal.public_port`, and explicit Option `14 -> 1` BBR+FQ vs BBR+CAKE profile choices.

## [2.1.2] - 2026-12-10

### Added & Changed

- **SysOps Tunnel Replace/Uninstall & X.509 Hostname Verification (`internal/sysops`):**
  - Added `UninstallCloudflaredTunnel` and `IsCloudflaredServiceActive` in `internal/sysops/access.go`.
  - Updated `InstallCloudflaredTunnel` to automatically uninstall any existing/active `cloudflared` service before installing a new token while keeping the token `[REDACTED]` in all error paths.
  - Added pure-Go `CertMatchesHostname(certPath, host)` in `internal/sysops/cert_store.go` using `x509.Certificate.VerifyHostname` (supporting SANs and wildcards such as `*.example.com`).
- **Zero Trust Promotion, Status Warnings & Default-Preserving Prompts (`internal/cli`):**
  - Reordered `sudo vex` Option `15` to promote `Cloudflare Zero Trust (cloudflared Tunnel) [Recommended]` to Mode `1`, `Single-Domain All-in-One` to Mode `2`, `No-Domain / IP-Only` to Mode `3`, and added Option `4) Manage / Update Current Access`.
  - Enhanced the Option `15` live status header to show `cloudflared` as `active` / `installed` / `missing` and print a `[WARN]` when an active WSS certificate does not cover `portal.public_host`.
  - Updated Mode `1` and Mode `2` prompts to display existing configured values as `[...]` defaults (press `Enter` to keep) and clarify blank-token preservation vs token replacement in Mode `1`.
- **Manage / Update Current Access Submenu (`internal/cli/menu_access_manage.go`):**
  - Added `15 -> 4 -> 1` (`Update VPN Host / Sub Link URL Only`), `15 -> 4 -> 2` (`Update / Rotate WSS TLS Certificate` while preserving Zero Trust `public_base_url` and `expose_via_ingress`), and `15 -> 4 -> 3` (`Replace or Uninstall cloudflared Tunnel`).
- **Operator Access Guide (`docs/ACCESS_GUIDE.md`, `README.md`):**
  - Added `docs/ACCESS_GUIDE.md` covering initial Zero Trust setup, wildcard Origin Cert tips, changing domains/accounts later, and switching between modes, and linked it from `README.md`.

## [2.1.1] - 2026-12-10

### Added & Fixed

- **Bulletproof PEM Reader & Clean Interactive `Ctrl+C` Exit (`cmd/vextunnel`, `internal/cli`):**
  - Updated `readPEMBlock` to document `cancel` / `q` / `0` abort commands in prompts, return cleanly on `cancel`/`q`/`0`/EOF (`ErrCancelled`), cap pasted PEM input at 64 KiB / 1024 lines, and fail immediately with an actionable message when a `PRIVATE KEY` block is pasted at a `CERTIFICATE` prompt (or vice versa).
  - Scoped `signal.NotifyContext` graceful shutdown trapping strictly to `serve` mode so `Ctrl+C` during interactive `vex` / `sudo vex` stdin prompts exits immediately and cleanly instead of echoing `^C`.
- **On-Demand Official Tool Installers (`internal/sysops`, `internal/cli`):**
  - Extended `ExecRunner` allowlist with `apt-get` (`DEBIAN_FRONTEND=noninteractive`) and `dnf` using a `180s` timeout.
  - Added strict allowlisted `InstallSystemPackage` (`certbot`, `fail2ban`, enabling `fail2ban` via `systemctl enable --now`) and pure-Go ELF-verified `InstallCloudflaredBinary` (`amd64`/`arm64` from official Cloudflare GitHub releases).
  - Wired `[y/N]` auto-install prompts into `sudo vex` Option `15` (Let's Encrypt `certbot` and Cloudflare Zero Trust `cloudflared`) and Option `14` Action `4` (`fail2ban`).
- **Doctor TLS Key `0640` Service-Group Check (`internal/cli`):**
  - Updated `vextunnel doctor` TLS private key permission audit to accept `0640` (group-readable by the `vextunnel` daemon group with no group-write or world bits) as `[PASS]` while continuing to `[WARN]` on `0644`/`0660`/`0604`.
- **Custom Cloudflare CDN HTTPS Port in Single-Domain Mode (`internal/cli`):**
  - Added an optional WSS/HTTPS port prompt (default `443`, supporting CF CDN ports such as `2053`, `2083`, `2087`, `2096`, `8443`) to Option `15` -> Mode `1`, cleanly replacing existing `wss` listeners on `0.0.0.0:<port>`, formatting `portal.public_base_url` with `:port` only when non-443, and printing a post-setup firewall reminder (`Option 14 -> 3` + cloud TCP `<port>`).

## [2.1.0] - 2026-12-10

### Added

- **In-Process `/sub/` Portal Dispatch & Decoupled Sub Links (`internal/ingress`, `internal/portal`, `internal/config`):**
  - Added `portal.public_base_url` to decouple generated subscription links from `portal.public_host` / `portal.public_port`.
  - Added `portal.expose_via_ingress` to dispatch `GET /sub/<token>` (and `?format=json`) over `ws`/`wss` ingress listeners in-process with `X-Forwarded-For` / `CF-Connecting-IP` handling while preserving stealth `404` on `/`.
- **Interactive Domain, SSL & Access Setup Wizard (`sudo vex` Option `15`, `internal/cli`, `internal/sysops`):**
  - Added Option `15) Domain, SSL & Access Setup` with live mode, host, sub-link base, ingress `/sub/` status, WSS cert expiry (`daysLeft`), and `certbot`/`cloudflared` availability header.
  - Added guided setup flows for Single-Domain HTTPS (Auto Let's Encrypt Certbot standalone + renewal deploy hook `/etc/letsencrypt/renewal-hooks/deploy/vextunnel-cert-sync.sh`, Cloudflare Origin PEM paste, or existing disk cert/key paths), Cloudflare Zero Trust (`cloudflared service install` with token redaction), and No-Domain / IP-Only mode.
  - Added pure-Go domain/token validators, `SaveKeyPair` (`tls.X509KeyPair` validation, atomic writes, `0640` `root:vextunnel` key permissions on Linux), `InspectCertExpiry`, and `ApplyConfigWithRollback` crash-safe atomic config replacement with automatic service recovery.

## [2.0.3] - 2026-12-10

### Security & Reliability Hardening

- **Ingress Admission Caps (`internal/ingress`, `internal/config`):** Enforced bounded pre-goroutine connection admission (`max_concurrent_conns` default `4096`, `max_conns_per_ip` default `64`) with rate-limited rejection logging and deterministic release on disconnect.
- **Systemd `ExecReload` Fix (`deploy/vextunnel.service`, `scripts/install.sh`, `internal/sysops`):** Removed `ExecReload=/bin/kill -HUP $MAINPID` so `systemctl reload` cannot terminate the daemon with an unhandled `SIGHUP`.
- **Atomic User Updates, Safe Quota Reset & Accurate Unlock Status (`internal/store`, `internal/accounting`, `internal/adminapi`):**
  - Applied multi-field user updates and corresponding `audit_logs` writes inside a single SQLite transaction (`UpdateUserAtomic`).
  - Coordinated quota resets (`Manager.ResetUserQuota`) against in-flight flushes so SQLite persistence runs first and RAM/session counters zero only after commit succeeds.
  - Recomputed unlocked user status (`expired` / `exhausted` / `active`) from expiry and quota state instead of unconditionally forcing `active`.
  - Added concurrent multi-channel quota enforcement stress coverage without adding hot-path locks to `internal/accounting/counter.go`.
- **Admin API TCP Auth Enforcement (`internal/config`, `internal/adminapi`):** Required a non-empty `auth_token` whenever `admin_api.listen_addr` binds any TCP address (including loopback), while preserving unauthenticated local Unix socket defaults.
- **Targeted Security & SysOps Fixes:**
  - `internal/notify/dispatcher.go`: Recorded cooldown timestamps only after successful queue enqueue so dropped events do not suppress subsequent alerts.
  - `internal/security/password.go`: Enforced a 512-byte max encoded hash length and tighter verification bounds (Argon2id `m <= 128 MiB`, `t <= 10`; PBKDF2 `iterations <= 1,000,000`).
  - `internal/sysops/net_tuner.go`: Snapshotted any existing sysctl drop-in before writing and rolled back automatically if `sysctl -p` fails.
  - `internal/sysops/fail2ban.go`: Validated `extraIgnoreIPs` via `netip.ParseAddr`/`netip.ParsePrefix` and returned actionable `apt`/`dnf` install instructions when `fail2ban-client` is missing from `$PATH`.
- **WSS TLS Certificate Auto-Reload (`internal/ingress`):** Added mtime/size-checked, mutex-cached `GetCertificate` loading on `wss` listeners with fallback to the last valid certificate on transient read errors.

## [2.0.0] - 2026-12-10

Complete ground-up Go rewrite of VexTunnel as a single static `CGO_ENABLED=0` binary (`vextunnel`).

### Added

- **Ingress Engine (`internal/ingress`):**
  - Multi-listener TCP4 configuration (`ws`, `wss`, `direct_ssh`) with `SetMultipathTCP(false)`.
  - Custom payload parser supporting split HTTP headers, `Expect: 100-continue`, `GET-`, and non-Upgrade legacy mobile payloads (relaxed HTTP-101/WebSocket framing is intentional for mobile SSH-WS client compatibility).
  - Deadlock-safe `bufio.Reader` auto-detection between WebSocket binary frames and raw SSH-2 streams.
  - TLS termination (`wss`) with Direct SSL-to-SSH bypass (`direct_ssh` bypasses HTTP/WS framing entirely).
- **Virtual SSH-2 Server (`internal/sshserver`):**
  - Pure-Go `golang.org/x/crypto/ssh` server with zero Linux OS users and zero `os/exec` calls.
  - Persistent `ed25519` and `rsa-3072` hostkeys stored in `/var/lib/vextunnel/hostkeys`.
  - Dummy `session` channel support for mobile VPN keepalive while prohibiting `exec`, SFTP, X11, agent forwarding, and `-R` reverse tunnels.
  - Mobile dead-peer detection keepalives (`30s` interval).
- **Security & Routing (`internal/security`, `internal/router`):**
  - Argon2id password hashing with constant-time v1 PBKDF2-SHA256 migration compatibility and timing-attack mitigation.
  - Pre-auth rate limiting, Cloudflare IPv4 CIDR-aware real IP resolution, and brute-force banning with `event=ssh_auth_failed` `journald` logging.
  - IPv4-only DNS + `Dialer.Control` SSRF shield blocking loopback, private, link-local, multicast, and cloud metadata (`169.254.0.0/16`) CIDRs, plus abuse ports and optional BitTorrent peer-wire handshake / best-effort HTTP tracker (`/announce?info_hash=`) sniffing.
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
