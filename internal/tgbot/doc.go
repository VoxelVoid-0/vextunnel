// Package tgbot implements the optional, private-admin-only interactive
// Telegram management bot for VexTunnel using outbound long-polling.
//
// Security and architectural invariants:
//   - Outbound-only HTTPS polling (zero inbound listening ports).
//   - Strict IPv4 ("tcp4") SSRF-safe dialer with MPTCP disabled and redirects blocked.
//   - Fail-closed private-DM authorization gate executed prior to any dispatch.
//   - Zero os/exec, zero internal/sysops, and zero cyclic imports with adminapi/webadmin.
package tgbot
