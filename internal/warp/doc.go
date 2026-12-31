// Package warp implements pure-Go userspace WireGuard Cloudflare WARP egress
// ("warp") built on wireguard-go and gVisor netstack.
//
// Security and sandbox invariants:
//   - Strict IPv4-only outer bind ("udp4"): zero AF_INET6, zero AF_NETLINK,
//     zero SO_MARK, and zero os/exec calls.
//   - Pre-dial SSRF and abuse-port enforcement above gVisor netstack on both
//     TCP (with in-tunnel IPv4 DNS resolution) and UDP targets.
//   - Fail-closed policy: traffic routed to "warp" never falls back to direct.
//   - Lazy singleton lifecycle: 0 MiB heap, 0 goroutines, and 0 sockets while
//     disabled or unconfigured.
package warp
