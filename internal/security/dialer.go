package security

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

var (
	// ErrBlockedAddress indicates the target IP falls into a forbidden or non-IPv4 range.
	ErrBlockedAddress = errors.New("security: blocked target IP address")
	// ErrBlockedPort indicates the target TCP port is blocked by anti-abuse policy.
	ErrBlockedPort = errors.New("security: blocked target port")
	// ErrBlockedTorrent indicates BitTorrent/P2P traffic was blocked by policy.
	ErrBlockedTorrent = errors.New("security: blocked torrent/p2p traffic")
	// ErrInvalidTarget indicates an invalid network, host, or port specification.
	ErrInvalidTarget = errors.New("security: invalid target address")

	// Pre-allocated zero-alloc joined sentinel for UDP torrent-port rejections.
	errBlockedTorrentPort = errors.Join(ErrBlockedPort, ErrBlockedTorrent)
)

var blockedIPv4CIDRs = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),          // Unspecified / "this" network
	netip.MustParsePrefix("10.0.0.0/8"),         // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),        // Loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // Link-local & cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),      // RFC 1918 private
	netip.MustParsePrefix("192.168.0.0/16"),     // RFC 1918 private
	netip.MustParsePrefix("224.0.0.0/4"),        // Multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // Reserved / future use
	netip.MustParsePrefix("255.255.255.255/32"), // Limited broadcast
}

var blockedAbusePorts = map[uint16]struct{}{
	23:   {}, // Telnet
	25:   {}, // SMTP
	135:  {}, // RPC / NetBIOS
	136:  {},
	137:  {},
	138:  {},
	139:  {},
	445:  {}, // SMB
	465:  {}, // SMTPS
	587:  {}, // SMTP submission
	2525: {}, // Alternate SMTP
}

var fastIPv4DNSServers = []string{"1.1.1.1:53", "8.8.8.8:53"}

// IsBlockedIP reports whether ip (after unmapping IPv4-mapped IPv6) is invalid,
// non-IPv4, or falls within any blocked private/loopback/metadata/multicast CIDR.
func IsBlockedIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return true
	}
	for _, prefix := range blockedIPv4CIDRs {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// IsBlockedPort reports whether port is zero or in the outbound anti-abuse blocklist.
func IsBlockedPort(port uint16) bool {
	if port == 0 {
		return true
	}
	_, blocked := blockedAbusePorts[port]
	return blocked
}

// IsBlockedUDPPort reports whether port is zero, in the general abuse blocklist,
// or a well-known UDP amplification abuse port.
func IsBlockedUDPPort(port uint16) bool {
	if IsBlockedPort(port) {
		return true
	}
	switch port {
	case 19, 161, 1900, 11211:
		return true
	default:
		return false
	}
}

// IsTorrentPort reports whether port is a classic BitTorrent/P2P port
// (6881-6889 or tracker port 6969).
func IsTorrentPort(port uint16) bool {
	return (port >= 6881 && port <= 6889) || port == 6969
}

// ValidateUDPTarget performs a zero-allocation IPv4 SSRF and anti-abuse port
// check for an outbound UDPGW datagram destination.
func ValidateUDPTarget(ip netip.Addr, port uint16) error {
	if IsBlockedIP(ip) {
		return ErrBlockedAddress
	}
	if IsBlockedUDPPort(port) {
		return ErrBlockedPort
	}
	return nil
}

// ValidateUDPTargetWithPolicy performs a zero-allocation IPv4 SSRF, anti-abuse
// port, and optional BitTorrent port check for an outbound UDPGW destination.
func ValidateUDPTargetWithPolicy(ip netip.Addr, port uint16, blockTorrent bool) error {
	if err := ValidateUDPTarget(ip, port); err != nil {
		return err
	}
	if blockTorrent && IsTorrentPort(port) {
		return errBlockedTorrentPort
	}
	return nil
}

// SafeDialControl enforces IPv4-only sockets, SSRF CIDR blocking, and abuse-port
// blocking at socket connection time to prevent DNS-rebinding/TOCTOU bypasses.
func SafeDialControl(network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "udp4" {
		return fmt.Errorf("%w: unsupported network %q", ErrInvalidTarget, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	if IsBlockedIP(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlockedAddress, ap.Addr().Unmap())
	}
	portBlocked := IsBlockedPort(ap.Port())
	if network == "udp4" {
		portBlocked = IsBlockedUDPPort(ap.Port())
	}
	if portBlocked {
		return fmt.Errorf("%w: %d", ErrBlockedPort, ap.Port())
	}
	return nil
}

// SafeDialer performs IPv4-only TCP dials with MPTCP disabled and Dialer.Control
// SSRF/anti-abuse enforcement.
type SafeDialer struct {
	dialer *net.Dialer
}

// NewSafeDialer constructs a SafeDialer using an IPv4-only DNS resolver and
// SafeDialControl.
func NewSafeDialer(timeout time.Duration) *SafeDialer {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	var dnsIdx atomic.Uint64
	dnsDialer := &net.Dialer{
		Timeout: 3 * time.Second,
	}
	dnsDialer.SetMultipathTCP(false)

	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			idx := dnsIdx.Add(1) - 1
			server := fastIPv4DNSServers[idx%uint64(len(fastIPv4DNSServers))]
			return dnsDialer.DialContext(ctx, "udp4", server)
		},
	}

	d := &net.Dialer{
		Timeout: timeout,
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     30 * time.Second,
			Interval: 15 * time.Second,
			Count:    4,
		},
		Control:  SafeDialControl,
		Resolver: resolver,
	}
	d.SetMultipathTCP(false)

	return &SafeDialer{dialer: d}
}

// DialContext validates the target address and connects strictly over tcp4.
func (s *SafeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp4" && network != "tcp" {
		return nil, fmt.Errorf("%w: unsupported network %q", ErrInvalidTarget, network)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTarget, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("%w: invalid port %q", ErrInvalidTarget, portStr)
	}
	if IsBlockedPort(uint16(portNum)) {
		return nil, fmt.Errorf("%w: %d", ErrBlockedPort, portNum)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, ip.Unmap())
		}
		// Normalize IPv4-mapped IPv6 literals to plain IPv4 before dialing tcp4.
		address = netip.AddrPortFrom(ip.Unmap(), uint16(portNum)).String()
	}
	return s.dialer.DialContext(ctx, "tcp4", address)
}

// LookupIPv4 resolves host strictly over IPv4 within a 3s timeout and returns
// the first unmapped IPv4 address that passes !IsBlockedIP.
func (s *SafeDialer) LookupIPv4(ctx context.Context, host string) (netip.Addr, error) {
	host = strings.TrimSpace(host)
	if host == "" || s == nil || s.dialer == nil || s.dialer.Resolver == nil {
		return netip.Addr{}, fmt.Errorf("%w: invalid host or dialer", ErrInvalidTarget)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if IsBlockedIP(ip) {
			return netip.Addr{}, fmt.Errorf("%w: %s", ErrBlockedAddress, ip)
		}
		return ip, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	addrs, err := s.dialer.Resolver.LookupNetIP(lookupCtx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}

	sawBlocked := false
	for _, raw := range addrs {
		ip := raw.Unmap()
		if !ip.IsValid() || !ip.Is4() {
			continue
		}
		if IsBlockedIP(ip) {
			sawBlocked = true
			continue
		}
		return ip, nil
	}
	if sawBlocked {
		return netip.Addr{}, fmt.Errorf("%w: %s", ErrBlockedAddress, host)
	}
	return netip.Addr{}, fmt.Errorf("%w: no valid IPv4 address for %q", ErrInvalidTarget, host)
}
