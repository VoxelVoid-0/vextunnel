package security

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

var defaultCloudflareIPv4CIDRs = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
}

// CloudflareMatcher checks whether an IP belongs to official Cloudflare IPv4
// edge ranges and safely resolves CF-Connecting-IP headers.
type CloudflareMatcher struct {
	prefixes []netip.Prefix
}

// DefaultCloudflareIPv4CIDRs returns a copy of Cloudflare's built-in IPv4 CIDR list.
func DefaultCloudflareIPv4CIDRs() []string {
	out := make([]string, len(defaultCloudflareIPv4CIDRs))
	copy(out, defaultCloudflareIPv4CIDRs)
	return out
}

// DefaultCloudflareMatcher returns a matcher initialized with Cloudflare's
// official IPv4 CIDR ranges.
func DefaultCloudflareMatcher() *CloudflareMatcher {
	m, err := NewCloudflareMatcherFromCIDRs(defaultCloudflareIPv4CIDRs)
	if err != nil {
		panic(fmt.Sprintf("security: invalid builtin Cloudflare CIDR: %v", err))
	}
	return m
}

// NewCloudflareMatcherFromCIDRs constructs a CloudflareMatcher from CIDR strings.
func NewCloudflareMatcherFromCIDRs(cidrs []string) (*CloudflareMatcher, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("security: parse CIDR %q: %w", raw, err)
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("security: expected IPv4 CIDR, got %q", raw)
		}
		prefixes = append(prefixes, p.Masked())
	}
	return &CloudflareMatcher{prefixes: prefixes}, nil
}

// Contains reports whether ip (unmapped if IPv4-mapped IPv6) falls within any
// configured Cloudflare IPv4 CIDR.
func (m *CloudflareMatcher) Contains(ip netip.Addr) bool {
	if m == nil {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return false
	}
	for _, p := range m.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// PeerIP extracts the remote IP address from a net.Addr, unmapping any
// IPv4-mapped IPv6 address. Returns an invalid netip.Addr if addr is nil or
// cannot be parsed.
func PeerIP(addr net.Addr) netip.Addr {
	if addr == nil {
		return netip.Addr{}
	}
	switch v := addr.(type) {
	case *net.TCPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap()
		}
	case *net.UDPAddr:
		if ip, ok := netip.AddrFromSlice(v.IP); ok {
			return ip.Unmap()
		}
	}
	if ap, err := netip.ParseAddrPort(addr.String()); err == nil {
		return ap.Addr().Unmap()
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			return ip.Unmap()
		}
	}
	if ip, err := netip.ParseAddr(addr.String()); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}

// ExtractClientIP returns the real client IP for an ingress connection.
// CF-Connecting-IP is trusted ONLY if remoteAddr belongs to Cloudflare's IPv4
// CIDRs and the header value is a valid IP address. The boolean reports whether
// CF-Connecting-IP was trusted.
func (m *CloudflareMatcher) ExtractClientIP(remoteAddr net.Addr, cfConnectingIP string) (netip.Addr, bool) {
	peer := PeerIP(remoteAddr)
	if !peer.IsValid() || !m.Contains(peer) {
		return peer, false
	}
	trimmed := strings.TrimSpace(cfConnectingIP)
	if trimmed == "" {
		return peer, false
	}
	hdrIP, err := netip.ParseAddr(trimmed)
	if err != nil {
		return peer, false
	}
	hdrIP = hdrIP.Unmap()
	if !hdrIP.IsValid() {
		return peer, false
	}
	return hdrIP, true
}
