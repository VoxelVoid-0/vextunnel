package security

import (
	"net"
	"net/netip"
	"testing"
)

func TestCloudflareMatcherExtractClientIP(t *testing.T) {
	t.Parallel()

	m := DefaultCloudflareMatcher()

	tests := []struct {
		name       string
		remoteAddr net.Addr
		cfHeader   string
		wantIP     netip.Addr
		wantTrust  bool
	}{
		{
			name:       "trusted cloudflare edge trusts CF-Connecting-IP",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("104.16.12.34"), Port: 45123},
			cfHeader:   "203.0.113.42",
			wantIP:     netip.MustParseAddr("203.0.113.42"),
			wantTrust:  true,
		},
		{
			name:       "ipv4-mapped cloudflare peer still trusted",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("::ffff:172.64.5.6"), Port: 443},
			cfHeader:   " 198.51.100.7 ",
			wantIP:     netip.MustParseAddr("198.51.100.7"),
			wantTrust:  true,
		},
		{
			name:       "spoofed CF-Connecting-IP from non-cloudflare peer is rejected",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("198.51.100.99"), Port: 54321},
			cfHeader:   "1.2.3.4",
			wantIP:     netip.MustParseAddr("198.51.100.99"),
			wantTrust:  false,
		},
		{
			name:       "spoofed CF-Connecting-IP from loopback is rejected",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345},
			cfHeader:   "198.51.100.20",
			wantIP:     netip.MustParseAddr("127.0.0.1"),
			wantTrust:  false,
		},
		{
			name:       "cloudflare peer with empty header falls back to peer IP",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("104.24.1.2"), Port: 443},
			cfHeader:   "",
			wantIP:     netip.MustParseAddr("104.24.1.2"),
			wantTrust:  false,
		},
		{
			name:       "cloudflare peer with invalid header falls back to peer IP",
			remoteAddr: &net.TCPAddr{IP: net.ParseIP("104.24.1.2"), Port: 443},
			cfHeader:   "not-an-ip",
			wantIP:     netip.MustParseAddr("104.24.1.2"),
			wantTrust:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotIP, gotTrust := m.ExtractClientIP(tt.remoteAddr, tt.cfHeader)
			if gotIP != tt.wantIP || gotTrust != tt.wantTrust {
				t.Fatalf("ExtractClientIP(%v, %q) = (%v, %v), want (%v, %v)",
					tt.remoteAddr, tt.cfHeader, gotIP, gotTrust, tt.wantIP, tt.wantTrust)
			}
		})
	}
}
