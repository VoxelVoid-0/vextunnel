package security

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestIsBlockedIP(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		ip      netip.Addr
		blocked bool
	}{
		{name: "invalid", ip: netip.Addr{}, blocked: true},
		{name: "unspecified", ip: netip.MustParseAddr("0.0.0.0"), blocked: true},
		{name: "loopback", ip: netip.MustParseAddr("127.0.0.1"), blocked: true},
		{name: "loopback end", ip: netip.MustParseAddr("127.255.255.254"), blocked: true},
		{name: "rfc1918 10/8", ip: netip.MustParseAddr("10.0.0.1"), blocked: true},
		{name: "rfc1918 172.16/12", ip: netip.MustParseAddr("172.16.5.10"), blocked: true},
		{name: "rfc1918 192.168/16", ip: netip.MustParseAddr("192.168.1.1"), blocked: true},
		{name: "cgnat", ip: netip.MustParseAddr("100.64.0.1"), blocked: true},
		{name: "metadata link-local", ip: netip.MustParseAddr("169.254.169.254"), blocked: true},
		{name: "multicast", ip: netip.MustParseAddr("224.0.0.1"), blocked: true},
		{name: "reserved", ip: netip.MustParseAddr("240.0.0.1"), blocked: true},
		{name: "broadcast", ip: netip.MustParseAddr("255.255.255.255"), blocked: true},
		{name: "ipv4-mapped ipv6 loopback", ip: netip.MustParseAddr("::ffff:127.0.0.1"), blocked: true},
		{name: "ipv4-mapped ipv6 metadata", ip: netip.MustParseAddr("::ffff:169.254.169.254"), blocked: true},
		{name: "pure ipv6", ip: netip.MustParseAddr("2001:4860:4860::8888"), blocked: true},
		{name: "public ipv4 1.1.1.1", ip: netip.MustParseAddr("1.1.1.1"), blocked: false},
		{name: "public ipv4 8.8.8.8", ip: netip.MustParseAddr("8.8.8.8"), blocked: false},
		{name: "public ipv4-mapped", ip: netip.MustParseAddr("::ffff:8.8.8.8"), blocked: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := IsBlockedIP(tt.ip); got != tt.blocked {
				t.Errorf("IsBlockedIP(%v) = %v, want %v", tt.ip, got, tt.blocked)
			}
		})
	}
}

func TestSafeDialControl(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		network string
		addr    string
		wantErr error
	}{
		{name: "public tcp4 allowed", network: "tcp4", addr: "1.1.1.1:443"},
		{name: "public udp4 allowed", network: "udp4", addr: "8.8.8.8:53"},
		{name: "dual-stack tcp rejected", network: "tcp", addr: "1.1.1.1:443", wantErr: ErrInvalidTarget},
		{name: "tcp6 rejected", network: "tcp6", addr: "[2001:4860:4860::8888]:443", wantErr: ErrInvalidTarget},
		{name: "loopback blocked", network: "tcp4", addr: "127.0.0.1:8088", wantErr: ErrBlockedAddress},
		{name: "ipv4-mapped loopback blocked", network: "tcp4", addr: "[::ffff:127.0.0.1]:8088", wantErr: ErrBlockedAddress},
		{name: "metadata blocked", network: "tcp4", addr: "169.254.169.254:80", wantErr: ErrBlockedAddress},
		{name: "private 10/8 blocked", network: "tcp4", addr: "10.0.0.1:80", wantErr: ErrBlockedAddress},
		{name: "smtp 25 blocked", network: "tcp4", addr: "1.1.1.1:25", wantErr: ErrBlockedPort},
		{name: "smtp 465 blocked", network: "tcp4", addr: "1.1.1.1:465", wantErr: ErrBlockedPort},
		{name: "smtp 587 blocked", network: "tcp4", addr: "1.1.1.1:587", wantErr: ErrBlockedPort},
		{name: "smb 445 blocked", network: "tcp4", addr: "1.1.1.1:445", wantErr: ErrBlockedPort},
		{name: "telnet 23 blocked", network: "tcp4", addr: "1.1.1.1:23", wantErr: ErrBlockedPort},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := SafeDialControl(tt.network, tt.addr, nil)
			if tt.wantErr == nil && err != nil {
				t.Fatalf("SafeDialControl(%q, %q) unexpected error: %v", tt.network, tt.addr, err)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("SafeDialControl(%q, %q) error = %v, want %v", tt.network, tt.addr, err, tt.wantErr)
			}
		})
	}
}

func TestSafeDialerRejectsBlockedTargets(t *testing.T) {
	t.Parallel()

	d := NewSafeDialer(2 * time.Second)
	ctx := context.Background()

	tests := []struct {
		name    string
		network string
		addr    string
		wantErr error
	}{
		{name: "loopback", network: "tcp4", addr: "127.0.0.1:8088", wantErr: ErrBlockedAddress},
		{name: "metadata", network: "tcp4", addr: "169.254.169.254:80", wantErr: ErrBlockedAddress},
		{name: "private", network: "tcp", addr: "10.0.0.1:443", wantErr: ErrBlockedAddress},
		{name: "ipv4-mapped loopback", network: "tcp4", addr: "[::ffff:127.0.0.1]:8088", wantErr: ErrBlockedAddress},
		{name: "smtp 25", network: "tcp4", addr: "1.1.1.1:25", wantErr: ErrBlockedPort},
		{name: "smtp 587", network: "tcp4", addr: "1.1.1.1:587", wantErr: ErrBlockedPort},
		{name: "invalid tcp6 network", network: "tcp6", addr: "1.1.1.1:443", wantErr: ErrInvalidTarget},
		{name: "port zero", network: "tcp4", addr: "1.1.1.1:0", wantErr: ErrInvalidTarget},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			conn, err := d.DialContext(ctx, tt.network, tt.addr)
			if conn != nil {
				_ = conn.Close()
				t.Fatalf("expected nil conn for %s", tt.addr)
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("DialContext(%q, %q) error = %v, want %v", tt.network, tt.addr, err, tt.wantErr)
			}
		})
	}
}
