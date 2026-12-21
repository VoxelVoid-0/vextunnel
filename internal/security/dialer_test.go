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
		{name: "udp amp 19 blocked", network: "udp4", addr: "1.1.1.1:19", wantErr: ErrBlockedPort},
		{name: "udp amp 161 blocked", network: "udp4", addr: "1.1.1.1:161", wantErr: ErrBlockedPort},
		{name: "udp amp 1900 blocked", network: "udp4", addr: "1.1.1.1:1900", wantErr: ErrBlockedPort},
		{name: "udp amp 11211 blocked", network: "udp4", addr: "1.1.1.1:11211", wantErr: ErrBlockedPort},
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

func TestValidateUDPTarget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		ip      netip.Addr
		port    uint16
		wantErr error
	}{
		{name: "public dns allowed", ip: netip.MustParseAddr("1.1.1.1"), port: 53},
		{name: "public https/quic allowed", ip: netip.MustParseAddr("8.8.8.8"), port: 443},
		{name: "ipv4-mapped public allowed", ip: netip.MustParseAddr("::ffff:8.8.4.4"), port: 53},
		{name: "invalid addr", ip: netip.Addr{}, port: 53, wantErr: ErrBlockedAddress},
		{name: "unspecified", ip: netip.MustParseAddr("0.0.0.0"), port: 53, wantErr: ErrBlockedAddress},
		{name: "loopback", ip: netip.MustParseAddr("127.0.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "rfc1918 10", ip: netip.MustParseAddr("10.0.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "cgnat", ip: netip.MustParseAddr("100.64.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "metadata", ip: netip.MustParseAddr("169.254.169.254"), port: 80, wantErr: ErrBlockedAddress},
		{name: "rfc1918 172", ip: netip.MustParseAddr("172.16.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "rfc1918 192", ip: netip.MustParseAddr("192.168.1.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "multicast", ip: netip.MustParseAddr("224.0.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "reserved", ip: netip.MustParseAddr("240.0.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "broadcast", ip: netip.MustParseAddr("255.255.255.255"), port: 53, wantErr: ErrBlockedAddress},
		{name: "ipv4-mapped loopback", ip: netip.MustParseAddr("::ffff:127.0.0.1"), port: 53, wantErr: ErrBlockedAddress},
		{name: "pure ipv6", ip: netip.MustParseAddr("2001:4860:4860::8888"), port: 53, wantErr: ErrBlockedAddress},
		{name: "port 0", ip: netip.MustParseAddr("1.1.1.1"), port: 0, wantErr: ErrBlockedPort},
		{name: "telnet 23", ip: netip.MustParseAddr("1.1.1.1"), port: 23, wantErr: ErrBlockedPort},
		{name: "smtp 25", ip: netip.MustParseAddr("1.1.1.1"), port: 25, wantErr: ErrBlockedPort},
		{name: "rpc 135", ip: netip.MustParseAddr("1.1.1.1"), port: 135, wantErr: ErrBlockedPort},
		{name: "netbios 137", ip: netip.MustParseAddr("1.1.1.1"), port: 137, wantErr: ErrBlockedPort},
		{name: "netbios 139", ip: netip.MustParseAddr("1.1.1.1"), port: 139, wantErr: ErrBlockedPort},
		{name: "smb 445", ip: netip.MustParseAddr("1.1.1.1"), port: 445, wantErr: ErrBlockedPort},
		{name: "smtps 465", ip: netip.MustParseAddr("1.1.1.1"), port: 465, wantErr: ErrBlockedPort},
		{name: "submission 587", ip: netip.MustParseAddr("1.1.1.1"), port: 587, wantErr: ErrBlockedPort},
		{name: "alt smtp 2525", ip: netip.MustParseAddr("1.1.1.1"), port: 2525, wantErr: ErrBlockedPort},
		{name: "chargen 19", ip: netip.MustParseAddr("1.1.1.1"), port: 19, wantErr: ErrBlockedPort},
		{name: "snmp 161", ip: netip.MustParseAddr("1.1.1.1"), port: 161, wantErr: ErrBlockedPort},
		{name: "ssdp 1900", ip: netip.MustParseAddr("1.1.1.1"), port: 1900, wantErr: ErrBlockedPort},
		{name: "memcached 11211", ip: netip.MustParseAddr("1.1.1.1"), port: 11211, wantErr: ErrBlockedPort},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateUDPTarget(tt.ip, tt.port)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ValidateUDPTarget(%v, %d) error = %v, want %v", tt.ip, tt.port, err, tt.wantErr)
			}
		})
	}
}

func TestValidateUDPTargetZeroAllocs(t *testing.T) {
	pubIP := netip.MustParseAddr("1.1.1.1")
	privIP := netip.MustParseAddr("10.0.0.1")

	if allocs := testing.AllocsPerRun(100, func() {
		_ = ValidateUDPTarget(pubIP, 53)
	}); allocs != 0 {
		t.Fatalf("ValidateUDPTarget(allow) allocs = %v, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_ = ValidateUDPTarget(privIP, 53)
	}); allocs != 0 {
		t.Fatalf("ValidateUDPTarget(block addr) allocs = %v, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() {
		_ = ValidateUDPTarget(pubIP, 1900)
	}); allocs != 0 {
		t.Fatalf("ValidateUDPTarget(block port) allocs = %v, want 0", allocs)
	}
}

func TestSafeDialerKeepAliveConfig(t *testing.T) {
	t.Parallel()

	d := NewSafeDialer(5 * time.Second)
	ka := d.dialer.KeepAliveConfig
	if !ka.Enable || ka.Idle != 30*time.Second || ka.Interval != 15*time.Second || ka.Count != 4 {
		t.Fatalf("SafeDialer KeepAliveConfig = %+v, want Enable=true Idle=30s Interval=15s Count=4", ka)
	}
}
