package router

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// EgressDirect routes traffic directly through the host IPv4 network stack.
	EgressDirect = "direct"
	// EgressWARP is reserved for v2.12.0+ userspace WireGuard netstack egress.
	EgressWARP = "warp"
)

// ErrUnsupportedEgress indicates that a listener requested an egress backend
// that is not registered on the Router.
var ErrUnsupportedEgress = errors.New("router: unsupported outbound egress")

// UDPConn abstracts an unconnected IPv4 UDP socket using netip.AddrPort for
// zero-allocation datagram reads and writes. *net.UDPConn satisfies UDPConn
// directly with zero wrapper overhead on "direct" egress, while userspace
// netstack adapters can implement UDPConn cleanly in v2.12.0 ("warp").
type UDPConn interface {
	ReadFromUDPAddrPort(b []byte) (n int, addr netip.AddrPort, err error)
	WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (n int, err error)
	SetDeadline(t time.Time) error
	SetReadDeadline(t time.Time) error
	SetWriteDeadline(t time.Time) error
	LocalAddr() net.Addr
	Close() error
}

var _ UDPConn = (*net.UDPConn)(nil)

// Outbound abstracts an egress network stack ("direct" host network today;
// "warp" userspace WireGuard in v2.12.0). Policy/abuse checks run in Router
// above Outbound so every egress inherits identical port & P2P protections.
type Outbound interface {
	Name() string
	DialTCP(ctx context.Context, address string) (net.Conn, error)
	ListenUDP(ctx context.Context) (UDPConn, error)
}

// NormalizeEgress trims and lowercases raw, defaulting empty values to EgressDirect.
func NormalizeEgress(raw string) string {
	if e := strings.ToLower(strings.TrimSpace(raw)); e != "" {
		return e
	}
	return EgressDirect
}

type directOutbound struct {
	dialer Dialer
}

// NewDirectOutbound constructs the host-network IPv4 Outbound backed by dialer
// (defaulting to security.NewSafeDialer when dialer is nil).
func NewDirectOutbound(dialer Dialer) Outbound {
	if dialer == nil {
		dialer = security.NewSafeDialer(defaultDialTimeout)
	}
	return &directOutbound{dialer: dialer}
}

func (d *directOutbound) Name() string {
	return EgressDirect
}

func (d *directOutbound) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	return d.dialer.DialContext(ctx, "tcp4", address)
}

func (d *directOutbound) ListenUDP(ctx context.Context) (UDPConn, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, err
	}
	return conn, nil
}
