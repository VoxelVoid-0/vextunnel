package router

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultDialTimeout         = 10 * time.Second
	defaultIdleTimeout         = 300 * time.Second
	defaultWriteTimeout        = 30 * time.Second
	defaultUplinkOnlyTimeout   = 5 * time.Second
	defaultDownlinkOnlyTimeout = 10 * time.Second
	relayBufferSize            = 32 * 1024
)

// Dialer abstracts outbound IPv4 TCP dialing (production uses security.SafeDialer).
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// Options configures an outbound Router.
type Options struct {
	Dialer              Dialer
	DialTimeout         time.Duration
	IdleTimeout         time.Duration
	WriteTimeout        time.Duration
	UplinkOnlyTimeout   time.Duration
	DownlinkOnlyTimeout time.Duration
	BlockTorrent        bool
}

// Router coordinates outbound dialing, anti-abuse/BitTorrent policy checks, and
// half-closed TCP stream relaying between sshserver/vless and security.
type Router struct {
	dialer              Dialer
	policy              Policy
	dialTimeout         time.Duration
	idleTimeout         time.Duration
	writeTimeout        time.Duration
	uplinkOnlyTimeout   time.Duration
	downlinkOnlyTimeout time.Duration
	bufPool             sync.Pool
}

// New constructs a Router with SSRF-guarded IPv4 dialing and configured policy.
func New(opts Options) *Router {
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	writeTimeout := opts.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultWriteTimeout
	}
	uplinkOnlyTimeout := opts.UplinkOnlyTimeout
	if uplinkOnlyTimeout <= 0 {
		uplinkOnlyTimeout = defaultUplinkOnlyTimeout
	}
	downlinkOnlyTimeout := opts.DownlinkOnlyTimeout
	if downlinkOnlyTimeout <= 0 {
		downlinkOnlyTimeout = defaultDownlinkOnlyTimeout
	}
	dialer := opts.Dialer
	if dialer == nil {
		dialer = security.NewSafeDialer(dialTimeout)
	}
	return &Router{
		dialer:              dialer,
		policy:              Policy{BlockTorrent: opts.BlockTorrent},
		dialTimeout:         dialTimeout,
		idleTimeout:         idleTimeout,
		writeTimeout:        writeTimeout,
		uplinkOnlyTimeout:   uplinkOnlyTimeout,
		downlinkOnlyTimeout: downlinkOnlyTimeout,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, relayBufferSize)
				return &b
			},
		},
	}
}

// DialContext enforces outbound TCP port/P2P policies and dials target via
// the underlying IPv4 SSRF-guarded Dialer.
func (r *Router) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp4" && network != "tcp" {
		return nil, fmt.Errorf("%w: unsupported network %q", security.ErrInvalidTarget, network)
	}
	_, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", security.ErrInvalidTarget, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("%w: invalid port %q", security.ErrInvalidTarget, portStr)
	}
	if err := r.policy.CheckTCPPort(uint16(portNum)); err != nil {
		return nil, err
	}
	return r.dialer.DialContext(ctx, "tcp4", address)
}

// ValidateUDPTarget validates outbound UDPGW destinations against SSRF,
// amplification, and optional BitTorrent port policies without heap allocations.
func (r *Router) ValidateUDPTarget(ip netip.Addr, port uint16) error {
	return r.policy.CheckUDPTarget(ip, port)
}

// BlockTorrent reports whether BitTorrent port and handshake blocking is active.
func (r *Router) BlockTorrent() bool {
	return r.policy.BlockTorrent
}
