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
	Outbounds           map[string]Outbound
	DialTimeout         time.Duration
	IdleTimeout         time.Duration
	WriteTimeout        time.Duration
	UplinkOnlyTimeout   time.Duration
	DownlinkOnlyTimeout time.Duration
	BlockTorrent        bool
	ExtraBlockedPorts   []int
}

// Router coordinates outbound dialing, anti-abuse/BitTorrent policy checks, and
// half-closed TCP stream relaying between sshserver/vless and security.
type Router struct {
	outboundsMu         sync.RWMutex
	outbounds           map[string]Outbound
	hostRouterMu        sync.RWMutex
	userHostRouter      func(inboundEgress, userEgressMode, host string) string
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

	outbounds := make(map[string]Outbound, len(opts.Outbounds)+1)
	for rawName, ob := range opts.Outbounds {
		if ob == nil {
			continue
		}
		outbounds[NormalizeEgress(rawName)] = ob
	}
	if outbounds[EgressDirect] == nil {
		dialer := opts.Dialer
		if dialer == nil {
			dialer = security.NewSafeDialer(dialTimeout)
		}
		outbounds[EgressDirect] = NewDirectOutbound(dialer)
	}

	return &Router{
		outbounds:           outbounds,
		policy:              NewPolicy(opts.BlockTorrent, opts.ExtraBlockedPorts),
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

// RegisterOutbound registers or replaces an Outbound backend for egress.
// Passing a nil Outbound removes the registration for that egress key.
func (r *Router) RegisterOutbound(egress string, ob Outbound) {
	key := NormalizeEgress(egress)
	r.outboundsMu.Lock()
	defer r.outboundsMu.Unlock()
	if ob == nil {
		delete(r.outbounds, key)
		return
	}
	r.outbounds[key] = ob
}

// SetHostRouter installs an optional dynamic egress resolver callback used to
// resolve effective egress from the requested egress and destination host.
// Passing nil clears the callback.
func (r *Router) SetHostRouter(fn func(egress, host string) string) {
	r.hostRouterMu.Lock()
	if fn == nil {
		r.userHostRouter = nil
	} else {
		r.userHostRouter = func(inboundEgress, _ string, host string) string {
			return fn(inboundEgress, host)
		}
	}
	r.hostRouterMu.Unlock()
}

// SetUserHostRouter installs a user-aware dynamic egress resolver callback.
// Passing nil clears the callback.
func (r *Router) SetUserHostRouter(fn func(inboundEgress, userEgressMode, host string) string) {
	r.hostRouterMu.Lock()
	r.userHostRouter = fn
	r.hostRouterMu.Unlock()
}

// ResolveUserEgress returns the effective normalized egress backend for
// inboundEgress, userEgressMode, and host using the installed resolver, if any.
func (r *Router) ResolveUserEgress(inboundEgress, userEgressMode, host string) string {
	req := NormalizeEgress(inboundEgress)
	r.hostRouterMu.RLock()
	fn := r.userHostRouter
	r.hostRouterMu.RUnlock()
	if fn == nil {
		return req
	}
	return NormalizeEgress(fn(req, userEgressMode, host))
}

// ResolveEgress returns the effective normalized egress backend for
// requestedEgress and host using the installed resolver, if any.
func (r *Router) ResolveEgress(requestedEgress, host string) string {
	return r.ResolveUserEgress(requestedEgress, "", host)
}

func (r *Router) lookupOutbound(egress string) (Outbound, error) {
	key := NormalizeEgress(egress)
	r.outboundsMu.RLock()
	ob := r.outbounds[key]
	r.outboundsMu.RUnlock()
	if ob == nil {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedEgress, key)
	}
	return ob, nil
}

// DialTCPForUser enforces outbound TCP port/P2P policies, resolves effective
// egress once with user context, and dials address over that outbound backend.
func (r *Router) DialTCPForUser(ctx context.Context, inboundEgress, userEgressMode, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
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
	effectiveEgress := r.ResolveUserEgress(inboundEgress, userEgressMode, host)
	ob, err := r.lookupOutbound(effectiveEgress)
	if err != nil {
		return nil, err
	}
	return ob.DialTCP(ctx, address)
}

// DialTCP enforces outbound TCP port/P2P policies and dials address over the
// selected egress backend.
func (r *Router) DialTCP(ctx context.Context, egress, address string) (net.Conn, error) {
	return r.DialTCPForUser(ctx, egress, "", address)
}

// DialContext enforces outbound TCP port/P2P policies and dials target via
// the default "direct" IPv4 SSRF-guarded Outbound.
func (r *Router) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp4" && network != "tcp" {
		return nil, fmt.Errorf("%w: unsupported network %q", security.ErrInvalidTarget, network)
	}
	return r.DialTCP(ctx, EgressDirect, address)
}

// ListenUDPResolved opens an unconnected IPv4 UDP socket directly on
// effectiveEgress without re-running dynamic host/user egress resolution.
func (r *Router) ListenUDPResolved(ctx context.Context, effectiveEgress string) (UDPConn, error) {
	ob, err := r.lookupOutbound(effectiveEgress)
	if err != nil {
		return nil, err
	}
	return ob.ListenUDP(ctx)
}

// ListenUDPForUser resolves effective egress once with user/host context and
// opens an unconnected IPv4 UDP socket on that outbound backend.
func (r *Router) ListenUDPForUser(ctx context.Context, inboundEgress, userEgressMode, host string) (UDPConn, error) {
	effectiveEgress := r.ResolveUserEgress(inboundEgress, userEgressMode, host)
	return r.ListenUDPResolved(ctx, effectiveEgress)
}

// ListenUDP opens an unconnected IPv4 UDP socket on the selected egress backend.
func (r *Router) ListenUDP(ctx context.Context, egress string) (UDPConn, error) {
	return r.ListenUDPForUser(ctx, egress, "", "")
}

// ValidateUDPTarget validates outbound UDP destinations against SSRF,
// amplification, optional BitTorrent port, and extra blocked port policies
// without heap allocations.
func (r *Router) ValidateUDPTarget(ip netip.Addr, port uint16) error {
	return r.policy.CheckUDPTarget(ip, port)
}

// ValidateUDPPayload validates an outbound UDP datagram payload against
// deterministic BitTorrent UDP control signatures without heap allocations.
func (r *Router) ValidateUDPPayload(payload []byte) error {
	return r.policy.CheckUDPPayload(payload)
}

// BlockTorrent reports whether BitTorrent port and handshake blocking is active.
func (r *Router) BlockTorrent() bool {
	return r.policy.BlockTorrent
}
