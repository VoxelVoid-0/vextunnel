package warp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const inTunnelDNSTimeout = 3 * time.Second

var defaultInTunnelDNS = []string{"1.1.1.1:53", "1.0.0.1:53"}

var (
	_ router.Outbound = (*WarpOutbound)(nil)
	_ router.UDPConn  = (*warpUDPConn)(nil)
)

// WarpOutbound implements router.Outbound over the Manager's active userspace
// WireGuard netstack singleton with strict pre-dial SSRF and abuse-port guards.
type WarpOutbound struct {
	mgr *Manager
}

// Name returns router.EgressWARP ("warp").
func (o *WarpOutbound) Name() string {
	return router.EgressWARP
}

// DialTCP validates port and destination IPv4 (resolving hostnames inside the
// WARP tunnel via 1.1.1.1/1.0.0.1) before dialing the literal IPv4 over tnet.
func (o *WarpOutbound) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", security.ErrInvalidTarget, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("%w: invalid port %q", security.ErrInvalidTarget, portStr)
	}
	port := uint16(portNum)
	if security.IsBlockedPort(port) {
		return nil, fmt.Errorf("%w: %d", security.ErrBlockedPort, port)
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return nil, fmt.Errorf("%w: empty host", security.ErrInvalidTarget)
	}

	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		ip = ip.Unmap()
		if !ip.Is4() || security.IsBlockedIP(ip) {
			return nil, fmt.Errorf("%w: %s", security.ErrBlockedAddress, ip)
		}
		inst := o.activeInstance()
		if inst == nil {
			return nil, ErrUnavailable
		}
		literal := netip.AddrPortFrom(ip, port).String()
		return inst.tnet.DialContext(ctx, "tcp4", literal)
	}

	inst := o.activeInstance()
	if inst == nil {
		return nil, ErrUnavailable
	}
	dstIP, err := inst.lookupIPv4(ctx, host)
	if err != nil {
		return nil, err
	}
	literal := netip.AddrPortFrom(dstIP, port).String()
	return inst.tnet.DialContext(ctx, "tcp4", literal)
}

// ListenUDP opens an unconnected IPv4 UDP endpoint inside the WARP netstack
// wrapped with pre-send SSRF/port guards and safe receive IPv4 validation.
func (o *WarpOutbound) ListenUDP(ctx context.Context) (router.UDPConn, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	inst := o.activeInstance()
	if inst == nil {
		return nil, ErrUnavailable
	}
	ip4 := inst.localIP.As4()
	uconn, err := inst.tnet.ListenUDP(&net.UDPAddr{IP: net.IP(ip4[:]), Port: 0})
	if err != nil {
		return nil, err
	}
	return &warpUDPConn{conn: uconn}, nil
}

func (o *WarpOutbound) activeInstance() *tunnelInstance {
	if o == nil || o.mgr == nil {
		return nil
	}
	return o.mgr.activeInstance()
}

func newInTunnelResolver(inst *tunnelInstance) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
			idx := inst.dnsIdx.Add(1) - 1
			server := inst.dnsServers[idx%uint64(len(inst.dnsServers))]
			proto := "udp4"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp4"
			}
			return inst.tnet.DialContext(dctx, proto, server)
		},
	}
}

func (inst *tunnelInstance) lookupIPv4(ctx context.Context, host string) (netip.Addr, error) {
	lookupCtx, cancel := context.WithTimeout(ctx, inTunnelDNSTimeout)
	defer cancel()

	addrs, err := inst.resolver.LookupNetIP(lookupCtx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	sawBlocked := false
	for _, raw := range addrs {
		ip := raw.Unmap()
		if !ip.IsValid() || !ip.Is4() {
			continue
		}
		if security.IsBlockedIP(ip) {
			sawBlocked = true
			continue
		}
		return ip, nil
	}
	if sawBlocked {
		return netip.Addr{}, fmt.Errorf("%w: %s", security.ErrBlockedAddress, host)
	}
	return netip.Addr{}, fmt.Errorf("%w: no valid IPv4 address for %q", security.ErrInvalidTarget, host)
}

type warpUDPConn struct {
	conn   *gonet.UDPConn
	closed atomic.Bool
}

func (c *warpUDPConn) ReadFromUDPAddrPort(b []byte) (int, netip.AddrPort, error) {
	for {
		if c.closed.Load() {
			return 0, netip.AddrPort{}, &net.OpError{Op: "read", Net: "udp4", Err: net.ErrClosed}
		}
		n, rawAddr, err := c.conn.ReadFrom(b)
		if err != nil {
			return 0, netip.AddrPort{}, c.normalizeErr("read", err)
		}
		ua, ok := rawAddr.(*net.UDPAddr)
		if !ok || ua == nil || ua.Port <= 0 || ua.Port > 65535 {
			continue
		}
		ip, ok := netip.AddrFromSlice(ua.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || security.IsBlockedIP(ip) {
			continue
		}
		return n, netip.AddrPortFrom(ip, uint16(ua.Port)), nil
	}
}

func (c *warpUDPConn) WriteToUDPAddrPort(b []byte, addr netip.AddrPort) (int, error) {
	if c.closed.Load() {
		return 0, &net.OpError{Op: "write", Net: "udp4", Err: net.ErrClosed}
	}
	ip := addr.Addr().Unmap()
	if err := security.ValidateUDPTarget(ip, addr.Port()); err != nil {
		return 0, err
	}
	ip4 := ip.As4()
	n, err := c.conn.WriteTo(b, &net.UDPAddr{
		IP:   net.IP(ip4[:]),
		Port: int(addr.Port()),
	})
	if err != nil {
		return n, c.normalizeErr("write", err)
	}
	return n, nil
}

func (c *warpUDPConn) SetDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.SetDeadline(t)
}

func (c *warpUDPConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.SetReadDeadline(t)
}

func (c *warpUDPConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.conn.SetWriteDeadline(t)
}

func (c *warpUDPConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *warpUDPConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	_ = c.conn.SetDeadline(time.Now())
	return c.conn.Close()
}

func (c *warpUDPConn) normalizeErr(op string, err error) error {
	if c.closed.Load() || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return &net.OpError{Op: op, Net: "udp4", Err: net.ErrClosed}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return &net.OpError{Op: op, Net: "udp4", Err: os.ErrDeadlineExceeded}
	}
	return err
}
