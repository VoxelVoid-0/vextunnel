package warp

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

var (
	_ conn.Bind     = (*ipv4ReservedBind)(nil)
	_ conn.Endpoint = (*ipv4Endpoint)(nil)
)

// ipv4Endpoint is an IPv4-only WireGuard peer endpoint for ipv4ReservedBind.
type ipv4Endpoint struct {
	dst netip.AddrPort
}

func (e *ipv4Endpoint) ClearSrc()           {}
func (e *ipv4Endpoint) SrcToString() string { return "" }
func (e *ipv4Endpoint) DstToString() string { return e.dst.String() }
func (e *ipv4Endpoint) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *ipv4Endpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (e *ipv4Endpoint) DstToBytes() []byte {
	b, _ := e.dst.MarshalBinary()
	return b
}

// ipv4ReservedBind implements wireguard-go's conn.Bind using a single "udp4"
// socket with zero AF_INET6, zero AF_NETLINK, and zero SO_MARK syscalls.
// It stamps Cloudflare WARP's 3-byte reserved header on outbound WireGuard
// packets (types 1..4) and zeroes those 3 bytes on inbound packets.
type ipv4ReservedBind struct {
	mu            sync.Mutex
	udpConn       *net.UDPConn
	reserved      [3]byte
	allowLoopback bool // unexported test-only hook for hermetic loopback tests
}

func newIPv4ReservedBind(reserved [3]byte) *ipv4ReservedBind {
	return &ipv4ReservedBind{reserved: reserved}
}

func (b *ipv4ReservedBind) isAllowedPeerIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return false
	}
	if b.allowLoopback && ip.IsLoopback() {
		return true
	}
	return !security.IsBlockedIP(ip)
}

func (b *ipv4ReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udpConn != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}

	// Strictly AF_INET ("udp4") — satisfies RestrictAddressFamilies=AF_INET AF_UNIX.
	uc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(port)})
	if err != nil {
		return nil, 0, err
	}
	la, ok := uc.LocalAddr().(*net.UDPAddr)
	if !ok || la == nil {
		_ = uc.Close()
		return nil, 0, fmt.Errorf("warp: unexpected local addr type %T", uc.LocalAddr())
	}
	b.udpConn = uc
	return []conn.ReceiveFunc{b.makeReceiveFunc(uc)}, uint16(la.Port), nil
}

func (b *ipv4ReservedBind) makeReceiveFunc(uc *net.UDPConn) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(packets) == 0 || len(sizes) == 0 || len(eps) == 0 {
			return 0, nil
		}
		for {
			n, ap, err := uc.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			ip := ap.Addr().Unmap()
			if !b.isAllowedPeerIP(ip) || ap.Port() == 0 {
				continue
			}
			if n >= 4 && packets[0][0] >= 1 && packets[0][0] <= 4 {
				packets[0][1] = 0
				packets[0][2] = 0
				packets[0][3] = 0
			}
			sizes[0] = n
			eps[0] = &ipv4Endpoint{dst: netip.AddrPortFrom(ip, ap.Port())}
			return 1, nil
		}
	}
}

func (b *ipv4ReservedBind) Close() error {
	b.mu.Lock()
	uc := b.udpConn
	b.udpConn = nil
	b.mu.Unlock()
	if uc == nil {
		return nil
	}
	return uc.Close()
}

// SetMark is a deliberate no-op to avoid SO_MARK (requires CAP_NET_ADMIN).
func (b *ipv4ReservedBind) SetMark(uint32) error {
	return nil
}

func (b *ipv4ReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	v4ep, ok := ep.(*ipv4Endpoint)
	if !ok || v4ep == nil {
		return conn.ErrWrongEndpointType
	}
	if !b.isAllowedPeerIP(v4ep.dst.Addr()) || v4ep.dst.Port() == 0 {
		return fmt.Errorf("%w: %s", security.ErrBlockedAddress, v4ep.dst.Addr())
	}

	b.mu.Lock()
	uc := b.udpConn
	b.mu.Unlock()
	if uc == nil {
		return net.ErrClosed
	}

	for _, pkt := range bufs {
		if len(pkt) == 0 {
			continue
		}
		if len(pkt) >= 4 && pkt[0] >= 1 && pkt[0] <= 4 {
			pkt[1] = b.reserved[0]
			pkt[2] = b.reserved[1]
			pkt[3] = b.reserved[2]
		}
		if _, err := uc.WriteToUDPAddrPort(pkt, v4ep.dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *ipv4ReservedBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(s))
	if err != nil {
		return nil, fmt.Errorf("warp: parse endpoint %q: %w", s, err)
	}
	ip := ap.Addr().Unmap()
	if !b.isAllowedPeerIP(ip) {
		return nil, fmt.Errorf("%w: %s", security.ErrBlockedAddress, ip)
	}
	if ap.Port() == 0 {
		return nil, fmt.Errorf("%w: endpoint port must be non-zero", security.ErrInvalidTarget)
	}
	return &ipv4Endpoint{dst: netip.AddrPortFrom(ip, ap.Port())}, nil
}

func (b *ipv4ReservedBind) BatchSize() int {
	return 1
}
