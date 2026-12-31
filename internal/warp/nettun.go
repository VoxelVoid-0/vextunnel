package warp

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const netTunNICID tcpip.NICID = 1

// ipv4NetTUN bridges wireguard-go's tun.Device to an IPv4-only gVisor netstack
// using gvisor.dev/gvisor@go's modern netip-based tcpip API with race-free close.
type ipv4NetTUN struct {
	ep           *channel.Endpoint
	stack        *stack.Stack
	events       chan tun.Event
	notifyHandle *channel.NotificationHandle
	incoming     chan *buffer.View
	closed       chan struct{}
	closeOnce    sync.Once
	mtu          int
}

var _ tun.Device = (*ipv4NetTUN)(nil)

func createIPv4NetTUN(localIP netip.Addr, mtu int) (*ipv4NetTUN, error) {
	if !localIP.IsValid() || !localIP.Is4() {
		return nil, fmt.Errorf("%w: netstack requires IPv4 address, got %v", ErrInvalidConfig, localIP)
	}
	opts := stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
		HandleLocal:        true,
	}
	t := &ipv4NetTUN{
		ep:       channel.New(1024, uint32(mtu), ""),
		stack:    stack.New(opts),
		events:   make(chan tun.Event, 4),
		incoming: make(chan *buffer.View, 64),
		closed:   make(chan struct{}),
		mtu:      mtu,
	}

	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := t.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); err != nil {
		t.stack.Close()
		t.ep.Close()
		return nil, fmt.Errorf("enable TCP SACK: %v", err)
	}
	t.notifyHandle = t.ep.AddNotify(t)
	if err := t.stack.CreateNIC(netTunNICID, t.ep); err != nil {
		t.ep.RemoveNotify(t.notifyHandle)
		t.stack.Close()
		t.ep.Close()
		return nil, fmt.Errorf("create NIC: %v", err)
	}
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(localIP, 32),
	}
	if err := t.stack.AddProtocolAddress(netTunNICID, protoAddr, stack.AddressProperties{}); err != nil {
		t.Close()
		return nil, fmt.Errorf("add local IPv4 %s: %v", localIP, err)
	}
	t.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: netTunNICID})
	t.events <- tun.EventUp
	return t, nil
}

func (t *ipv4NetTUN) Name() (string, error)    { return "vextunnel-warp", nil }
func (t *ipv4NetTUN) File() *os.File           { return nil }
func (t *ipv4NetTUN) Events() <-chan tun.Event { return t.events }
func (t *ipv4NetTUN) MTU() (int, error)        { return t.mtu, nil }
func (t *ipv4NetTUN) BatchSize() int           { return 1 }

func (t *ipv4NetTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case view := <-t.incoming:
		n, err := view.Read(bufs[0][offset:])
		view.Release()
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *ipv4NetTUN) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		pkt := b[offset:]
		if pkt[0]>>4 != 4 {
			continue
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(pkt),
		})
		t.ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

func (t *ipv4NetTUN) WriteNotify() {
	pkt := t.ep.Read()
	if pkt == nil {
		return
	}
	view := pkt.ToView()
	pkt.DecRef()

	select {
	case t.incoming <- view:
	case <-t.closed:
		view.Release()
	}
}

func (t *ipv4NetTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		t.ep.RemoveNotify(t.notifyHandle)
		t.stack.RemoveNIC(netTunNICID)
		t.stack.Close()
		t.ep.Close()
		close(t.events)
	})
	return nil
}

// DialContext dials a literal IPv4 "tcp4" or "udp4" address through gVisor netstack.
func (t *ipv4NetTUN) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, &net.OpError{Op: "dial", Net: network, Err: err}
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().Is4() {
		return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("literal IPv4 required: %q", host)}
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, &net.OpError{Op: "dial", Net: network, Err: fmt.Errorf("invalid port %q", portStr)}
	}
	rfa := tcpip.FullAddress{NIC: netTunNICID, Addr: ip.Unmap(), Port: uint16(port)}
	switch network {
	case "tcp4":
		return gonet.DialContextTCP(ctx, t.stack, rfa, ipv4.ProtocolNumber)
	case "udp4":
		return gonet.DialUDP(t.stack, nil, &rfa, ipv4.ProtocolNumber)
	default:
		return nil, &net.OpError{Op: "dial", Net: network, Err: net.UnknownNetworkError(network)}
	}
}

// ListenUDP binds an unconnected IPv4 UDP socket on gVisor netstack.
func (t *ipv4NetTUN) ListenUDP(laddr *net.UDPAddr) (*gonet.UDPConn, error) {
	var lfa *tcpip.FullAddress
	if laddr != nil {
		ip, ok := netip.AddrFromSlice(laddr.IP)
		if !ok || !ip.Unmap().Is4() {
			return nil, fmt.Errorf("listen udp4 requires IPv4 local addr")
		}
		addr := tcpip.FullAddress{NIC: netTunNICID, Addr: ip.Unmap(), Port: uint16(laddr.Port)}
		lfa = &addr
	}
	return gonet.DialUDP(t.stack, lfa, nil, ipv4.ProtocolNumber)
}

// ListenTCP binds an IPv4 TCP listener on gVisor netstack (used in tests).
func (t *ipv4NetTUN) ListenTCP(addr netip.AddrPort) (*gonet.TCPListener, error) {
	fa := tcpip.FullAddress{NIC: netTunNICID, Addr: addr.Addr().Unmap(), Port: addr.Port()}
	return gonet.ListenTCP(t.stack, fa, ipv4.ProtocolNumber)
}
