package warp

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func TestIPv4ReservedBindRejectsBlockedPeers(t *testing.T) {
	t.Parallel()

	b := newIPv4ReservedBind([3]byte{1, 2, 3})
	blocked := []string{
		"127.0.0.1:2408",
		"10.0.0.1:2408",
		"169.254.169.254:2408",
		"172.16.0.1:2408",
		"192.168.1.1:2408",
		"100.64.0.1:2408",
		"[::1]:2408",
		"[2606:4700::1]:2408",
	}
	for _, ep := range blocked {
		if _, err := b.ParseEndpoint(ep); !errors.Is(err, security.ErrBlockedAddress) {
			t.Errorf("ParseEndpoint(%q) err = %v, want ErrBlockedAddress", ep, err)
		}
	}
	if _, err := b.ParseEndpoint("162.159.192.1:0"); !errors.Is(err, security.ErrInvalidTarget) {
		t.Errorf("ParseEndpoint(port 0) err = %v, want ErrInvalidTarget", err)
	}

	ep, err := b.ParseEndpoint("162.159.192.1:2408")
	if err != nil {
		t.Fatalf("ParseEndpoint public IPv4: %v", err)
	}
	if ep.DstToString() != "162.159.192.1:2408" {
		t.Fatalf("DstToString = %q", ep.DstToString())
	}
	if len(ep.DstToBytes()) == 0 {
		t.Fatal("DstToBytes returned empty slice")
	}

	if err := b.SetMark(42); err != nil {
		t.Fatalf("SetMark should be no-op, got %v", err)
	}

	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if len(fns) != 1 || port == 0 {
		t.Fatalf("Open returned len(fns)=%d port=%d", len(fns), port)
	}
	if _, _, err := b.Open(0); !errors.Is(err, conn.ErrBindAlreadyOpen) {
		t.Fatalf("second Open err = %v, want ErrBindAlreadyOpen", err)
	}

	// Send to blocked endpoint directly must fail even if manually constructed.
	blockedEP := &ipv4Endpoint{dst: netip.MustParseAddrPort("127.0.0.1:2408")}
	if err := b.Send([][]byte{{1, 0, 0, 0, 9}}, blockedEP); !errors.Is(err, security.ErrBlockedAddress) {
		t.Fatalf("Send to loopback err = %v, want ErrBlockedAddress", err)
	}

	// Close must unblock ReceiveFunc with net.ErrClosed.
	done := make(chan error, 1)
	go func() {
		bufs := [][]byte{make([]byte, 1500)}
		sizes := make([]int, 1)
		eps := make([]conn.Endpoint, 1)
		_, rerr := fns[0](bufs, sizes, eps)
		done <- rerr
	}()
	time.Sleep(15 * time.Millisecond)
	if err := b.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case rerr := <-done:
		if !errors.Is(rerr, net.ErrClosed) {
			t.Fatalf("ReceiveFunc after Close = %v, want net.ErrClosed", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReceiveFunc did not exit after Close")
	}
}

func TestIPv4ReservedBindStampsAndZeroesHeader(t *testing.T) {
	t.Parallel()

	reserved := [3]byte{0x9f, 0xa3, 0x4a}
	b := newIPv4ReservedBind(reserved)
	b.allowLoopback = true
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer b.Close()

	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP peer: %v", err)
	}
	defer peer.Close()

	peerAddr := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	ep, err := b.ParseEndpoint(peerAddr.String())
	if err != nil {
		t.Fatalf("ParseEndpoint loopback in test: %v", err)
	}

	// Outbound WireGuard type 4 packet must carry reserved bytes on the wire.
	pkt := []byte{4, 0, 0, 0, 0xde, 0xad, 0xbe, 0xef}
	if err := b.Send([][]byte{pkt}, ep); err != nil {
		t.Fatalf("Send: %v", err)
	}
	_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
	wire := make([]byte, 64)
	n, _, err := peer.ReadFromUDPAddrPort(wire)
	if err != nil {
		t.Fatalf("peer read: %v", err)
	}
	if n != len(pkt) || wire[0] != 4 || wire[1] != 0x9f || wire[2] != 0xa3 || wire[3] != 0x4a {
		t.Fatalf("wire header = %x, want 049fa34a...", wire[:n])
	}

	// Inbound WireGuard type 2 packet with non-zero reserved bytes must be zeroed.
	reply := []byte{2, 0xaa, 0xbb, 0xcc, 0x11, 0x22}
	if _, err := peer.WriteToUDPAddrPort(reply, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)); err != nil {
		t.Fatalf("peer write: %v", err)
	}
	bufs := [][]byte{make([]byte, 64)}
	sizes := make([]int, 1)
	eps := make([]conn.Endpoint, 1)
	cnt, err := fns[0](bufs, sizes, eps)
	if err != nil || cnt != 1 {
		t.Fatalf("ReceiveFunc = (%d, %v)", cnt, err)
	}
	got := bufs[0][:sizes[0]]
	if got[0] != 2 || got[1] != 0 || got[2] != 0 || got[3] != 0 || got[4] != 0x11 || got[5] != 0x22 {
		t.Fatalf("received packet = %x, want 020000001122", got)
	}
}
