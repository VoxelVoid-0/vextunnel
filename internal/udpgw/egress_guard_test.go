package udpgw

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestEngineDropsBitTorrentUDPAndThrottlesWarningWithoutKillingChannel(t *testing.T) {
	t.Parallel()

	echoPeer, echoAddr := listenLocalUDP(t)
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	rtr := router.New(router.Options{
		BlockTorrent:      true,
		ExtraBlockedPorts: []int{25565},
	})

	var listenedEgress atomic.Value
	eng := New(Options{
		ListenUDP: func(ctx context.Context, egress string) (router.UDPConn, error) {
			listenedEgress.Store(egress)
			return rtr.ListenUDP(ctx, router.EgressDirect)
		},
		ValidateTarget: func(ip netip.Addr, port uint16) error {
			if ip.Unmap() == echoAddr.Addr() && port == echoAddr.Port() {
				return nil
			}
			return rtr.ValidateUDPTarget(ip, port)
		},
		ValidatePayload: rtr.ValidateUDPPayload,
		Logger:          logger,
	})

	clientConn, engineConn := net.Pipe()
	defer clientConn.Close()

	done := make(chan error, 1)
	go func() {
		done <- eng.ServeChannelWithEgress(context.Background(), engineConn, "warp")
	}()

	// Send burst of 5 BitTorrent UDP payloads + torrent port + extra blocked port.
	bep15 := make([]byte, 16)
	binary.BigEndian.PutUint64(bep15[0:8], 0x0000041727101980)
	dht := []byte("d1:ad2:id20:0123456789abcdefghije1:q4:ping1:t2:aa1:y1:qe")
	lsd := []byte("BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\n\r\n")

	for i := 0; i < 3; i++ {
		writeClientFrame(t, clientConn, Frame{ConID: 1, Addr: echoAddr.Addr(), Port: echoAddr.Port(), Payload: bep15})
		writeClientFrame(t, clientConn, Frame{ConID: 1, Addr: echoAddr.Addr(), Port: echoAddr.Port(), Payload: dht})
		writeClientFrame(t, clientConn, Frame{ConID: 1, Addr: echoAddr.Addr(), Port: echoAddr.Port(), Payload: lsd})
	}
	writeClientFrame(t, clientConn, Frame{ConID: 2, Addr: netip.MustParseAddr("1.1.1.1"), Port: 6881, Payload: []byte("port-block")})
	writeClientFrame(t, clientConn, Frame{ConID: 3, Addr: netip.MustParseAddr("1.1.1.1"), Port: 25565, Payload: []byte("extra-port")})

	// Co-hosted legitimate UDP flow on the SAME UDPGW channel MUST still succeed.
	writeClientFrame(t, clientConn, Frame{ConID: 9, Addr: echoAddr.Addr(), Port: echoAddr.Port(), Payload: []byte("legit-dns-ok")})
	got, natAddr := readUDPWithAddr(t, echoPeer, 2*time.Second)
	if string(got) != "legit-dns-ok" {
		t.Fatalf("echoPeer received %q, want legit-dns-ok (torrent datagram leaked!)", got)
	}
	if _, err := echoPeer.WriteToUDPAddrPort([]byte("dns-reply"), natAddr); err != nil {
		t.Fatalf("echoPeer reply: %v", err)
	}
	reply := readClientFrame(t, clientConn, 2*time.Second)
	if reply.ConID != 9 || string(reply.Payload) != "dns-reply" {
		t.Fatalf("unexpected reply: %+v", reply)
	}

	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeChannelWithEgress error: %v", err)
	}

	if gotEgress, _ := listenedEgress.Load().(string); gotEgress != "warp" {
		t.Fatalf("ListenUDP received egress=%q, want warp", gotEgress)
	}
	logs := logBuf.String()
	if count := strings.Count(logs, "event=torrent_blocked"); count != 1 {
		t.Fatalf("expected throttled event=torrent_blocked count=1, got %d\nlogs:\n%s", count, logs)
	}
	if !strings.Contains(logs, "egress=warp") {
		t.Fatalf("expected egress=warp in warning log:\n%s", logs)
	}
	_ = security.ErrBlockedTorrent
}
