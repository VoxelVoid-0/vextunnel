package router

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type stubOutbound struct {
	name      string
	tcpCalls  atomic.Int32
	udpCalls  atomic.Int32
	lastAddr  atomic.Value
	dialTCPFn func(ctx context.Context, address string) (net.Conn, error)
}

func (s *stubOutbound) Name() string { return s.name }

func (s *stubOutbound) DialTCP(ctx context.Context, address string) (net.Conn, error) {
	s.tcpCalls.Add(1)
	s.lastAddr.Store(address)
	if s.dialTCPFn != nil {
		return s.dialTCPFn(ctx, address)
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (s *stubOutbound) ListenUDP(_ context.Context) (UDPConn, error) {
	s.udpCalls.Add(1)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func TestRouterOutboundEgressDispatchAndExtraBlockedPorts(t *testing.T) {
	t.Parallel()

	directOB := &stubOutbound{name: EgressDirect}
	warpOB := &stubOutbound{name: EgressWARP}

	r := New(Options{
		BlockTorrent:      true,
		ExtraBlockedPorts: []int{8080, 25565},
		Outbounds: map[string]Outbound{
			EgressDirect: directOB,
		},
	})
	r.RegisterOutbound(" WARP ", warpOB)

	ctx := context.Background()

	// Empty egress and DialContext route to "direct".
	c, err := r.DialTCP(ctx, "", "93.184.216.34:443")
	if err != nil {
		t.Fatalf("DialTCP(direct) error: %v", err)
	}
	_ = c.Close()
	c, err = r.DialContext(ctx, "tcp4", "93.184.216.34:443")
	if err != nil {
		t.Fatalf("DialContext(tcp4) error: %v", err)
	}
	_ = c.Close()
	if directOB.tcpCalls.Load() != 2 {
		t.Fatalf("direct tcpCalls = %d, want 2", directOB.tcpCalls.Load())
	}

	// Custom "warp" egress dispatches both TCP and UDP to warpOB.
	c, err = r.DialTCP(ctx, " WARP ", "93.184.216.34:443")
	if err != nil {
		t.Fatalf("DialTCP(warp) error: %v", err)
	}
	_ = c.Close()
	uc, err := r.ListenUDP(ctx, "warp")
	if err != nil {
		t.Fatalf("ListenUDP(warp) error: %v", err)
	}
	_ = uc.Close()
	if warpOB.tcpCalls.Load() != 1 || warpOB.udpCalls.Load() != 1 {
		t.Fatalf("warp calls = (tcp=%d, udp=%d), want (1, 1)", warpOB.tcpCalls.Load(), warpOB.udpCalls.Load())
	}

	// Unknown egress returns ErrUnsupportedEgress.
	if _, err := r.DialTCP(ctx, "socks5", "93.184.216.34:443"); !errors.Is(err, ErrUnsupportedEgress) {
		t.Fatalf("DialTCP(unknown) err = %v, want ErrUnsupportedEgress", err)
	}
	if _, err := r.ListenUDP(ctx, "socks5"); !errors.Is(err, ErrUnsupportedEgress) {
		t.Fatalf("ListenUDP(unknown) err = %v, want ErrUnsupportedEgress", err)
	}

	// ExtraBlockedPorts enforced above Outbound on both direct and warp TCP + UDP.
	for _, port := range []string{"8080", "25565"} {
		if _, err := r.DialTCP(ctx, "warp", "93.184.216.34:"+port); !errors.Is(err, security.ErrBlockedPort) {
			t.Fatalf("DialTCP(warp, :%s) err = %v, want ErrBlockedPort", port, err)
		}
	}
	if warpOB.tcpCalls.Load() != 1 {
		t.Fatalf("extra blocked ports reached Outbound.DialTCP: calls=%d, want 1", warpOB.tcpCalls.Load())
	}
	pubIP := netip.MustParseAddr("1.1.1.1")
	if err := r.ValidateUDPTarget(pubIP, 8080); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("ValidateUDPTarget(8080) = %v, want ErrBlockedPort", err)
	}
	if err := r.ValidateUDPTarget(pubIP, 6881); !errors.Is(err, security.ErrBlockedTorrent) || !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("ValidateUDPTarget(6881) = %v, want ErrBlockedPort+ErrBlockedTorrent", err)
	}

	// ValidateUDPPayload checks BEP-15/5/14 when BlockTorrent=true, allows when false.
	bep15 := make([]byte, 16)
	binary.BigEndian.PutUint64(bep15[0:8], 0x0000041727101980)
	if err := r.ValidateUDPPayload(bep15); !errors.Is(err, security.ErrBlockedTorrent) {
		t.Fatalf("ValidateUDPPayload(BEP-15) = %v, want ErrBlockedTorrent", err)
	}
	if err := r.ValidateUDPPayload([]byte("normal-udp-query")); err != nil {
		t.Fatalf("ValidateUDPPayload(normal) = %v, want nil", err)
	}

	rAllow := New(Options{BlockTorrent: false, ExtraBlockedPorts: []int{25565}})
	if err := rAllow.ValidateUDPPayload(bep15); err != nil {
		t.Fatalf("ValidateUDPPayload with BlockTorrent=false = %v, want nil", err)
	}
	if err := rAllow.ValidateUDPTarget(pubIP, 25565); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("ExtraBlockedPorts with BlockTorrent=false = %v, want ErrBlockedPort", err)
	}
}

func TestSnifferBlocksHTTPScrape(t *testing.T) {
	t.Parallel()

	scrapeReq := []byte("GET /scrape?info_hash=%01%02%03%04%05%06%07%08%09%0a%0b%0c%0d%0e%0f%10%11%12%13%14 HTTP/1.1\r\nHost: tracker.example\r\n\r\n")

	t.Run("blocked when BlockTorrent=true", func(t *testing.T) {
		t.Parallel()
		r := New(Options{BlockTorrent: true})
		clientApp, clientSide := net.Pipe()
		targetSide, targetApp := net.Pipe()
		defer clientApp.Close()
		defer targetApp.Close()

		errCh := make(chan error, 1)
		go func() {
			errCh <- r.Relay(context.Background(), clientSide, targetSide)
		}()

		go func() {
			_, _ = clientApp.Write(scrapeReq)
		}()

		if err := <-errCh; !errors.Is(err, security.ErrBlockedTorrent) {
			t.Fatalf("Relay(HTTP /scrape?info_hash=) = %v, want ErrBlockedTorrent", err)
		}
	})

	t.Run("allowed when BlockTorrent=false", func(t *testing.T) {
		t.Parallel()
		r := New(Options{BlockTorrent: false})
		clientApp, clientSide := net.Pipe()
		targetSide, targetApp := net.Pipe()

		errCh := make(chan error, 1)
		go func() {
			errCh <- r.Relay(context.Background(), clientSide, targetSide)
		}()

		gotCh := make(chan []byte, 1)
		go func() {
			buf := make([]byte, len(scrapeReq))
			_, _ = io.ReadFull(targetApp, buf)
			gotCh <- buf
		}()

		if _, err := clientApp.Write(scrapeReq); err != nil {
			t.Fatalf("write scrapeReq: %v", err)
		}
		got := <-gotCh
		_ = clientApp.Close()
		_ = targetApp.Close()
		if err := <-errCh; err != nil {
			t.Fatalf("Relay(BlockTorrent=false) = %v, want nil", err)
		}
		if string(got) != string(scrapeReq) {
			t.Fatalf("target received %q, want %q", got, scrapeReq)
		}
	})
}
