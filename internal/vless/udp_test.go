package vless

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func startEchoUDP(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

func frameUDP(payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(out[:2], uint16(len(payload)))
	copy(out[2:], payload)
	return out
}

func TestVLESSConnectedUDPEchoAndFrameGuards(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "udp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	acct := accounting.NewManager(accounting.ManagerConfig{Store: st, MaxStreamsPerUser: 16})
	acct.Start(ctx)
	defer func() { _ = acct.Shutdown(context.Background()) }()

	srv, err := New(Options{
		Store:             st,
		Accounting:        acct,
		Router:            router.New(router.Options{}),
		UDPEnabled:        true,
		MaxStreamsPerUser: 16,
		ValidateUDPTarget: func(netip.Addr, uint16) error { return nil },
	})
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}

	hash, _ := security.HashPasswordArgon2id("pw")
	u, _ := st.CreateUser(ctx, store.User{Username: "udp_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 2})
	uuidBytes, _ := store.ParseUUID(u.UUID)
	udpAddr := startEchoUDP(t)
	hdr := buildVLESSRequest(uuidBytes, nil, CmdUDP, uint16(udpAddr.Port), AtypIPv4, udpAddr.IP.To4())

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleStream(ctx, c1, netip.MustParseAddr("198.51.100.40"), accounting.ProtoVLESSTCP)
	}()

	// Send header + empty frame (len=0 skipped) + real UDP datagram.
	_, _ = c2.Write(hdr)
	_, _ = c2.Write([]byte{0x00, 0x00})
	_, _ = c2.Write(frameUDP([]byte("dns-query")))

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var respHdr [4]byte
	if _, err := io.ReadFull(c2, respHdr[:]); err != nil {
		t.Fatalf("read response hdr: %v", err)
	}
	if respHdr[0] != 0x00 || respHdr[1] != 0x00 {
		t.Fatalf("unexpected vless resp hdr: %x", respHdr[:2])
	}
	frameLen := int(binary.BigEndian.Uint16(respHdr[2:4]))
	payload := make([]byte, frameLen)
	if _, err := io.ReadFull(c2, payload); err != nil {
		t.Fatalf("read udp echo payload: %v", err)
	}
	if string(payload) != "dns-query" {
		t.Fatalf("udp echo = %q, want dns-query", string(payload))
	}

	// Oversized frame (> MaxUDPFramePayload) must terminate stream cleanly.
	var bigLen [2]byte
	binary.BigEndian.PutUint16(bigLen[:], MaxUDPFramePayload+1)
	_, _ = c2.Write(bigLen[:])
	_, _ = io.ReadAll(c2)
	_ = c2.Close()
	<-done
	if acct.ActiveUDPStreams() != 0 || acct.ActiveTCPConns() != 0 {
		t.Fatalf("leaked counters: tcp=%d udp=%d", acct.ActiveTCPConns(), acct.ActiveUDPStreams())
	}
}

func TestVLESSUDPProductionSSRFAndLookupIPv4(t *testing.T) {
	t.Parallel()
	fix := newTestFixture(t, 5, false)
	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw")
	u, _ := fix.st.CreateUser(ctx, store.User{Username: "ssrf_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 2})
	uuidBytes, _ := store.ParseUUID(u.UUID)

	blockedTargets := []struct {
		name string
		atyp byte
		addr []byte
		port uint16
	}{
		{"loopback 127.0.0.1", AtypIPv4, []byte{127, 0, 0, 1}, 53},
		{"cloud metadata 169.254.169.254", AtypIPv4, []byte{169, 254, 169, 254}, 80},
		{"ipv6 ::1", AtypIPv6, netip.MustParseAddr("::1").AsSlice(), 53},
		{"amplification port 1900", AtypIPv4, []byte{1, 1, 1, 1}, 1900},
	}

	for _, tc := range blockedTargets {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hdr := buildVLESSRequest(uuidBytes, nil, CmdUDP, tc.port, tc.atyp, tc.addr)
			c1, c2 := net.Pipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				fix.srv.HandleStream(ctx, c1, netip.MustParseAddr("198.51.100.50"), accounting.ProtoVLESSTCP)
			}()
			_, _ = c2.Write(hdr)
			out, _ := io.ReadAll(c2)
			_ = c2.Close()
			<-done
			if len(out) != 0 {
				t.Fatalf("expected immediate SSRF drop with 0 bytes, got %x", out)
			}
		})
	}

	sd := security.NewSafeDialer(time.Second)
	for _, lit := range []string{"127.0.0.1", "169.254.169.254", "::ffff:10.0.0.1", "::1"} {
		if _, err := sd.LookupIPv4(ctx, lit); !errors.Is(err, security.ErrBlockedAddress) {
			t.Fatalf("LookupIPv4(%q) err = %v, want ErrBlockedAddress", lit, err)
		}
	}
}

func TestVLESSAbruptCancelGoroutineAndCounterLeak(t *testing.T) {
	fix := newTestFixture(t, 5, true)
	fix.srv.validateUDPTarget = func(netip.Addr, uint16) error { return nil }
	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw")
	u, _ := fix.st.CreateUser(ctx, store.User{Username: "leak_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 2})
	uuidBytes, _ := store.ParseUUID(u.UUID)

	tcpAddr := fix.echo.Addr().(*net.TCPAddr)
	udpAddr := startEchoUDP(t)
	tcpHdr := buildVLESSRequest(uuidBytes, nil, CmdTCP, uint16(tcpAddr.Port), AtypIPv4, tcpAddr.IP.To4())
	udpHdr := buildVLESSRequest(uuidBytes, nil, CmdUDP, uint16(udpAddr.Port), AtypIPv4, udpAddr.IP.To4())

	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	runCtx, cancelRun := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(tcpHdr)
				_, _ = c2.Write([]byte("x"))
			}()
			fix.srv.HandleStream(runCtx, c1, netip.MustParseAddr("198.51.100.60"), accounting.ProtoVLESSTCP)
			_ = c2.Close()
		}()
		go func() {
			defer wg.Done()
			c1, c2 := net.Pipe()
			go func() {
				_, _ = c2.Write(udpHdr)
				_, _ = c2.Write(frameUDP([]byte("y")))
			}()
			fix.srv.HandleStream(runCtx, c1, netip.MustParseAddr("198.51.100.60"), accounting.ProtoVLESSTCP)
			_ = c2.Close()
		}()
	}

	time.Sleep(80 * time.Millisecond)
	cancelRun()
	wg.Wait()

	if fix.acct.ActiveTCPConns() != 0 || fix.acct.ActiveUDPStreams() != 0 {
		t.Fatalf("active counters after cancel: tcp=%d udp=%d", fix.acct.ActiveTCPConns(), fix.acct.ActiveUDPStreams())
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutine leak: baseline=%d current=%d", baseGoroutines, runtime.NumGoroutine())
}

func TestVLESSDefaultsUDPIdle300sAndMaxUDPCap512(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "defaults.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv, err := New(Options{
		Store:             st,
		Router:            router.New(router.Options{}),
		UDPEnabled:        true,
		MaxStreamsPerUser: 2048,
	})
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}
	if srv.udpIdleTimeout != 300*time.Second {
		t.Fatalf("udpIdleTimeout = %v, want 300s", srv.udpIdleTimeout)
	}
	if srv.udpDNSTimeout != 15*time.Second {
		t.Fatalf("udpDNSTimeout = %v, want 15s", srv.udpDNSTimeout)
	}
	if srv.maxUDPPerUser != 512 {
		t.Fatalf("maxUDPPerUser = %d, want 512", srv.maxUDPPerUser)
	}
}

func TestVLESSUnconnectedUDPStraySourceFilterAndClosedPortResilience(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "unconn_udp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	acct := accounting.NewManager(accounting.ManagerConfig{Store: st, MaxStreamsPerUser: 32})
	acct.Start(ctx)
	defer func() { _ = acct.Shutdown(context.Background()) }()

	srv, err := New(Options{
		Store:             st,
		Accounting:        acct,
		Router:            router.New(router.Options{}),
		UDPEnabled:        true,
		MaxStreamsPerUser: 32,
		ValidateUDPTarget: func(netip.Addr, uint16) error { return nil },
	})
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}

	hash, _ := security.HashPasswordArgon2id("pw")
	u, err := st.CreateUser(ctx, store.User{Username: "warzone_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	uuidBytes, _ := store.ParseUUID(u.UUID)

	// 1) Closed-port / ICMP Port Unreachable resilience:
	// Reserve an ephemeral loopback UDP port and immediately close it so the first
	// outbound datagram hits a closed UDP port (triggering ICMP Port Unreachable on Linux).
	probeConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP probe: %v", err)
	}
	targetUDPAddr := *probeConn.LocalAddr().(*net.UDPAddr)
	_ = probeConn.Close()

	hdr := buildVLESSRequest(uuidBytes, nil, CmdUDP, uint16(targetUDPAddr.Port), AtypIPv4, targetUDPAddr.IP.To4())
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.HandleStream(ctx, c1, netip.MustParseAddr("198.51.100.77"), accounting.ProtoVLESSTCP)
	}()

	if _, err := c2.Write(hdr); err != nil {
		t.Fatalf("write header: %v", err)
	}
	// Send datagram while targetUDPAddr is closed (ICMP Port Unreachable).
	if _, err := c2.Write(frameUDP([]byte("probe-closed-port"))); err != nil {
		t.Fatalf("write closed-port frame: %v", err)
	}
	time.Sleep(40 * time.Millisecond)

	// Stream MUST still be alive! Now bind targetUDPAddr and a separate stray sender socket.
	targetConn, err := net.ListenUDP("udp4", &targetUDPAddr)
	if err != nil {
		_ = c2.Close()
		<-done
		t.Skipf("could not rebind ephemeral port %d in parallel test environment: %v", targetUDPAddr.Port, err)
	}
	defer func() { _ = targetConn.Close() }()

	strayConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP stray: %v", err)
	}
	defer func() { _ = strayConn.Close() }()

	// 2) Send a second packet on the SAME VLESS stream; inject spoofed packets from strayConn
	// directly to VexTunnel's unconnected UDP socket before sending the legitimate reply.
	targetDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		_ = targetConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, relayLocalAddr, rerr := targetConn.ReadFromUDP(buf)
		if rerr != nil {
			targetDone <- rerr
			return
		}
		if string(buf[:n]) != "game-tick-1" {
			targetDone <- errors.New("unexpected payload: " + string(buf[:n]))
			return
		}
		for range 3 {
			_, _ = strayConn.WriteToUDP([]byte("spoofed-stray-datagram"), relayLocalAddr)
		}
		time.Sleep(15 * time.Millisecond)
		_, werr := targetConn.WriteToUDP([]byte("legit-reply-1"), relayLocalAddr)
		targetDone <- werr
	}()

	if _, err := c2.Write(frameUDP([]byte("game-tick-1"))); err != nil {
		t.Fatalf("write second frame after closed-port probe: %v", err)
	}
	if err := <-targetDone; err != nil {
		t.Fatalf("target UDP handler: %v", err)
	}

	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	var respHdr [4]byte
	if _, err := io.ReadFull(c2, respHdr[:]); err != nil {
		t.Fatalf("read VLESS+UDP response header: %v", err)
	}
	if respHdr[0] != 0x00 || respHdr[1] != 0x00 {
		t.Fatalf("VLESS response header = %x, want 0000", respHdr[:2])
	}
	gotLen := int(binary.BigEndian.Uint16(respHdr[2:4]))
	gotPayload := make([]byte, gotLen)
	if _, err := io.ReadFull(c2, gotPayload); err != nil {
		t.Fatalf("read UDP reply payload: %v", err)
	}
	if string(gotPayload) != "legit-reply-1" {
		t.Fatalf("downlink payload = %q, want legit-reply-1 (stray datagram leaked!)", string(gotPayload))
	}

	_ = c2.Close()
	<-done
	if acct.ActiveUDPStreams() != 0 || acct.ActiveTCPConns() != 0 {
		t.Fatalf("leaked counters after UDP close: tcp=%d udp=%d", acct.ActiveTCPConns(), acct.ActiveUDPStreams())
	}
}
