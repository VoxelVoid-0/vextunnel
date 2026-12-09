package udpgw

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func allowLoopbackForTest(ip netip.Addr, port uint16) error {
	if security.IsBlockedUDPPort(port) {
		return security.ErrBlockedPort
	}
	if ip.Unmap() == netip.MustParseAddr("127.0.0.1") {
		return nil
	}
	return security.ValidateUDPTarget(ip, port)
}

func listenLocalUDP(t *testing.T) (*net.UDPConn, netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	ap := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return conn, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func writeClientFrame(t *testing.T, conn net.Conn, f Frame) {
	t.Helper()
	wire, err := EncodeFrame(f)
	if err != nil {
		t.Fatalf("EncodeFrame: %v", err)
	}
	if _, err := conn.Write(wire); err != nil {
		t.Fatalf("pipe write: %v", err)
	}
}

func readClientFrame(t *testing.T, conn net.Conn, timeout time.Duration) Frame {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	f, err := ReadFrame(conn, nil)
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	return f
}

func readUDPWithAddr(t *testing.T, conn *net.UDPConn, timeout time.Duration) ([]byte, netip.AddrPort) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 2048)
	n, src, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("ReadFromUDPAddrPort: %v", err)
	}
	return buf[:n], netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
}

func TestEngineFullConeNAT(t *testing.T) {
	t.Parallel()

	serverA, addrA := listenLocalUDP(t)
	serverB, addrB := listenLocalUDP(t)

	clientConn, engineConn := net.Pipe()
	defer clientConn.Close()

	eng := New(Options{ValidateTarget: allowLoopbackForTest})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- eng.ServeChannel(ctx, engineConn)
	}()

	writeClientFrame(t, clientConn, Frame{
		ConID:   42,
		Addr:    addrA.Addr(),
		Port:    addrA.Port(),
		Payload: []byte("stun-probe"),
	})

	gotA, natAddr := readUDPWithAddr(t, serverA, 2*time.Second)
	if string(gotA) != "stun-probe" {
		t.Fatalf("serverA got %q, want stun-probe", string(gotA))
	}

	// Full-Cone NAT proof: an unrelated socket B sends to the NAT port directly.
	if _, err := serverB.WriteToUDPAddrPort([]byte("from-server-b"), natAddr); err != nil {
		t.Fatalf("serverB WriteToUDPAddrPort: %v", err)
	}

	reply := readClientFrame(t, clientConn, 2*time.Second)
	if reply.ConID != 42 || reply.Addr != addrB.Addr() || reply.Port != addrB.Port() || string(reply.Payload) != "from-server-b" {
		t.Fatalf("unexpected Full-Cone reply: %+v (want src=%v)", reply, addrB)
	}

	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeChannel error: %v", err)
	}
}

func TestEngineRebindAllocatesNewPortAndClosesOld(t *testing.T) {
	t.Parallel()

	serverA, addrA := listenLocalUDP(t)
	clientConn, engineConn := net.Pipe()
	defer clientConn.Close()

	eng := New(Options{ValidateTarget: allowLoopbackForTest})
	done := make(chan error, 1)
	go func() {
		done <- eng.ServeChannel(context.Background(), engineConn)
	}()

	writeClientFrame(t, clientConn, Frame{
		ConID:   7,
		Addr:    addrA.Addr(),
		Port:    addrA.Port(),
		Payload: []byte("first"),
	})
	_, nat1 := readUDPWithAddr(t, serverA, 2*time.Second)

	writeClientFrame(t, clientConn, Frame{
		Flags:   FlagRebind,
		ConID:   7,
		Addr:    addrA.Addr(),
		Port:    addrA.Port(),
		Payload: []byte("second"),
	})
	got2, nat2 := readUDPWithAddr(t, serverA, 2*time.Second)
	if string(got2) != "second" {
		t.Fatalf("serverA got %q, want second", string(got2))
	}
	if nat2.Port() == nat1.Port() {
		t.Fatalf("expected REBIND to allocate a new port, both were %d", nat1.Port())
	}

	// Replies to the closed old port must not arrive; reply to new port must arrive.
	_, _ = serverA.WriteToUDPAddrPort([]byte("stale-port"), nat1)
	if _, err := serverA.WriteToUDPAddrPort([]byte("fresh-port"), nat2); err != nil {
		t.Fatalf("serverA WriteToUDPAddrPort(nat2): %v", err)
	}
	reply := readClientFrame(t, clientConn, 2*time.Second)
	if string(reply.Payload) != "fresh-port" {
		t.Fatalf("reply = %q, want fresh-port", string(reply.Payload))
	}

	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeChannel error: %v", err)
	}
}

func TestEnginePreSendSSRFAndIgnoreFlags(t *testing.T) {
	t.Parallel()

	localSink, sinkAddr := listenLocalUDP(t)
	clientConn, engineConn := net.Pipe()
	defer clientConn.Close()

	// Default ValidateTarget enforces full production security.ValidateUDPTarget.
	eng := New(Options{})
	done := make(chan error, 1)
	go func() {
		done <- eng.ServeChannel(context.Background(), engineConn)
	}()

	writeClientFrame(t, clientConn, Frame{Flags: FlagKeepalive, ConID: 1})
	writeClientFrame(t, clientConn, Frame{
		Flags:   FlagIPv6,
		ConID:   2,
		Addr:    netip.MustParseAddr("127.0.0.1"),
		Port:    sinkAddr.Port(),
		Payload: []byte("drop-v6"),
	})
	// Raw IPv6 frame using Wire encoding directly.
	var v6Wire [frameLenPrefixSize + HeaderSizeIPv6 + 4]byte
	v6Wire[0] = HeaderSizeIPv6 + 4
	v6Wire[2] = FlagIPv6
	v6Wire[3] = 3
	if _, err := clientConn.Write(v6Wire[:]); err != nil {
		t.Fatalf("write ipv6 wire: %v", err)
	}

	blockedTargets := []struct {
		ip   netip.Addr
		port uint16
	}{
		{sinkAddr.Addr(), sinkAddr.Port()},
		{netip.MustParseAddr("10.0.0.1"), 53},
		{netip.MustParseAddr("169.254.169.254"), 80},
		{netip.MustParseAddr("1.1.1.1"), 25},
		{netip.MustParseAddr("1.1.1.1"), 19},
		{netip.MustParseAddr("1.1.1.1"), 161},
		{netip.MustParseAddr("1.1.1.1"), 1900},
		{netip.MustParseAddr("1.1.1.1"), 11211},
	}
	for i, tgt := range blockedTargets {
		writeClientFrame(t, clientConn, Frame{
			ConID:   uint16(10 + i),
			Addr:    tgt.ip,
			Port:    tgt.port,
			Payload: []byte("blocked"),
		})
	}

	_ = localSink.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	buf := make([]byte, 64)
	if n, _, err := localSink.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatalf("expected SSRF block on loopback, but received %d bytes", n)
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("unexpected localSink read error: %v", err)
	}

	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeChannel error: %v", err)
	}
}

func TestEngineMaxConnsEviction(t *testing.T) {
	t.Parallel()

	serverA, addrA := listenLocalUDP(t)
	clientConn, engineConn := net.Pipe()
	defer clientConn.Close()

	eng := New(Options{
		MaxConnsPerClient: 2,
		ValidateTarget:    allowLoopbackForTest,
	})
	done := make(chan error, 1)
	go func() {
		done <- eng.ServeChannel(context.Background(), engineConn)
	}()

	writeClientFrame(t, clientConn, Frame{ConID: 1, Addr: addrA.Addr(), Port: addrA.Port(), Payload: []byte("c1")})
	_, nat1 := readUDPWithAddr(t, serverA, 2*time.Second)

	time.Sleep(25 * time.Millisecond)
	writeClientFrame(t, clientConn, Frame{ConID: 2, Addr: addrA.Addr(), Port: addrA.Port(), Payload: []byte("c2")})
	_, nat2 := readUDPWithAddr(t, serverA, 2*time.Second)

	time.Sleep(25 * time.Millisecond)
	writeClientFrame(t, clientConn, Frame{ConID: 3, Addr: addrA.Addr(), Port: addrA.Port(), Payload: []byte("c3")})
	_, nat3 := readUDPWithAddr(t, serverA, 2*time.Second)

	// conID 1 was oldest idle and must have been evicted.
	_, _ = serverA.WriteToUDPAddrPort([]byte("evicted"), nat1)
	if _, err := serverA.WriteToUDPAddrPort([]byte("ok2"), nat2); err != nil {
		t.Fatalf("write nat2: %v", err)
	}
	if _, err := serverA.WriteToUDPAddrPort([]byte("ok3"), nat3); err != nil {
		t.Fatalf("write nat3: %v", err)
	}

	seen := map[string]bool{}
	for range 2 {
		f := readClientFrame(t, clientConn, 2*time.Second)
		seen[string(f.Payload)] = true
	}
	if !seen["ok2"] || !seen["ok3"] || seen["evicted"] {
		t.Fatalf("unexpected eviction results: %+v", seen)
	}

	_ = clientConn.Close()
	if err := <-done; err != nil {
		t.Fatalf("ServeChannel error: %v", err)
	}
}

func TestEngineIdleReaperAndContextCleanup(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	serverA, addrA := listenLocalUDP(t)
	clientConn, engineConn := net.Pipe()
	defer clientConn.Close()

	eng := New(Options{
		IdleTimeout:    200 * time.Millisecond,
		DNSTimeout:     50 * time.Millisecond,
		ReaperInterval: 20 * time.Millisecond,
		ValidateTarget: allowLoopbackForTest,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- eng.ServeChannel(ctx, engineConn)
	}()

	writeClientFrame(t, clientConn, Frame{Flags: FlagDNS, ConID: 10, Addr: addrA.Addr(), Port: addrA.Port(), Payload: []byte("dns")})
	_, natDNS := readUDPWithAddr(t, serverA, 2*time.Second)

	writeClientFrame(t, clientConn, Frame{ConID: 11, Addr: addrA.Addr(), Port: addrA.Port(), Payload: []byte("data")})
	_, natData := readUDPWithAddr(t, serverA, 2*time.Second)

	// After 95ms, DNS socket (50ms timeout) is reaped while data socket (200ms) remains alive.
	time.Sleep(95 * time.Millisecond)
	_, _ = serverA.WriteToUDPAddrPort([]byte("dns-late"), natDNS)
	if _, err := serverA.WriteToUDPAddrPort([]byte("data-ok"), natData); err != nil {
		t.Fatalf("write natData: %v", err)
	}
	reply := readClientFrame(t, clientConn, 2*time.Second)
	if reply.ConID != 11 || string(reply.Payload) != "data-ok" {
		t.Fatalf("unexpected reply after DNS reap: %+v", reply)
	}

	// Cancel parent context and ensure ServeChannel exits and cleans up goroutines.
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("ServeChannel error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ServeChannel did not exit after context cancel")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= baseGoroutines+1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines leaked: base=%d current=%d", baseGoroutines, runtime.NumGoroutine())
}
