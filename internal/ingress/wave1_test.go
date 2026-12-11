package ingress

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func TestCloudflareAwarePerIPAdmission(t *testing.T) {
	t.Parallel()

	cfMatcher, err := security.NewCloudflareMatcherFromCIDRs([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewCloudflareMatcherFromCIDRs: %v", err)
	}

	admitted := make(chan netip.Addr, 10)
	releaseHold := make(chan struct{})

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true},
		},
		MaxConcurrentConns: 10,
		MaxConnsPerIP:      2,
		PreAuthTimeout:     2 * time.Second,
		AutoDetectTimeout:  80 * time.Millisecond,
		CFMatcher:          cfMatcher,
		Handler: func(_ context.Context, conn net.Conn, meta ConnMeta) {
			admitted <- meta.ClientIP
			<-releaseHold
			_ = conn.Close()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Listen(ctx); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	addr := srv.Addrs()[0].String()
	dialWSWithCF := func(cfIP string) (net.Conn, bool) {
		c, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", cfIP, err)
		}
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		req := "GET / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nCF-Connecting-IP: " + cfIP + "\r\n\r\n"
		if _, err := io.WriteString(c, req); err != nil {
			_ = c.Close()
			return nil, false
		}
		buf := make([]byte, 512)
		n, rerr := c.Read(buf)
		if rerr != nil || !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
			_ = c.Close()
			return nil, false
		}
		_ = c.SetDeadline(time.Time{})
		_ = writeMaskedWSFrame(c, wsOpBinary, []byte("SSH-2.0-CF\r\n"))
		return c, true
	}

	var conns []net.Conn
	// 4 distinct CF-Connecting-IPs behind the same CF PoP (127.0.0.1) must all be admitted despite MaxConnsPerIP=2.
	for _, ip := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"} {
		c, ok := dialWSWithCF(ip)
		if !ok {
			t.Fatalf("expected connection for distinct CF-Connecting-IP %s to be admitted", ip)
		}
		conns = append(conns, c)
		select {
		case got := <-admitted:
			if got != netip.MustParseAddr(ip) {
				t.Fatalf("admitted IP = %s, want %s", got, ip)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s admission", ip)
		}
	}

	// Same CF-Connecting-IP 203.0.113.9: first 2 succeed, 3rd must be rejected.
	for i := 0; i < 2; i++ {
		c, ok := dialWSWithCF("203.0.113.9")
		if !ok {
			t.Fatalf("expected connection #%d for 203.0.113.9 to succeed", i+1)
		}
		conns = append(conns, c)
		<-admitted
	}
	if c3, ok := dialWSWithCF("203.0.113.9"); ok {
		_ = c3.Close()
		t.Fatal("expected 3rd concurrent connection from same CF-Connecting-IP to be rejected")
	}

	close(releaseHold)
	for _, c := range conns {
		_ = c.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.limiter.mu.Lock()
		total := srv.limiter.total
		perIPLen := len(srv.limiter.perIP)
		srv.limiter.mu.Unlock()
		if total == 0 && perIPLen == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	srv.limiter.mu.Lock()
	total, perIPLen := srv.limiter.total, len(srv.limiter.perIP)
	srv.limiter.mu.Unlock()
	if total != 0 || perIPLen != 0 {
		t.Fatalf("limiter leak: total=%d len(perIP)=%d", total, perIPLen)
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func TestWSListenerAcceptsRawSSHBannerAndFastShutdown(t *testing.T) {
	t.Parallel()

	type result struct {
		mode StreamMode
		data string
	}
	gotCh := make(chan result, 1)

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true},
		},
		PreAuthTimeout:    10 * time.Second,
		AutoDetectTimeout: 80 * time.Millisecond,
		Handler: func(_ context.Context, conn net.Conn, meta ConnMeta) {
			buf := make([]byte, 128)
			n, _ := conn.Read(buf)
			gotCh <- result{mode: meta.StreamMode, data: string(buf[:n])}
			_ = conn.Close()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Listen(ctx); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	addr := srv.Addrs()[0].String()

	// 1. Raw SSH-2.0 banner on mode: "ws" listener.
	rawConn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw SSH on WS: %v", err)
	}
	wantBanner := "SSH-2.0-RawClient\r\n"
	if _, err := io.WriteString(rawConn, wantBanner); err != nil {
		t.Fatalf("write banner: %v", err)
	}
	select {
	case res := <-gotCh:
		if res.mode != StreamRawSSH || res.data != wantBanner {
			t.Fatalf("raw SSH on WS handoff = %+v, want StreamRawSSH + %q", res, wantBanner)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for raw SSH handoff on WS listener")
	}
	_ = rawConn.Close()

	// 2. Stalled pre-auth TCP socket must abort immediately on ctx cancel instead of waiting 10s.
	stalledConn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial stalled conn: %v", err)
	}
	defer stalledConn.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	start := time.Now()
	cancel()
	go func() {
		defer wg.Done()
		if err := <-serveErr; err != nil {
			t.Errorf("Serve error: %v", err)
		}
	}()
	wg.Wait()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Serve shutdown took %v with stalled pre-auth socket, want < 1s", elapsed)
	}
}
