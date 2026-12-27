package vless

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type testFixture struct {
	st      *store.Store
	acct    *accounting.Manager
	limiter *security.AuthRateLimiter
	logs    *syncBuffer
	srv     *Server
	echo    net.Listener
}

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

type loopbackDialer struct{}

func (loopbackDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func serveLn(t *testing.T, ln net.Listener, wg *sync.WaitGroup, fn func(net.Conn)) net.Listener {
	t.Helper()
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if wg != nil {
				wg.Add(1)
			}
			go func(conn net.Conn) {
				if wg != nil {
					defer wg.Done()
				}
				fn(conn)
			}(c)
		}
	}()
	return ln
}

func mustListenTCP(t *testing.T, wg *sync.WaitGroup, fn func(net.Conn)) net.Listener {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return serveLn(t, ln, wg, fn)
}

func newTestFixture(t *testing.T, maxFailures int, allowLoopback bool) *testFixture {
	var rtrOpts router.Options
	if allowLoopback {
		rtrOpts.Dialer = loopbackDialer{}
	}
	return newTestFixtureWithOpts(t, maxFailures, 16, rtrOpts)
}

func newTestFixtureWithOpts(t *testing.T, maxFailures, maxStreams int, rtrOpts router.Options) *testFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vless.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	acct := accounting.NewManager(accounting.ManagerConfig{
		Store: st, MultiLoginPolicy: accounting.PolicyStrictReject, MaxStreamsPerUser: maxStreams, ExpiryCheckInterval: 50 * time.Millisecond,
	})
	acct.Start(ctx)
	t.Cleanup(func() { _ = acct.Shutdown(context.Background()) })
	logs := &syncBuffer{}
	limiter := security.NewAuthRateLimiter(maxFailures, 5*time.Minute)
	srv, err := New(Options{
		Store: st, Accounting: acct, Router: router.New(rtrOpts), AuthRateLimiter: limiter, UDPEnabled: true, MaxStreamsPerUser: maxStreams,
		Logger: slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}
	echo := mustListenTCP(t, nil, func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) })
	return &testFixture{st: st, acct: acct, limiter: limiter, logs: logs, srv: srv, echo: echo}
}

func (f *testFixture) mustUserHeader(t *testing.T, u store.User, addr *net.TCPAddr) ([16]byte, []byte) {
	t.Helper()
	if u.PasswordHash == "" {
		u.PasswordHash, _ = security.HashPasswordArgon2id("pw")
	}
	created, err := f.st.CreateUser(context.Background(), u)
	if err != nil {
		t.Fatalf("CreateUser(%s): %v", u.Username, err)
	}
	uid, _ := store.ParseUUID(created.UUID)
	return uid, buildVLESSRequest(uid, nil, CmdTCP, uint16(addr.Port), AtypIPv4, addr.IP.To4())
}

func (f *testFixture) drainPipeStream(ctx context.Context, ip netip.Addr, payloads ...[]byte) {
	sA, cB := net.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); f.srv.HandleStream(ctx, sA, ip, accounting.ProtoVLESSTCP) }()
	for _, p := range payloads {
		_, _ = cB.Write(p)
	}
	_, _ = io.ReadAll(cB)
	_ = cB.Close()
	<-done
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestVLESSTCPAndWSWithEarlyDataEndToEnd(t *testing.T) {
	t.Parallel()
	fix := newTestFixture(t, 5, true)
	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw")
	_, reqHdr := fix.mustUserHeader(t, store.User{
		Username: "alice", PasswordHash: hash, Protocols: "vless_tcp,vless_ws", MaxDevices: 1, QuotaBytes: 1 << 20,
	}, fix.echo.Addr().(*net.TCPAddr))

	rawTLS, err := tls.Listen("tcp4", "127.0.0.1:0", selfSignedTLSConfig(t))
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	tlsLn := serveLn(t, rawTLS, nil, func(c net.Conn) {
		fix.srv.HandleStream(ctx, c, netip.MustParseAddr("198.51.100.10"), accounting.ProtoVLESSTCP)
	})

	cli, err := tls.Dial("tcp4", tlsLn.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	_, _ = cli.Write(append(reqHdr, []byte("ping-tcp")...))
	buf := make([]byte, 32)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := io.ReadAtLeast(cli, buf, 10); err != nil || string(buf[:n]) != "\x00\x00ping-tcp" {
		t.Fatalf("tcp echo = (%q, %v)", buf[:n], err)
	}
	_ = cli.Close()

	c1, c2 := net.Pipe()
	early := append(append([]byte(nil), reqHdr...), []byte("ping-ws-ed")...)
	go fix.srv.HandleStream(ctx, ingress.NewStrictWSConn(c1, early), netip.MustParseAddr("198.51.100.10"), accounting.ProtoVLESSWS)
	wsCli := ingress.NewWSConn(c2)
	_ = wsCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := io.ReadAtLeast(wsCli, buf, 12); err != nil || string(buf[:n]) != "\x00\x00ping-ws-ed" {
		t.Fatalf("ws ed echo = (%q, %v)", buf[:n], err)
	}
	_ = wsCli.Close()
}

func TestVLESSQuotaCutDevicesFirstUseAndFail2banContract(t *testing.T) {
	t.Parallel()
	fix := newTestFixture(t, 2, true)
	ctx := context.Background()
	echoAddr := fix.echo.Addr().(*net.TCPAddr)
	hash, _ := security.HashPasswordArgon2id("pw")

	_, qHdr := fix.mustUserHeader(t, store.User{
		Username: "quota_u", PasswordHash: hash, Protocols: "vless_tcp", QuotaBytes: 80, MaxDevices: 2,
	}, echoAddr)
	fix.drainPipeStream(ctx, netip.MustParseAddr("198.51.100.20"), qHdr, bytes.Repeat([]byte("A"), 128))

	dUUID, dHdr := fix.mustUserHeader(t, store.User{
		Username: "dev_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 1, StartAfterFirstUse: true, ExpiryDays: 7,
	}, echoAddr)
	s1A, s1B := net.Pipe()
	s2A, s2B := net.Pipe()
	go fix.srv.HandleStream(ctx, s1A, netip.MustParseAddr("198.51.100.30"), accounting.ProtoVLESSTCP)
	go fix.srv.HandleStream(ctx, s2A, netip.MustParseAddr("198.51.100.30"), accounting.ProtoVLESSTCP)
	_, _ = s1B.Write(append(append([]byte(nil), dHdr...), []byte("s1")...))
	_, _ = s2B.Write(append(append([]byte(nil), dHdr...), []byte("s2")...))
	buf := make([]byte, 16)
	if n, err := io.ReadAtLeast(s1B, buf, 4); err != nil || string(buf[:n]) != "\x00\x00s1" {
		t.Fatalf("stream 1 failed: (%q, %v)", buf[:n], err)
	}
	if n, err := io.ReadAtLeast(s2B, buf, 4); err != nil || string(buf[:n]) != "\x00\x00s2" {
		t.Fatalf("stream 2 from same IP failed: (%q, %v)", buf[:n], err)
	}
	if activated, err := fix.st.GetUser(ctx, "dev_u"); err != nil || activated.ExpiresAt.IsZero() {
		t.Fatalf("start_after_first_use did not activate expiry: user=%+v err=%v", activated, err)
	}

	ip2 := netip.MustParseAddr("198.51.100.31")
	for range 3 {
		fix.drainPipeStream(ctx, ip2, dHdr)
	}
	_ = s1B.Close()
	_ = s2B.Close()
	if fix.limiter.IsBanned(ip2) {
		t.Fatal("ip2 should NOT be banned on max_devices denial")
	}
	flow := "xtls-rprx-vision"
	fix.drainPipeStream(ctx, ip2, buildVLESSRequest(dUUID, append([]byte{0x0a, byte(len(flow))}, flow...), CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1}))
	if fix.limiter.IsBanned(ip2) {
		t.Fatal("ip2 should NOT be banned on XTLS flow rejection")
	}
	badIP := netip.MustParseAddr("203.0.113.99")
	badHdr := buildVLESSRequest([16]byte{0xff, 0xee}, nil, CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1})
	for range 2 {
		fix.drainPipeStream(ctx, badIP, badHdr)
	}
	if !fix.limiter.IsBanned(badIP) {
		t.Fatal("badIP should be banned after 2 unknown UUID attempts")
	}

	logs := fix.logs.String()
	if !strings.Contains(logs, "event=vless_session_denied") || !strings.Contains(logs, "event=vless_auth_failed") {
		t.Fatalf("missing expected log events:\n%s", logs)
	}
	if strings.Contains(logs, "event=vless_auth_failed ip=198.51.100.31") {
		t.Fatalf("unexpected vless_auth_failed for ip2:\n%s", logs)
	}
}

func TestVLESSRapid200StreamsNeverExhaustMaxStreamsPerUser(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fix := newTestFixtureWithOpts(t, 10, 128, router.Options{
		Dialer: loopbackDialer{}, IdleTimeout: 250 * time.Millisecond,
		WriteTimeout: 100 * time.Millisecond, UplinkOnlyTimeout: 30 * time.Millisecond, DownlinkOnlyTimeout: 40 * time.Millisecond,
	})

	targetLn := mustListenTCP(t, nil, func(conn net.Conn) {
		defer conn.Close()
		var mode [1]byte
		if _, err := io.ReadFull(conn, mode[:]); err == nil {
			if mode[0] == 'N' {
				_, _ = conn.Write([]byte("ok"))
				return
			}
			if mode[0] == 'L' {
				_, _ = io.Copy(io.Discard, conn)
			}
			<-ctx.Done()
		}
	})

	_, hdr := fix.mustUserHeader(t, store.User{Username: "rapid_u", Protocols: "vless_tcp", MaxDevices: 2}, targetLn.Addr().(*net.TCPAddr))
	clientIP := netip.MustParseAddr("198.51.100.88")
	var srvWG sync.WaitGroup
	vlessLn := mustListenTCP(t, &srvWG, func(c net.Conn) {
		fix.srv.HandleStream(ctx, c, clientIP, accounting.ProtoVLESSTCP)
	})

	var wg sync.WaitGroup
	var badEcho atomic.Int32
	sem := make(chan struct{}, 48)
	for i := 0; i < 200; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int) {
			defer func() { <-sem; wg.Done() }()
			cli, err := net.Dial("tcp4", vlessLn.Addr().String())
			if err != nil {
				badEcho.Add(1)
				return
			}
			tc := cli.(*net.TCPConn)
			_, _ = tc.Write(append(append([]byte(nil), hdr...), "NLA"[idx%3]))
			switch idx % 3 {
			case 0:
				var resp [4]byte
				if _, err := io.ReadFull(tc, resp[:]); err != nil || string(resp[:]) != "\x00\x00ok" {
					badEcho.Add(1)
				}
			case 1:
				_ = tc.CloseWrite()
				_, _ = io.ReadAll(tc)
			default:
				_ = tc.SetLinger(0)
			}
			_ = tc.Close()
		}(i)
	}
	wg.Wait()
	_ = vlessLn.Close()
	srvWG.Wait()

	if badEcho.Load() != 0 {
		t.Fatalf("normal VLESS streams failed: %d", badEcho.Load())
	}
	if strings.Contains(fix.logs.String(), accounting.ErrMaxStreamsReached.Error()) || strings.Contains(fix.logs.String(), "vless_session_denied") {
		t.Fatalf("unexpected stream exhaustion denial:\n%s", fix.logs.String())
	}
	if active := fix.acct.UserLiveMetrics("rapid_u").ActiveSessions; active != 0 {
		t.Fatalf("active sessions after 200 streams = %d, want 0", active)
	}
}

func TestVLESSTCPDebugLoggingOnIPv6AndDialFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "dbg.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	logs := &syncBuffer{}
	srv, err := New(Options{
		Store:      st,
		Router:     router.New(router.Options{}),
		UDPEnabled: true,
		Logger:     slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}

	hash, _ := security.HashPasswordArgon2id("pw")
	u, err := st.CreateUser(ctx, store.User{Username: "dbg_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	uid, _ := store.ParseUUID(u.UUID)
	clientIP := netip.MustParseAddr("198.51.100.90")

	// 1) Pure IPv6 target rejected at Debug level.
	v6Hdr := buildVLESSRequest(uid, nil, CmdTCP, 443, AtypIPv6, netip.MustParseAddr("2001:4860:4860::8888").AsSlice())
	c1, c2 := net.Pipe()
	done1 := make(chan struct{})
	go func() { defer close(done1); srv.HandleStream(ctx, c1, clientIP, accounting.ProtoVLESSTCP) }()
	_, _ = c2.Write(v6Hdr)
	_, _ = io.ReadAll(c2)
	_ = c2.Close()
	<-done1

	// 2) Blocked port / dial failure logged at Debug level.
	dialFailHdr := buildVLESSRequest(uid, nil, CmdTCP, 25, AtypIPv4, []byte{1, 1, 1, 1})
	c3, c4 := net.Pipe()
	done2 := make(chan struct{})
	go func() { defer close(done2); srv.HandleStream(ctx, c3, clientIP, accounting.ProtoVLESSTCP) }()
	_, _ = c4.Write(dialFailHdr)
	_, _ = io.ReadAll(c4)
	_ = c4.Close()
	<-done2

	out := logs.String()
	if !strings.Contains(out, "vless tcp target rejected") || !strings.Contains(out, "non_ipv4_destination") {
		t.Fatalf("missing IPv6 rejection debug log:\n%s", out)
	}
	if !strings.Contains(out, "vless tcp dial failed") {
		t.Fatalf("missing dial failure debug log:\n%s", out)
	}
}

func TestVLESSHandleStreamSafelyDeniesCmdMuxUntilWired(t *testing.T) {
	t.Parallel()
	fix := newTestFixture(t, 2, false)
	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw")
	u, err := fix.st.CreateUser(ctx, store.User{Username: "mux_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	uid, _ := store.ParseUUID(u.UUID)

	muxHdr := make([]byte, 0, 25)
	muxHdr = append(muxHdr, Version0)
	muxHdr = append(muxHdr, uid[:]...)
	muxHdr = append(muxHdr, 0x00, CmdMux, 0x00, 0x04, 0x00, 0x01, MuxStatusEnd, 0x00)

	clientIP := netip.MustParseAddr("198.51.100.91")
	for range 3 {
		fix.drainPipeStream(ctx, clientIP, muxHdr)
	}
	if fix.limiter.IsBanned(clientIP) {
		t.Fatal("valid UUID sending CmdMux must not trigger fail2ban IP ban")
	}
	if fix.acct.ActiveTCPConns() != 0 || fix.acct.ActiveUDPStreams() != 0 {
		t.Fatalf("active counters leaked: tcp=%d udp=%d", fix.acct.ActiveTCPConns(), fix.acct.ActiveUDPStreams())
	}
	logs := fix.logs.String()
	if !strings.Contains(logs, "event=vless_session_denied") || !strings.Contains(logs, ErrUnsupportedCommand.Error()) {
		t.Fatalf("expected CmdMux denial log, got:\n%s", logs)
	}

	fix.srv.udpEnabled = false
	fix.drainPipeStream(ctx, clientIP, muxHdr)
	if !strings.Contains(fix.logs.String(), ErrUDPDisabled.Error()) {
		t.Fatalf("expected ErrUDPDisabled when udpEnabled=false, got:\n%s", fix.logs.String())
	}
}
