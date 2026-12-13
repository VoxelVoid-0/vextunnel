package vless

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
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
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func startEchoTCP(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln
}

func newTestFixture(t *testing.T, maxFailures int, allowLoopback bool) *testFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "vless.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.ManagerConfig{
		Store:               st,
		MultiLoginPolicy:    accounting.PolicyStrictReject,
		MaxStreamsPerUser:   16,
		ExpiryCheckInterval: 50 * time.Millisecond,
	})
	acct.Start(ctx)
	t.Cleanup(func() { _ = acct.Shutdown(context.Background()) })

	var rtrOpts router.Options
	if allowLoopback {
		rtrOpts.Dialer = loopbackDialer{}
	}
	rtr := router.New(rtrOpts)

	logs := &syncBuffer{}
	logger := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	limiter := security.NewAuthRateLimiter(maxFailures, 5*time.Minute)

	srv, err := New(Options{
		Store:             st,
		Accounting:        acct,
		Router:            rtr,
		AuthRateLimiter:   limiter,
		UDPEnabled:        true,
		MaxStreamsPerUser: 16,
		Logger:            logger,
	})
	if err != nil {
		t.Fatalf("vless.New: %v", err)
	}
	return &testFixture{st: st, acct: acct, limiter: limiter, logs: logs, srv: srv, echo: startEchoTCP(t)}
}

func selfSignedTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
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
	u, err := fix.st.CreateUser(ctx, store.User{
		Username:   "alice",
		PasswordHash: hash,
		Protocols:  "vless_tcp,vless_ws",
		MaxDevices: 1,
		QuotaBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	uuidBytes, _ := store.ParseUUID(u.UUID)
	echoAddr := fix.echo.Addr().(*net.TCPAddr)
	reqHdr := buildVLESSRequest(uuidBytes, nil, CmdTCP, uint16(echoAddr.Port), AtypIPv4, echoAddr.IP.To4())

	// 1. VLESS TCP+TLS round-trip.
	tlsLn, err := tls.Listen("tcp4", "127.0.0.1:0", selfSignedTLSConfig(t))
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	defer func() { _ = tlsLn.Close() }()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go fix.srv.HandleStream(ctx, c, netip.MustParseAddr("198.51.100.10"), accounting.ProtoVLESSTCP)
		}
	}()

	cli, err := tls.Dial("tcp4", tlsLn.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	_, _ = cli.Write(append(reqHdr, []byte("ping-tcp")...))
	buf := make([]byte, 32)
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := io.ReadAtLeast(cli, buf, 10)
	if err != nil || string(buf[:n]) != "\x00\x00ping-tcp" {
		t.Fatalf("tcp echo = (%q, %v)", buf[:n], err)
	}
	_ = cli.Close()

	// 2. VLESS WS with ?ed=2048 early data.
	c1, c2 := net.Pipe()
	early := append(append([]byte(nil), reqHdr...), []byte("ping-ws-ed")...)
	wsSrv := ingress.NewStrictWSConn(c1, early)
	go fix.srv.HandleStream(ctx, wsSrv, netip.MustParseAddr("198.51.100.10"), accounting.ProtoVLESSWS)

	wsCli := ingress.NewWSConn(c2)
	_ = wsCli.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = io.ReadAtLeast(wsCli, buf, 12)
	if err != nil || string(buf[:n]) != "\x00\x00ping-ws-ed" {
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

	// 1. Quota cut mid-stream.
	uQuota, _ := fix.st.CreateUser(ctx, store.User{
		Username: "quota_u", PasswordHash: hash, Protocols: "vless_tcp", QuotaBytes: 80, MaxDevices: 2,
	})
	qUUID, _ := store.ParseUUID(uQuota.UUID)
	qHdr := buildVLESSRequest(qUUID, nil, CmdTCP, uint16(echoAddr.Port), AtypIPv4, echoAddr.IP.To4())

	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fix.srv.HandleStream(ctx, c1, netip.MustParseAddr("198.51.100.20"), accounting.ProtoVLESSTCP)
	}()
	_, _ = c2.Write(qHdr)
	_, _ = c2.Write(bytes.Repeat([]byte("A"), 128))
	_, _ = io.ReadAll(c2)
	_ = c2.Close()
	<-done

	// 2. Unique-IP max_devices=1 allows multiple concurrent streams from IP1, denies IP2 with session_denied.
	uDev, _ := fix.st.CreateUser(ctx, store.User{
		Username: "dev_u", PasswordHash: hash, Protocols: "vless_tcp", MaxDevices: 1,
		StartAfterFirstUse: true, ExpiryDays: 7,
	})
	dUUID, _ := store.ParseUUID(uDev.UUID)
	dHdr := buildVLESSRequest(dUUID, nil, CmdTCP, uint16(echoAddr.Port), AtypIPv4, echoAddr.IP.To4())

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

	// Verify start_after_first_use activated expiry.
	activated, err := fix.st.GetUser(ctx, "dev_u")
	if err != nil || activated.ExpiresAt.IsZero() {
		t.Fatalf("start_after_first_use did not activate expiry: user=%+v err=%v", activated, err)
	}

	// 2nd IP must be denied as vless_session_denied (never banned).
	ip2 := netip.MustParseAddr("198.51.100.31")
	for i := 0; i < 3; i++ {
		dA, dB := net.Pipe()
		go fix.srv.HandleStream(ctx, dA, ip2, accounting.ProtoVLESSTCP)
		_, _ = dB.Write(dHdr)
		_, _ = io.ReadAll(dB)
		_ = dB.Close()
	}
	_ = s1B.Close()
	_ = s2B.Close()
	if fix.limiter.IsBanned(ip2) {
		t.Fatalf("ip2 should NOT be banned on max_devices denial")
	}

	// 3. XTLS flow addon on valid UUID -> vless_session_denied, never banned.
	flow := "xtls-rprx-vision"
	flowHdr := buildVLESSRequest(dUUID, append([]byte{0x0a, byte(len(flow))}, flow...), CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1})
	fA, fB := net.Pipe()
	go fix.srv.HandleStream(ctx, fA, ip2, accounting.ProtoVLESSTCP)
	_, _ = fB.Write(flowHdr)
	_, _ = io.ReadAll(fB)
	_ = fB.Close()
	if fix.limiter.IsBanned(ip2) {
		t.Fatalf("ip2 should NOT be banned on XTLS flow rejection")
	}

	// 4. Unknown UUID -> vless_auth_failed + rate-limiter ban after 2 tries.
	badIP := netip.MustParseAddr("203.0.113.99")
	badHdr := buildVLESSRequest([16]byte{0xff, 0xee}, nil, CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1})
	for i := 0; i < 2; i++ {
		bA, bB := net.Pipe()
		go fix.srv.HandleStream(ctx, bA, badIP, accounting.ProtoVLESSTCP)
		_, _ = bB.Write(badHdr)
		_, _ = io.ReadAll(bB)
		_ = bB.Close()
	}
	if !fix.limiter.IsBanned(badIP) {
		t.Fatalf("badIP should be banned after 2 unknown UUID attempts")
	}

	logs := fix.logs.String()
	if !strings.Contains(logs, "event=vless_session_denied") || !strings.Contains(logs, "event=vless_auth_failed") {
		t.Fatalf("missing expected log events:\n%s", logs)
	}
	if strings.Contains(logs, "ip=198.51.100.31") && strings.Contains(logs, "event=vless_auth_failed ip=198.51.100.31") {
		t.Fatalf("unexpected vless_auth_failed for ip2:\n%s", logs)
	}
	_ = binary.BigEndian
}
