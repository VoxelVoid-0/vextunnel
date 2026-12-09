package ingress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestConnLimiterCapsRateLimitedLoggingAndRelease(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	lim := newConnLimiter(3, 2)
	lim.now = func() time.Time { return now }

	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")
	ip3 := netip.MustParseAddr("198.51.100.3")

	if ok, _, _, _ := lim.acquire(ip1); !ok {
		t.Fatal("acquire 1 for ip1 failed")
	}
	if ok, _, _, _ := lim.acquire(ip1); !ok {
		t.Fatal("acquire 2 for ip1 failed")
	}
	// 3rd from ip1 hits per-IP cap (logged).
	ok, reason, shouldLog, suppressed := lim.acquire(ip1)
	if ok || reason != "per_ip_limit" || !shouldLog || suppressed != 0 {
		t.Fatalf("unexpected 3rd ip1 result: ok=%v reason=%q log=%v supp=%d", ok, reason, shouldLog, suppressed)
	}
	// 4th from ip1 within cooldown is rate-limited (not logged).
	ok, reason, shouldLog, _ = lim.acquire(ip1)
	if ok || reason != "per_ip_limit" || shouldLog {
		t.Fatalf("expected rate-limited per_ip_limit rejection, got ok=%v reason=%q log=%v", ok, reason, shouldLog)
	}

	// Acquire 3rd global slot from ip2, then ip3 hits global cap.
	if ok, _, _, _ := lim.acquire(ip2); !ok {
		t.Fatal("acquire 1 for ip2 failed")
	}
	ok, reason, shouldLog, _ = lim.acquire(ip3)
	if ok || reason != "global_limit" || !shouldLog {
		t.Fatalf("expected global_limit rejection, got ok=%v reason=%q log=%v", ok, reason, shouldLog)
	}

	// Advance time and verify suppressed count is reported on next logged per-IP reject.
	lim.release(ip2)
	now = now.Add(6 * time.Second)
	ok, reason, shouldLog, suppressed = lim.acquire(ip1)
	if ok || reason != "per_ip_limit" || !shouldLog || suppressed != 1 {
		t.Fatalf("expected logged per_ip_limit with suppressed=1, got ok=%v reason=%q log=%v supp=%d", ok, reason, shouldLog, suppressed)
	}

	lim.release(ip1)
	lim.release(ip1)
	if len(lim.perIP) != 0 || lim.total != 0 {
		t.Fatalf("expected clean release, got total=%d perIP=%v", lim.total, lim.perIP)
	}
}

func TestListenerAdmissionCapsAndRelease(t *testing.T) {
	t.Parallel()

	var logBuf syncLogBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	entered := make(chan struct{}, 4)
	releaseHold := make(chan struct{})

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeDirectSSH, Enabled: true},
		},
		MaxConcurrentConns: 3,
		MaxConnsPerIP:      2,
		Logger:             logger,
		Handler: func(_ context.Context, conn net.Conn, _ ConnMeta) {
			entered <- struct{}{}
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
	c1, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	c2, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()

	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for admitted connections")
		}
	}

	// Excess connections from 127.0.0.1 must be closed immediately before spawning handlers.
	for i := 0; i < 4; i++ {
		excess, err := net.DialTimeout("tcp4", addr, 2*time.Second)
		if err == nil {
			_ = excess.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var one [1]byte
			_, rerr := excess.Read(one[:])
			_ = excess.Close()
			if rerr == nil {
				t.Fatalf("excess connection %d was not closed by admission limit", i)
			}
		}
	}

	logs := logBuf.String()
	if strings.Count(logs, "ingress connection rejected by admission limit") != 1 {
		t.Fatalf("expected rate-limited single rejection log, got:\n%s", logs)
	}

	// Release held connections and verify new admission succeeds cleanly.
	close(releaseHold)
	_ = c1.Close()
	_ = c2.Close()

	deadline := time.Now().Add(2 * time.Second)
	for {
		srv.limiter.mu.Lock()
		total := srv.limiter.total
		srv.limiter.mu.Unlock()
		if total == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("limiter total did not return to 0, got %d", total)
		}
		time.Sleep(10 * time.Millisecond)
	}

	c3, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial after release failed: %v", err)
	}
	_ = c3.Close()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("new connection after release was not admitted")
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func TestListenerWSSCertAutoReload(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	writeCertWithSerial(t, certFile, keyFile, 1, "v1.vextunnel.local", time.Time{})

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{
				Addr:        "127.0.0.1:0",
				Mode:        config.ModeWSS,
				Enabled:     true,
				TLSCertFile: certFile,
				TLSKeyFile:  keyFile,
			},
		},
		PreAuthTimeout: 2 * time.Second,
		Handler: func(_ context.Context, conn net.Conn, _ ConnMeta) {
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
	dialAndCheck := func(wantSerial int64, wantCN string) {
		t.Helper()
		conn, err := tls.Dial("tcp4", addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "SSH-2.0-Test\r\n")
		certs := conn.ConnectionState().PeerCertificates
		if len(certs) == 0 {
			t.Fatal("expected peer certificate")
		}
		if certs[0].SerialNumber.Int64() != wantSerial || certs[0].Subject.CommonName != wantCN {
			t.Fatalf("got cert serial=%d cn=%q, want serial=%d cn=%q",
				certs[0].SerialNumber.Int64(), certs[0].Subject.CommonName, wantSerial, wantCN)
		}
	}

	dialAndCheck(1, "v1.vextunnel.local")

	// Rotate certificate & key on disk with distinct CN and bumped mtime.
	writeCertWithSerial(t, certFile, keyFile, 2, "v2-rotated.vextunnel.local", time.Now().Add(5*time.Second))
	dialAndCheck(2, "v2-rotated.vextunnel.local")

	// Corrupt cert on disk; handshake must keep serving cached rotated cert instead of failing.
	if err := os.WriteFile(certFile, []byte("not-a-pem-cert"), 0o600); err != nil {
		t.Fatalf("corrupt cert: %v", err)
	}
	bump := time.Now().Add(10 * time.Second)
	_ = os.Chtimes(certFile, bump, bump)
	dialAndCheck(2, "v2-rotated.vextunnel.local")

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func writeCertWithSerial(t *testing.T, certPath, keyPath string, serial int64, cn string, modTime time.Time) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if !modTime.IsZero() {
		_ = os.Chtimes(certPath, modTime, modTime)
		_ = os.Chtimes(keyPath, modTime, modTime)
	}
}
