package ingress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func TestListenerWSSDirectSSLToSSHAndWSUpgrade(t *testing.T) {
	t.Parallel()

	certFile, keyFile := writeSelfSignedTestCert(t, t.TempDir())

	type handoff struct {
		mode     StreamMode
		clientIP netip.Addr
		trustCF  bool
		first    string
	}
	gotCh := make(chan handoff, 2)

	cfMatcher, err := security.NewCloudflareMatcherFromCIDRs([]string{"127.0.0.0/8"})
	if err != nil {
		t.Fatalf("NewCloudflareMatcherFromCIDRs: %v", err)
	}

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
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		PreAuthTimeout:     2 * time.Second,
		AutoDetectTimeout:  150 * time.Millisecond,
		CFMatcher:          cfMatcher,
		Handler: func(_ context.Context, conn net.Conn, meta ConnMeta) {
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			gotCh <- handoff{
				mode:     meta.StreamMode,
				clientIP: meta.ClientIP,
				trustCF:  meta.TrustedCF,
				first:    string(buf[:n]),
			}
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
	go func() {
		serveErr <- srv.Serve(ctx)
	}()

	addr := srv.Addrs()[0].String()
	tlsDialCfg := &tls.Config{InsecureSkipVerify: true}

	// 1. Direct SSL -> SSH-2.0 peek path.
	c1, err := tls.Dial("tcp4", addr, tlsDialCfg)
	if err != nil {
		t.Fatalf("tls.Dial direct SSH: %v", err)
	}
	if _, err := io.WriteString(c1, "SSH-2.0-DirectSSL\r\n"); err != nil {
		t.Fatalf("write direct SSH: %v", err)
	}
	h1 := <-gotCh
	_ = c1.Close()
	if h1.mode != StreamRawSSH || h1.first != "SSH-2.0-DirectSSL\r\n" {
		t.Fatalf("direct SSL handoff = %+v", h1)
	}

	// 2. TLS -> HTTP WS Upgrade + CF-Connecting-IP + WS frame path.
	c2, err := tls.Dial("tcp4", addr, tlsDialCfg)
	if err != nil {
		t.Fatalf("tls.Dial WS: %v", err)
	}
	req := "GET / HTTP/1.1\r\n" +
		"Host: vpn.example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"CF-Connecting-IP: 198.51.100.44\r\n\r\n"
	if _, err := io.WriteString(c2, req); err != nil {
		t.Fatalf("write WS HTTP upgrade: %v", err)
	}

	resp := make([]byte, 512)
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := c2.Read(resp)
	if err != nil {
		t.Fatalf("read 101: %v", err)
	}
	if !strings.Contains(string(resp[:n]), "101 Switching Protocols") {
		t.Fatalf("unexpected response: %q", string(resp[:n]))
	}
	if err := writeMaskedWSFrame(c2, wsOpBinary, []byte("SSH-2.0-WSS\r\n")); err != nil {
		t.Fatalf("write WS binary frame: %v", err)
	}
	h2 := <-gotCh
	_ = c2.Close()
	if h2.mode != StreamWebSocket || !h2.trustCF || h2.clientIP != netip.MustParseAddr("198.51.100.44") || h2.first != "SSH-2.0-WSS\r\n" {
		t.Fatalf("WSS handoff = %+v", h2)
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve returned error on shutdown: %v", err)
	}
}

func TestIngressKeepAliveConfig(t *testing.T) {
	t.Parallel()

	ka := ingressKeepAliveConfig
	if !ka.Enable || ka.Idle != 30*time.Second || ka.Interval != 15*time.Second || ka.Count != 4 {
		t.Fatalf("ingressKeepAliveConfig = %+v, want Enable=true Idle=30s Interval=15s Count=4", ka)
	}
}

func writeSelfSignedTestCert(t *testing.T, dir string) (string, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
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

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}
