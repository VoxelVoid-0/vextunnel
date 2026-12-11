package sshserver

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type loopbackTestDialer struct{}

func (loopbackTestDialer) DialContext(ctx context.Context, _ string, address string) (net.Conn, error) {
	var d net.Dialer
	d.SetMultipathTCP(false)
	return d.DialContext(ctx, "tcp4", address)
}

func TestEnsureHostKeysPersists(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "hostkeys")
	keys1, err := EnsureHostKeys(dir)
	if err != nil {
		t.Fatalf("EnsureHostKeys first call: %v", err)
	}
	if len(keys1) != 2 {
		t.Fatalf("len(keys1) = %d, want 2", len(keys1))
	}

	if _, err := os.Stat(filepath.Join(dir, ed25519KeyFile)); err != nil {
		t.Fatalf("missing ed25519 hostkey: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, rsaKeyFile)); err != nil {
		t.Fatalf("missing rsa hostkey: %v", err)
	}

	keys2, err := EnsureHostKeys(dir)
	if err != nil {
		t.Fatalf("EnsureHostKeys second call: %v", err)
	}
	for i := range keys1 {
		if !bytes.Equal(keys1[i].PublicKey().Marshal(), keys2[i].PublicKey().Marshal()) {
			t.Fatalf("hostkey[%d] changed across reload", i)
		}
	}
}

func TestAlgorithmsLegacyCompatToggle(t *testing.T) {
	t.Parallel()

	auth := NewStaticAuthenticator(map[string]string{"u": "p"})
	dir := t.TempDir()

	strictSrv, err := New(Options{HostKeyDir: dir, Authenticator: auth, LegacySSHCompat: false})
	if err != nil {
		t.Fatalf("New strict: %v", err)
	}
	strictAlgs := strictSrv.Algorithms()
	if slices.Contains(strictAlgs.Ciphers, "3des-cbc") || slices.Contains(strictAlgs.MACs, "hmac-sha1") {
		t.Fatalf("strict algorithms unexpectedly contain legacy algos: %+v", strictAlgs)
	}

	compatSrv, err := New(Options{HostKeyDir: dir, Authenticator: auth, LegacySSHCompat: true})
	if err != nil {
		t.Fatalf("New compat: %v", err)
	}
	compatAlgs := compatSrv.Algorithms()
	if !slices.Contains(compatAlgs.Ciphers, "3des-cbc") || !slices.Contains(compatAlgs.MACs, "hmac-sha1") {
		t.Fatalf("legacy compat algorithms missing legacy algos: %+v", compatAlgs)
	}
}

func TestEndToEndIngressToSSHDirectTCPIPAndRejections(t *testing.T) {
	t.Parallel()

	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	sshSrv, err := New(Options{
		HostKeyDir:    t.TempDir(),
		Authenticator: NewStaticAuthenticator(map[string]string{"alice": "pass1234"}),
		Dialer:        loopbackTestDialer{},
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	ingSrv, err := ingress.NewServer(ingress.Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true},
		},
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		PreAuthTimeout:     3 * time.Second,
		AutoDetectTimeout:  120 * time.Millisecond,
		Handler: func(ctx context.Context, conn net.Conn, meta ingress.ConnMeta) {
			sshSrv.HandleConn(ctx, conn, meta.ClientIP)
		},
	})
	if err != nil {
		t.Fatalf("ingress.NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ingSrv.Listen(ctx); err != nil {
		t.Fatalf("ingress.Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- ingSrv.Serve(ctx) }()

	ingAddr := ingSrv.Addrs()[0].String()

	// 1. Wrong password must fail over Android split 100-continue + GET- payload.
	badRaw := dialAndHandshakeAndroidSplit(t, ingAddr)
	_, _, _, err = ssh.NewClientConn(badRaw, ingAddr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("wrong-pass")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	_ = badRaw.Close()
	if err == nil {
		t.Fatal("expected SSH auth failure with wrong password")
	}

	// 2. Valid password succeeds over Android split payload, forwards direct-tcpip,
	//    and strictly rejects session + tcpip-forward (-R).
	rawConn := dialAndHandshakeAndroidSplit(t, ingAddr)
	cConn, chans, reqs, err := ssh.NewClientConn(rawConn, ingAddr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("pass1234")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("ssh.NewClientConn: %v", err)
	}
	client := ssh.NewClient(cConn, chans, reqs)

	// Verify direct-tcpip -> local echo server.
	tc, err := client.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("client.Dial direct-tcpip: %v", err)
	}
	if _, err := io.WriteString(tc, "hello-vextunnel"); err != nil {
		t.Fatalf("write echo: %v", err)
	}
	if cw, ok := tc.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	echoed, err := io.ReadAll(tc)
	if err != nil {
		t.Fatalf("read echo: %v", err)
	}
	_ = tc.Close()
	if string(echoed) != "hello-vextunnel" {
		t.Fatalf("echoed = %q, want hello-vextunnel", string(echoed))
	}

	// Verify dummy session opens while exec is rejected.
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.Run("id"); err == nil {
		t.Fatal("expected exec on dummy session to be rejected")
	}
	_ = sess.Close()

	// Verify tcpip-forward (-R) is rejected.
	if ln, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
		_ = ln.Close()
		t.Fatal("expected tcpip-forward (-R) to be rejected")
	}
	_ = client.Close()

	// 3. Verify RFC 6455 WebSocket-framed SSH-2 end-to-end.
	wsRaw := dialAndHandshakeRFC6455(t, ingAddr)
	wsSSHConn, wsChans, wsReqs, err := ssh.NewClientConn(wsRaw, ingAddr, &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("pass1234")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		_ = wsRaw.Close()
		t.Fatalf("ws ssh.NewClientConn: %v", err)
	}
	wsClient := ssh.NewClient(wsSSHConn, wsChans, wsReqs)
	wtc, err := wsClient.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("ws client.Dial: %v", err)
	}
	_, _ = io.WriteString(wtc, "ws-ok")
	if cw, ok := wtc.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	wsOut, err := io.ReadAll(wtc)
	if err != nil {
		t.Fatalf("ws read echo: %v", err)
	}
	_ = wtc.Close()
	_ = wsClient.Close()
	if string(wsOut) != "ws-ok" {
		t.Fatalf("ws echoed = %q, want ws-ok", string(wsOut))
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("ingress.Serve error: %v", err)
	}
}

func TestDefaultSafeDialerRejectsLoopbackAndMetadataOverSSH(t *testing.T) {
	t.Parallel()

	sshSrv, err := New(Options{
		HostKeyDir:    t.TempDir(),
		Authenticator: NewStaticAuthenticator(map[string]string{"alice": "pass1234"}),
		Dialer:        security.NewSafeDialer(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("sshserver.New: %v", err)
	}

	cSide, sSide := newBufferedMemPipe()
	defer cSide.Close()
	defer sSide.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		sshSrv.HandleConn(ctx, sSide, netip.MustParseAddr("198.51.100.10"))
	}()

	cConn, chans, reqs, err := ssh.NewClientConn(cSide, "pipe", &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.Password("pass1234")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.NewClientConn: %v", err)
	}
	client := ssh.NewClient(cConn, chans, reqs)

	for _, target := range []string{"127.0.0.1:8088", "169.254.169.254:80", "10.0.0.1:80"} {
		conn, err := client.Dial("tcp", target)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("expected SSRF target %s to be rejected", target)
		}
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("target %s error = %v, want ssh.Prohibited", target, err)
		}
	}

	_ = client.Close()
	cancel()
	<-done
}

func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func dialAndHandshakeAndroidSplit(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: www.zoom.us\r\nExpect: 100-continue\r\n\r\n"); err != nil {
		t.Fatalf("write split block 1: %v", err)
	}
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("expected 100 Continue, got %q (err=%v)", string(buf[:n]), err)
	}

	if _, err := io.WriteString(conn, "GET- / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: Websocket\r\nConnection: Upgrade\r\n\r\n"); err != nil {
		t.Fatalf("write split block 2: %v", err)
	}
	n, err = conn.Read(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 101 Switching Protocols") {
		t.Fatalf("expected 101, got %q (err=%v)", string(buf[:n]), err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

func dialAndHandshakeRFC6455(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	req := "GET / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write WS upgrade: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
		t.Fatalf("expected 101, got %q (err=%v)", string(buf[:n]), err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &clientWSConn{Conn: conn}
}
