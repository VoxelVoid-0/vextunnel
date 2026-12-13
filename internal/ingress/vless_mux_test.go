package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestFiveWaySharedTLSMuxAndPlainSecurityBoundary(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "mux.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	hash, _ := security.HashPasswordArgon2id("pw")
	u, err := st.CreateUser(ctx, store.User{Username: "muxuser", PasswordHash: hash, MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	portalSrv, err := portal.New(portal.Options{
		ListenAddr: "127.0.0.1:0", Title: "VexMux", PublicHost: "vpn.example.com",
		PublicPort: 443, Store: st, Accounting: accounting.NewManager(accounting.Options{Store: st}),
	})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}

	certFile, keyFile := writeSelfSignedTestCert(t, t.TempDir())
	type sshEvent struct {
		mode  StreamMode
		first string
	}
	type vlessEvent struct {
		proto string
		mode  StreamMode
		first []byte
	}
	sshCh := make(chan sshEvent, 8)
	vlessCh := make(chan vlessEvent, 8)

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWSS, Enabled: true, TLSCertFile: certFile, TLSKeyFile: keyFile},
			{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true},
		},
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		PreAuthTimeout:     2 * time.Second,
		AutoDetectTimeout:  120 * time.Millisecond,
		VLESSWSPath:        "/vless",
		VLESSTCPTLS:        true,
		VLESSWSTLS:         true,
		VLESSWSPlain:       true,
		PortalHandler:      portalSrv.Handler(),
		Handler: func(_ context.Context, conn net.Conn, meta ConnMeta) {
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			sshCh <- sshEvent{mode: meta.StreamMode, first: string(buf[:n])}
		},
		VLESSHandler: func(_ context.Context, conn net.Conn, meta ConnMeta, proto string) {
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			vlessCh <- vlessEvent{proto: proto, mode: meta.StreamMode, first: append([]byte(nil), buf[:n]...)}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(ctx); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	wssAddr := srv.Addrs()[0].String()
	wsAddr := srv.Addrs()[1].String()

	// 1. Portal /sub/<token> over TLS.
	httpCli := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := httpCli.Get("https://" + wssAddr + "/sub/" + u.SubToken)
	if err != nil {
		t.Fatalf("GET /sub: %v", err)
	}
	_ = resp.Body.Close()
	httpCli.CloseIdleConnections()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sub status = %d", resp.StatusCode)
	}

	// 2. VLESS WS+TLS with ?ed=2048, bug-host Host:, mismatched SNI, and uTLS ALPN check.
	earlyPayload := []byte{0x00, 1, 2, 3, 4, 'E', 'D'}
	edProto := base64.RawURLEncoding.EncodeToString(earlyPayload)
	vwsConn, err := tls.Dial("tcp4", wssAddr, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "bug.host.invalid",
		NextProtos:         []string{"h2", "http/1.1"},
	})
	if err != nil {
		t.Fatalf("tls.Dial vless ws: %v", err)
	}
	if gotALPN := vwsConn.ConnectionState().NegotiatedProtocol; gotALPN != "http/1.1" {
		t.Fatalf("NegotiatedProtocol = %q, want http/1.1", gotALPN)
	}
	_, _ = io.WriteString(vwsConn, "GET /vless?ed=2048 HTTP/1.1\r\nHost: quiz.vidio.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: "+edProto+"\r\n\r\n")
	r := bufio.NewReader(vwsConn)
	statusLine, err := r.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("vless ws status = %q err=%v", statusLine, err)
	}
	var sawProtoEcho bool
	for {
		line, _ := r.ReadString('\n')
		if strings.HasPrefix(strings.ToLower(line), "sec-websocket-protocol:") && strings.Contains(line, edProto) {
			sawProtoEcho = true
		}
		if line == "\r\n" || line == "" {
			break
		}
	}
	if !sawProtoEcho {
		t.Fatalf("101 response did not echo Sec-WebSocket-Protocol")
	}
	evWS := <-vlessCh
	_ = vwsConn.Close()
	if evWS.proto != config.ProtoVLESSWS || evWS.mode != StreamWebSocket || string(evWS.first) != string(earlyPayload) {
		t.Fatalf("vless ws event = %+v", evWS)
	}

	// 3. SSH-WSS + split 100-continue/GET- on the same :443 listener.
	splitConn, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial split ssh: %v", err)
	}
	_, _ = io.WriteString(splitConn, "GET / HTTP/1.1\r\nHost: vpn.example.com\r\nExpect: 100-continue\r\n\r\n")
	buf := make([]byte, 256)
	n, _ := splitConn.Read(buf)
	if string(buf[:n]) != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("split 100-continue = %q", string(buf[:n]))
	}
	_, _ = io.WriteString(splitConn, "GET- / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: Websocket\r\nConnection: Upgrade\r\n\r\nSSH-2.0-SplitWSS\r\n")
	n, _ = splitConn.Read(buf)
	if !strings.Contains(string(buf[:n]), "101 Switching Protocols") {
		t.Fatalf("split 101 = %q", string(buf[:n]))
	}
	evSplit := <-sshCh
	_ = splitConn.Close()
	if evSplit.mode != StreamRawSSH || evSplit.first != "SSH-2.0-SplitWSS\r\n" {
		t.Fatalf("split ssh event = %+v", evSplit)
	}

	// 4. Direct SSH-TLS.
	dssh, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial direct ssh: %v", err)
	}
	_, _ = io.WriteString(dssh, "SSH-2.0-Direct\r\n")
	evDirect := <-sshCh
	_ = dssh.Close()
	if evDirect.mode != StreamRawSSH || evDirect.first != "SSH-2.0-Direct\r\n" {
		t.Fatalf("direct ssh event = %+v", evDirect)
	}

	// 5. VLESS TCP+TLS.
	vtcp, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial vless tcp: %v", err)
	}
	rawVLESS := []byte{0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0x00, 0x01, 0x01, 0xbb, 0x01, 1, 1, 1, 1}
	_, _ = vtcp.Write(rawVLESS)
	evTCP := <-vlessCh
	_ = vtcp.Close()
	if evTCP.proto != config.ProtoVLESSTCP || evTCP.mode != StreamVLESS || len(evTCP.first) != len(rawVLESS) {
		t.Fatalf("vless tcp event = %+v", evTCP)
	}

	// 6. Plain :80 security boundary: raw 0x00 VLESS TCP MUST be rejected even when VLESSWSPlain=true.
	plainConn, err := net.DialTimeout("tcp4", wsAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial plain ws: %v", err)
	}
	_ = plainConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = plainConn.Write(rawVLESS)
	_, _ = io.ReadAll(plainConn)
	_ = plainConn.Close()
	select {
	case leak := <-vlessCh:
		t.Fatalf("plain :80 leaked raw 0x00 VLESS TCP to handler: %+v", leak)
	default:
	}

	// 7. CRLF injection in Sec-WebSocket-Protocol must return 400 Bad Request.
	badWS, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial bad ws: %v", err)
	}
	_, _ = io.WriteString(badWS, "GET /vless HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: abc\x20def\r\n\r\n")
	badResp, _ := io.ReadAll(badWS)
	_ = badWS.Close()
	if !strings.HasPrefix(string(badResp), "HTTP/1.1 400 Bad Request") {
		t.Fatalf("expected 400 on invalid Sec-WebSocket-Protocol, got %q", string(badResp))
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func TestSplitPortProtocolAllowlistAndStrictWSMasking(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	certFile, keyFile := writeSelfSignedTestCert(t, t.TempDir())
	vlessCh := make(chan string, 4)
	sshCh := make(chan string, 4)

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWSS, Enabled: true, TLSCertFile: certFile, TLSKeyFile: keyFile, Protocols: []string{config.ProtoVLESSTCP}},
			{Addr: "127.0.0.1:0", Mode: config.ModeWSS, Enabled: true, TLSCertFile: certFile, TLSKeyFile: keyFile, Protocols: []string{config.ProtoVLESSWS, config.ProtoSSH}},
		},
		PreAuthTimeout:    2 * time.Second,
		AutoDetectTimeout: 100 * time.Millisecond,
		VLESSWSPath:       "/vless",
		VLESSTCPTLS:       true,
		VLESSWSTLS:        true,
		Handler:           func(_ context.Context, c net.Conn, _ ConnMeta) { _ = c.Close(); sshCh <- "ssh" },
		VLESSHandler:      func(_ context.Context, c net.Conn, _ ConnMeta, p string) { _ = c.Close(); vlessCh <- p },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(ctx); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	tcpOnlyAddr := srv.Addrs()[0].String()
	wsSSHAddr := srv.Addrs()[1].String()

	// VLESS WS must be 404 on tcpOnlyAddr.
	c1, err := tls.Dial("tcp4", tcpOnlyAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c1, "GET /vless HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	out, _ := io.ReadAll(c1)
	_ = c1.Close()
	if !strings.HasPrefix(string(out), "HTTP/1.1 404 Not Found") {
		t.Fatalf("expected 404 on vless_tcp-only port, got %q", string(out))
	}

	// VLESS TCP 0x00 must NOT reach VLESSHandler on wsSSHAddr.
	c2, err := tls.Dial("tcp4", wsSSHAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = c2.SetDeadline(time.Now().Add(time.Second))
	_, _ = c2.Write([]byte{0x00, 1, 2, 3, 4})
	_, _ = io.ReadAll(c2)
	_ = c2.Close()

	// StrictWSConn rejects unmasked client frames.
	p1, p2 := net.Pipe()
	defer func() { _ = p1.Close(); _ = p2.Close() }()
	strict := NewStrictWSConn(p1, nil)
	go func() { _, _ = p2.Write([]byte{0x82, 0x02, 'h', 'i'}) }()
	if _, err := strict.Read(make([]byte, 8)); err != ErrWSProtocol {
		t.Fatalf("StrictWSConn unmasked err = %v, want ErrWSProtocol", err)
	}
	if len(vlessCh) != 0 || len(sshCh) != 0 {
		t.Fatalf("unexpected handoffs: vless=%d ssh=%d", len(vlessCh), len(sshCh))
	}

	cancel()
	<-serveErr
}
