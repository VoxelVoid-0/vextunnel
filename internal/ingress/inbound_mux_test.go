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
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func TestMultiPortInboundIsolationSharedCertAndStealth404(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	certDir := t.TempDir()
	certFile, keyFile := writeSelfSignedTestCert(t, certDir)

	var portalHits atomic.Int64
	portalHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		portalHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "portal-ok")
	})

	const webBase = "/vt-panel-a1b2c3d4e5f6"
	var webHits atomic.Int64
	webHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "webadmin-ok")
	})

	type sshEvt struct {
		meta  ConnMeta
		first string
	}
	type vlessEvt struct {
		meta  ConnMeta
		proto string
		first []byte
	}
	sshCh := make(chan sshEvt, 16)
	vlessCh := make(chan vlessEvt, 16)

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{
				ID:          "wss-primary",
				Addr:        "127.0.0.1:0",
				Mode:        config.ModeWSS,
				Enabled:     true,
				Protocols:   []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS},
				TLSCertFile: certFile,
				TLSKeyFile:  keyFile,
			},
			{
				ID:           "game-8443",
				Addr:         "127.0.0.1:0",
				Mode:         config.ModeWSS,
				Enabled:      true,
				Protocols:    []string{config.ProtoSSH, config.ProtoVLESSWS},
				WSPath:       "/game-ws",
				ExposePortal: boolPtr(false),
				// Omit TLSCertFile/TLSKeyFile to verify primary WSS inheritance + reloader dedup.
				// Omit ExposeWebAdmin to verify default false on secondary WSS listeners.
			},
			{
				ID:           "plain-ws",
				Addr:         "127.0.0.1:0",
				Mode:         config.ModeWS,
				Enabled:      true,
				Protocols:    []string{config.ProtoVLESSWS},
				WSPath:       "/plain-ws",
				ExposePortal: boolPtr(false),
			},
			{
				ID:      "legacy-ws",
				Addr:    "127.0.0.1:0",
				Mode:    config.ModeWS,
				Enabled: true,
				// Protocols nil + VLESSWSPlain false => must NOT leak vless_ws onto legacy WS.
			},
		},
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		PreAuthTimeout:     2 * time.Second,
		AutoDetectTimeout:  120 * time.Millisecond,
		VLESSWSPath:        "/vless",
		VLESSTCPTLS:        true,
		VLESSWSTLS:         true,
		VLESSWSPlain:       false,
		PortalHandler:      portalHandler,
		WebAdminHandler:    webHandler,
		WebAdminBasePath:   webBase,
		Handler: func(_ context.Context, conn net.Conn, meta ConnMeta) {
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			sshCh <- sshEvt{meta: meta, first: string(buf[:n])}
		},
		VLESSHandler: func(_ context.Context, conn net.Conn, meta ConnMeta, proto string) {
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			vlessCh <- vlessEvt{meta: meta, proto: proto, first: append([]byte(nil), buf[:n]...)}
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(ctx); err != nil {
		t.Fatalf("Listen: %v", err)
	}

	// Verify shared certReloader across primary and inherited secondary WSS listeners.
	srv.mu.Lock()
	if len(srv.listeners) != 4 {
		srv.mu.Unlock()
		t.Fatalf("listeners count = %d, want 4", len(srv.listeners))
	}
	if srv.listeners[0].reloader == nil || srv.listeners[0].reloader != srv.listeners[1].reloader {
		srv.mu.Unlock()
		t.Fatalf("expected wss-primary and game-8443 to share one *certReloader instance")
	}
	if !srv.listeners[0].exposeWebAdmin || srv.listeners[1].exposeWebAdmin {
		srv.mu.Unlock()
		t.Fatalf("exposeWebAdmin primary=%v secondary=%v, want true/false",
			srv.listeners[0].exposeWebAdmin, srv.listeners[1].exposeWebAdmin)
	}
	srv.mu.Unlock()

	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ctx) }()

	addrs := srv.Addrs()
	primaryAddr := addrs[0].String()
	gameAddr := addrs[1].String()
	plainWSAddr := addrs[2].String()
	legacyWSAddr := addrs[3].String()

	httpCli := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	defer httpCli.CloseIdleConnections()

	// 1. Primary WSS exposes both /sub/ and WebAdmin.
	resp, err := httpCli.Get("https://" + primaryAddr + "/sub/tok123")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("primary /sub status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	resp, err = httpCli.Get("https://" + primaryAddr + webBase + "/")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("primary webadmin status=%v err=%v", respStatus(resp), err)
	}
	_ = resp.Body.Close()
	if portalHits.Load() != 1 || webHits.Load() != 1 {
		t.Fatalf("expected 1 portal hit and 1 web hit on primary, got portal=%d web=%d", portalHits.Load(), webHits.Load())
	}

	// 2. Secondary WSS (game-8443) MUST return stealth 404 for both WebAdmin and /sub/.
	resp, err = httpCli.Get("https://" + gameAddr + webBase + "/")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("secondary webadmin status=%v err=%v, want 404", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	resp, err = httpCli.Get("https://" + gameAddr + "/sub/tok123")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("secondary /sub status=%v err=%v, want 404", respStatus(resp), err)
	}
	_ = resp.Body.Close()
	if portalHits.Load() != 1 || webHits.Load() != 1 {
		t.Fatalf("secondary port leaked control-plane hits: portal=%d web=%d", portalHits.Load(), webHits.Load())
	}

	// 3. Secondary WSS (game-8443) matches its custom /game-ws path (and ignores global /vless).
	dialVLESSWS(t, gameAddr, true, "/game-ws", []byte{0x00, 9, 8, 7})
	select {
	case ev := <-vlessCh:
		if ev.meta.InboundID != "game-8443" || ev.meta.InboundEgress != config.EgressDirect || ev.proto != config.ProtoVLESSWS {
			t.Fatalf("unexpected game-8443 vless event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for game-8443 /game-ws VLESS event")
	}

	// Attempting global /vless on game-8443 must NOT dispatch to VLESSHandler (falls back to SSH WS or 404).
	cWrongPath, err := tls.Dial("tcp4", gameAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial gameAddr: %v", err)
	}
	_, _ = io.WriteString(cWrongPath, "GET /vless HTTP/1.1\r\nHost: game.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nSSH-2.0-Test\r\n")
	_ = cWrongPath.Close()
	select {
	case ev := <-sshCh:
		if ev.meta.InboundID != "game-8443" {
			t.Fatalf("expected SSH fallback inbound=game-8443, got %q", ev.meta.InboundID)
		}
	case ev := <-vlessCh:
		t.Fatalf("global /vless unexpectedly matched VLESSHandler on game-8443: %+v", ev)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for game-8443 /vless fallback")
	}

	// 4. Explicit ModeWS protocols:["vless_ws"] (plain-ws) works with VLESSWSPlain=false and returns 404 on /sub/.
	resp, err = httpCli.Get("http://" + plainWSAddr + "/sub/tok123")
	if err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("plain-ws /sub status=%v err=%v, want 404", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	dialVLESSWS(t, plainWSAddr, false, "/plain-ws", []byte{0x00, 1, 2, 3})
	select {
	case ev := <-vlessCh:
		if ev.meta.InboundID != "plain-ws" || ev.meta.InboundEgress != config.EgressDirect || ev.proto != config.ProtoVLESSWS {
			t.Fatalf("unexpected plain-ws vless event: %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for plain-ws VLESS event")
	}

	// 5. Legacy ModeWS (protocols: nil, VLESSWSPlain: false) must NOT leak vless_ws, while /sub/ and SSH still work.
	resp, err = httpCli.Get("http://" + legacyWSAddr + "/sub/tok123")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("legacy-ws /sub status=%v err=%v, want 200", respStatus(resp), err)
	}
	_ = resp.Body.Close()

	cLegacy, err := net.DialTimeout("tcp4", legacyWSAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial legacy-ws: %v", err)
	}
	_, _ = io.WriteString(cLegacy, "GET /vless HTTP/1.1\r\nHost: legacy.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\nSSH-2.0-Legacy\r\n")
	_ = cLegacy.Close()
	select {
	case ev := <-sshCh:
		if ev.meta.InboundID != "legacy-ws" {
			t.Fatalf("legacy-ws ssh inbound = %q, want legacy-ws", ev.meta.InboundID)
		}
	case ev := <-vlessCh:
		t.Fatalf("vless_ws leaked onto legacy-ws: %+v", ev)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for legacy-ws SSH event")
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve: %v", err)
	}
}

func TestSharedCertReloaderDeduplicatesCleanedPaths(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	certFile, keyFile := writeSelfSignedTestCert(t, dir)
	uncleanCert := filepath.Join(dir, ".", filepath.Base(certFile))
	uncleanKey := filepath.Join(dir, ".", filepath.Base(keyFile))

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{ID: "wss-a", Addr: "127.0.0.1:0", Mode: config.ModeWSS, Enabled: true, TLSCertFile: certFile, TLSKeyFile: keyFile},
			{ID: "wss-b", Addr: "127.0.0.1:0", Mode: config.ModeWSS, Enabled: true, TLSCertFile: uncleanCert, TLSKeyFile: uncleanKey},
		},
		Handler: func(context.Context, net.Conn, ConnMeta) {},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Listen(ctx); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() {
		srv.mu.Lock()
		for _, al := range srv.listeners {
			_ = al.ln.Close()
		}
		srv.mu.Unlock()
	})

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if srv.listeners[0].reloader == nil || srv.listeners[0].reloader != srv.listeners[1].reloader {
		t.Fatalf("expected cleaned cert/key paths to share one *certReloader instance")
	}
}

func dialVLESSWS(t *testing.T, addr string, useTLS bool, wsPath string, early []byte) {
	t.Helper()
	var (
		conn net.Conn
		err  error
	)
	if useTLS {
		conn, err = tls.Dial("tcp4", addr, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.DialTimeout("tcp4", addr, 2*time.Second)
	}
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	edProto := base64.RawURLEncoding.EncodeToString(early)
	req := "GET " + wsPath + "?ed=2048 HTTP/1.1\r\n" +
		"Host: test.example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Protocol: " + edProto + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "101") {
		t.Fatalf("ws upgrade %s%s failed: line=%q err=%v", addr, wsPath, line, err)
	}
}

func respStatus(resp *http.Response) int {
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}
