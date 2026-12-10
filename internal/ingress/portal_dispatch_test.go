package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestIngressPortalDispatchWSAndWSS(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ingress-portal.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	hash, _ := security.HashPasswordArgon2id("pw123")
	u, err := st.CreateUser(ctx, store.User{Username: "alice", PasswordHash: hash, QuotaBytes: 4096, MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	portalSrv, err := portal.New(portal.Options{
		ListenAddr:      "127.0.0.1:0",
		Title:           "VexEdge",
		PublicHost:      "vpn.example.com",
		PublicPort:      443,
		RateLimitPerMin: 3,
		Store:           st,
		Accounting:      accounting.NewManager(accounting.Options{Store: st}),
	})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}

	var (
		mu          sync.Mutex
		remoteAddrs []string
	)
	wrappedPortal := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remoteAddrs = append(remoteAddrs, r.RemoteAddr)
		mu.Unlock()
		portalSrv.Handler().ServeHTTP(w, r)
	})

	certFile, keyFile := writeSelfSignedTestCert(t, t.TempDir())
	handoffCh := make(chan struct {
		mode  StreamMode
		first string
	}, 8)

	srv, err := NewServer(Options{
		Listeners: []config.ListenerConfig{
			{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true},
			{Addr: "127.0.0.1:0", Mode: config.ModeWSS, Enabled: true, TLSCertFile: certFile, TLSKeyFile: keyFile},
		},
		AllowNonWSPayloads: true,
		Send100Continue:    true,
		PreAuthTimeout:     2 * time.Second,
		AutoDetectTimeout:  120 * time.Millisecond,
		PortalHandler:      wrappedPortal,
		Handler: func(_ context.Context, conn net.Conn, meta ConnMeta) {
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			handoffCh <- struct {
				mode  StreamMode
				first string
			}{mode: meta.StreamMode, first: string(buf[:n])}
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

	wsAddr := srv.Addrs()[0].String()
	wssAddr := srv.Addrs()[1].String()
	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
	defer client.CloseIdleConnections()

	// 1. GET HTML on WS (1st hit), HEAD on WSS (2nd hit), JSON on WSS (3rd hit).
	resp, err := client.Get("http://" + wsAddr + "/sub/" + u.SubToken)
	if err != nil {
		t.Fatalf("GET ws /sub: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), "alice") || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("ws GET /sub = %d csp=%q body=%q", resp.StatusCode, resp.Header.Get("Content-Security-Policy"), string(bodyBytes))
	}

	headResp, err := client.Head("https://" + wssAddr + "/sub/" + u.SubToken)
	if err != nil {
		t.Fatalf("HEAD wss /sub: %v", err)
	}
	headBody, _ := io.ReadAll(headResp.Body)
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || len(headBody) != 0 {
		t.Fatalf("wss HEAD /sub = %d bodyLen=%d", headResp.StatusCode, len(headBody))
	}

	jsonResp, err := client.Get("https://" + wssAddr + "/sub/" + u.SubToken + "?format=json")
	if err != nil {
		t.Fatalf("GET wss /sub json: %v", err)
	}
	jsonBytes, _ := io.ReadAll(jsonResp.Body)
	_ = jsonResp.Body.Close()
	if jsonResp.StatusCode != http.StatusOK {
		t.Fatalf("wss GET /sub?format=json = %d", jsonResp.StatusCode)
	}
	var parsed struct {
		Username string `json:"username"`
	}
	if err := json.Unmarshal(jsonBytes, &parsed); err != nil || parsed.Username != "alice" {
		t.Fatalf("invalid json response: err=%v body=%s", err, string(jsonBytes))
	}

	// 2. 4th request from 127.0.0.1 hits portal's sliding-window IP rate limit (429).
	rlResp, err := client.Get("https://" + wssAddr + "/sub/" + u.SubToken)
	if err != nil {
		t.Fatalf("4th GET wss /sub: %v", err)
	}
	_ = rlResp.Body.Close()
	if rlResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("4th /sub request status = %d, want 429", rlResp.StatusCode)
	}

	mu.Lock()
	if len(remoteAddrs) != 4 || !strings.HasPrefix(remoteAddrs[0], "127.0.0.1:") {
		t.Fatalf("expected preserved client RemoteAddr, got %v", remoteAddrs)
	}
	mu.Unlock()

	// 3. Same WS & WSS listeners handle mobile VPN upgrades, /sub/ws upgrade, and direct SSL->SSH.
	wsConn, err := net.DialTimeout("tcp4", wsAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	_, _ = io.WriteString(wsConn, "GET / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	wsReader := bufio.NewReader(wsConn)
	statusLine, err := wsReader.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("ws upgrade status = %q err=%v", statusLine, err)
	}
	for {
		line, err := wsReader.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	if err := writeMaskedWSFrame(wsConn, wsOpBinary, []byte("SSH-2.0-WS\r\n")); err != nil {
		t.Fatalf("writeMaskedWSFrame: %v", err)
	}
	h := <-handoffCh
	_ = wsConn.Close()
	if h.mode != StreamWebSocket || h.first != "SSH-2.0-WS\r\n" {
		t.Fatalf("ws handoff = %+v", h)
	}

	// WebSocket upgrade on /sub/ws must go to VPN handler, never portal.
	subWSConn, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial wss /sub/ws: %v", err)
	}
	_, _ = io.WriteString(subWSConn, "GET /sub/ws HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	subWSBuf := make([]byte, 256)
	_ = subWSConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := subWSConn.Read(subWSBuf)
	if err != nil || !strings.Contains(string(subWSBuf[:n]), "101 Switching Protocols") {
		t.Fatalf("wss /sub/ws upgrade = %q err=%v", string(subWSBuf[:n]), err)
	}
	_ = writeMaskedWSFrame(subWSConn, wsOpBinary, []byte("SSH-2.0-SubWS\r\n"))
	hSub := <-handoffCh
	_ = subWSConn.Close()
	if hSub.mode != StreamWebSocket || hSub.first != "SSH-2.0-SubWS\r\n" {
		t.Fatalf("wss /sub/ws handoff = %+v", hSub)
	}

	// Direct SSL -> SSH on WSS listener.
	directConn, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial direct wss: %v", err)
	}
	_, _ = io.WriteString(directConn, "SSH-2.0-DirectSSL\r\n")
	hDirect := <-handoffCh
	_ = directConn.Close()
	if hDirect.mode != StreamRawSSH || hDirect.first != "SSH-2.0-DirectSSL\r\n" {
		t.Fatalf("direct SSL handoff = %+v", hDirect)
	}

	// Split Expect: 100-continue + GET- on WS listener.
	splitConn, err := net.DialTimeout("tcp4", wsAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial split ws: %v", err)
	}
	_ = splitConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(splitConn, "GET / HTTP/1.1\r\nHost: www.zoom.us\r\nExpect: 100-continue\r\n\r\n")
	splitBuf := make([]byte, 256)
	n, err = splitConn.Read(splitBuf)
	if err != nil || string(splitBuf[:n]) != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("split 100-continue = %q err=%v", string(splitBuf[:n]), err)
	}
	_, _ = io.WriteString(splitConn, "GET- / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: Websocket\r\nConnection: Upgrade\r\n\r\nSSH-2.0-Split\r\n")
	n, err = splitConn.Read(splitBuf)
	if err != nil || !strings.Contains(string(splitBuf[:n]), "101 Switching Protocols") {
		t.Fatalf("split 101 = %q err=%v", string(splitBuf[:n]), err)
	}
	hSplit := <-handoffCh
	_ = splitConn.Close()
	if hSplit.mode != StreamRawSSH || hSplit.first != "SSH-2.0-Split\r\n" {
		t.Fatalf("split handoff = %+v", hSplit)
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}

func TestIngressStealth404AndDisabledPortal(t *testing.T) {
	t.Parallel()

	runCase := func(t *testing.T, portalHandler http.Handler, reqRaw string, wantHead bool) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		srv, err := NewServer(Options{
			Listeners:          []config.ListenerConfig{{Addr: "127.0.0.1:0", Mode: config.ModeWS, Enabled: true}},
			AllowNonWSPayloads: true,
			PreAuthTimeout:     2 * time.Second,
			AutoDetectTimeout:  80 * time.Millisecond,
			PortalHandler:      portalHandler,
			Handler: func(_ context.Context, conn net.Conn, _ ConnMeta) {
				t.Error("unexpected VPN handoff for probe request")
				_ = conn.Close()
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

		conn, err := net.DialTimeout("tcp4", srv.Addrs()[0].String(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, _ = io.WriteString(conn, reqRaw)
		rawResp, err := io.ReadAll(conn)
		_ = conn.Close()
		if err != nil {
			t.Fatalf("read 404: %v", err)
		}
		respStr := string(rawResp)
		if !strings.HasPrefix(respStr, "HTTP/1.1 404 Not Found\r\n") {
			t.Fatalf("expected silent 404, got %q", respStr)
		}
		lower := strings.ToLower(respStr)
		if strings.Contains(lower, "vextunnel") || strings.Contains(lower, "\nserver:") {
			t.Fatalf("404 response leaked fingerprint: %q", respStr)
		}
		if wantHead && !strings.HasSuffix(respStr, "\r\n\r\n") {
			t.Fatalf("HEAD 404 included unexpected body: %q", respStr)
		}

		cancel()
		if err := <-serveErr; err != nil {
			t.Fatalf("Serve error: %v", err)
		}
	}

	dummyPortal := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	t.Run("disabled portal returns stealth 404 for /sub/", func(t *testing.T) {
		t.Parallel()
		runCase(t, nil, "GET /sub/0123456789abcdef0123456789abcdef HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", false)
	})

	probes := []struct {
		name string
		req  string
		head bool
	}{
		{"GET /admin", "GET /admin HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", false},
		{"HEAD /admin", "HEAD /admin HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", true},
		{"GET /healthz", "GET /healthz HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", false},
		{"traversal /sub/../healthz", "GET /sub/../healthz HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", false},
		{"encoded traversal /sub/%2e%2e/healthz", "GET /sub/%2e%2e/healthz HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", false},
		{"POST /sub/", "POST /sub/0123456789abcdef0123456789abcdef HTTP/1.1\r\nHost: vpn.example.com\r\n\r\n", false},
		{"browser GET /", "GET / HTTP/1.1\r\nHost: vpn.example.com\r\nAccept: text/html\r\nSec-Fetch-Mode: navigate\r\n\r\n", false},
	}
	for _, p := range probes {
		p := p
		t.Run(p.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, dummyPortal, p.req, p.head)
		})
	}
}
