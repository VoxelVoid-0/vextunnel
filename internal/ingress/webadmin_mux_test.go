package ingress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func TestMatchesWebAdminTarget(t *testing.T) {
	t.Parallel()
	const base = "/vt-panel-9f4a2c81e7b0"
	valid := []string{
		base,
		base + "/",
		base + "/api/v1/system",
		base + "/api/v1/users?limit=25&q=https://a//b",
		base + "/api/v1/users?q=order%2F123&tag=a%5Cb..%2e",
	}
	for _, target := range valid {
		if !matchesWebAdminTarget(target, base) {
			t.Fatalf("matchesWebAdminTarget(%q, %q) = false, want true", target, base)
		}
	}

	invalid := []string{
		"",
		"/",
		"/admin",
		"/login",
		base + "evil",
		base + "evil/api",
		base + `\api`,
		base + "/../admin",
		base + "/api/../v1/system",
		base + "/%2e%2e/admin",
		base + "/api%2Fv1/users",
		base + "%2fapi",
		base + "%5capi",
		base + "//api",
	}
	for _, target := range invalid {
		if matchesWebAdminTarget(target, base) {
			t.Fatalf("matchesWebAdminTarget(%q, %q) = true, want false", target, base)
		}
	}
	if matchesWebAdminTarget("/", "/") {
		t.Fatalf("root '/' must never match as ingress WebAdminBasePath")
	}
}

func TestSixWaySharedTLSMuxWithWebAdminAndPlainBoundary(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "sixway.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	if err := webadmin.SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	pwHash, _ := security.HashPasswordArgon2id("clientpw123")
	subUser, err := st.CreateUser(ctx, store.User{Username: "muxalice", PasswordHash: pwHash, MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	acct := accounting.NewManager(accounting.Options{Store: st})
	portalCfg := config.PortalConfig{Enabled: true, Title: "VexSix", PublicHost: "vpn.example.com", PublicPort: 443, ExposeViaIngress: true}
	portalSrv, err := portal.New(portal.Options{
		ListenAddr: "127.0.0.1:0", Title: portalCfg.Title, PublicHost: portalCfg.PublicHost,
		PublicPort: 443, Store: st, Accounting: acct,
	})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}

	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir: t.TempDir(), Version: "2.3.0-test", Store: st, Accounting: acct, Portal: portalCfg,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	const secretBase = "/vt-panel-9f4a2c81e7b0"
	webSrv, err := webadmin.New(webadmin.Options{
		ListenAddr: "127.0.0.1:0", BasePath: secretBase, ExposeViaIngress: true,
		Store: st, AdminCoreHandler: adminSrv.CoreHandler(), Portal: portalCfg,
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}

	var webAdminHits atomic.Int64
	countingWebHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webAdminHits.Add(1)
		webSrv.Handler().ServeHTTP(w, r)
	})

	certFile, keyFile := writeSelfSignedTestCert(t, t.TempDir())
	sshCh := make(chan string, 8)
	vlessCh := make(chan string, 8)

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
		PortalHandler:      portalSrv.Handler(),
		WebAdminHandler:    countingWebHandler,
		WebAdminBasePath:   secretBase,
		Handler: func(_ context.Context, conn net.Conn, _ ConnMeta) {
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			sshCh <- string(buf[:n])
		},
		VLESSHandler: func(_ context.Context, conn net.Conn, _ ConnMeta, proto string) {
			defer func() { _ = conn.Close() }()
			buf := make([]byte, 64)
			n, _ := conn.Read(buf)
			vlessCh <- proto + ":" + string(buf[:n])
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
	noRedirCli := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 1. Direct SSL->SSH.
	dssh, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial direct ssh: %v", err)
	}
	_, _ = io.WriteString(dssh, "SSH-2.0-DirectSix\r\n")
	if got := <-sshCh; got != "SSH-2.0-DirectSix\r\n" {
		t.Fatalf("direct ssh = %q", got)
	}
	_ = dssh.Close()

	// 2. /sub/<token> Portal over TLS.
	subResp, err := noRedirCli.Get("https://" + wssAddr + "/sub/" + subUser.SubToken)
	if err != nil {
		t.Fatalf("GET /sub: %v", err)
	}
	_ = subResp.Body.Close()
	if subResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sub status = %d", subResp.StatusCode)
	}

	// 3. VLESS WS+TLS (?ed=2048).
	ed := base64.RawURLEncoding.EncodeToString([]byte("ED6WAY"))
	vws, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial vless ws: %v", err)
	}
	_, _ = io.WriteString(vws, "GET /vless?ed=2048 HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: "+ed+"\r\n\r\n")
	line, _ := bufio.NewReader(vws).ReadString('\n')
	if !strings.Contains(line, "101 Switching Protocols") {
		t.Fatalf("vless ws line = %q", line)
	}
	if got := <-vlessCh; got != config.ProtoVLESSWS+":ED6WAY" {
		t.Fatalf("vless ws = %q", got)
	}
	_ = vws.Close()

	// 4. VLESS TCP+TLS.
	vtcp, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial vless tcp: %v", err)
	}
	_, _ = vtcp.Write([]byte{0x00, 'T', 'C', 'P'})
	if got := <-vlessCh; got != config.ProtoVLESSTCP+":\x00TCP" {
		t.Fatalf("vless tcp = %q", got)
	}
	_ = vtcp.Close()

	// 5. SSH-WSS split 100-continue / GET-.
	sp, err := tls.Dial("tcp4", wssAddr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial split ssh: %v", err)
	}
	_, _ = io.WriteString(sp, "GET / HTTP/1.1\r\nHost: vpn.example.com\r\nExpect: 100-continue\r\n\r\n")
	tmp := make([]byte, 128)
	n, _ := sp.Read(tmp)
	if string(tmp[:n]) != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("split 100 = %q", string(tmp[:n]))
	}
	_, _ = io.WriteString(sp, "GET- / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nSSH-2.0-SplitSix\r\n")
	_, _ = sp.Read(tmp)
	if got := <-sshCh; got != "SSH-2.0-SplitSix\r\n" {
		t.Fatalf("split ssh = %q", got)
	}
	_ = sp.Close()

	// 6. WebAdmin <base_path> GET + POST login + POST /api/v1/users over TLS.
	loginPage, err := noRedirCli.Get("https://" + wssAddr + secretBase + "/")
	if err != nil {
		t.Fatalf("GET webadmin login: %v", err)
	}
	loginHTML, _ := io.ReadAll(loginPage.Body)
	_ = loginPage.Body.Close()
	if loginPage.StatusCode != http.StatusOK || strings.Contains(strings.ToLower(string(loginHTML)), "vextunnel") {
		t.Fatalf("unexpected login page status=%d", loginPage.StatusCode)
	}

	loginReq, _ := http.NewRequest(http.MethodPost, "https://"+wssAddr+secretBase+"/api/auth/login",
		bytes.NewBufferString(`{"username":"admin","password":"SuperSecret123!"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginReq.Header.Set("Sec-Fetch-Site", "same-origin")
	loginResp, err := noRedirCli.Do(loginReq)
	if err != nil {
		t.Fatalf("POST webadmin login: %v", err)
	}
	var loginOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginOut)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK || loginOut.CSRFToken == "" {
		t.Fatalf("login failed status=%d csrf=%q", loginResp.StatusCode, loginOut.CSRFToken)
	}
	var adminCookie *http.Cookie
	for _, c := range loginResp.Cookies() {
		if c.Name == webadmin.CookieName {
			adminCookie = c
		}
	}
	if adminCookie == nil || !adminCookie.Secure || !adminCookie.HttpOnly || adminCookie.Path != secretBase {
		t.Fatalf("cookie missing Secure/HttpOnly/Path via WithIngressTLS: %+v", adminCookie)
	}

	createReq, _ := http.NewRequest(http.MethodPost, "https://"+wssAddr+secretBase+"/api/v1/users",
		bytes.NewBufferString(`{"username":"ingcreated","protocols":["vless_ws"],"max_devices":2,"quota_bytes":0}`))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Sec-Fetch-Site", "same-origin")
	createReq.Header.Set(webadmin.CSRFHeaderName, loginOut.CSRFToken)
	createReq.AddCookie(adminCookie)
	createResp, err := noRedirCli.Do(createReq)
	if err != nil {
		t.Fatalf("POST webadmin create user: %v", err)
	}
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/users status = %d, want 201", createResp.StatusCode)
	}

	searchReq, _ := http.NewRequest(http.MethodGet, "https://"+wssAddr+secretBase+"/api/v1/users?q=order%2F123", nil)
	searchReq.AddCookie(adminCookie)
	searchResp, err := noRedirCli.Do(searchReq)
	if err != nil {
		t.Fatalf("GET webadmin users query with %%2F: %v", err)
	}
	_ = searchResp.Body.Close()
	if searchResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/users?q=order%%2F123 status = %d, want 200", searchResp.StatusCode)
	}

	// Security boundaries: probes on :443 TLS and <base_path> on plain :80 MUST return 404 without hitting WebAdminHandler.
	hitsBeforeProbes := webAdminHits.Load()
	for _, probePath := range []string{"/", "/admin", "/login", secretBase + "evil", secretBase + "/api%2Fv1/users", secretBase + "/%2e%2e/sub/"} {
		pr, _ := http.NewRequest(http.MethodGet, "https://"+wssAddr+probePath, nil)
		pr.Header.Set("Accept", "text/html")
		resp, err := noRedirCli.Do(pr)
		if err != nil {
			t.Fatalf("TLS probe %s: %v", probePath, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("TLS probe %s status = %d, want 404", probePath, resp.StatusCode)
		}
	}

	plainCli := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		pr, _ := http.NewRequest(m, "http://"+wsAddr+secretBase+"/", bytes.NewBufferString(`{}`))
		pr.Header.Set("Content-Type", "application/json")
		resp, err := plainCli.Do(pr)
		if err != nil {
			t.Fatalf("plain :80 %s <base_path>: %v", m, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("plain :80 %s <base_path> status = %d, want 404", m, resp.StatusCode)
		}
	}
	if webAdminHits.Load() != hitsBeforeProbes {
		t.Fatalf("WebAdminHandler invoked on forbidden probe or plain :80 (hits %d -> %d)", hitsBeforeProbes, webAdminHits.Load())
	}

	cancel()
	if err := <-serveErr; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
}
