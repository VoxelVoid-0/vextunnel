package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestWebAdminInboundsBridgeQRFilteringAndStrictCSP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.Open(ctx, filepath.Join(tmp, "webadmin-inbounds.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	acct := accounting.NewManager(accounting.Options{
		Store:         st,
		FlushInterval: time.Hour,
	})

	exposeFalse := false
	listeners := []config.ListenerConfig{
		{
			ID:        "wss-443",
			Label:     "Primary 443",
			Addr:      ":443",
			Mode:      config.ModeWSS,
			Enabled:   true,
			Protocols: []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS},
		},
		{
			ID:             "game-8443",
			Label:          "Gaming Direct",
			Addr:           ":8443",
			Mode:           config.ModeWSS,
			Enabled:        true,
			Protocols:      []string{config.ProtoVLESSWS},
			WSPath:         "/game-ws",
			PublicHost:     "game.example.com",
			ExposePortal:   &exposeFalse,
			ExposeWebAdmin: &exposeFalse,
		},
	}
	portalCfg := config.PortalConfig{
		Enabled:          true,
		ExposeViaIngress: true,
		Title:            "VexEdge",
		PublicHost:       "vpn.example.com",
		PublicPort:       443,
	}
	vlessCfg := config.VLESSConfig{
		Enabled:           true,
		WSPath:            "/vless",
		AllowWSTLS:        true,
		AllowTCPTLS:       true,
		MaxStreamsPerUser: 128,
	}

	uGame, err := st.CreateUser(ctx, store.User{
		Username:        "gamer",
		PasswordHash:    "pbkdf2$dummy",
		Protocols:       store.ProtoVLESSTCP + "," + store.ProtoVLESSWS,
		AllowedInbounds: "game-8443",
	})
	if err != nil {
		t.Fatalf("CreateUser gamer: %v", err)
	}
	if _, err := acct.RegisterSessionWithProtoAndInbound(uGame, netip.MustParseAddr("198.51.100.55").String(), accounting.ProtoVLESSWS, "game-8443", func() {}, func() {}); err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}

	const base = "/vt-panel-inb-4f8c"
	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir:  filepath.Join(tmp, "backups"),
		Store:      st,
		Accounting: acct,
		Portal:     portalCfg,
		VLESS:      vlessCfg,
		WebAdmin:   config.WebAdminConfig{Enabled: true, ExposeViaIngress: true, BasePath: base},
		Listeners:  listeners,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	webSrv, err := New(Options{
		ListenAddr:       "127.0.0.1:0",
		BasePath:         base,
		ExposeViaIngress: true,
		Store:            st,
		AdminCoreHandler: adminSrv.CoreHandler(),
		Portal:           portalCfg,
		VLESS:            vlessCfg,
		Listeners:        listeners,
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}

	// 1. Unauthenticated GET /api/inbounds returns 401.
	unauthReq := httptest.NewRequest(http.MethodGet, base+"/api/inbounds", nil)
	unauthRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/inbounds = %d, want 401", unauthRec.Code)
	}

	// 2. Authenticate.
	loginRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/auth/login",
		`{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", loginRec.Code, loginRec.Body.String())
	}
	var loginOut struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(loginRec.Body.Bytes(), &loginOut)
	var sessCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == CookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil || loginOut.CSRFToken == "" {
		t.Fatal("missing session cookie or CSRF token")
	}

	// 3. Authenticated GET /api/inbounds returns enriched inventory.
	inbReq := httptest.NewRequest(http.MethodGet, base+"/api/inbounds", nil)
	inbReq.AddCookie(sessCookie)
	inbRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(inbRec, inbReq)
	if inbRec.Code != http.StatusOK {
		t.Fatalf("GET /api/inbounds = %d %s", inbRec.Code, inbRec.Body.String())
	}
	var inbPayload struct {
		Inbounds []adminapi.InboundSummary `json:"inbounds"`
	}
	if err := json.Unmarshal(inbRec.Body.Bytes(), &inbPayload); err != nil {
		t.Fatalf("decode /api/inbounds: %v", err)
	}
	if len(inbPayload.Inbounds) != 2 || inbPayload.Inbounds[1].ID != "game-8443" || inbPayload.Inbounds[1].ActiveSessions != 1 || inbPayload.Inbounds[1].BoundUsersCount != 1 {
		t.Fatalf("unexpected /api/inbounds response: %+v", inbPayload.Inbounds)
	}

	// 4. GET /api/users/gamer/qr strictly filters VLESS links to game-8443.
	qrReq := httptest.NewRequest(http.MethodGet, base+"/api/users/gamer/qr", nil)
	qrReq.AddCookie(sessCookie)
	qrRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(qrRec, qrReq)
	if qrRec.Code != http.StatusOK {
		t.Fatalf("GET /api/users/gamer/qr = %d %s", qrRec.Code, qrRec.Body.String())
	}
	var qrOut userQRResponse
	if err := json.Unmarshal(qrRec.Body.Bytes(), &qrOut); err != nil {
		t.Fatalf("decode qr response: %v", err)
	}
	if len(qrOut.VLESSQRs) != 1 || qrOut.VLESSQRs[0].InboundID != "game-8443" || !strings.Contains(qrOut.VLESSQRs[0].URI, "game.example.com:8443") || strings.Contains(qrOut.VLESSQRs[0].URI, ":443") {
		t.Fatalf("unexpected filtered QR response: %+v", qrOut)
	}

	// 5. Authenticated SPA renders all v2.9.0 Inbounds UI elements under strict CSP.
	spaReq := httptest.NewRequest(http.MethodGet, base+"/", nil)
	spaReq.AddCookie(sessCookie)
	spaRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(spaRec, spaReq)
	if spaRec.Code != http.StatusOK {
		t.Fatalf("GET SPA = %d", spaRec.Code)
	}
	spaHTML := spaRec.Body.String()
	assertStrictCSPAndNoInlineViolations(t, spaRec.Header(), spaHTML)
	for _, marker := range []string{
		`id="ov-inbounds-card"`,
		`id="ov-inbounds-wrap"`,
		`sudo vextunnel cli inbounds`,
		`id="users-inbound-select"`,
		`id="bulk-inbounds-toggle-btn"`,
		`id="bulk-inbounds-panel"`,
		`id="cu-inbounds-list"`,
		`id="eu-inbounds-list"`,
		`id="pl-inbounds-list"`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("authenticated SPA missing v2.9.0 inbound marker %s", marker)
		}
	}
}
