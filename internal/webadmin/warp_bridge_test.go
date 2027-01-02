package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func TestWebAdminWARPBridgeCSRFAndSecretMasking(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.Open(ctx, filepath.Join(tmp, "webadmin-warp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}

	warpMgr := warp.NewManager(nil, nil)
	t.Cleanup(func() { _ = warpMgr.Close() })

	listeners := []config.ListenerConfig{
		{ID: "wss-443", Addr: ":443", Mode: config.ModeWSS, Enabled: true, Egress: config.EgressDirect},
		{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
	}

	const base = "/vt-panel-warp-9b2e"
	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir: filepath.Join(tmp, "backups"),
		Store:     st,
		WARP:      warpMgr,
		Listeners: listeners,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	webSrv, err := New(Options{
		ListenAddr:       "127.0.0.1:0",
		BasePath:         base,
		Store:            st,
		AdminCoreHandler: adminSrv.CoreHandler(),
		Listeners:        listeners,
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}

	// 1. Unauthenticated GET /api/v1/warp/status -> 401.
	unauthRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, base+"/api/v1/warp/status", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /api/v1/warp/status = %d, want 401", unauthRec.Code)
	}

	// 2. Authenticate and grab session cookie + CSRF token.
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

	// 3. Mutations without CSRF token are rejected with 403.
	privKey, pubKey, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	manualPayload := `{"private_key":"` + privKey + `","ipv4":"172.16.0.8","reserved_raw":"12,34,56","endpoint":"` + warp.DefaultEndpointFallbackIP + `:2408","enable":true}`
	noCSRFRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/warp/manual", manualPayload, sessCookie, "")
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/v1/warp/manual without CSRF = %d, want 403", noCSRFRec.Code)
	}

	// 4. POST /api/v1/warp/manual with valid CSRF imports & activates tunnel, never leaking private_key.
	manRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/warp/manual", manualPayload, sessCookie, loginOut.CSRFToken)
	if manRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/warp/manual = %d %s", manRec.Code, manRec.Body.String())
	}
	if strings.Contains(manRec.Body.String(), privKey) {
		t.Fatalf("raw private_key leaked in POST /api/v1/warp/manual response")
	}
	var stMan warp.Status
	if err := json.Unmarshal(manRec.Body.Bytes(), &stMan); err != nil {
		t.Fatalf("decode manual status: %v", err)
	}
	if stMan.State != warp.StateActive || stMan.PublicKey != pubKey || !stMan.PrivateKeySet || stMan.Reserved != [3]uint8{12, 34, 56} {
		t.Fatalf("unexpected manual status via bridge: %+v", stMan)
	}

	// 5. Seed two active Force WARP users via bridge so warp_users_count/preview are populated.
	for _, uname := range []string{"warp_alpha", "warp_beta"} {
		uRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/users",
			`{"username":"`+uname+`","protocols":["vless_tcp"],"max_devices":1,"quota_bytes":1073741824,"egress_mode":"warp"}`,
			sessCookie, loginOut.CSRFToken)
		if uRec.Code != http.StatusCreated {
			t.Fatalf("POST /api/v1/users (%s) = %d %s", uname, uRec.Code, uRec.Body.String())
		}
	}

	// 6. PATCH /api/v1/warp/config with routing_mode="custom" and custom/exclude domains (normalized & deduped).
	customPatchRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/warp/config",
		`{"routing_mode":"custom","custom_domains":["Example.COM.","my-service.org","example.com"],"exclude_domains":["Drive.Google.com."]}`,
		sessCookie, loginOut.CSRFToken)
	if customPatchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/warp/config (custom domains) = %d %s", customPatchRec.Code, customPatchRec.Body.String())
	}
	var stCustom warp.Status
	if err := json.Unmarshal(customPatchRec.Body.Bytes(), &stCustom); err != nil {
		t.Fatalf("decode custom patch status: %v", err)
	}
	if stCustom.RoutingMode != warp.RoutingModeCustom {
		t.Fatalf("routing_mode = %q, want %q", stCustom.RoutingMode, warp.RoutingModeCustom)
	}
	if len(stCustom.CustomDomains) != 2 || stCustom.CustomDomains[0] != "example.com" || stCustom.CustomDomains[1] != "my-service.org" {
		t.Fatalf("unexpected custom_domains: %+v", stCustom.CustomDomains)
	}
	if len(stCustom.ExcludeDomains) != 1 || stCustom.ExcludeDomains[0] != "drive.google.com" {
		t.Fatalf("unexpected exclude_domains: %+v", stCustom.ExcludeDomains)
	}

	// 6b. PATCH /api/v1/warp/config rejects invalid domains with 400 naming the offending entry.
	badDomainRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/warp/config",
		`{"custom_domains":["ok.example.com","*.bad-wildcard.com"]}`,
		sessCookie, loginOut.CSRFToken)
	if badDomainRec.Code != http.StatusBadRequest {
		t.Fatalf("PATCH invalid custom_domains = %d, want 400 (body=%s)", badDomainRec.Code, badDomainRec.Body.String())
	}
	if !strings.Contains(badDomainRec.Body.String(), "*.bad-wildcard.com") {
		t.Fatalf("400 error body should name offending domain, got: %s", badDomainRec.Body.String())
	}
	badExcludeRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/warp/config",
		`{"exclude_domains":["1.1.1.1"]}`,
		sessCookie, loginOut.CSRFToken)
	if badExcludeRec.Code != http.StatusBadRequest || !strings.Contains(badExcludeRec.Body.String(), "1.1.1.1") {
		t.Fatalf("PATCH invalid exclude_domains = %d body=%s, want 400 naming 1.1.1.1", badExcludeRec.Code, badExcludeRec.Body.String())
	}

	// 7. GET /api/v1/warp/status returns masked state, custom/exclude domains, warp_inbounds, and warp_users_count/preview.
	stReq := httptest.NewRequest(http.MethodGet, base+"/api/v1/warp/status", nil)
	stReq.AddCookie(sessCookie)
	stRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(stRec, stReq)
	if stRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/warp/status = %d %s", stRec.Code, stRec.Body.String())
	}
	if strings.Contains(stRec.Body.String(), privKey) {
		t.Fatalf("raw private_key leaked in GET /api/v1/warp/status response")
	}
	var stCur warp.Status
	if err := json.Unmarshal(stRec.Body.Bytes(), &stCur); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if len(stCur.WARPInbounds) != 1 || stCur.WARPInbounds[0] != "ws-warp" {
		t.Fatalf("expected warp_inbounds=[ws-warp], got %+v", stCur.WARPInbounds)
	}
	if stCur.WARPUsersCount != 2 || len(stCur.WARPUsersPreview) != 2 || stCur.WARPUsersPreview[0] != "warp_alpha" || stCur.WARPUsersPreview[1] != "warp_beta" {
		t.Fatalf("unexpected warp_users impact in status: count=%d preview=%+v", stCur.WARPUsersCount, stCur.WARPUsersPreview)
	}
	if len(stCur.CustomDomains) != 2 || len(stCur.ExcludeDomains) != 1 {
		t.Fatalf("expected custom_domains & exclude_domains in status, got custom=%+v exclude=%+v", stCur.CustomDomains, stCur.ExcludeDomains)
	}

	// 8. PATCH /api/v1/warp/config updates routing_mode and disables tunnel.
	patchRec := doJSONReq(t, webSrv.Handler(), http.MethodPatch, base+"/api/v1/warp/config",
		`{"enabled":false,"routing_mode":"ai_streaming"}`, sessCookie, loginOut.CSRFToken)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH /api/v1/warp/config = %d %s", patchRec.Code, patchRec.Body.String())
	}
	var stPatched warp.Status
	_ = json.Unmarshal(patchRec.Body.Bytes(), &stPatched)
	if stPatched.Enabled || stPatched.State != warp.StateDisabled || stPatched.RoutingMode != warp.RoutingModeAIStreaming {
		t.Fatalf("unexpected patched status: %+v", stPatched)
	}

	// 9. POST /api/v1/warp/license rejects manual account with 400.
	licRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/warp/license",
		`{"license_key":"AAAA-BBBB-CCCC"}`, sessCookie, loginOut.CSRFToken)
	if licRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/v1/warp/license on manual = %d, want 400", licRec.Code)
	}

	// 10. DELETE /api/v1/warp/account tears down WARP and reports affected inbound & Force WARP users.
	delRec := doJSONReq(t, webSrv.Handler(), http.MethodDelete, base+"/api/v1/warp/account", "", sessCookie, loginOut.CSRFToken)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/warp/account = %d %s", delRec.Code, delRec.Body.String())
	}
	var delOut adminapi.WARPDeleteResponse
	_ = json.Unmarshal(delRec.Body.Bytes(), &delOut)
	if !delOut.Deleted || delOut.Status.State != warp.StateNotConfigured ||
		len(delOut.WARPInboundsAffected) != 1 || delOut.WARPInboundsAffected[0] != "ws-warp" ||
		delOut.WARPUsersAffected != 2 {
		t.Fatalf("unexpected delete response: %+v", delOut)
	}

	// 9. Authenticated SPA passes strict CSP & includes all Cloudflare WARP UI markers.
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
		`data-settings-tab="warp"`,
		`id="panel-settings-warp"`,
		`id="settings-warp-pill"`,
		`id="warp-status-card"`,
		`id="warp-account-card"`,
		`id="warp-manual-card"`,
		`id="warp-compare-grid"`,
		`id="warp-register-btn"`,
		`id="warp-rotate-btn"`,
		`id="warp-delete-btn"`,
		`id="warp-test-btn"`,
		`data-pw-toggle="warp-manual-privkey"`,
		`id="warp-custom-domains"`,
		`id="warp-exclude-domains"`,
		`id="warp-custom-count"`,
		`id="warp-exclude-count"`,
		`id="warp-meta-users"`,
		`value="custom"`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("authenticated SPA missing WARP marker %s", marker)
		}
	}
}
