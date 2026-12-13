package webadmin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func newBridgeTestServer(t *testing.T, basePath string) (*store.Store, *Server, *adminapi.Server) {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "bridge.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(context.Background(), st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}

	portalCfg := config.PortalConfig{
		Enabled:       true,
		ListenAddr:    "127.0.0.1:8088",
		Title:         "DefaultBrand",
		PublicHost:    "vpn.example.com",
		PublicPort:    443,
		PublicBaseURL: "https://vpn.example.com",
	}
	vlessCfg := config.VLESSConfig{
		Enabled:           true,
		WSPath:            "/vless",
		AllowWSTLS:        true,
		AllowTCPTLS:       true,
		UDPEnabled:        true,
		MaxStreamsPerUser: 128,
	}
	listeners := []config.ListenerConfig{
		{Addr: ":443", Mode: config.ModeWSS, Enabled: true, Label: "Primary TLS", Protocols: []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS}},
		{Addr: ":80", Mode: config.ModeWS, Enabled: true, Label: "Plain WS"},
	}

	adminSrv, err := adminapi.New(adminapi.Options{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "super-secret-bearer-token",
		Version:    "v2.3.0-test",
		Store:      st,
		Portal:     portalCfg,
		VLESS:      vlessCfg,
		Listeners:  listeners,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	webSrv, err := New(Options{
		ListenAddr:       "127.0.0.1:0",
		BasePath:         basePath,
		ExposeViaIngress: basePath != "/",
		SessionTTL:       time.Hour,
		MaxSessions:      10,
		Store:            st,
		AdminCoreHandler: adminSrv.CoreHandler(),
		Portal:           portalCfg,
		VLESS:            vlessCfg,
		Listeners:        listeners,
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}
	return st, webSrv, adminSrv
}

func TestAdminAPIBridgeAuditIPGroupsListenersAndQR(t *testing.T) {
	t.Parallel()
	const base = "/vt-panel-abcdef012345"
	st, webSrv, adminSrv := newBridgeTestServer(t, base)
	env := &testEnv{st: st, srv: webSrv}

	// AdminAPI Handler() still enforces Bearer auth while WebAdmin bridges CoreHandler().
	rr := doJSONReq(t, adminSrv.Handler(), http.MethodGet, "/v1/system", "", nil, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("adminapi.Handler() without Bearer got %d, want 401", rr.Code)
	}

	// Requests outside secret basePath return 404; unauthenticated inside basePath returns 401.
	if rr := doJSONReq(t, webSrv.Handler(), http.MethodGet, "/api/v1/system", "", nil, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("wrong base path got %d, want 404", rr.Code)
	}
	if rr := doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/v1/system", "", nil, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/v1/system got %d, want 401", rr.Code)
	}

	cookie, csrf := loginHelper(t, env, base, "admin", "SuperSecret123!", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "198.51.100.42")
	})

	// GET /api/v1/system returns listeners summary.
	rr = doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/v1/system", "", cookie, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/system status = %d: %s", rr.Code, rr.Body.String())
	}
	var sysResp adminapi.SystemResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &sysResp); err != nil {
		t.Fatalf("decode SystemResponse: %v", err)
	}
	if len(sysResp.Listeners) != 2 || sysResp.Listeners[0].Addr != ":443" || sysResp.Listeners[0].Label != "Primary TLS" {
		t.Fatalf("unexpected Listeners summary: %+v", sysResp.Listeners)
	}

	// POST /api/v1/users creates VLESS user and records real browser IP in audit_logs.
	createBody := `{"username":"alice","protocols":["vless_tcp","vless_ws"],"group_name":"vip","max_devices":2}`
	rr = doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/users", createBody, cookie, csrf, func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "198.51.100.42")
	})
	if rr.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/users status = %d: %s", rr.Code, rr.Body.String())
	}

	// Verify audit_logs recorded real client IP 198.51.100.42.
	rr = doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/v1/audit?username=alice", "", cookie, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/audit status = %d: %s", rr.Code, rr.Body.String())
	}
	var auditResp struct {
		AuditLogs []store.AuditLog `json:"audit_logs"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit_logs: %v", err)
	}
	if len(auditResp.AuditLogs) == 0 || auditResp.AuditLogs[0].ClientIP != "198.51.100.42" {
		t.Fatalf("expected audit client_ip 198.51.100.42, got %+v", auditResp.AuditLogs)
	}

	// GET /api/v1/groups returns "vip" group count.
	rr = doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/v1/groups", "", cookie, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/groups status = %d: %s", rr.Code, rr.Body.String())
	}
	var grpResp struct {
		Groups []store.GroupSummary `json:"groups"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &grpResp); err != nil {
		t.Fatalf("decode groups: %v", err)
	}
	if len(grpResp.Groups) != 1 || grpResp.Groups[0].Name != "vip" || grpResp.Groups[0].Count != 1 {
		t.Fatalf("unexpected groups: %+v", grpResp.Groups)
	}

	// PUT /api/settings/portal updates live branding reflected in ResolvePortalBranding & VLESS URIs.
	putBody := `{"title":"NeonVex","notice":"Maintenance at 02:00 UTC"}`
	rr = doJSONReq(t, webSrv.Handler(), http.MethodPut, base+"/api/settings/portal", putBody, cookie, csrf)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings/portal status = %d: %s", rr.Code, rr.Body.String())
	}
	gotTitle, gotNotice := portal.ResolvePortalBranding(context.Background(), st, "DefaultBrand", "")
	if gotTitle != "NeonVex" || gotNotice != "Maintenance at 02:00 UTC" {
		t.Fatalf("ResolvePortalBranding = (%q, %q), want (NeonVex, Maintenance at 02:00 UTC)", gotTitle, gotNotice)
	}

	// GET /api/users/alice/qr returns valid base64 SVG data URIs using live "NeonVex" title.
	rr = doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/users/alice/qr", "", cookie, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/users/alice/qr status = %d: %s", rr.Code, rr.Body.String())
	}
	var qrResp userQRResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &qrResp); err != nil {
		t.Fatalf("decode qrResp: %v", err)
	}
	if !strings.HasPrefix(qrResp.SubURL, "https://vpn.example.com/sub/") {
		t.Fatalf("unexpected sub_url: %q", qrResp.SubURL)
	}
	assertValidSVGDataURI(t, qrResp.SubQRDataURI)
	if len(qrResp.VLESSQRs) != 2 {
		t.Fatalf("expected 2 VLESS QRs, got %d", len(qrResp.VLESSQRs))
	}
	for _, item := range qrResp.VLESSQRs {
		if !strings.Contains(item.URI, "NeonVex") {
			t.Errorf("expected live portal title in VLESS URI, got %q", item.URI)
		}
		assertValidSVGDataURI(t, item.QRDataURI)
	}

	// Clearing overrides via PUT restores default title & empty notice.
	rr = doJSONReq(t, webSrv.Handler(), http.MethodPut, base+"/api/settings/portal", `{"title":"","notice":""}`, cookie, csrf)
	if rr.Code != http.StatusOK {
		t.Fatalf("clear portal settings status = %d: %s", rr.Code, rr.Body.String())
	}
	gotTitle, gotNotice = portal.ResolvePortalBranding(context.Background(), st, "DefaultBrand", "")
	if gotTitle != "DefaultBrand" || gotNotice != "" {
		t.Fatalf("after clear ResolvePortalBranding = (%q, %q), want (DefaultBrand, \"\")", gotTitle, gotNotice)
	}
}

func TestServerListenAndShutdownTCP4(t *testing.T) {
	t.Parallel()
	_, webSrv, _ := newBridgeTestServer(t, "/")
	if err := webSrv.Listen(context.Background()); err != nil {
		t.Fatalf("Listen: %v", err)
	}
	if webSrv.Addr() == nil || !strings.HasPrefix(webSrv.Addr().String(), "127.0.0.1:") {
		t.Fatalf("expected tcp4 loopback addr, got %v", webSrv.Addr())
	}
	errCh := make(chan error, 1)
	go func() { errCh <- webSrv.Serve() }()

	resp, err := http.Get("http://" + webSrv.Addr().String() + "/api/auth/me")
	if err != nil {
		t.Fatalf("HTTP GET against live tcp4 listener failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("live /api/auth/me status = %d, want 401", resp.StatusCode)
	}

	if err := webSrv.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("Serve returned error after Shutdown: %v", err)
	}
}

func assertValidSVGDataURI(t *testing.T, dataURI string) {
	t.Helper()
	if !strings.HasPrefix(dataURI, svgDataURIPrefix) {
		t.Fatalf("expected prefix %q, got %q", svgDataURIPrefix, dataURI)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURI, svgDataURIPrefix))
	if err != nil {
		t.Fatalf("base64 decode svg failed: %v", err)
	}
	if !strings.HasPrefix(string(raw), "<svg ") || !strings.HasSuffix(string(raw), "</svg>") {
		t.Fatalf("decoded data URI is not valid SVG: %q", string(raw))
	}
}
