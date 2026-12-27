package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestWebAdminNotificationsSubTabCSPAndBridgeRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "webadmin-notify.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}

	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	initCfg := notify.DefaultRuntimeConfig()
	disp := notify.New(notify.Options{
		Config:     &initCfg,
		HTTPClient: whSrv.Client(),
	})
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_ = disp.Close(cctx)
	})

	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir: filepath.Join(tmp, "backups"),
		Store:     st,
		Notifier:  disp,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	const base = "/vt-panel-ntf-84e1c2"
	webSrv, err := New(Options{
		ListenAddr:       "127.0.0.1:0",
		BasePath:         base,
		Store:            st,
		AdminCoreHandler: adminSrv.CoreHandler(),
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}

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

	// Verify authenticated SPA contains 3rd Settings sub-tab markers under strict CSP.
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
		`data-settings-tab="notifications"`,
		`id="settings-notify-pill"`,
		`id="panel-settings-notifications"`,
		`id="notify-settings-form"`,
		`id="notify-status-pill"`,
		`id="notify-stats-strip"`,
		`id="notify-webhook-badge"`,
		`id="notify-ev-backup"`,
		`id="notify-ev-evicted"`,
		`id="notify-digest-hour"`,
		`id="notify-disk-pct"`,
		`id="notify-ram-pct"`,
		`id="notify-test-btn"`,
		`/api/v1/settings/notifications`,
		`/api/v1/notifications/test`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("SPA missing v2.6.0 notification UI marker %s", marker)
		}
	}

	// Bridge PUT requires CSRF.
	noCSRF := doJSONReq(t, webSrv.Handler(), http.MethodPut, base+"/api/v1/settings/notifications",
		`{"enabled":false}`, sessCookie, "")
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("PUT notifications without CSRF = %d, want 403", noCSRF.Code)
	}

	// Authenticated bridge PUT + POST test round-trip.
	putBody, _ := json.Marshal(map[string]any{
		"enabled":     true,
		"webhook_url": whSrv.URL + "/notify",
	})
	putRec := doJSONReq(t, webSrv.Handler(), http.MethodPut, base+"/api/v1/settings/notifications",
		string(putBody), sessCookie, loginOut.CSRFToken)
	if putRec.Code != http.StatusOK {
		t.Fatalf("bridge PUT notifications = %d %s", putRec.Code, putRec.Body.String())
	}

	testRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/notifications/test",
		`{}`, sessCookie, loginOut.CSRFToken)
	if testRec.Code != http.StatusOK {
		t.Fatalf("bridge POST test alert = %d %s", testRec.Code, testRec.Body.String())
	}
}
