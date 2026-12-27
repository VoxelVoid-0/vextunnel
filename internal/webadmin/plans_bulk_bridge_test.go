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
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestWebAdminPlansAndBulkBridgeAndStrictCSP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	st, err := store.Open(ctx, filepath.Join(tmp, "webadmin-plans-bulk.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	if _, err := st.CreateUser(ctx, store.User{Username: "u_one", PasswordHash: "pbkdf2$dummy"}); err != nil {
		t.Fatalf("CreateUser u_one: %v", err)
	}

	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir: filepath.Join(tmp, "backups"),
		Store:     st,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	const base = "/vt-panel-plans-2b9e"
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

	// Verify SPA HTML renders all Part 2 Plans & Bulk Actions UI elements under strict CSP.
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
		`id="open-plans-btn"`,
		`id="cu-plan-bar"`,
		`id="cu-save-plan-toggle-btn"`,
		`id="modal-plans"`,
		`id="users-bulk-bar"`,
		`id="bulk-extend-toggle-btn"`,
		`id="bulk-group-toggle-btn"`,
		`id="modal-bulk-delete"`,
		`id="bulk-delete-pills"`,
		`id="bulk-delete-confirm-input"`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("authenticated SPA missing Part 2 marker %s", marker)
		}
	}

	// Verify Plans & Bulk endpoints work end-to-end through the CSRF-protected /api/v1/ bridge.
	createPlanRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/plans",
		`{"name":"Starter","quota_bytes":10737418240,"expiry_days":30,"start_after_first_use":true,"max_devices":2,"protocols":["vless_tcp","vless_ws"]}`,
		sessCookie, loginOut.CSRFToken)
	if createPlanRec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/plans via bridge = %d %s", createPlanRec.Code, createPlanRec.Body.String())
	}

	bulkRec := doJSONReq(t, webSrv.Handler(), http.MethodPost, base+"/api/v1/users/bulk",
		`{"action":"change_group","usernames":["u_one"],"group_name":"vip-1"}`,
		sessCookie, loginOut.CSRFToken)
	if bulkRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/users/bulk via bridge = %d %s", bulkRec.Code, bulkRec.Body.String())
	}
}
