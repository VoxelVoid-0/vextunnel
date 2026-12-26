package webadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestWebAdminRestoreUploadCSRFAndSettingsBackupsSubTabMarkers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "webadmin-backups.db")
	backupDir := filepath.Join(tmp, "backups")

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}

	adminSrv, err := adminapi.New(adminapi.Options{
		BackupDir: backupDir,
		Store:     st,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	const base = "/vt-panel-bkp-71c3a9"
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

	// Verify authenticated SPA contains Settings sub-tabs & Backups UI under strict CSP.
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
		`id="settings-header-bar"`,
		`data-settings-tab="security"`,
		`data-settings-tab="backups"`,
		`id="settings-backups-count"`,
		`id="panel-settings-security"`,
		`id="panel-settings-backups"`,
		`id="auto-backup-form"`,
		`id="backup-upload-input"`,
		`id="backups-list-card"`,
		`id="modal-restore-confirm"`,
		`/api/v1/backups/restore/upload`,
	} {
		if !strings.Contains(spaHTML, marker) {
			t.Fatalf("SPA missing v2.6.0 backup UI marker %s", marker)
		}
	}

	// Prepare a valid SQLite snapshot payload.
	snapPath := filepath.Join(tmp, "snap.db")
	if err := st.Backup(ctx, snapPath); err != nil {
		t.Fatalf("st.Backup: %v", err)
	}
	snapBytes, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("ReadFile snap: %v", err)
	}

	// 1. application/octet-stream MUST still be rejected (415) on all other mutating routes.
	otherReq := httptest.NewRequest(http.MethodPost, base+"/api/v1/backup", bytes.NewReader(snapBytes))
	otherReq.AddCookie(sessCookie)
	otherReq.Header.Set("Content-Type", "application/octet-stream")
	otherReq.Header.Set(CSRFHeaderName, loginOut.CSRFToken)
	otherRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("octet-stream on /api/v1/backup = %d, want 415", otherRec.Code)
	}

	// 2. Upload without X-Vex-CSRF MUST fail with 403 Forbidden.
	noCSRFReq := httptest.NewRequest(http.MethodPost, base+"/api/v1/backups/restore/upload", bytes.NewReader(snapBytes))
	noCSRFReq.AddCookie(sessCookie)
	noCSRFReq.Header.Set("Content-Type", "application/octet-stream")
	noCSRFReq.Header.Set("X-Vex-Confirm", "RESTORE")
	noCSRFRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("upload without CSRF = %d, want 403", noCSRFRec.Code)
	}

	// 3. Upload with cross-site Sec-Fetch-Site MUST fail with 403 Forbidden.
	crossReq := httptest.NewRequest(http.MethodPost, base+"/api/v1/backups/restore/upload", bytes.NewReader(snapBytes))
	crossReq.AddCookie(sessCookie)
	crossReq.Header.Set("Content-Type", "application/octet-stream")
	crossReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossReq.Header.Set(CSRFHeaderName, loginOut.CSRFToken)
	crossReq.Header.Set("X-Vex-Confirm", "RESTORE")
	crossRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(crossRec, crossReq)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("cross-site upload = %d, want 403", crossRec.Code)
	}

	// 4. Valid authenticated same-origin octet-stream upload succeeds with 202 Accepted.
	okReq := httptest.NewRequest(http.MethodPost, base+"/api/v1/backups/restore/upload", bytes.NewReader(snapBytes))
	okReq.AddCookie(sessCookie)
	okReq.Header.Set("Content-Type", "application/octet-stream")
	okReq.Header.Set("Sec-Fetch-Site", "same-origin")
	okReq.Header.Set(CSRFHeaderName, loginOut.CSRFToken)
	okReq.Header.Set("X-Vex-Confirm", "RESTORE")
	okRec := httptest.NewRecorder()
	webSrv.Handler().ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusAccepted {
		t.Fatalf("valid WebAdmin restore upload = %d %s", okRec.Code, okRec.Body.String())
	}
}
