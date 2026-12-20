package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type testFixture struct {
	st      *store.Store
	acct    *accounting.Manager
	srv     *Server
	handler http.Handler
	token   string
	backups string
}

func newTestFixture(t *testing.T) *testFixture {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "admin.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{Store: st})
	backups := filepath.Join(tmp, "backups")
	token := "test-admin-secret-token"
	srv, err := New(Options{
		AuthToken:  token,
		BackupDir:  backups,
		Version:    "v2.0.0-test",
		Store:      st,
		Accounting: acct,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	return &testFixture{
		st:      st,
		acct:    acct,
		srv:     srv,
		handler: srv.Handler(),
		token:   token,
		backups: backups,
	}
}

func (f *testFixture) doReq(t *testing.T, method, target, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	var bodyReader *bytes.Reader
	if body != "" {
		bodyReader = bytes.NewReader([]byte(body))
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	return rec
}

func TestAdminAPIAuthAndUserCRUDLifecycle(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)

	// Missing or invalid bearer token rejected.
	if rec := f.doReq(t, http.MethodGet, "/v1/health", "", ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}
	if rec := f.doReq(t, http.MethodGet, "/v1/health", "", "wrong-token"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	// Create user.
	rec := f.doReq(t, http.MethodPost, "/v1/users",
		`{"username":"alice","password":"init-password","max_devices":2,"quota_bytes":10000,"note":"vip"}`,
		f.token)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "password_hash") || strings.Contains(rec.Body.String(), "argon2id") || strings.Contains(rec.Body.String(), "init-password") {
		t.Fatalf("create response leaked password material: %s", rec.Body.String())
	}

	// Get & List users.
	rec = f.doReq(t, http.MethodGet, "/v1/users/alice", "", f.token)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("GET /v1/users/alice status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal user: %v", err)
	}
	if got.Username != "alice" || got.MaxDevices != 2 || got.QuotaBytes != 10000 || len(got.SubToken) != 32 {
		t.Fatalf("unexpected user response: %+v", got)
	}

	rec = f.doReq(t, http.MethodGet, "/v1/users", "", f.token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"alice"`) || strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatalf("GET /v1/users status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Update password & quota.
	rec = f.doReq(t, http.MethodPatch, "/v1/users/alice", `{"password":"new-password","quota_bytes":50000,"max_devices":3}`, f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/users/alice status = %d, body = %s", rec.Code, rec.Body.String())
	}
	stored, err := f.st.GetUser(context.Background(), "alice")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !security.VerifyPassword(stored.PasswordHash, []byte("new-password")) {
		t.Fatal("updated password did not verify against store")
	}
	if stored.QuotaBytes != 50000 || stored.MaxDevices != 3 {
		t.Fatalf("unexpected updated store record: %+v", stored)
	}

	// Audit logs recorded without leaking password.
	rec = f.doReq(t, http.MethodGet, "/v1/audit?username=alice&limit=10", "", f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/audit status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "new-password") || !strings.Contains(rec.Body.String(), "admin_user_create") {
		t.Fatalf("unexpected audit response: %s", rec.Body.String())
	}

	// Delete user.
	rec = f.doReq(t, http.MethodDelete, "/v1/users/alice", "", f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/users/alice status = %d, body = %s", rec.Code, rec.Body.String())
	}
	rec = f.doReq(t, http.MethodGet, "/v1/users/alice", "", f.token)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted user status = %d, want 404", rec.Code)
	}
}

func TestAdminAPISessionsKickLockResetAndHealth(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	ctx := context.Background()

	hash, _ := security.HashPasswordArgon2id("pass123")
	u, err := f.st.CreateUser(ctx, store.User{
		Username:     "bob",
		PasswordHash: hash,
		QuotaBytes:   5000,
		MaxDevices:   2,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	var closedCount atomic.Int32
	sess, err := f.acct.RegisterSession(u, netip.MustParseAddr("198.51.100.10"), func() {}, func() {
		closedCount.Add(1)
	})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	if err := sess.AddBytes(120, 380); err != nil {
		t.Fatalf("AddBytes: %v", err)
	}

	// Sessions & Health endpoints reflect live session and pending RAM bytes.
	rec := f.doReq(t, http.MethodGet, "/v1/sessions", "", f.token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"bob"`) || !strings.Contains(rec.Body.String(), `"198.51.100.10"`) {
		t.Fatalf("GET /v1/sessions = %d %s", rec.Code, rec.Body.String())
	}
	rec = f.doReq(t, http.MethodGet, "/v1/health", "", f.token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active_sessions":1`) || !strings.Contains(rec.Body.String(), `"pending_up_bytes":120`) {
		t.Fatalf("GET /v1/health = %d %s", rec.Code, rec.Body.String())
	}

	// Explicit kick disconnects active session.
	rec = f.doReq(t, http.MethodPost, "/v1/users/bob/kick", "", f.token)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"kicked":1`) {
		t.Fatalf("POST /kick = %d %s", rec.Code, rec.Body.String())
	}
	if closedCount.Load() != 1 {
		t.Fatalf("expected session close callback once, got %d", closedCount.Load())
	}

	// Re-register session and verify locking propagates kick immediately.
	sess2, err := f.acct.RegisterSession(u, netip.MustParseAddr("198.51.100.11"), func() {}, func() {
		closedCount.Add(1)
	})
	if err != nil {
		t.Fatalf("RegisterSession 2: %v", err)
	}
	_ = sess2.AddBytes(100, 100)

	rec = f.doReq(t, http.MethodPatch, "/v1/users/bob", `{"locked":true}`, f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH lock = %d %s", rec.Code, rec.Body.String())
	}
	if closedCount.Load() != 2 || f.acct.ActiveSessionCount("bob") != 0 {
		t.Fatalf("expected lock to kick session, closed=%d active=%d", closedCount.Load(), f.acct.ActiveSessionCount("bob"))
	}

	// Reset quota zeroes live RAM & DB.
	_ = f.acct.Flush(ctx)
	rec = f.doReq(t, http.MethodPost, "/v1/users/bob/reset-quota", "", f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /reset-quota = %d %s", rec.Code, rec.Body.String())
	}
	var resetOut UserResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &resetOut)
	if resetOut.LiveUsedBytes != 0 || resetOut.UsedBytes != 0 {
		t.Fatalf("expected zeroed usage after reset-quota, got %+v", resetOut)
	}
}

func TestAdminAPIOversizedBodyAndBackup(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)

	oversized := `{"username":"charlie","password":"secret","note":"` + strings.Repeat("a", maxJSONBodyBytes+1024) + `"}`
	rec := f.doReq(t, http.MethodPost, "/v1/users", oversized, f.token)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized POST status = %d, want 413", rec.Code)
	}

	// Reject path traversal in backup filename.
	rec = f.doReq(t, http.MethodPost, "/v1/backup", `{"filename":"../escape.db"}`, f.token)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("traversal backup status = %d, want 400", rec.Code)
	}

	// Valid backup filename succeeds.
	rec = f.doReq(t, http.MethodPost, "/v1/backup", `{"filename":"snap-01.db"}`, f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid backup status = %d, body = %s", rec.Code, rec.Body.String())
	}
	info, err := os.Stat(filepath.Join(f.backups, "snap-01.db"))
	if err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty backup file, err=%v", err)
	}
}

func TestAdminAPIUserResponseSubURL(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "suburl.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv, err := New(Options{
		AuthToken: "tok",
		Store:     st,
		Portal: config.PortalConfig{
			PublicHost:    "vpn.example.com",
			PublicPort:    443,
			PublicBaseURL: "https://sub.example.com/",
		},
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/v1/users", strings.NewReader(`{"username":"alice","password":"pw"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/users status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var got UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.SubURL != "https://sub.example.com/sub/"+got.SubToken {
		t.Fatalf("SubURL = %q, want https://sub.example.com/sub/%s", got.SubURL, got.SubToken)
	}
}

func TestAdminAPISessionsIncludesUserSpeeds(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	ctx := context.Background()

	// Empty state returns empty sessions slice and empty user_speeds object.
	emptyRec := f.doReq(t, http.MethodGet, "/v1/sessions", "", f.token)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("empty GET /v1/sessions = %d %s", emptyRec.Code, emptyRec.Body.String())
	}
	var emptyPayload struct {
		Sessions   []map[string]any `json:"sessions"`
		UserSpeeds map[string]struct {
			UpBPS   int64 `json:"up_bps"`
			DownBPS int64 `json:"down_bps"`
		} `json:"user_speeds"`
	}
	if err := json.Unmarshal(emptyRec.Body.Bytes(), &emptyPayload); err != nil {
		t.Fatalf("unmarshal empty sessions: %v", err)
	}
	if emptyPayload.Sessions == nil || len(emptyPayload.Sessions) != 0 {
		t.Fatalf("expected empty non-nil sessions, got %#v", emptyPayload.Sessions)
	}
	if emptyPayload.UserSpeeds == nil || len(emptyPayload.UserSpeeds) != 0 {
		t.Fatalf("expected empty non-nil user_speeds, got %#v", emptyPayload.UserSpeeds)
	}

	u, err := f.st.CreateUser(ctx, store.User{
		Username:     "speeduser",
		PasswordHash: "h",
		QuotaBytes:   1 << 20,
		MaxDevices:   3,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	sess1, err := f.acct.RegisterSession(u, netip.MustParseAddr("198.51.100.21"), func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession 1: %v", err)
	}
	sess2, err := f.acct.RegisterSession(u, netip.MustParseAddr("198.51.100.22"), func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession 2: %v", err)
	}
	if err := sess1.AddBytes(4096, 8192); err != nil {
		t.Fatalf("sess1.AddBytes: %v", err)
	}
	if err := sess2.AddBytes(1024, 2048); err != nil {
		t.Fatalf("sess2.AddBytes: %v", err)
	}

	rec := f.doReq(t, http.MethodGet, "/v1/sessions", "", f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/sessions = %d %s", rec.Code, rec.Body.String())
	}
	rawBody := rec.Body.String()
	for _, token := range []string{`"sessions"`, `"user_speeds"`, `"up_bps"`, `"down_bps"`} {
		if !strings.Contains(rawBody, token) {
			t.Fatalf("GET /v1/sessions body missing %s: %s", token, rawBody)
		}
	}

	var payload struct {
		Sessions []struct {
			ID        uint64 `json:"id"`
			Username  string `json:"username"`
			ClientIP  string `json:"client_ip"`
			UpBytes   int64  `json:"up_bytes"`
			DownBytes int64  `json:"down_bytes"`
		} `json:"sessions"`
		UserSpeeds map[string]struct {
			UpBPS   int64 `json:"up_bps"`
			DownBPS int64 `json:"down_bps"`
		} `json:"user_speeds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal sessions: %v", err)
	}
	if len(payload.Sessions) != 2 {
		t.Fatalf("len(sessions) = %d, want 2", len(payload.Sessions))
	}
	sp, ok := payload.UserSpeeds["speeduser"]
	if !ok {
		t.Fatalf("user_speeds missing speeduser: %#v", payload.UserSpeeds)
	}

	// Verify exact parity with GET /v1/users/{name} in-memory speed source.
	userRec := f.doReq(t, http.MethodGet, "/v1/users/speeduser", "", f.token)
	if userRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/users/speeduser = %d %s", userRec.Code, userRec.Body.String())
	}
	var userResp UserResponse
	if err := json.Unmarshal(userRec.Body.Bytes(), &userResp); err != nil {
		t.Fatalf("unmarshal user response: %v", err)
	}
	if sp.UpBPS != userResp.LiveUpBPS || sp.DownBPS != userResp.LiveDownBPS {
		t.Fatalf("user_speeds[speeduser] = %+v, want parity with /v1/users (%d, %d)", sp, userResp.LiveUpBPS, userResp.LiveDownBPS)
	}
}
