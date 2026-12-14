package webadmin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestSessionTTLDefaultPolicyValidationAndHardExpiry(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 10, true)

	// Default TTL must be 8h and reflected in cookie MaxAge & session expires_at.
	c1, csrf1 := loginHelper(t, env, "", "admin", "SuperSecret123!")
	if c1.MaxAge != 8*3600 {
		t.Fatalf("default cookie MaxAge = %d, want %d", c1.MaxAge, 8*3600)
	}
	if !c1.HttpOnly || c1.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected cookie security flags: %+v", c1)
	}

	sessRow, err := env.st.GetAdminSession(context.Background(), sha256Hex(c1.Value))
	if err != nil {
		t.Fatalf("GetAdminSession: %v", err)
	}
	wantExp := env.now.Add(8 * time.Hour)
	if !sessRow.ExpiresAt.Equal(wantExp) {
		t.Fatalf("session expires_at = %v, want %v", sessRow.ExpiresAt, wantExp)
	}

	// GET /api/settings/security reports default 8h policy and allowed set.
	rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/settings/security", "", c1, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/settings/security = %d: %s", rr.Code, rr.Body.String())
	}
	var secResp struct {
		SessionTTLHours        int    `json:"session_ttl_hours"`
		AllowedTTLHours        []int  `json:"allowed_ttl_hours"`
		TOTPEnabled            bool   `json:"totp_enabled"`
		RecoveryCodesRemaining int    `json:"recovery_codes_remaining"`
		TUIResetCommand        string `json:"tui_reset_command"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &secResp); err != nil {
		t.Fatalf("decode security settings: %v", err)
	}
	if secResp.SessionTTLHours != 8 || secResp.TOTPEnabled || secResp.TUIResetCommand != "sudo vextunnel cli" || len(secResp.AllowedTTLHours) != 5 {
		t.Fatalf("unexpected security settings: %+v", secResp)
	}

	// Non-sliding check: advancing 2h and making requests must NOT extend expires_at.
	env.now = env.now.Add(2 * time.Hour)
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/auth/me", "", c1, ""); rr.Code != http.StatusOK {
		t.Fatalf("GET /api/auth/me at +2h = %d, want 200", rr.Code)
	}
	sessAfter, err := env.st.GetAdminSession(context.Background(), sha256Hex(c1.Value))
	if err != nil || !sessAfter.ExpiresAt.Equal(wantExp) {
		t.Fatalf("session expires_at slid to %v (err=%v), want unchanged %v", sessAfter, err, wantExp)
	}

	// Open a second session and test PUT /api/settings/session-policy validation + revoke_other_sessions.
	c2, _ := loginHelper(t, env, "", "admin", "SuperSecret123!")

	for _, bad := range []string{`{"session_ttl_hours":1}`, `{"session_ttl_hours":6}`, `{"session_ttl_hours":24}`} {
		rr = doJSONReq(t, env.srv.Handler(), http.MethodPut, "/api/settings/session-policy", bad, c1, csrf1)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid policy %s status = %d, want 400", bad, rr.Code)
		}
	}

	rr = doJSONReq(t, env.srv.Handler(), http.MethodPut, "/api/settings/session-policy",
		`{"session_ttl_hours":2,"revoke_other_sessions":true}`, c1, csrf1)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings/session-policy = %d: %s", rr.Code, rr.Body.String())
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/auth/me", "", c2, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("other session c2 should be revoked, got %d", rr.Code)
	}

	// Verify audit event admin_session_policy_updated with ttl_hours=2.
	audits, err := env.st.ListAuditLogs(context.Background(), "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundPolicyAudit := false
	for _, a := range audits {
		if a.Event == "admin_session_policy_updated" && strings.Contains(a.Detail, "ttl_hours=2") {
			foundPolicyAudit = true
			break
		}
	}
	if !foundPolicyAudit {
		t.Fatalf("missing admin_session_policy_updated audit event in %+v", audits)
	}

	// New session now gets 2h absolute TTL.
	c3, _ := loginHelper(t, env, "", "admin", "SuperSecret123!")
	if c3.MaxAge != 2*3600 {
		t.Fatalf("updated policy cookie MaxAge = %d, want %d", c3.MaxAge, 2*3600)
	}

	// Advance exactly to c3's expires_at -> immediate 401, DB row deleted, expired cookie emitted.
	env.now = env.now.Add(2 * time.Hour)
	expRR := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/auth/me", "", c3, "")
	if expRR.Code != http.StatusUnauthorized {
		t.Fatalf("expired session status = %d, want 401", expRR.Code)
	}
	var clearedCookie *http.Cookie
	for _, ck := range expRR.Result().Cookies() {
		if ck.Name == CookieName {
			clearedCookie = ck
		}
	}
	if clearedCookie == nil || clearedCookie.MaxAge >= 0 || clearedCookie.Value != "" {
		t.Fatalf("expected expired Set-Cookie with MaxAge=-1, got %+v", clearedCookie)
	}
	if _, err := env.st.GetAdminSession(context.Background(), sha256Hex(c3.Value)); !errors.Is(err, store.ErrSessionNotFound) {
		t.Fatalf("expired session row must be deleted from SQLite, got err=%v", err)
	}
}
