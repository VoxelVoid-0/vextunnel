package webadmin

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestChangePasswordWrongCurrentReturns403AndRateLimits(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 3, true)
	cookie, csrf := loginHelper(t, env, "", "admin", "SuperSecret123!")

	badBody := `{"current_password":"WrongCurrentPassword!","new_password":"NewStrongPassword99!"}`
	for i := 1; i <= 3; i++ {
		rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/password", badBody, cookie, csrf, func(r *http.Request) {
			r.Header.Set("CF-Connecting-IP", "198.51.100.42")
		})
		if rr.Code != http.StatusForbidden {
			t.Fatalf("attempt %d wrong current_password status = %d, want 403 (body=%s)", i, rr.Code, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), "current password is incorrect") {
			t.Fatalf("unexpected error payload: %s", rr.Body.String())
		}
	}

	// 4th attempt from banned IP is rejected pre-Argon2id with 429 Too Many Requests.
	goodBody := `{"current_password":"SuperSecret123!","new_password":"NewStrongPassword99!"}`
	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/password", goodBody, cookie, csrf, func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "198.51.100.42")
	})
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("banned IP password change status = %d, want 429", rr.Code)
	}
}

func TestHandleMeReturns503WhenCredentialsUninitialized(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 5, true)
	cookie, _ := loginHelper(t, env, "", "admin", "SuperSecret123!")

	// Corrupt/clear stored password hash while session row still exists in SQLite.
	if err := env.st.UpsertSetting(context.Background(), SettingPasswordHash, ""); err != nil {
		t.Fatalf("UpsertSetting empty hash: %v", err)
	}

	rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/auth/me", "", cookie, "")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET /api/auth/me with uninitialized credentials = %d, want 503 (body=%s)", rr.Code, rr.Body.String())
	}
}
