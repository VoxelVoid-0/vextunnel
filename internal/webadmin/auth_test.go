package webadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type testEnv struct {
	st     *store.Store
	srv    *Server
	logBuf *bytes.Buffer
	now    time.Time
}

func newTestEnv(t *testing.T, basePath string, maxSessions, maxFailures int, initCreds bool) *testEnv {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	env := &testEnv{
		st:     st,
		logBuf: &bytes.Buffer{},
		now:    time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
	}
	if initCreds {
		if err := SetCredentials(context.Background(), st, "admin", "SuperSecret123!"); err != nil {
			t.Fatalf("SetCredentials: %v", err)
		}
	}
	logger := slog.New(slog.NewTextHandler(env.logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	srv, err := New(Options{
		ListenAddr:      "127.0.0.1:0",
		BasePath:        basePath,
		SessionTTL:      time.Hour,
		MaxSessions:     maxSessions,
		AuthMaxFailures: maxFailures,
		AuthBanDuration: 5 * time.Minute,
		Store:           st,
		Logger:          logger,
		Now:             func() time.Time { return env.now },
	})
	if err != nil {
		t.Fatalf("webadmin.New: %v", err)
	}
	env.srv = srv
	return env
}

func doJSONReq(t *testing.T, h http.Handler, method, target, body string, cookie *http.Cookie, csrf string, opts ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Host = "panel.example.com"
	req.RemoteAddr = "127.0.0.1:41234"
	if method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://panel.example.com")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	if csrf != "" {
		req.Header.Set(CSRFHeaderName, csrf)
	}
	for _, fn := range opts {
		fn(req)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func loginHelper(t *testing.T, env *testEnv, prefix, user, pass string, opts ...func(*http.Request)) (*http.Cookie, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, prefix+"/api/auth/login", string(body), nil, "", opts...)
	if rr.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var res struct {
		Username  string `json:"username"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &res); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	var sid *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == CookieName {
			sid = c
		}
	}
	if sid == nil || sid.Value == "" || res.CSRFToken == "" {
		t.Fatalf("missing cookie or csrf token: cookie=%v res=%+v", sid, res)
	}
	return sid, res.CSRFToken
}

func TestFailClosedUninitializedAndCredentialsValidation(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 5, false)

	ok, err := IsInitialized(context.Background(), env.st)
	if err != nil || ok {
		t.Fatalf("IsInitialized = (%v, %v), want (false, nil)", ok, err)
	}

	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/login", `{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("uninitialized login status = %d, want 503", rr.Code)
	}

	// Non-argon2id hash must also fail closed.
	_ = env.st.UpsertSetting(context.Background(), SettingUsername, "admin")
	_ = env.st.UpsertSetting(context.Background(), SettingPasswordHash, "pbkdf2_sha256$deadbeef$0000")
	if ok, _ := IsInitialized(context.Background(), env.st); ok {
		t.Fatal("non-argon2id hash must not report initialized")
	}
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/login", `{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("corrupted hash login status = %d, want 503", rr.Code)
	}

	if err := SetCredentials(context.Background(), env.st, "a", "SuperSecret123!"); err == nil {
		t.Fatal("expected short username error")
	}
	if err := SetCredentials(context.Background(), env.st, "admin", "short"); err == nil {
		t.Fatal("expected short password error")
	}
}

func TestLoginCookieFlagsAntiFixationAndMaxSessions(t *testing.T) {
	t.Parallel()
	const base = "/vt-panel-0123456789ab"
	env := newTestEnv(t, base, 2, 5, true)

	// Plain HTTP loopback -> Secure=false, Path=base, HttpOnly, SameSite=Strict.
	c1, csrf1 := loginHelper(t, env, base, "admin", "SuperSecret123!")
	if !c1.HttpOnly || c1.SameSite != http.SameSiteStrictMode || c1.Path != base || c1.Secure {
		t.Fatalf("unexpected plain cookie flags: %+v", c1)
	}

	// WithIngressTLS -> Secure=true even when r.TLS == nil.
	c2, csrf2 := loginHelper(t, env, base, "admin", "SuperSecret123!", func(r *http.Request) {
		*r = *r.WithContext(WithIngressTLS(r.Context()))
	})
	if !c2.Secure {
		t.Fatal("expected Secure=true when WithIngressTLS is set")
	}

	// Anti-fixation: logging in while sending c1 deletes c1's DB row.
	env.now = env.now.Add(2 * time.Second)
	c3, csrf3 := loginHelper(t, env, base, "admin", "SuperSecret123!", func(r *http.Request) {
		r.AddCookie(c1)
		r.Header.Set("X-Forwarded-Proto", "https")
	})
	if !c3.Secure {
		t.Fatal("expected Secure=true on loopback with X-Forwarded-Proto: https")
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, base+"/api/auth/me", "", c1, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("anti-fixation failed: old cookie c1 still returned %d", rr.Code)
	}

	// MaxSessions=2: create 3rd active session (c4) -> oldest active (c2) evicted, c3 and c4 remain.
	env.now = env.now.Add(2 * time.Second)
	c4, _ := loginHelper(t, env, base, "admin", "SuperSecret123!")
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, base+"/api/auth/me", "", c2, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected oldest session c2 evicted, got %d", rr.Code)
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, base+"/api/auth/me", "", c3, ""); rr.Code != http.StatusOK {
		t.Fatalf("expected c3 still active, got %d", rr.Code)
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, base+"/api/auth/me", "", c4, ""); rr.Code != http.StatusOK {
		t.Fatalf("expected c4 active, got %d", rr.Code)
	}

	// List sessions must return opaque 12-hex IDs, never raw token_hash.
	rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, base+"/api/auth/sessions", "", c3, "")
	if rr.Code != http.StatusOK || strings.Contains(rr.Body.String(), sha256Hex(c3.Value)) {
		t.Fatalf("sessions response leaked token_hash or failed: %d %s", rr.Code, rr.Body.String())
	}

	// Password change revokes other sessions (c4), keeps c3, and live-updates credentials.
	pwBody := `{"current_password":"SuperSecret123!","new_password":"NewStrongPassword99!"}`
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, base+"/api/auth/password", pwBody, c3, csrf3)
	if rr.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, base+"/api/auth/me", "", c4, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected c4 revoked after password change, got %d", rr.Code)
	}
	// Old password fails, new password works immediately (live SQLite read).
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, base+"/api/auth/login", `{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("old password should fail, got %d", rr.Code)
	}
	_, _ = loginHelper(t, env, base, "admin", "NewStrongPassword99!")
	_, _ = csrf1, csrf2
}

func TestCSRFLayer1AndLayer2Rejection(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 5, true)
	cookie, csrf := loginHelper(t, env, "", "admin", "SuperSecret123!")

	// Layer 1: Sec-Fetch-Site != same-origin -> 403.
	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/logout", `{}`, cookie, csrf, func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	})
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site got %d, want 403", rr.Code)
	}

	// Layer 1: Origin mismatch & Origin: null -> 403.
	for _, badOrigin := range []string{"https://evil.example", "null"} {
		rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/logout", `{}`, cookie, csrf, func(r *http.Request) {
			r.Header.Set("Origin", badOrigin)
		})
		if rr.Code != http.StatusForbidden {
			t.Fatalf("Origin=%q got %d, want 403", badOrigin, rr.Code)
		}
	}

	// Layer 1: non-JSON Content-Type -> 415.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/logout", `a=1`, cookie, csrf, func(r *http.Request) {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	})
	if rr.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("form Content-Type got %d, want 415", rr.Code)
	}

	// Layer 2: missing or wrong X-Vex-CSRF -> 403.
	for _, badCSRF := range []string{"", "deadbeef"} {
		rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/logout", `{}`, cookie, badCSRF)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("bad X-Vex-CSRF=%q got %d, want 403", badCSRF, rr.Code)
		}
	}

	// Valid logout succeeds and invalidates cookie.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/logout", `{}`, cookie, csrf)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid logout got %d, want 200", rr.Code)
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/auth/me", "", cookie, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("logged-out cookie should fail, got %d", rr.Code)
	}
}

func TestBruteForce429AndFail2banLogContract(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 3, true)

	for i := 1; i <= 3; i++ {
		rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/login", `{"username":"admin","password":"WrongPassword1!"}`, nil, "", func(r *http.Request) {
			r.Header.Set("CF-Connecting-IP", "203.0.113.77")
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d status = %d, want 401", i, rr.Code)
		}
	}

	// 4th attempt is rejected pre-Argon2 with 429 Too Many Requests.
	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/login", `{"username":"admin","password":"SuperSecret123!"}`, nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.77")
	})
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("banned IP status = %d, want 429", rr.Code)
	}

	logs := env.logBuf.String()
	f2bRe := regexp.MustCompile(`event=(?:ssh|vless|webadmin)_auth_failed\s+ip=203\.0\.113\.77\b.*failures=3\s+banned=true`)
	if !f2bRe.MatchString(logs) {
		t.Fatalf("expected fail2ban-compatible webadmin_auth_failed log, got:\n%s", logs)
	}
}
