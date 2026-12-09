package portal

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
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func newPortalFixture(t *testing.T, rateLimit int, title, publicHost string) (*Server, *store.Store, *accounting.Manager) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "portal.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{Store: st})
	srv, err := New(Options{
		ListenAddr:      "127.0.0.1:0",
		Title:           title,
		PublicHost:      publicHost,
		PublicPort:      443,
		RateLimitPerMin: rateLimit,
		Store:           st,
		Accounting:      acct,
	})
	if err != nil {
		t.Fatalf("portal.New: %v", err)
	}
	return srv, st, acct
}

func TestPortalSecurityHeadersAssetsAndXSSEscaping(t *testing.T) {
	t.Parallel()

	xssTitle := `Vex<script>alert("xss")</script>`
	xssHost := `vpn.example.com<img src=x onerror=alert(1)>`
	srv, st, acct := newPortalFixture(t, 30, xssTitle, xssHost)

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, err := st.CreateUser(ctx, store.User{
		Username:     "alice",
		PasswordHash: hash,
		QuotaBytes:   2048,
		MaxDevices:   2,
		Note:         `<script>alert("note")</script>`,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.AddUsageBytes(ctx, "alice", 200, 300); err != nil {
		t.Fatalf("AddUsageBytes: %v", err)
	}
	u, _ = st.GetUser(ctx, "alice")
	sess, err := acct.RegisterSession(u, netip.MustParseAddr("198.51.100.5"), func() {}, func() {})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	_ = sess.AddBytes(100, 400) // +500 pending RAM bytes

	// 1. Root path returns minimal 404 Not Found with strict security headers and zero form/branding.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:50001"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET / status = %d, want 404", rec.Code)
	}
	for _, hdr := range []struct{ k, sub string }{
		{"Content-Security-Policy", "default-src 'none'"},
		{"X-Content-Type-Options", "nosniff"},
		{"X-Frame-Options", "DENY"},
		{"Referrer-Policy", "no-referrer"},
		{"X-Robots-Tag", "noindex, nofollow"},
		{"Cache-Control", "no-store"},
	} {
		if got := rec.Header().Get(hdr.k); !strings.Contains(got, hdr.sub) {
			t.Fatalf("header %s = %q, missing %q", hdr.k, got, hdr.sub)
		}
	}
	rootBody := rec.Body.String()
	if strings.TrimSpace(rootBody) != "404 page not found" {
		t.Fatalf("GET / body = %q, want minimal 404 page not found", rootBody)
	}
	lowerRoot := strings.ToLower(rootBody)
	if strings.Contains(lowerRoot, "<input") || strings.Contains(lowerRoot, "<form") || strings.Contains(lowerRoot, "vextunnel") {
		t.Fatalf("GET / leaked form or branding: %q", rootBody)
	}

	// 2. /healthz remains available.
	req = httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "127.0.0.1:50001"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
		t.Fatalf("GET /healthz = %d %q", rec.Code, rec.Body.String())
	}

	// 3. Subscription HTML page renders cleanly, has no lookup form, and escapes untrusted strings.
	req = httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:50002"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sub/{token} status = %d", rec.Code)
	}
	subHTML := rec.Body.String()
	if strings.Contains(subHTML, "fonts.googleapis.com") || strings.Contains(subHTML, "cdn.") {
		t.Fatal("portal HTML must not reference external CDNs or fonts")
	}
	lowerSub := strings.ToLower(subHTML)
	if strings.Contains(lowerSub, "<input") || strings.Contains(lowerSub, "<form") {
		t.Fatal("portal /sub HTML must not contain lookup form or input markup")
	}
	if strings.Contains(subHTML, `<script>alert("xss")</script>`) || strings.Contains(subHTML, `<script>alert("note")</script>`) {
		t.Fatalf("XSS payload was not HTML-escaped: %s", subHTML)
	}
	if !strings.Contains(subHTML, `&lt;script&gt;alert`) {
		t.Fatal("expected escaped script tags in rendered HTML")
	}

	// 4. JSON endpoint combines DB (500) + RAM pending (500) = 1000 bytes, zero password_hash.
	req = httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken+"?format=json", nil)
	req.RemoteAddr = "127.0.0.1:50003"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sub/{token}?format=json status = %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "password_hash") {
		t.Fatal("JSON response leaked password_hash")
	}
	var js subJSONResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &js); err != nil {
		t.Fatalf("unmarshal sub JSON: %v", err)
	}
	if js.UsedBytes != 1000 || js.UsedUpBytes != 300 || js.UsedDownBytes != 700 || js.RemainingBytes != 1048 || js.ActiveSessions != 1 {
		t.Fatalf("unexpected live usage JSON: %+v", js)
	}
}

func TestPortalTokenValidationAndRateLimiting(t *testing.T) {
	t.Parallel()

	srv, st, _ := newPortalFixture(t, 3, "VexTunnel", "vpn.example.com")
	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, _ := st.CreateUser(ctx, store.User{Username: "bob", PasswordHash: hash})

	// Pre-DB regex rejects invalid tokens with 404.
	for _, bad := range []string{"short", "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", "a1b2c3d4"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+bad, nil)
		req.RemoteAddr = "127.0.0.1:10001"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("bad token %q status = %d, want 404", bad, rec.Code)
		}
	}

	// CF-Connecting-IP is trusted on loopback RemoteAddr (separate IP quota from above).
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
		req.RemoteAddr = "127.0.0.1:10002"
		req.Header.Set("CF-Connecting-IP", "198.51.100.200")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("loopback CF client req %d = %d, want 200", i+1, rec.Code)
		}
	}
	// 4th request for same CF-Connecting-IP hits 429.
	req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:10002"
	req.Header.Set("CF-Connecting-IP", "198.51.100.200")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th request, got %d", rec.Code)
	}

	// Non-loopback RemoteAddr MUST NOT trust spoofed CF-Connecting-IP headers.
	for i, spoof := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"} {
		r := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
		r.RemoteAddr = "203.0.113.55:44444"
		r.Header.Set("CF-Connecting-IP", spoof)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if i < 3 && w.Code != http.StatusOK {
			t.Fatalf("non-loopback req %d status = %d, want 200", i+1, w.Code)
		}
		if i == 3 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("spoofed CF header bypassed non-loopback rate limit: status = %d", w.Code)
		}
	}

	// Verify Shutdown succeeds cleanly.
	shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}
