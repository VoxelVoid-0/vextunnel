package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

var (
	cspNonceRe       = regexp.MustCompile(`style-src 'nonce-([^']+)'`)
	inlineAttrInTag  = regexp.MustCompile(`(?i)<[a-z][^>]*\s(?:style|on[a-z]+)\s*=`)
)

func newPortalFixture(t *testing.T, rateLimit int, title, publicHost string) (*Server, *store.Store, *accounting.Manager) {
	t.Helper()
	return newPortalFixtureWithOpts(t, Options{
		ListenAddr:      "127.0.0.1:0",
		Title:           title,
		PublicHost:      publicHost,
		PublicPort:      443,
		RateLimitPerMin: rateLimit,
	})
}

func newPortalFixtureWithOpts(t *testing.T, opts Options) (*Server, *store.Store, *accounting.Manager) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "portal.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{Store: st})
	opts.Store = st
	opts.Accounting = acct
	srv, err := New(opts)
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

	// 3. Subscription HTML page renders cleanly with strict nonced CSP and zero inline style=/on*= attributes.
	req = httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:50002"
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sub/{token} status = %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	nonceMatch := cspNonceRe.FindStringSubmatch(csp)
	if len(nonceMatch) != 2 || nonceMatch[1] == "" {
		t.Fatalf("CSP missing style-src nonce: %q", csp)
	}
	nonce := nonceMatch[1]
	if !strings.Contains(csp, "script-src 'nonce-"+nonce+"'") {
		t.Fatalf("CSP missing matching script-src nonce: %q", csp)
	}

	subHTML := rec.Body.String()
	if !strings.Contains(subHTML, `<style nonce="`+nonce+`">`) || !strings.Contains(subHTML, `<script nonce="`+nonce+`">`) {
		t.Fatal("rendered HTML missing matching nonced <style> or <script>")
	}
	if inlineAttrInTag.MatchString(subHTML) {
		t.Fatalf("rendered HTML contains forbidden inline style= or on*= attribute: %q", inlineAttrInTag.FindString(subHTML))
	}
	if strings.Contains(subHTML, "fonts.googleapis.com") || strings.Contains(subHTML, "cdn.") {
		t.Fatal("portal HTML must not reference external CDNs or fonts")
	}
	lowerSub := strings.ToLower(subHTML)
	if strings.Contains(lowerSub, "<input") || strings.Contains(lowerSub, "<form") {
		t.Fatal("portal /sub HTML must not contain lookup form or input markup")
	}
	if strings.Contains(subHTML, `<script>alert("xss")</script>`) || strings.Contains(subHTML, `<script>alert("note")</script>`) || strings.Contains(subHTML, `<img src=x`) {
		t.Fatalf("XSS payload was not HTML-escaped: %s", subHTML)
	}
	if !strings.Contains(subHTML, `&lt;script&gt;alert`) || !strings.Contains(subHTML, `&lt;img src=x`) {
		t.Fatal("expected escaped XSS tags in rendered HTML")
	}
	for _, want := range []string{`id="usage-ring"`, `id="theme-toggle"`, `id="refresh-btn"`, `127.0.0.1:7300`, `Configs`, `Apps`, `48.8%`} {
		if !strings.Contains(subHTML, want) {
			t.Fatalf("rendered HTML missing expected dashboard element %q", want)
		}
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
	if js.UsedBytes != 1000 || js.UsedUpBytes != 300 || js.UsedDownBytes != 700 || js.RemainingBytes != 1048 || js.ActiveSessions != 1 || !js.HasQuota {
		t.Fatalf("unexpected live usage JSON: %+v", js)
	}
	if js.UsagePercentExact != 48.8 || js.DaysLeftText != "Never expires" {
		t.Fatalf("unexpected exact percent or expiry in JSON: %+v", js)
	}
}

func TestPortalUnlimitedQuotaExpiryAndUDPGWOption(t *testing.T) {
	t.Parallel()

	fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	srv, st, _ := newPortalFixtureWithOpts(t, Options{
		ListenAddr:      "127.0.0.1:0",
		Title:           "VexTunnel",
		PublicHost:      "edge.example.net",
		PublicPort:      80,
		UDPGWDisabled:   true,
		RateLimitPerMin: 20,
		Now:             func() time.Time { return fixedNow },
	})

	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, err := st.CreateUser(ctx, store.User{
		Username:     "carol",
		PasswordHash: hash,
		QuotaBytes:   0,
		MaxDevices:   3,
		ExpiresAt:    fixedNow.Add(29*24*time.Hour + 2*time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:50010"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /sub/{token} status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"Unlimited", "ring-unlimited", "29 days", "2026-06-30 14:00"} {
		if !strings.Contains(body, want) {
			t.Fatalf("unlimited/expiry HTML missing %q", want)
		}
	}
	if strings.Contains(body, "127.0.0.1:7300") {
		t.Fatal("disabled UDPGW should not render 127.0.0.1:7300")
	}

	reqJSON := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken+"?format=json", nil)
	reqJSON.RemoteAddr = "127.0.0.1:50011"
	recJSON := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recJSON, reqJSON)
	var js subJSONResponse
	if err := json.Unmarshal(recJSON.Body.Bytes(), &js); err != nil {
		t.Fatalf("unmarshal JSON: %v", err)
	}
	if js.HasQuota || js.RemainingHuman != "Unlimited" || js.DaysLeftText != "29 days" {
		t.Fatalf("unexpected unlimited JSON response: %+v", js)
	}

	expText, daysLeft := formatExpiry(fixedNow.Add(-time.Minute), fixedNow)
	if expText == "" || daysLeft != "Expired" {
		t.Fatalf("formatExpiry past = (%q, %q), want Expired", expText, daysLeft)
	}
}

func TestPortalTokenValidationAndRateLimiting(t *testing.T) {
	t.Parallel()

	srv, st, _ := newPortalFixture(t, 3, "VexTunnel", "vpn.example.com")
	ctx := context.Background()
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, _ := st.CreateUser(ctx, store.User{Username: "bob", PasswordHash: hash})

	for _, bad := range []string{"short", "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", "a1b2c3d4"} {
		req := httptest.NewRequest(http.MethodGet, "/sub/"+bad, nil)
		req.RemoteAddr = "127.0.0.1:10001"
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("bad token %q status = %d, want 404", bad, rec.Code)
		}
	}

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
	req := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	req.RemoteAddr = "127.0.0.1:10002"
	req.Header.Set("CF-Connecting-IP", "198.51.100.200")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on 4th request, got %d", rec.Code)
	}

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

	// Official Cloudflare CIDR peer honors CF-Connecting-IP per real client IP.
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
		r.RemoteAddr = "173.245.48.10:55555"
		r.Header.Set("CF-Connecting-IP", "198.51.100.77")
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("CF edge req %d status = %d, want 200", i+1, w.Code)
		}
	}
	rBlocked := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	rBlocked.RemoteAddr = "173.245.48.11:55556"
	rBlocked.Header.Set("CF-Connecting-IP", "198.51.100.77")
	wBlocked := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wBlocked, rBlocked)
	if wBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("CF edge 4th req for same client IP = %d, want 429", wBlocked.Code)
	}
	rOther := httptest.NewRequest(http.MethodGet, "/sub/"+u.SubToken, nil)
	rOther.RemoteAddr = "173.245.48.10:55557"
	rOther.Header.Set("CF-Connecting-IP", "198.51.100.88")
	wOther := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wOther, rOther)
	if wOther.Code != http.StatusOK {
		t.Fatalf("CF edge req for distinct client IP = %d, want 200", wOther.Code)
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}
