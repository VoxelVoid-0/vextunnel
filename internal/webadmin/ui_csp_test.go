package webadmin

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var (
	cspNonceExtractRe = regexp.MustCompile(`^default-src 'none'; script-src 'nonce-([A-Za-z0-9_-]{20,})'; style-src 'nonce-([A-Za-z0-9_-]{20,})'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'$`)
	htmlOpenTagRe     = regexp.MustCompile(`(?is)<[a-z][a-z0-9-]*\b[^>]*>`)
	inlineStyleAttrRe = regexp.MustCompile(`(?i)(?:^|\s)style\s*=`)
	inlineEventAttrRe = regexp.MustCompile(`(?i)(?:^|\s)on[a-z]+\s*=`)
	scriptOrStyleRe   = regexp.MustCompile(`(?i)<(script|style)\b([^>]*)>`)
	loginBootScriptRe = regexp.MustCompile(`(?s)<script\s+id="vt-login-boot"[^>]*>(.*?)</script>`)
	appBootScriptRe   = regexp.MustCompile(`(?s)<script\s+id="vt-boot"[^>]*>(.*?)</script>`)
)

func assertStrictCSPAndNoInlineViolations(t *testing.T, hdr http.Header, htmlBody string) string {
	t.Helper()
	if got := hdr.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := hdr.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := hdr.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := hdr.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}

	csp := hdr.Get("Content-Security-Policy")
	m := cspNonceExtractRe.FindStringSubmatch(csp)
	if len(m) != 3 || m[1] != m[2] {
		t.Fatalf("invalid Content-Security-Policy header: %q", csp)
	}
	nonce := m[1]

	// Strip <script>...</script> and <style>...</style> interiors before scanning HTML tags.
	htmlTagsOnly := regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>`).ReplaceAllString(htmlBody, "")
	for _, tag := range htmlOpenTagRe.FindAllString(htmlTagsOnly, -1) {
		if inlineStyleAttrRe.MatchString(tag) {
			t.Fatalf("forbidden inline style attribute found in tag: %s", tag)
		}
		if inlineEventAttrRe.MatchString(tag) {
			t.Fatalf("forbidden inline event handler attribute found in tag: %s", tag)
		}
	}

	blocks := scriptOrStyleRe.FindAllStringSubmatch(htmlBody, -1)
	if len(blocks) == 0 {
		t.Fatalf("expected at least one <style> or <script> tag in HTML")
	}
	wantAttr := `nonce="` + nonce + `"`
	for _, b := range blocks {
		if !strings.Contains(b[2], wantAttr) {
			t.Fatalf("<%s%s> missing matching CSP %s", b[1], b[2], wantAttr)
		}
	}
	return nonce
}

func TestStaticAssetsZeroCDNAndZeroUnsafeDOM(t *testing.T) {
	t.Parallel()
	files := []string{
		"static/login.html",
		"static/index.html",
		"static/styles.css",
		"static/app.js",
	}
	for _, name := range files {
		raw, err := fs.ReadFile(staticFS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		content := string(raw)
		cleaned := strings.ReplaceAll(content, "http://www.w3.org/2000/svg", "")
		for _, forbidden := range []string{"https://", "http://", "fonts.googleapis", "cdn.", ".innerHTML", "outerHTML", "insertAdjacentHTML", ".style."} {
			if strings.Contains(cleaned, forbidden) {
				t.Fatalf("%s contains forbidden token %q", name, forbidden)
			}
		}
		if strings.HasSuffix(name, ".html") {
			tagsOnly := regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>`).ReplaceAllString(content, "")
			for _, tag := range htmlOpenTagRe.FindAllString(tagsOnly, -1) {
				if inlineStyleAttrRe.MatchString(tag) {
					t.Fatalf("%s contains forbidden inline style attribute: %s", name, tag)
				}
				if inlineEventAttrRe.MatchString(tag) {
					t.Fatalf("%s contains forbidden inline event attribute: %s", name, tag)
				}
			}
		}
	}
}

func TestUnauthenticatedLoginHTMLZeroLeakAndPerRequestNonce(t *testing.T) {
	t.Parallel()
	const secretBase = "/vt-panel-9f4a2c81e7b0"
	env := newTestEnv(t, secretBase, 5, 5, true)

	req1 := httptest.NewRequest(http.MethodGet, secretBase+"/", nil)
	rec1 := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("unauthenticated GET status = %d, want 200", rec1.Code)
	}
	body1 := rec1.Body.String()
	nonce1 := assertStrictCSPAndNoInlineViolations(t, rec1.Header(), body1)

	req2 := httptest.NewRequest(http.MethodGet, secretBase+"/", nil)
	rec2 := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec2, req2)
	nonce2 := assertStrictCSPAndNoInlineViolations(t, rec2.Header(), rec2.Body.String())
	if nonce1 == nonce2 {
		t.Fatalf("CSP nonce was reused across requests: %q", nonce1)
	}

	lower := strings.ToLower(body1)
	for _, leak := range []string{
		"vextunnel",
		"operator console",
		"/api/v1/system",
		"/api/v1/users",
		"/api/v1/sessions",
		"/api/v1/backup",
		"vt-boot",
	} {
		if strings.Contains(lower, leak) {
			t.Fatalf("unauthenticated login HTML leaked %q", leak)
		}
	}

	m := loginBootScriptRe.FindStringSubmatch(body1)
	if len(m) != 2 {
		t.Fatalf("vt-login-boot JSON script missing from login HTML")
	}
	var boot loginBootPayload
	if err := json.Unmarshal([]byte(m[1]), &boot); err != nil {
		t.Fatalf("unmarshal vt-login-boot: %v", err)
	}
	if boot.BasePath != secretBase {
		t.Fatalf("login boot base_path = %q, want %q", boot.BasePath, secretBase)
	}
}

func TestAuthenticatedSPAAndConstantBasePathRedirect(t *testing.T) {
	t.Parallel()
	const secretBase = "/vt-panel-9f4a2c81e7b0"
	env := newTestEnv(t, secretBase, 5, 5, true)

	// Redirect without trailing slash must ignore query open-redirect probes.
	redirReq := httptest.NewRequest(http.MethodGet, secretBase+"?next=//evil.example", nil)
	redirRec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(redirRec, redirReq)
	if redirRec.Code != http.StatusFound {
		t.Fatalf("GET <base_path> status = %d, want 302", redirRec.Code)
	}
	if loc := redirRec.Header().Get("Location"); loc != secretBase+"/" {
		t.Fatalf("redirect Location = %q, want %q", loc, secretBase+"/")
	}

	// Authenticate and fetch full SPA.
	loginRec := doJSONReq(t, env.srv.Handler(), http.MethodPost, secretBase+"/api/auth/login",
		`{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", loginRec.Code, loginRec.Body.String())
	}
	var loginData struct {
		Username  string `json:"username"`
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginData); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	var sessCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == CookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing %s cookie on login", CookieName)
	}

	appReq := httptest.NewRequest(http.MethodGet, secretBase+"/", nil)
	appReq.AddCookie(sessCookie)
	appRec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(appRec, appReq)
	if appRec.Code != http.StatusOK {
		t.Fatalf("authenticated GET status = %d, want 200", appRec.Code)
	}
	appHTML := appRec.Body.String()
	assertStrictCSPAndNoInlineViolations(t, appRec.Header(), appHTML)

	m := appBootScriptRe.FindStringSubmatch(appHTML)
	if len(m) != 2 {
		t.Fatalf("vt-boot JSON script missing from authenticated SPA HTML")
	}
	var boot appBootPayload
	if err := json.Unmarshal([]byte(m[1]), &boot); err != nil {
		t.Fatalf("unmarshal vt-boot: %v", err)
	}
	if boot.BasePath != secretBase || boot.Username != "admin" || boot.CSRFToken != loginData.CSRFToken {
		t.Fatalf("unexpected vt-boot payload: %+v", boot)
	}

	for _, requiredID := range []string{
		`class="side-rail"`,
		`id="sidebar-toggle-btn"`,
		`vex_sidebar_expanded`,
		`class="ov-bar ov-status-bar"`,
		`id="ov-refresh-btn"`,
		`class="refresh-icon"`,
		`class="operator-avatar"`,
		`class="pulse-dot operator-status-dot"`,
		`id="ov-ep-ipv4-lbl"`,
		`@keyframes vt-spin`,
		`bottom: 60px;`,
		`class="kpi-row"`,
		`id="kpi-card-cpu"`,
		`class="hero-split"`,
		`id="ov-speed-scale"`,
		`id="spark-conc-line"`,
		`class="ov-bar ov-footer-bar"`,
		`id="privacy-mask-btn"`,
		`id="ov-services-grid"`,
		`id="conc-tcp-bar"`,
		`data-speed-mode="tunnel"`,
		`data-speed-mode="nic"`,
		`#090C11`,
		`#0C1017`,
		`#11161E`,
		`#181F2A`,
		`id="view-overview"`,
		`id="view-users"`,
		`id="view-sessions"`,
		`id="view-logs"`,
		`id="view-settings"`,
		`data-jump-status="depleting"`,
		// Wave 1.2 carry-over collapsed rail badge polish
		`outline: 1.5px solid var(--bg-sidebar);`,
		`font-size: 9px;`,
		// Wave 2 Users summary strip, single-line toolbar, table & info modal
		`id="users-summary-strip"`,
		`id="usum-total"`,
		`id="usum-online"`,
		`id="usum-active"`,
		`id="usum-depleting"`,
		`id="usum-issues"`,
		`id="usum-locked"`,
		`data-user-status="online"`,
		`data-user-status="expired_exhausted"`,
		`id="users-toolbar"`,
		`id="users-proto-select"`,
		`id="users-sort-select"`,
		`id="users-refresh-btn"`,
		`class="table-wrap users-table-wrap"`,
		`toggle-switch`,
		`traffic-bar-svg`,
		`id="modal-user-info"`,
		`id="uinfo-title"`,
		`id="uinfo-head-pills"`,
		`id="uinfo-body"`,
		`id="uinfo-kick-btn"`,
		`id="uinfo-reset-btn"`,
		`id="uinfo-edit-btn"`,
		`id="uinfo-qr-btn"`,
		// Wave 3 Live Sessions grouped view, Logs & Audit console, & Wave 2 modal polish
		`id="sessions-summary-strip"`,
		`id="ssum-users"`,
		`id="ssum-devices"`,
		`id="ssum-streams"`,
		`id="ssum-traffic"`,
		`id="sessions-proto-select"`,
		`data-sess-view="grouped"`,
		`data-sess-view="raw"`,
		`vex_sessions_view`,
		`id="sessions-live-chip"`,
		`id="logs-header-bar"`,
		`id="logs-daemon-count"`,
		`id="logs-audit-count"`,
		`id="daemon-logs-toolbar"`,
		`id="daemon-pause-btn"`,
		`id="daemon-copy-btn"`,
		`id="daemon-download-btn"`,
		`id="daemon-console-card"`,
		`#070A0F`,
		`id="audit-logs-toolbar"`,
		`id="audit-category-select"`,
		`id="audit-clear-btn"`,
		`.pill-violet`,
		`#modal-user-info`,
		// v2.12.0 Cloudflare WARP Settings sub-tab & egress badge
		`data-settings-tab="warp"`,
		`id="panel-settings-warp"`,
		`id="settings-warp-pill"`,
		`id="warp-config-form"`,
		`id="warp-manual-form"`,
		`.pill-warp`,
		// v2.13.0 Per-user/plan egress_mode, custom/exclude domain editors & fail-closed users tile
		`id="cu-egress-mode"`,
		`id="eu-egress-mode"`,
		`id="plan-egress-mode"`,
		`id="warp-custom-domains"`,
		`id="warp-exclude-domains"`,
		`id="warp-custom-count"`,
		`id="warp-exclude-count"`,
		`id="warp-meta-users"`,
		`value="custom"`,
		`.pill-direct`,
	} {
		if !strings.Contains(appHTML, requiredID) {
			t.Fatalf("authenticated SPA missing %s", requiredID)
		}
	}
	if strings.Contains(appHTML, `class="topbar"`) {
		t.Fatalf("authenticated SPA still contains legacy Wave 1 topbar")
	}
	if strings.Contains(appHTML, `id="rail-version"`) {
		t.Fatalf("authenticated SPA still contains duplicate sidebar version pill")
	}
	for _, removed := range []string{`id="users-status-chips"`, `id="users-proto-chips"`, `id="users-total-label"`, `id="sessions-proto-chips"`, `class="subtab-bar"`} {
		if strings.Contains(appHTML, removed) {
			t.Fatalf("authenticated SPA still contains legacy control %s", removed)
		}
	}
}
