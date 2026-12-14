package webadmin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWave4SettingsAndLogsMarkersAndStrictCSP(t *testing.T) {
	t.Parallel()
	const secretBase = "/vt-panel-w4-91f2a7c8"
	env := newTestEnv(t, secretBase, 5, 5, true)

	loginRec := doJSONReq(t, env.srv.Handler(), http.MethodPost, secretBase+"/api/auth/login",
		`{"username":"admin","password":"SuperSecret123!"}`, nil, "")
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login status = %d body=%s", loginRec.Code, loginRec.Body.String())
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

	for _, marker := range []string{
		// 1. Settings top summary strip
		`id="settings-summary-strip"`,
		`id="settings-sum-operator"`,
		`id="settings-sum-sessions"`,
		`id="settings-sum-branding"`,
		`Zero os/exec · Strict CSP`,
		// 2. Password card eye toggles, checklist & aligned footers
		`class="split-grid settings-top-grid"`,
		`class="card settings-card"`,
		`class="pw-field"`,
		`data-pw-toggle="pw-current"`,
		`data-pw-toggle="pw-new"`,
		`data-pw-toggle="pw-confirm"`,
		`id="pw-check-len"`,
		`id="pw-check-match"`,
		`class="form-actions settings-form-actions"`,
		// 3. Portal branding live counters, preview & clear action
		`id="portal-title-count"`,
		`id="portal-notice-count"`,
		`id="branding-preview"`,
		`SUBSCRIBER PORTAL PREVIEW`,
		`id="branding-preview-host"`,
		`id="branding-preview-title"`,
		`id="branding-preview-notice"`,
		`id="portal-clear-btn"`,
		`function formatPortalPreviewURL(`,
		`data.portal_base_url || data.public_base_url`,
		// 4. Active browser sessions parser, compact timestamps & spin refresh
		`class="icon-btn is-icon-only btn-sm admin-sessions-refresh-btn"`,
		`id="sessions-auth-refresh-btn"`,
		`function parseAdminUserAgent(`,
		`function makeDeviceIconSVG(`,
		`function formatCompactUTC(`,
		`function formatRemainingShort(`,
		`function triggerAdminSessionsRefresh(`,
		// 5. Security boundary posture strip & copyable CLI command pill
		`id="settings-security-strip"`,
		`Unprivileged Daemon`,
		`Zero os/exec`,
		`SHA-256 Sessions`,
		`Option 15 · Domain, SSL &amp; Access`,
		`Option 14 · System Ops`,
		`id="copy-cli-cmd-btn"`,
		`sudo vextunnel cli`,
		`Copied: sudo vextunnel cli`,
		// 6. Wave 3 Logs & Audit carry-over mini-fixes
		`class="btn btn-subtle btn-sm audit-apply-btn" id="audit-apply-btn"`,
		`function syncAuditClearState(`,
		`daemon-live-btn is-live`,
		`Click to pause live log updates`,
		`Click to resume live log updates`,
		`min-height: calc(100vh - 210px);`,
	} {
		if !strings.Contains(appHTML, marker) {
			t.Fatalf("authenticated SPA missing Wave 4 marker: %s", marker)
		}
	}

	for _, removed := range []string{
		`<h1 class="page-title">Settings &amp; Security</h1>`,
		`class="btn btn-primary btn-sm" id="audit-apply-btn"`,
	} {
		if strings.Contains(appHTML, removed) {
			t.Fatalf("authenticated SPA still contains replaced legacy markup: %s", removed)
		}
	}
}
