package webadmin

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestV25StaticCSPStrictComplianceAllAssets(t *testing.T) {
	t.Parallel()

	entries, err := fs.ReadDir(staticFS, "static")
	if err != nil {
		t.Fatalf("read embedded static dir: %v", err)
	}
	if len(entries) == 0 {
		t.Fatalf("embedded static dir is empty")
	}

	stripScriptStyleRe := regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>`)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := "static/" + entry.Name()
		raw, err := fs.ReadFile(staticFS, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		content := string(raw)
		cleaned := strings.ReplaceAll(content, "http://www.w3.org/2000/svg", "")

		for _, forbidden := range []string{
			".innerHTML",
			"outerHTML",
			"insertAdjacentHTML",
			".style.",
			"https://",
			"http://",
			"fonts.googleapis",
			"cdn.",
		} {
			if strings.Contains(cleaned, forbidden) {
				t.Fatalf("%s violates strict CSP with forbidden token %q", name, forbidden)
			}
		}

		if strings.HasSuffix(name, ".html") {
			tagsOnly := stripScriptStyleRe.ReplaceAllString(content, "")
			for _, tag := range htmlOpenTagRe.FindAllString(tagsOnly, -1) {
				if inlineStyleAttrRe.MatchString(tag) {
					t.Fatalf("%s contains forbidden inline style attribute: %s", name, tag)
				}
				if inlineEventAttrRe.MatchString(tag) {
					t.Fatalf("%s contains forbidden inline event handler attribute: %s", name, tag)
				}
			}
		}
	}
}

func TestV25TwoStepLoginScreenMarkersAndCSP(t *testing.T) {
	t.Parallel()

	const secretBase = "/vt-panel-v25-login-7a2e9c"
	env := newTestEnv(t, secretBase, 5, 5, true)

	req := httptest.NewRequest(http.MethodGet, secretBase+"/", nil)
	rec := httptest.NewRecorder()
	env.srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET login status = %d, want 200", rec.Code)
	}

	body := rec.Body.String()
	assertStrictCSPAndNoInlineViolations(t, rec.Header(), body)

	for _, marker := range []string{
		`id="login-form"`,
		`id="totp-form"`,
		`id="totp-meta-row"`,
		`id="totp-countdown"`,
		`id="totp-code"`,
		`inputmode="numeric"`,
		`autocomplete="one-time-code"`,
		`maxlength="6"`,
		`id="totp-submit-btn"`,
		`id="totp-mode-toggle"`,
		`Use a recovery code instead`,
		`Use 6-digit authenticator code`,
		`id="totp-back-btn"`,
		`Back to sign in`,
		`requires_2fa`,
		`challenge_token`,
		`expires_in_sec`,
		`use_recovery`,
		`/api/login/2fa`,
		`XXXX-XXXX`,
		// v2.5.x Login Page Polish markers
		`<link rel="icon" href="data:,">`,
		`input:-webkit-autofill`,
		`--btn-ink: #FFFFFF;`,
		`id="badge-icon-lock"`,
		`id="badge-icon-shield"`,
		`id="pw-toggle"`,
		`aria-label="Toggle password visibility"`,
		`id="caps-lock-hint"`,
		`Caps Lock is on`,
		`Signing in…`,
		`Verifying…`,
	} {
		if !strings.Contains(body, marker) {
			t.Fatalf("login HTML missing v2.5 2-step marker: %s", marker)
		}
	}

	if strings.Contains(strings.ToLower(body), "vextunnel") {
		t.Fatalf("unauthenticated login HTML must not leak brand string")
	}
}

func TestV25SettingsSecurity2FAAndNoWebDisable(t *testing.T) {
	t.Parallel()

	const secretBase = "/vt-panel-v25-sec-3e81d4"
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
		// Settings summary strip
		`id="settings-summary-strip"`,
		`id="settings-sum-operator"`,
		`id="settings-sum-sessions"`,
		`id="settings-sum-2fa"`,
		`Zero os/exec · Strict CSP`,
		// Hard session timeout policy card
		`id="session-policy-card"`,
		`id="session-ttl-badge"`,
		`id="session-ttl-picker"`,
		`data-ttl-hours="2"`,
		`data-ttl-hours="4"`,
		`data-ttl-hours="8"`,
		`data-ttl-hours="12"`,
		`data-ttl-hours="16"`,
		`id="session-revoke-others"`,
		`id="session-policy-save-btn"`,
		`/api/settings/security`,
		`/api/settings/session-policy`,
		// 2FA panel & TUI-only reset notice
		`id="totp-settings-card"`,
		`id="totp-status-badge"`,
		`id="totp-disabled-panel"`,
		`id="totp-enabled-panel"`,
		`id="open-2fa-setup-btn"`,
		`id="open-2fa-regen-btn"`,
		`id="totp-tui-notice"`,
		`id="copy-reset-2fa-cmd-btn"`,
		`sudo vextunnel admin reset-2fa`,
		`sudo vextunnel cli → Option 16`,
		// 3-step 2FA setup & recovery codes modals
		`id="modal-2fa-setup"`,
		`id="tfa-step-1"`,
		`id="tfa-step-2"`,
		`id="tfa-step-3"`,
		`id="tfa-cur-password"`,
		`data-pw-toggle="tfa-cur-password"`,
		`id="tfa-qr-img"`,
		`id="tfa-secret-code"`,
		`id="tfa-copy-secret-btn"`,
		`id="tfa-verify-code"`,
		`id="tfa-recovery-grid"`,
		`id="tfa-copy-codes-btn"`,
		`id="tfa-download-codes-btn"`,
		`id="tfa-finish-btn"`,
		`vextunnel-2fa-recovery-codes.txt`,
		`id="modal-2fa-regen"`,
		`id="tfa-regen-password"`,
		`id="tfa-regen-code"`,
		`/api/settings/2fa/setup`,
		`/api/settings/2fa/confirm`,
		`/api/settings/2fa/recovery-codes`,
		// v2.5.0 Audit Logs semantic badges
		`webadmin_login_2fa`,
		`admin_2fa_enabled`,
		`admin_2fa_failed`,
		`admin_2fa_recovery_used`,
		`admin_2fa_recovery_regenerated`,
		`admin_2fa_reset_cli`,
		`admin_session_policy_updated`,
	} {
		if !strings.Contains(appHTML, marker) {
			t.Fatalf("authenticated SPA missing v2.5 marker: %s", marker)
		}
	}

	// TUI-only 2FA removal invariant: NEVER expose a web disable-2FA button or API call.
	lowerHTML := strings.ToLower(appHTML)
	for _, forbidden := range []string{
		"/api/settings/2fa/disable",
		"disable-2fa",
		"disable 2fa",
		"disable two-factor",
		"turn off 2fa",
	} {
		if strings.Contains(lowerHTML, forbidden) {
			t.Fatalf("web UI violates TUI-only 2FA removal invariant by containing %q", forbidden)
		}
	}
}
