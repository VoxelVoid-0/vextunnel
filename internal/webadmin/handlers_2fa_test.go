package webadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func TestAdmin2FAFullLifecycleAndSecurityControls(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t, "/", 5, 10, true)

	// Start two concurrent sessions so we can verify confirm revokes other sessions.
	c1, csrf1 := loginHelper(t, env, "", "admin", "SuperSecret123!")
	c2, csrf2 := loginHelper(t, env, "", "admin", "SuperSecret123!")

	// 1. Setup rejects wrong password with 401.
	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/setup",
		`{"current_password":"WrongPassword!"}`, c1, csrf1)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("2fa setup wrong password status = %d, want 401", rr.Code)
	}

	// 2. Setup succeeds, returns secret + otpauth_uri + SVG QR data URL, does NOT enable 2FA yet.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/setup",
		`{"current_password":"SuperSecret123!"}`, c1, csrf1)
	if rr.Code != http.StatusOK {
		t.Fatalf("2fa setup status = %d: %s", rr.Code, rr.Body.String())
	}
	var setupResp struct {
		SetupToken string `json:"setup_token"`
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
		QRDataURL  string `json:"qr_data_url"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &setupResp); err != nil {
		t.Fatalf("decode setup response: %v", err)
	}
	if setupResp.SetupToken == "" || setupResp.Secret == "" ||
		!strings.HasPrefix(setupResp.OTPAuthURI, "otpauth://totp/VexTunnel:admin?") ||
		!strings.HasPrefix(setupResp.QRDataURL, svgDataURIPrefix) {
		t.Fatalf("unexpected setup response: %+v", setupResp)
	}
	if st, _ := env.st.GetAdmin2FAState(context.Background()); st.Enabled {
		t.Fatal("2FA must not be enabled before confirm")
	}

	// 3. Another session cannot confirm c1's setup_token; invalid OTP returns 400.
	validSetupCode, err := security.GenerateTOTPCode(setupResp.Secret, env.now)
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	confirmPayload, _ := json.Marshal(map[string]string{"setup_token": setupResp.SetupToken, "code": validSetupCode})
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/confirm", string(confirmPayload), c2, csrf2)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("other session confirm status = %d, want 400", rr.Code)
	}
	badConfirm, _ := json.Marshal(map[string]string{"setup_token": setupResp.SetupToken, "code": "000000"})
	if validSetupCode == "000000" {
		badConfirm, _ = json.Marshal(map[string]string{"setup_token": setupResp.SetupToken, "code": "111111"})
	}
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/confirm", string(badConfirm), c1, csrf1)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("bad code confirm status = %d, want 400", rr.Code)
	}

	// 4. Valid confirm enables 2FA, returns 8 recovery codes, and revokes c2.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/confirm", string(confirmPayload), c1, csrf1)
	if rr.Code != http.StatusOK {
		t.Fatalf("valid confirm status = %d: %s", rr.Code, rr.Body.String())
	}
	var confirmResp struct {
		TOTPEnabled   bool     `json:"totp_enabled"`
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &confirmResp); err != nil {
		t.Fatalf("decode confirm response: %v", err)
	}
	if !confirmResp.TOTPEnabled || len(confirmResp.RecoveryCodes) != 8 {
		t.Fatalf("unexpected confirm response: %+v", confirmResp)
	}
	if rr := doJSONReq(t, env.srv.Handler(), http.MethodGet, "/api/auth/me", "", c2, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("c2 should be revoked on 2FA confirm, got %d", rr.Code)
	}

	// Setup again while already enabled -> 409 Conflict.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/setup",
		`{"current_password":"SuperSecret123!"}`, c1, csrf1)
	if rr.Code != http.StatusConflict {
		t.Fatalf("duplicate setup status = %d, want 409", rr.Code)
	}

	// 5. 2-step login returns challenge without session cookie.
	step1 := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login",
		`{"username":"admin","password":"SuperSecret123!"}`, nil, "", func(r *http.Request) {
			r.Header.Set("CF-Connecting-IP", "203.0.113.10")
		})
	if step1.Code != http.StatusOK {
		t.Fatalf("step1 login status = %d: %s", step1.Code, step1.Body.String())
	}
	if len(step1.Result().Cookies()) != 0 {
		t.Fatalf("step1 login must not set session cookie, got %+v", step1.Result().Cookies())
	}
	var chResp struct {
		Requires2FA    bool   `json:"requires_2fa"`
		ChallengeToken string `json:"challenge_token"`
		ExpiresInSec   int    `json:"expires_in_sec"`
	}
	if err := json.Unmarshal(step1.Body.Bytes(), &chResp); err != nil || !chResp.Requires2FA || chResp.ChallengeToken == "" || chResp.ExpiresInSec != 300 {
		t.Fatalf("unexpected challenge response: err=%v resp=%+v", err, chResp)
	}

	// Advance +30s so next TOTP step is fresh, verify IP-binding rejects mismatching IP.
	env.now = env.now.Add(30 * time.Second)
	loginCode, _ := security.GenerateTOTPCode(setupResp.Secret, env.now)
	step2Body, _ := json.Marshal(map[string]any{"challenge_token": chResp.ChallengeToken, "code": loginCode, "use_recovery": false})

	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login/2fa", string(step2Body), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.99")
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched IP challenge status = %d, want 401", rr.Code)
	}

	// Valid IP + TOTP succeeds and issues session cookie; challenge is single-use.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login/2fa", string(step2Body), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.10")
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("valid 2fa login status = %d: %s", rr.Code, rr.Body.String())
	}
	if len(rr.Result().Cookies()) == 0 {
		t.Fatal("valid 2fa login must issue session cookie")
	}
	// Reusing the same challenge token must fail.
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login/2fa", string(step2Body), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.10")
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("reused challenge status = %d, want 401", rr.Code)
	}

	// 6. Replay attack: fresh challenge with SAME TOTP code in same 30s window must fail!
	chReplay := startLoginChallenge(t, env, "203.0.113.11")
	replayBody, _ := json.Marshal(map[string]any{"challenge_token": chReplay, "code": loginCode, "use_recovery": false})
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login/2fa", string(replayBody), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.11")
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("replayed TOTP code status = %d, want 401", rr.Code)
	}

	// 7. Recovery code succeeds ONCE and fails on second use.
	recCode := confirmResp.RecoveryCodes[0]
	chRec1 := startLoginChallenge(t, env, "203.0.113.12")
	recBody1, _ := json.Marshal(map[string]any{"challenge_token": chRec1, "code": strings.ToLower(recCode), "use_recovery": true})
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login/2fa", string(recBody1), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.12")
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("first recovery code login = %d: %s", rr.Code, rr.Body.String())
	}
	chRec2 := startLoginChallenge(t, env, "203.0.113.12")
	recBody2, _ := json.Marshal(map[string]any{"challenge_token": chRec2, "code": recCode, "use_recovery": true})
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/login/2fa", string(recBody2), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.12")
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("reused recovery code login = %d, want 401", rr.Code)
	}

	// 8. Regenerate recovery codes requires live TOTP (rejects recovery code), replaces codes.
	regenBad, _ := json.Marshal(map[string]string{"current_password": "SuperSecret123!", "code": confirmResp.RecoveryCodes[1]})
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/recovery-codes", string(regenBad), c1, csrf1)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("recovery regen with recovery code = %d, want 401", rr.Code)
	}
	env.now = env.now.Add(60 * time.Second)
	freshTOTP, _ := security.GenerateTOTPCode(setupResp.Secret, env.now)
	regenGood, _ := json.Marshal(map[string]string{"current_password": "SuperSecret123!", "code": freshTOTP})
	rr = doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/settings/2fa/recovery-codes", string(regenGood), c1, csrf1)
	if rr.Code != http.StatusOK {
		t.Fatalf("recovery regen with live TOTP = %d: %s", rr.Code, rr.Body.String())
	}
	var regenResp struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &regenResp); err != nil || len(regenResp.RecoveryCodes) != 8 {
		t.Fatalf("unexpected regen response: err=%v resp=%+v", err, regenResp)
	}

	// 9. Challenge burned after 5 failed attempts (6th attempt with valid code fails).
	// Use a short IP ban duration so we can advance past the IP ban (while still inside
	// the 5-minute challenge TTL) and prove the challenge itself was burned at attempt 5.
	envBurn := newTestEnv(t, "/", 5, 5, true)
	envBurn.srv.loginLimiter = security.NewAuthRateLimiterWithClock(5, 10*time.Second, 10*time.Second, func() time.Time { return envBurn.now })
	secBurn, _ := security.GenerateTOTPSecret()
	_, hashesBurn, _ := security.GenerateRecoveryCodes(8)
	if err := envBurn.st.EnableAdmin2FA(context.Background(), secBurn, 0, hashesBurn); err != nil {
		t.Fatalf("EnableAdmin2FA burn env: %v", err)
	}
	chBurn := startLoginChallenge(t, envBurn, "203.0.113.55")
	validBurnCode, _ := security.GenerateTOTPCode(secBurn, envBurn.now)
	wrongBurnCode := "000000"
	if validBurnCode == wrongBurnCode {
		wrongBurnCode = "999999"
	}
	for i := 1; i <= 5; i++ {
		badBody, _ := json.Marshal(map[string]any{"challenge_token": chBurn, "code": wrongBurnCode})
		rr = doJSONReq(t, envBurn.srv.Handler(), http.MethodPost, "/api/login/2fa", string(badBody), nil, "", func(r *http.Request) {
			r.Header.Set("CF-Connecting-IP", "203.0.113.55")
		})
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d = %d, want 401", i, rr.Code)
		}
	}
	if _, stillAlive := envBurn.srv.challenges.inspectPreAuth(chBurn, "203.0.113.55"); stillAlive {
		t.Fatal("challenge must be burned in memory after 5 failed attempts")
	}
	// Advance past the 10s IP ban (still inside 5m challenge TTL) and submit valid TOTP -> 401.
	envBurn.now = envBurn.now.Add(15 * time.Second)
	validBurnCodeAfter, _ := security.GenerateTOTPCode(secBurn, envBurn.now)
	goodBurnBody, _ := json.Marshal(map[string]any{"challenge_token": chBurn, "code": validBurnCodeAfter})
	rr = doJSONReq(t, envBurn.srv.Handler(), http.MethodPost, "/api/login/2fa", string(goodBurnBody), nil, "", func(r *http.Request) {
		r.Header.Set("CF-Connecting-IP", "203.0.113.55")
	})
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("burned challenge with valid code = %d, want 401", rr.Code)
	}

	// 10. Confirm NO web endpoint exists to disable/reset 2FA.
	for _, tc := range []struct{ method, path string }{
		{http.MethodDelete, "/api/settings/2fa"},
		{http.MethodPost, "/api/settings/2fa/disable"},
		{http.MethodPost, "/api/settings/2fa/reset"},
	} {
		rr = doJSONReq(t, env.srv.Handler(), tc.method, tc.path, `{}`, c1, csrf1)
		if rr.Code != http.StatusNotFound && rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s unexpectedly returned %d", tc.method, tc.path, rr.Code)
		}
	}

	// 11. store.ResetAdmin2FA cleanly restores password-only login.
	if err := env.st.ResetAdmin2FA(context.Background()); err != nil {
		t.Fatalf("ResetAdmin2FA: %v", err)
	}
	cookieAfterReset, csrfAfterReset := loginHelper(t, env, "", "admin", "SuperSecret123!")
	if cookieAfterReset == nil || csrfAfterReset == "" {
		t.Fatal("expected password-only login after ResetAdmin2FA")
	}
}

func startLoginChallenge(t *testing.T, env *testEnv, ip string) string {
	t.Helper()
	rr := doJSONReq(t, env.srv.Handler(), http.MethodPost, "/api/auth/login",
		`{"username":"admin","password":"SuperSecret123!"}`, nil, "", func(r *http.Request) {
			r.Header.Set("CF-Connecting-IP", ip)
		})
	if rr.Code != http.StatusOK {
		t.Fatalf("startLoginChallenge status = %d: %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Requires2FA    bool   `json:"requires_2fa"`
		ChallengeToken string `json:"challenge_token"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil || !out.Requires2FA || out.ChallengeToken == "" {
		t.Fatalf("invalid challenge payload: err=%v body=%s", err, rr.Body.String())
	}
	return out.ChallengeToken
}
