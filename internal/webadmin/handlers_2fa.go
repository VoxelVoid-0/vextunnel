package webadmin

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const totpIssuerName = "VexTunnel"

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ChallengeToken string `json:"challenge_token"`
		Code           string `json:"code"`
		UseRecovery    bool   `json:"use_recovery"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	clientIP := s.resolveClientIP(r)
	if clientIP.IsValid() && s.loginLimiter.IsBanned(clientIP) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	ipStr := ipString(clientIP)
	ctx := r.Context()

	username, ok := s.challenges.inspectPreAuth(req.ChallengeToken, ipStr)
	if !ok {
		banned, failures := s.loginLimiter.RecordFailure(clientIP)
		s.logger.Warn("webadmin 2fa challenge rejected",
			"event", "webadmin_auth_failed",
			"ip", ipStr,
			"failures", failures,
			"banned", banned,
		)
		_ = s.opts.Store.RecordAudit(ctx, "admin_2fa_failed", "", ipStr, "invalid or expired challenge")
		writeError(w, http.StatusUnauthorized, "invalid or expired 2fa challenge")
		return
	}

	state, err := s.opts.Store.GetAdmin2FAState(ctx)
	if err != nil {
		s.logger.Error("webadmin 2fa state lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !state.Enabled || state.Secret == "" {
		s.challenges.consumePreAuth(req.ChallengeToken)
		writeError(w, http.StatusUnauthorized, "2fa is not enabled")
		return
	}

	now := s.now().UTC()
	var verified bool
	if req.UseRecovery {
		codeHash := security.HashRecoveryCode(req.Code)
		if codeHash != "" {
			consumed, cErr := s.opts.Store.ConsumeAdmin2FARecoveryCode(ctx, codeHash)
			if cErr != nil {
				s.logger.Error("webadmin 2fa recovery consume failed", "err", cErr)
				writeError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			verified = consumed
		}
	} else {
		matchedStep, matched := security.VerifyTOTP(state.Secret, req.Code, now, state.LastStep)
		if matched {
			uErr := s.opts.Store.UpdateAdmin2FALastStep(ctx, matchedStep)
			if uErr == nil {
				verified = true
			} else if !errors.Is(uErr, store.ErrTOTPReplay) {
				s.logger.Error("webadmin 2fa last step update failed", "err", uErr)
				writeError(w, http.StatusInternalServerError, "internal server error")
				return
			}
		}
	}

	if !verified {
		attempts, burned := s.challenges.recordPreAuthFailure(req.ChallengeToken)
		banned, failures := s.loginLimiter.RecordFailure(clientIP)
		method := "totp"
		if req.UseRecovery {
			method = "recovery"
		}
		s.logger.Warn("webadmin 2fa verification failed",
			"event", "webadmin_auth_failed",
			"ip", ipStr,
			"username", sanitizeLogField(username),
			"method", method,
			"attempts", attempts,
			"burned", burned,
			"failures", failures,
			"banned", banned,
		)
		_ = s.opts.Store.RecordAudit(ctx, "admin_2fa_failed", username, ipStr,
			fmt.Sprintf("method=%s attempts=%d burned=%v", method, attempts, burned))
		writeError(w, http.StatusUnauthorized, "invalid 2fa code")
		return
	}

	if !s.challenges.consumePreAuth(req.ChallengeToken) {
		writeError(w, http.StatusUnauthorized, "invalid or expired 2fa challenge")
		return
	}

	s.loginLimiter.RecordSuccess(clientIP)
	auditEvent := "webadmin_login_2fa"
	auditDetail := "session created via totp"
	if req.UseRecovery {
		auditEvent = "admin_2fa_recovery_used"
		auditDetail = "session created via recovery code"
	}
	s.issueAdminSession(w, r, username, clientIP, auditEvent, auditDetail)
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	storedUser, ok := s.verifyCurrentPasswordFor2FA(w, r, req.CurrentPassword, true)
	if !ok {
		return
	}

	ctx := r.Context()
	state, err := s.opts.Store.GetAdmin2FAState(ctx)
	if err != nil {
		s.logger.Error("webadmin 2fa setup state lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if state.Enabled {
		writeError(w, http.StatusConflict, "2fa is already enabled")
		return
	}

	secret, err := security.GenerateTOTPSecret()
	if err != nil {
		s.logger.Error("webadmin totp secret generation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	otpURI := security.BuildOTPAuthURI(totpIssuerName, storedUser, secret)
	svg, err := portal.RenderQRSVG(otpURI)
	if err != nil {
		s.logger.Error("webadmin totp qr render failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	setupToken, err := s.challenges.createPendingSetup(sess.TokenHash, secret)
	if err != nil {
		s.logger.Error("webadmin 2fa setup token generation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"setup_token": setupToken,
		"secret":      secret,
		"otpauth_uri": otpURI,
		"qr_data_url": encodeSVGDataURI(svg),
	})
}

func (s *Server) handle2FAConfirm(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	var req struct {
		SetupToken string `json:"setup_token"`
		Code       string `json:"code"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	secret, ok := s.challenges.peekPendingSetup(req.SetupToken, sess.TokenHash)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid or expired setup token")
		return
	}

	matchedStep, valid := security.VerifyTOTP(secret, req.Code, s.now().UTC(), 0)
	if !valid {
		writeError(w, http.StatusBadRequest, "invalid verification code")
		return
	}

	ctx := r.Context()
	state, err := s.opts.Store.GetAdmin2FAState(ctx)
	if err != nil {
		s.logger.Error("webadmin 2fa confirm state lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if state.Enabled {
		s.challenges.deletePendingSetup(req.SetupToken)
		writeError(w, http.StatusConflict, "2fa is already enabled")
		return
	}

	plainCodes, hashes, err := security.GenerateRecoveryCodes(security.DefaultRecoveryCodeCount)
	if err != nil {
		s.logger.Error("webadmin recovery code generation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if err := s.opts.Store.EnableAdmin2FA(ctx, secret, matchedStep, hashes); err != nil {
		s.logger.Error("webadmin enable 2fa persist failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	s.challenges.deletePendingSetup(req.SetupToken)

	revoked, err := s.opts.Store.DeleteOtherAdminSessions(ctx, sess.TokenHash)
	if err != nil {
		s.logger.Warn("webadmin revoke other sessions on 2fa enable failed", "err", err)
	}
	username, _, _, _ := s.loadCredentialsLive(ctx)
	_ = s.opts.Store.RecordAudit(ctx, "admin_2fa_enabled", username, ipString(s.resolveClientIP(r)),
		fmt.Sprintf("revoked_other_sessions=%d", revoked))

	writeJSON(w, http.StatusOK, map[string]any{
		"totp_enabled":   true,
		"recovery_codes": plainCodes,
	})
}

func (s *Server) handle2FARecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	storedUser, ok := s.verifyCurrentPasswordFor2FA(w, r, req.CurrentPassword, false)
	if !ok {
		return
	}

	ctx := r.Context()
	state, err := s.opts.Store.GetAdmin2FAState(ctx)
	if err != nil {
		s.logger.Error("webadmin recovery regen state lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !state.Enabled || state.Secret == "" {
		writeError(w, http.StatusConflict, "2fa is not enabled")
		return
	}

	clientIP := s.resolveClientIP(r)
	matchedStep, valid := security.VerifyTOTP(state.Secret, req.Code, s.now().UTC(), state.LastStep)
	if !valid {
		s.loginLimiter.RecordFailure(clientIP)
		writeError(w, http.StatusUnauthorized, "invalid 2fa code")
		return
	}
	if err := s.opts.Store.UpdateAdmin2FALastStep(ctx, matchedStep); err != nil {
		if errors.Is(err, store.ErrTOTPReplay) {
			s.loginLimiter.RecordFailure(clientIP)
			writeError(w, http.StatusUnauthorized, "invalid 2fa code")
			return
		}
		s.logger.Error("webadmin recovery regen step update failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	s.loginLimiter.RecordSuccess(clientIP)

	plainCodes, hashes, err := security.GenerateRecoveryCodes(security.DefaultRecoveryCodeCount)
	if err != nil {
		s.logger.Error("webadmin recovery code regen failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if err := s.opts.Store.ReplaceAdmin2FARecoveryCodes(ctx, hashes); err != nil {
		s.logger.Error("webadmin recovery code replace failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	_ = s.opts.Store.RecordAudit(ctx, "admin_2fa_recovery_regenerated", storedUser, ipString(clientIP),
		fmt.Sprintf("count=%d", len(plainCodes)))

	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": plainCodes,
	})
}

func (s *Server) verifyCurrentPasswordFor2FA(w http.ResponseWriter, r *http.Request, password string, resetLimiter bool) (string, bool) {
	clientIP := s.resolveClientIP(r)
	if clientIP.IsValid() && s.loginLimiter.IsBanned(clientIP) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts")
		return "", false
	}
	storedUser, storedHash, initialized, err := s.loadCredentialsLive(r.Context())
	if err != nil {
		s.logger.Error("webadmin 2fa credential lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return "", false
	}
	if !initialized {
		writeError(w, http.StatusServiceUnavailable, "web admin credentials not initialized")
		return "", false
	}
	if !security.VerifyPassword(storedHash, []byte(password)) {
		s.loginLimiter.RecordFailure(clientIP)
		writeError(w, http.StatusUnauthorized, "current password is incorrect")
		return "", false
	}
	if resetLimiter {
		s.loginLimiter.RecordSuccess(clientIP)
	}
	return storedUser, true
}
