package webadmin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type sessionContextKey struct{}

func sessionFromContext(ctx context.Context) (*store.AdminSession, bool) {
	if ctx == nil {
		return nil, false
	}
	sess, ok := ctx.Value(sessionContextKey{}).(*store.AdminSession)
	return sess, ok && sess != nil
}

func (s *Server) requireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok := s.authenticateRequest(w, r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if isMutatingMethod(r.Method) {
			if !s.verifyCSRFToken(sess.TokenHash, strings.TrimSpace(r.Header.Get(CSRFHeaderName))) {
				writeError(w, http.StatusForbidden, "invalid csrf token")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), sessionContextKey{}, sess)))
	})
}

func (s *Server) authenticateRequest(w http.ResponseWriter, r *http.Request) (*store.AdminSession, bool) {
	c, err := r.Cookie(CookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, false
	}
	now := s.now().UTC()
	s.maybePruneExpiredSessions(r.Context(), now)

	tokenHash := sha256Hex(c.Value)
	sess, err := s.opts.Store.GetAdminSession(r.Context(), tokenHash)
	if err != nil {
		if w != nil {
			http.SetCookie(w, s.expiredSessionCookie(r))
		}
		return nil, false
	}
	if sess.IsExpired(now) {
		_ = s.opts.Store.DeleteAdminSession(r.Context(), tokenHash)
		if w != nil {
			http.SetCookie(w, s.expiredSessionCookie(r))
		}
		return nil, false
	}
	return sess, true
}

func (s *Server) maybePruneExpiredSessions(ctx context.Context, now time.Time) {
	nowUnix := now.Unix()
	prev := s.lastPruneUnix.Load()
	if nowUnix-prev < sessionPruneIntervalSec {
		return
	}
	if s.lastPruneUnix.CompareAndSwap(prev, nowUnix) {
		_, _ = s.opts.Store.PruneExpiredAdminSessions(ctx, now)
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}

	clientIP := s.resolveClientIP(r)
	if clientIP.IsValid() && s.loginLimiter.IsBanned(clientIP) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}

	ctx := r.Context()
	storedUser, storedHash, initialized, err := s.loadCredentialsLive(ctx)
	if err != nil {
		s.logger.Error("webadmin credential lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !initialized {
		_ = security.VerifyPassword(s.dummyHash, []byte(req.Password))
		writeError(w, http.StatusServiceUnavailable, "web admin credentials not initialized")
		return
	}

	inputUser := strings.TrimSpace(req.Username)
	inSum := sha256.Sum256([]byte(inputUser))
	stSum := sha256.Sum256([]byte(storedUser))
	userOK := subtle.ConstantTimeCompare(inSum[:], stSum[:]) == 1

	var passOK bool
	if userOK {
		passOK = security.VerifyPassword(storedHash, []byte(req.Password))
	} else {
		_ = security.VerifyPassword(s.dummyHash, []byte(req.Password))
	}
	if !userOK || !passOK {
		banned, failures := s.loginLimiter.RecordFailure(clientIP)
		s.logger.Warn("webadmin auth failed",
			"event", "webadmin_auth_failed",
			"ip", ipString(clientIP),
			"username", sanitizeLogField(inputUser),
			"failures", failures,
			"banned", banned,
		)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	twoFA, err := s.opts.Store.GetAdmin2FAState(ctx)
	if err != nil {
		s.logger.Error("webadmin 2fa state lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if twoFA.Enabled {
		challengeToken, expiresInSec, chErr := s.challenges.createPreAuth(storedUser, ipString(clientIP))
		if chErr != nil {
			s.logger.Error("webadmin 2fa challenge generation failed", "err", chErr)
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"requires_2fa":    true,
			"challenge_token": challengeToken,
			"expires_in_sec":  expiresInSec,
		})
		return
	}

	s.loginLimiter.RecordSuccess(clientIP)
	s.issueAdminSession(w, r, storedUser, clientIP, "webadmin_login", "session created")
}

func (s *Server) resolveSessionTTL(ctx context.Context) time.Duration {
	hours, err := s.opts.Store.GetAdminSessionTTLHours(ctx)
	if err == nil && store.IsValidAdminSessionTTLHours(hours) {
		return time.Duration(hours) * time.Hour
	}
	return s.sessionTTL
}

func (s *Server) issueAdminSession(w http.ResponseWriter, r *http.Request, username string, clientIP netip.Addr, auditEvent, auditDetail string) {
	ctx := r.Context()
	if oldCookie, err := r.Cookie(CookieName); err == nil && strings.TrimSpace(oldCookie.Value) != "" {
		_ = s.opts.Store.DeleteAdminSession(ctx, sha256Hex(oldCookie.Value))
	}

	rawToken, err := generateSessionToken()
	if err != nil {
		s.logger.Error("webadmin token generation failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	tokenHash := sha256Hex(rawToken)
	ttl := s.resolveSessionTTL(ctx)
	now := s.now().UTC()
	expiresAt := now.Add(ttl)
	ipStr := ipString(clientIP)

	sess := store.AdminSession{
		TokenHash: tokenHash,
		CreatedAt: now,
		ExpiresAt: expiresAt,
		IP:        ipStr,
		UserAgent: truncateBytes(r.UserAgent(), maxUserAgentLen),
	}
	if err := s.opts.Store.CreateAdminSessionWithCap(ctx, sess, s.maxSessions); err != nil {
		s.logger.Error("webadmin session persist failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	http.SetCookie(w, s.buildSessionCookie(r, rawToken, expiresAt, int(ttl.Seconds())))
	_ = s.opts.Store.RecordAudit(ctx, auditEvent, username, ipStr, auditDetail)

	writeJSON(w, http.StatusOK, map[string]any{
		"username":   username,
		"csrf_token": s.csrfTokenForSession(tokenHash),
		"expires_at": expiresAt,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	_ = s.opts.Store.DeleteAdminSession(r.Context(), sess.TokenHash)
	http.SetCookie(w, s.expiredSessionCookie(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	ctx := r.Context()
	username, _, initialized, err := s.loadCredentialsLive(ctx)
	if err != nil {
		s.logger.Error("webadmin me lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !initialized {
		writeError(w, http.StatusServiceUnavailable, "web admin credentials not initialized")
		return
	}
	var changedAt *time.Time
	if raw, err := s.opts.Store.GetSetting(ctx, SettingPasswordChangedAt); err == nil {
		if unixTS, parseErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); parseErr == nil && unixTS > 0 {
			t := time.Unix(unixTS, 0).UTC()
			changedAt = &t
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"username":            username,
		"csrf_token":          s.csrfTokenForSession(sess.TokenHash),
		"expires_at":          sess.ExpiresAt,
		"password_changed_at": changedAt,
	})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	clientIP := s.resolveClientIP(r)
	if clientIP.IsValid() && s.loginLimiter.IsBanned(clientIP) {
		writeError(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	if len(req.NewPassword) < minPasswordLen || len(req.NewPassword) > maxPasswordLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("new_password must be %d..%d characters", minPasswordLen, maxPasswordLen))
		return
	}

	ctx := r.Context()
	storedUser, storedHash, initialized, err := s.loadCredentialsLive(ctx)
	if err != nil {
		s.logger.Error("webadmin password change lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	if !initialized {
		writeError(w, http.StatusServiceUnavailable, "web admin credentials not initialized")
		return
	}
	if !security.VerifyPassword(storedHash, []byte(req.CurrentPassword)) {
		banned, failures := s.loginLimiter.RecordFailure(clientIP)
		s.logger.Warn("webadmin auth failed",
			"event", "webadmin_auth_failed",
			"ip", ipString(clientIP),
			"username", sanitizeLogField(storedUser),
			"failures", failures,
			"banned", banned,
		)
		writeError(w, http.StatusForbidden, "current password is incorrect")
		return
	}
	s.loginLimiter.RecordSuccess(clientIP)

	newHash, err := security.HashPasswordArgon2id(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid new password")
		return
	}
	if err := s.opts.Store.UpsertSetting(ctx, SettingPasswordHash, newHash); err != nil {
		s.logger.Error("webadmin password update failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	_ = s.opts.Store.UpsertSetting(ctx, SettingPasswordChangedAt, strconv.FormatInt(s.now().UTC().Unix(), 10))

	revoked, err := s.opts.Store.DeleteOtherAdminSessions(ctx, sess.TokenHash)
	if err != nil {
		s.logger.Warn("webadmin revoke other sessions failed", "err", err)
	}
	_ = s.opts.Store.RecordAudit(ctx, "webadmin_password_change", storedUser, ipString(clientIP),
		fmt.Sprintf("revoked_other_sessions=%d", revoked))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "revoked_sessions": revoked})
}

func (s *Server) expiredSessionCookie(r *http.Request) *http.Cookie {
	return s.buildSessionCookie(r, "", time.Unix(0, 0).UTC(), -1)
}

func (s *Server) buildSessionCookie(r *http.Request, value string, expires time.Time, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    value,
		Path:     s.basePath,
		Expires:  expires,
		MaxAge:   maxAge,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   s.shouldSetSecureCookie(r),
	}
}

func (s *Server) shouldSetSecureCookie(r *http.Request) bool {
	if IsIngressTLS(r.Context()) || r.TLS != nil {
		return true
	}
	return s.isTrustedProxyPeer(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}
