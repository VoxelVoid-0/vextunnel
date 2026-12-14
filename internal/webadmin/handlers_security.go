package webadmin

import (
	"fmt"
	"net/http"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const tuiResetCommand = "sudo vextunnel cli"

func (s *Server) handleGetSecuritySettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ttlHours, err := s.opts.Store.GetAdminSessionTTLHours(ctx)
	if err != nil {
		s.logger.Error("webadmin get session ttl failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	state, err := s.opts.Store.GetAdmin2FAState(ctx)
	if err != nil {
		s.logger.Error("webadmin get 2fa state failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_ttl_hours":        ttlHours,
		"allowed_ttl_hours":        store.AllowedAdminSessionTTLHours(),
		"totp_enabled":             state.Enabled,
		"totp_enabled_at":          state.EnabledAt,
		"recovery_codes_remaining": state.RecoveryRemaining,
		"tui_reset_command":        tuiResetCommand,
	})
}

func (s *Server) handlePutSessionPolicy(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFromContext(r.Context())
	var req struct {
		SessionTTLHours     int  `json:"session_ttl_hours"`
		RevokeOtherSessions bool `json:"revoke_other_sessions"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if !store.IsValidAdminSessionTTLHours(req.SessionTTLHours) {
		writeError(w, http.StatusBadRequest, "session_ttl_hours must be one of 2, 4, 8, 12, 16")
		return
	}

	ctx := r.Context()
	if err := s.opts.Store.SetAdminSessionTTLHours(ctx, req.SessionTTLHours); err != nil {
		s.logger.Error("webadmin save session ttl failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}

	var revoked int64
	if req.RevokeOtherSessions {
		var err error
		revoked, err = s.opts.Store.DeleteOtherAdminSessions(ctx, sess.TokenHash)
		if err != nil {
			s.logger.Warn("webadmin revoke other sessions on policy update failed", "err", err)
		}
	}

	username, _, _, _ := s.loadCredentialsLive(ctx)
	_ = s.opts.Store.RecordAudit(ctx, "admin_session_policy_updated", username, ipString(s.resolveClientIP(r)),
		fmt.Sprintf("ttl_hours=%d revoke_others=%v revoked=%d", req.SessionTTLHours, req.RevokeOtherSessions, revoked))

	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "ok",
		"session_ttl_hours": req.SessionTTLHours,
		"allowed_ttl_hours": store.AllowedAdminSessionTTLHours(),
		"revoked_sessions":  revoked,
	})
}
