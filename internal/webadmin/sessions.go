package webadmin

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"time"
)

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	current, _ := sessionFromContext(r.Context())
	rows, err := s.opts.Store.ListAdminSessions(r.Context())
	if err != nil {
		s.logger.Error("webadmin list sessions failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	type sessionOut struct {
		ID        string    `json:"id"`
		Current   bool      `json:"current"`
		IP        string    `json:"ip"`
		UserAgent string    `json:"user_agent"`
		CreatedAt time.Time `json:"created_at"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	now := s.now().UTC()
	out := make([]sessionOut, 0, len(rows))
	for _, row := range rows {
		if row.IsExpired(now) {
			continue
		}
		out = append(out, sessionOut{
			ID:        opaqueSessionID(row.TokenHash),
			Current:   subtle.ConstantTimeCompare([]byte(row.TokenHash), []byte(current.TokenHash)) == 1,
			IP:        row.IP,
			UserAgent: row.UserAgent,
			CreatedAt: row.CreatedAt,
			ExpiresAt: row.ExpiresAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	current, _ := sessionFromContext(r.Context())
	targetID := strings.TrimSpace(r.PathValue("id"))
	if len(targetID) != 12 {
		writeError(w, http.StatusBadRequest, "invalid session id")
		return
	}
	rows, err := s.opts.Store.ListAdminSessions(r.Context())
	if err != nil {
		s.logger.Error("webadmin revoke session list failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	for _, row := range rows {
		if subtle.ConstantTimeCompare([]byte(opaqueSessionID(row.TokenHash)), []byte(targetID)) == 1 {
			if err := s.opts.Store.DeleteAdminSession(r.Context(), row.TokenHash); err != nil {
				s.logger.Error("webadmin delete session failed", "err", err)
				writeError(w, http.StatusInternalServerError, "internal server error")
				return
			}
			if subtle.ConstantTimeCompare([]byte(row.TokenHash), []byte(current.TokenHash)) == 1 {
				http.SetCookie(w, s.buildSessionCookie(r, "", time.Unix(0, 0).UTC(), -1))
			}
			writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "revoked": true})
			return
		}
	}
	writeError(w, http.StatusNotFound, "session not found")
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	current, _ := sessionFromContext(r.Context())
	revoked, err := s.opts.Store.DeleteOtherAdminSessions(r.Context(), current.TokenHash)
	if err != nil {
		s.logger.Error("webadmin revoke other sessions failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "revoked": revoked})
}
