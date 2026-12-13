package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	if err := s.opts.Store.DeleteUser(r.Context(), name); err != nil {
		s.handleStoreError(w, "delete user", err)
		return
	}
	kicked := 0
	if s.opts.Accounting != nil {
		kicked = s.opts.Accounting.DeleteUserState(name)
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_delete", name, auditClientIP(r.Context()), fmt.Sprintf("kicked=%d", kicked))
	writeJSON(w, http.StatusOK, map[string]any{"status": "deleted", "kicked": kicked})
}

func (s *Server) handleKickUser(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	if _, err := s.opts.Store.GetUser(r.Context(), name); err != nil {
		s.handleStoreError(w, "kick user lookup", err)
		return
	}
	kicked := 0
	if s.opts.Accounting != nil {
		kicked = s.opts.Accounting.KickUser(name)
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_kick", name, auditClientIP(r.Context()), fmt.Sprintf("kicked=%d", kicked))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "kicked": kicked})
}

func (s *Server) handleResetQuota(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	persist := func(c context.Context) error {
		return s.opts.Store.ResetUserQuota(c, name)
	}
	var err error
	if s.opts.Accounting != nil {
		err = s.opts.Accounting.ResetUserQuota(ctx, name, persist)
	} else {
		err = persist(ctx)
	}
	if err != nil {
		s.handleStoreError(w, "reset quota", err)
		return
	}
	updated, err := s.opts.Store.GetUser(ctx, name)
	if err != nil {
		s.handleStoreError(w, "reload user after quota reset", err)
		return
	}
	if s.opts.Accounting != nil {
		s.opts.Accounting.SyncUser(updated)
	}
	_ = s.opts.Store.RecordAudit(ctx, "admin_user_reset_quota", name, auditClientIP(ctx), "reset to 0")
	writeJSON(w, http.StatusOK, s.toUserResponse(ctx, updated))
}

func (s *Server) handleRotateToken(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if _, err := s.opts.Store.RotateSubToken(ctx, name); err != nil {
		s.handleStoreError(w, "rotate sub_token", err)
		return
	}
	updated, err := s.opts.Store.GetUser(ctx, name)
	if err != nil {
		s.handleStoreError(w, "reload user after rotate token", err)
		return
	}
	_ = s.opts.Store.RecordAudit(ctx, "admin_user_rotate_token", name, auditClientIP(ctx), "rotated sub_token")
	writeJSON(w, http.StatusOK, s.toUserResponse(ctx, updated))
}

func (s *Server) handleRotateUUID(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if _, err := s.opts.Store.RotateUserUUID(ctx, name); err != nil {
		s.handleStoreError(w, "rotate uuid", err)
		return
	}
	kicked := 0
	if s.opts.Accounting != nil {
		kicked = s.opts.Accounting.KickUser(name)
	}
	updated, err := s.opts.Store.GetUser(ctx, name)
	if err != nil {
		s.handleStoreError(w, "reload user after rotate uuid", err)
		return
	}
	_ = s.opts.Store.RecordAudit(ctx, "admin_user_rotate_uuid", name, auditClientIP(ctx), fmt.Sprintf("rotated uuid kicked=%d", kicked))
	writeJSON(w, http.StatusOK, s.toUserResponse(ctx, updated))
}

func parseUsernameParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !validUsernameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "invalid username")
		return "", false
	}
	return name, true
}
