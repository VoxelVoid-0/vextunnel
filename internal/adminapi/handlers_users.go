package adminapi

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

var validUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// UserResponse is the sanitized JSON representation of a VPN user.
// PasswordHash is intentionally never included.
type UserResponse struct {
	Username       string     `json:"username"`
	SubToken       string     `json:"sub_token"`
	Status         string     `json:"status"`
	Locked         bool       `json:"locked"`
	MaxDevices     int        `json:"max_devices"`
	QuotaBytes     int64      `json:"quota_bytes"`
	UsedUpBytes    int64      `json:"used_up_bytes"`
	UsedDownBytes  int64      `json:"used_down_bytes"`
	UsedBytes      int64      `json:"used_bytes"`
	PendingUpBytes int64      `json:"pending_up_bytes"`
	PendingDnBytes int64      `json:"pending_down_bytes"`
	LiveUsedBytes  int64      `json:"live_used_bytes"`
	ActiveSessions int        `json:"active_sessions"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	Note           string     `json:"note,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// CreateUserRequest defines the payload for creating a VPN user via Admin API.
type CreateUserRequest struct {
	Username   string     `json:"username"`
	Password   string     `json:"password"`
	MaxDevices int        `json:"max_devices"`
	QuotaBytes int64      `json:"quota_bytes"`
	ExpiresAt  *time.Time `json:"expires_at"`
	Locked     bool       `json:"locked"`
	Note       string     `json:"note"`
}

// UpdateUserRequest defines the partial-update payload for modifying a VPN user.
type UpdateUserRequest struct {
	Password    *string    `json:"password"`
	MaxDevices  *int       `json:"max_devices"`
	QuotaBytes  *int64     `json:"quota_bytes"`
	ExpiresAt   *time.Time `json:"expires_at"`
	ClearExpiry bool       `json:"clear_expiry"`
	Locked      *bool      `json:"locked"`
	Note        *string    `json:"note"`
}

func (s *Server) toUserResponse(u *store.User) UserResponse {
	var pendUp, pendDown int64
	var activeSess int
	if s.opts.Accounting != nil {
		pendUp, pendDown = s.opts.Accounting.PendingUsage(u.Username)
		activeSess = s.opts.Accounting.ActiveSessionCount(u.Username)
	}
	var exp *time.Time
	if !u.ExpiresAt.IsZero() {
		t := u.ExpiresAt.UTC()
		exp = &t
	}
	return UserResponse{
		Username:       u.Username,
		SubToken:       u.SubToken,
		Status:         u.Status,
		Locked:         u.IsLocked(),
		MaxDevices:     u.MaxDevices,
		QuotaBytes:     u.QuotaBytes,
		UsedUpBytes:    u.UsedUpBytes,
		UsedDownBytes:  u.UsedDownBytes,
		UsedBytes:      u.UsedBytes,
		PendingUpBytes: pendUp,
		PendingDnBytes: pendDown,
		LiveUsedBytes:  u.UsedBytes + pendUp + pendDown,
		ActiveSessions: activeSess,
		ExpiresAt:      exp,
		Note:           u.Note,
		CreatedAt:      u.CreatedAt,
		UpdatedAt:      u.UpdatedAt,
	}
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.opts.Store.ListUsers(r.Context())
	if err != nil {
		s.handleStoreError(w, "list users", err)
		return
	}
	out := make([]UserResponse, 0, len(users))
	for i := range users {
		out = append(out, s.toUserResponse(&users[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	u, err := s.opts.Store.GetUser(r.Context(), name)
	if err != nil {
		s.handleStoreError(w, "get user", err)
		return
	}
	writeJSON(w, http.StatusOK, s.toUserResponse(u))
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	var req CreateUserRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)
	if !validUsernameRe.MatchString(username) {
		writeError(w, http.StatusBadRequest, "invalid username")
		return
	}
	if req.Password == "" {
		writeError(w, http.StatusBadRequest, "password is required")
		return
	}
	if req.MaxDevices < 0 || req.QuotaBytes < 0 {
		writeError(w, http.StatusBadRequest, "max_devices and quota_bytes must be non-negative")
		return
	}

	hash, err := security.HashPasswordArgon2id(req.Password)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid password")
		return
	}

	var exp time.Time
	if req.ExpiresAt != nil {
		exp = req.ExpiresAt.UTC()
	}
	created, err := s.opts.Store.CreateUser(r.Context(), store.User{
		Username:     username,
		PasswordHash: hash,
		MaxDevices:   req.MaxDevices,
		QuotaBytes:   req.QuotaBytes,
		ExpiresAt:    exp,
		Locked:       req.Locked,
		Note:         req.Note,
	})
	if err != nil {
		s.handleStoreError(w, "create user", err)
		return
	}

	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_create", username, "", fmt.Sprintf("quota=%d max_devices=%d", created.QuotaBytes, created.MaxDevices))
	writeJSON(w, http.StatusCreated, s.toUserResponse(created))
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	var req UpdateUserRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Password == nil && req.MaxDevices == nil && req.QuotaBytes == nil &&
		req.ExpiresAt == nil && !req.ClearExpiry && req.Locked == nil && req.Note == nil {
		writeError(w, http.StatusBadRequest, "no updatable fields provided")
		return
	}
	if req.Password != nil && *req.Password == "" {
		writeError(w, http.StatusBadRequest, "password must not be empty")
		return
	}
	if req.MaxDevices != nil && *req.MaxDevices < 1 {
		writeError(w, http.StatusBadRequest, "max_devices must be >= 1")
		return
	}
	if req.QuotaBytes != nil && *req.QuotaBytes < 0 {
		writeError(w, http.StatusBadRequest, "quota_bytes must be >= 0")
		return
	}

	ctx := r.Context()
	if _, err := s.opts.Store.GetUser(ctx, name); err != nil {
		s.handleStoreError(w, "lookup user for update", err)
		return
	}

	var changed []string
	if req.Password != nil {
		hash, err := security.HashPasswordArgon2id(*req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid password")
			return
		}
		if err := s.opts.Store.UpdatePassword(ctx, name, hash); err != nil {
			s.handleStoreError(w, "update password", err)
			return
		}
		changed = append(changed, "password")
	}
	if req.QuotaBytes != nil {
		if err := s.opts.Store.UpdateQuota(ctx, name, *req.QuotaBytes); err != nil {
			s.handleStoreError(w, "update quota", err)
			return
		}
		changed = append(changed, fmt.Sprintf("quota=%d", *req.QuotaBytes))
	}
	if req.MaxDevices != nil {
		if err := s.opts.Store.UpdateMaxDevices(ctx, name, *req.MaxDevices); err != nil {
			s.handleStoreError(w, "update max_devices", err)
			return
		}
		changed = append(changed, fmt.Sprintf("max_devices=%d", *req.MaxDevices))
	}
	if req.ClearExpiry {
		if err := s.opts.Store.UpdateExpiry(ctx, name, time.Time{}); err != nil {
			s.handleStoreError(w, "clear expiry", err)
			return
		}
		changed = append(changed, "expiry=cleared")
	} else if req.ExpiresAt != nil {
		if err := s.opts.Store.UpdateExpiry(ctx, name, req.ExpiresAt.UTC()); err != nil {
			s.handleStoreError(w, "update expiry", err)
			return
		}
		changed = append(changed, "expiry")
	}
	if req.Locked != nil {
		if err := s.opts.Store.SetLocked(ctx, name, *req.Locked); err != nil {
			s.handleStoreError(w, "set locked", err)
			return
		}
		changed = append(changed, fmt.Sprintf("locked=%v", *req.Locked))
	}
	if req.Note != nil {
		if err := s.opts.Store.UpdateNote(ctx, name, *req.Note); err != nil {
			s.handleStoreError(w, "update note", err)
			return
		}
		changed = append(changed, "note")
	}

	updated, err := s.opts.Store.GetUser(ctx, name)
	if err != nil {
		s.handleStoreError(w, "reload updated user", err)
		return
	}
	if s.opts.Accounting != nil {
		s.opts.Accounting.SyncUser(updated)
		if req.MaxDevices != nil && s.opts.Accounting.ActiveSessionCount(name) > updated.MaxDevices {
			s.opts.Accounting.KickUser(name)
		}
	}
	_ = s.opts.Store.RecordAudit(ctx, "admin_user_update", name, "", strings.Join(changed, ","))
	writeJSON(w, http.StatusOK, s.toUserResponse(updated))
}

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
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_delete", name, "", fmt.Sprintf("kicked=%d", kicked))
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
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_kick", name, "", fmt.Sprintf("kicked=%d", kicked))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "kicked": kicked})
}

func (s *Server) handleResetQuota(w http.ResponseWriter, r *http.Request) {
	name, ok := parseUsernameParam(w, r)
	if !ok {
		return
	}
	if s.opts.Accounting != nil {
		s.opts.Accounting.ResetUserState(name)
	}
	if err := s.opts.Store.ResetUserQuota(r.Context(), name); err != nil {
		s.handleStoreError(w, "reset quota", err)
		return
	}
	updated, err := s.opts.Store.GetUser(r.Context(), name)
	if err != nil {
		s.handleStoreError(w, "reload user after quota reset", err)
		return
	}
	if s.opts.Accounting != nil {
		s.opts.Accounting.SyncUser(updated)
	}
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_reset_quota", name, "", "reset to 0")
	writeJSON(w, http.StatusOK, s.toUserResponse(updated))
}

func parseUsernameParam(w http.ResponseWriter, r *http.Request) (string, bool) {
	name := strings.TrimSpace(r.PathValue("name"))
	if !validUsernameRe.MatchString(name) {
		writeError(w, http.StatusBadRequest, "invalid username")
		return "", false
	}
	return name, true
}
