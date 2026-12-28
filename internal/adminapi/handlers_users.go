package adminapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

var validUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// UserResponse is the sanitized JSON representation of a VPN user.
// PasswordHash is intentionally never included.
type UserResponse struct {
	Username           string     `json:"username"`
	UUID               string     `json:"uuid"`
	Protocols          []string   `json:"protocols"`
	AllowedInbounds    []string   `json:"allowed_inbounds"`
	OrphanedInbounds   []string   `json:"orphaned_inbounds,omitempty"`
	SubToken           string     `json:"sub_token"`
	SubURL             string     `json:"sub_url,omitempty"`
	GroupName          string     `json:"group_name,omitempty"`
	Status             string     `json:"status"`
	Locked             bool       `json:"locked"`
	MaxDevices         int        `json:"max_devices"`
	QuotaBytes         int64      `json:"quota_bytes"`
	UsedUpBytes        int64      `json:"used_up_bytes"`
	UsedDownBytes      int64      `json:"used_down_bytes"`
	UsedBytes          int64      `json:"used_bytes"`
	PendingUpBytes     int64      `json:"pending_up_bytes"`
	PendingDnBytes     int64      `json:"pending_down_bytes"`
	LiveUsedBytes      int64      `json:"live_used_bytes"`
	ActiveSessions     int        `json:"active_sessions"`
	Online             bool       `json:"online"`
	ActiveDevices      int        `json:"active_devices"`
	ActiveStreams      int        `json:"active_streams"`
	LiveUpBPS          int64      `json:"live_up_bps"`
	LiveDownBPS        int64      `json:"live_down_bps"`
	StartAfterFirstUse bool       `json:"start_after_first_use"`
	ExpiryDays         int        `json:"expiry_days"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	LastConnectedAt    *time.Time `json:"last_connected_at,omitempty"`
	LastClientIP       string     `json:"last_client_ip,omitempty"`
	VLESSURIs          []string   `json:"vless_uris,omitempty"`
	Note               string     `json:"note,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// CreateUserRequest defines the payload for creating a VPN user via Admin API.
type CreateUserRequest struct {
	Username           string     `json:"username"`
	Password           string     `json:"password"`
	Protocols          []string   `json:"protocols,omitempty"`
	AllowedInbounds    []string   `json:"allowed_inbounds,omitempty"`
	GroupName          string     `json:"group_name,omitempty"`
	MaxDevices         int        `json:"max_devices"`
	QuotaBytes         int64      `json:"quota_bytes"`
	StartAfterFirstUse bool       `json:"start_after_first_use,omitempty"`
	ExpiryDays         int        `json:"expiry_days,omitempty"`
	ExpiresAt          *time.Time `json:"expires_at"`
	Locked             bool       `json:"locked"`
	Note               string     `json:"note"`
}

func (s *Server) activePortalTitle(ctx context.Context) string {
	title, _ := portal.ResolvePortalBranding(ctx, s.opts.Store, s.opts.Portal.Title, "")
	return title
}

func (s *Server) toUserResponse(ctx context.Context, u *store.User) UserResponse {
	var m accounting.UserLiveMetrics
	if s.opts.Accounting != nil {
		m = s.opts.Accounting.UserLiveMetrics(u.Username)
	}
	return s.toUserResponseWithMetrics(u, m, s.activePortalTitle(ctx))
}

func (s *Server) toUserResponseWithMetrics(u *store.User, m accounting.UserLiveMetrics, portalTitle string) UserResponse {
	var exp *time.Time
	if !u.ExpiresAt.IsZero() {
		t := u.ExpiresAt.UTC()
		exp = &t
	}
	var lastConn *time.Time
	if !u.LastConnectedAt.IsZero() {
		t := u.LastConnectedAt.UTC()
		lastConn = &t
	}
	protos := store.SplitProtocols(u.Protocols)
	if len(protos) == 0 {
		protos = []string{store.ProtoSSH}
	}
	allowedInbounds := store.SplitInbounds(u.AllowedInbounds)
	if allowedInbounds == nil {
		allowedInbounds = []string{}
	}
	orphanedInbounds := s.orphanedInboundsFor(allowedInbounds)
	var vlessURIs []string
	for _, link := range portal.BuildVLESSURIs(*u, s.opts.Portal.PublicHost, portalTitle, s.opts.VLESS, s.opts.Listeners) {
		vlessURIs = append(vlessURIs, link.URI)
	}

	pendingTotal := m.PendingUp + m.PendingDown
	effectiveStatus := u.EffectiveStatus(time.Now().UTC(), pendingTotal)
	return UserResponse{
		Username:           u.Username,
		UUID:               u.UUID,
		Protocols:          protos,
		AllowedInbounds:    allowedInbounds,
		OrphanedInbounds:   orphanedInbounds,
		SubToken:           u.SubToken,
		SubURL:             s.opts.Portal.SubURL(u.SubToken),
		GroupName:          u.GroupName,
		Status:             effectiveStatus,
		Locked:             u.IsLocked(),
		MaxDevices:         u.MaxDevices,
		QuotaBytes:         u.QuotaBytes,
		UsedUpBytes:        u.UsedUpBytes,
		UsedDownBytes:      u.UsedDownBytes,
		UsedBytes:          u.UsedBytes,
		PendingUpBytes:     m.PendingUp,
		PendingDnBytes:     m.PendingDown,
		LiveUsedBytes:      u.UsedBytes + pendingTotal,
		ActiveSessions:     m.ActiveSessions,
		Online:             m.ActiveSessions > 0,
		ActiveDevices:      m.ActiveDevices,
		ActiveStreams:      m.ActiveSessions,
		LiveUpBPS:          m.LiveUpBPS,
		LiveDownBPS:        m.LiveDownBPS,
		StartAfterFirstUse: u.StartAfterFirstUse,
		ExpiryDays:         u.ExpiryDays,
		ExpiresAt:          exp,
		LastConnectedAt:    lastConn,
		LastClientIP:       u.LastClientIP,
		VLESSURIs:          vlessURIs,
		Note:               u.Note,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
	}
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := s.opts.Store.ListUserGroups(r.Context())
	if err != nil {
		s.handleStoreError(w, "list user groups", err)
		return
	}
	if groups == nil {
		groups = []store.GroupSummary{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	rawQ := strings.TrimSpace(q.Get("q"))
	rawGroup := strings.TrimSpace(q.Get("group"))
	rawStatus := strings.TrimSpace(q.Get("status"))
	rawProto := strings.TrimSpace(q.Get("protocol"))
	rawInbound := strings.TrimSpace(q.Get("inbound"))
	rawLimit := strings.TrimSpace(q.Get("limit"))
	rawOffset := strings.TrimSpace(q.Get("offset"))

	hasFilter := rawQ != "" || rawGroup != "" || rawStatus != "" || rawProto != "" || rawInbound != "" || rawLimit != "" || rawOffset != ""
	portalTitle := s.activePortalTitle(r.Context())

	var metrics map[string]accounting.UserLiveMetrics
	if s.opts.Accounting != nil {
		metrics = s.opts.Accounting.AllUserLiveMetrics()
	}

	if hasFilter {
		var limit, offset int
		if rawLimit != "" {
			v, err := strconv.Atoi(rawLimit)
			if err != nil || v < 1 || v > 500 {
				writeError(w, http.StatusBadRequest, "limit must be between 1 and 500")
				return
			}
			limit = v
		}
		if rawOffset != "" {
			v, err := strconv.Atoi(rawOffset)
			if err != nil || v < 0 {
				writeError(w, http.StatusBadRequest, "offset must be >= 0")
				return
			}
			offset = v
		}
		page, err := s.opts.Store.ListUsersFiltered(r.Context(), store.UserFilter{
			Query:    rawQ,
			Group:    rawGroup,
			Status:   rawStatus,
			Protocol: rawProto,
			Inbound:  rawInbound,
			Limit:    limit,
			Offset:   offset,
		})
		if err != nil {
			s.handleStoreError(w, "list filtered users", err)
			return
		}
		out := make([]UserResponse, 0, len(page.Users))
		for i := range page.Users {
			out = append(out, s.toUserResponseWithMetrics(&page.Users[i], metrics[page.Users[i].Username], portalTitle))
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": out, "total": page.Total})
		return
	}

	users, err := s.opts.Store.ListUsers(r.Context())
	if err != nil {
		s.handleStoreError(w, "list users", err)
		return
	}
	out := make([]UserResponse, 0, len(users))
	for i := range users {
		out = append(out, s.toUserResponseWithMetrics(&users[i], metrics[users[i].Username], portalTitle))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out, "total": len(out)})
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
	writeJSON(w, http.StatusOK, s.toUserResponse(r.Context(), u))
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
	if req.MaxDevices < 0 || req.QuotaBytes < 0 || req.ExpiryDays < 0 {
		writeError(w, http.StatusBadRequest, "max_devices, quota_bytes, and expiry_days must be non-negative")
		return
	}
	if req.StartAfterFirstUse && req.ExpiryDays <= 0 {
		writeError(w, http.StatusBadRequest, "expiry_days must be > 0 when start_after_first_use is enabled")
		return
	}

	protosInput := req.Protocols
	if len(protosInput) == 0 {
		protosInput = []string{store.ProtoSSH}
	}
	normProtos, err := store.NormalizeProtocols(protosInput)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	normInbounds, err := s.validateAllowedInbounds(req.AllowedInbounds)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	hasSSH := slices.Contains(store.SplitProtocols(normProtos), store.ProtoSSH)

	rawPass := req.Password
	if rawPass == "" {
		if hasSSH {
			writeError(w, http.StatusBadRequest, "password is required")
			return
		}
		var rnd [24]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			writeError(w, http.StatusInternalServerError, "internal server error")
			return
		}
		rawPass = hex.EncodeToString(rnd[:])
	}

	hash, err := security.HashPasswordArgon2id(rawPass)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid password")
		return
	}

	var exp time.Time
	if req.ExpiresAt != nil {
		exp = req.ExpiresAt.UTC()
	}
	created, err := s.opts.Store.CreateUser(r.Context(), store.User{
		Username:           username,
		PasswordHash:       hash,
		Protocols:          normProtos,
		AllowedInbounds:    normInbounds,
		GroupName:          req.GroupName,
		MaxDevices:         req.MaxDevices,
		QuotaBytes:         req.QuotaBytes,
		StartAfterFirstUse: req.StartAfterFirstUse,
		ExpiryDays:         req.ExpiryDays,
		ExpiresAt:          exp,
		Locked:             req.Locked,
		Note:               req.Note,
	})
	if err != nil {
		s.handleStoreError(w, "create user", err)
		return
	}

	_ = s.opts.Store.RecordAudit(r.Context(), "admin_user_create", username, auditClientIP(r.Context()),
		fmt.Sprintf("quota=%d max_devices=%d protocols=%s", created.QuotaBytes, created.MaxDevices, created.Protocols))
	writeJSON(w, http.StatusCreated, s.toUserResponse(r.Context(), created))
}
