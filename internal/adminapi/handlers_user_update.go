package adminapi

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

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
	var nextReset *time.Time
	if !u.NextQuotaResetAt.IsZero() {
		t := u.NextQuotaResetAt.UTC()
		nextReset = &t
	}
	resetCycle := u.QuotaResetCycle
	if resetCycle == "" {
		resetCycle = store.QuotaResetNone
	}
	egressMode := u.EgressMode
	if egressMode == "" {
		egressMode = store.EgressModeInherit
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
		EgressMode:         egressMode,
		SubToken:           u.SubToken,
		SubURL:             s.opts.Portal.SubURL(u.SubToken),
		GroupName:          u.GroupName,
		Status:             effectiveStatus,
		Locked:             u.IsLocked(),
		MaxDevices:         u.MaxDevices,
		MaxSpeedMbps:       u.MaxSpeedMbps,
		QuotaBytes:         u.QuotaBytes,
		QuotaResetCycle:    resetCycle,
		NextQuotaResetAt:   nextReset,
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

// UpdateUserRequest defines the partial-update payload for modifying a VPN user.
type UpdateUserRequest struct {
	Password           *string    `json:"password"`
	Protocols          *[]string  `json:"protocols"`
	AllowedInbounds    *[]string  `json:"allowed_inbounds"`
	EgressMode         *string    `json:"egress_mode"`
	GroupName          *string    `json:"group_name"`
	MaxDevices         *int       `json:"max_devices"`
	MaxSpeedMbps       *int       `json:"max_speed_mbps"`
	QuotaBytes         *int64     `json:"quota_bytes"`
	QuotaResetCycle    *string    `json:"quota_reset_cycle"`
	StartAfterFirstUse *bool      `json:"start_after_first_use"`
	ExpiryDays         *int       `json:"expiry_days"`
	ExpiresAt          *time.Time `json:"expires_at"`
	ClearExpiry        bool       `json:"clear_expiry"`
	Locked             *bool      `json:"locked"`
	Note               *string    `json:"note"`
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
	if req.Password == nil && req.Protocols == nil && req.AllowedInbounds == nil && req.EgressMode == nil &&
		req.GroupName == nil && req.MaxDevices == nil && req.MaxSpeedMbps == nil && req.QuotaBytes == nil &&
		req.QuotaResetCycle == nil && req.StartAfterFirstUse == nil && req.ExpiryDays == nil &&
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
	if req.MaxSpeedMbps != nil {
		if err := store.ValidateMaxSpeedMbps(*req.MaxSpeedMbps); err != nil {
			writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
			return
		}
	}
	if req.QuotaBytes != nil && *req.QuotaBytes < 0 {
		writeError(w, http.StatusBadRequest, "quota_bytes must be >= 0")
		return
	}
	var normResetCycle string
	if req.QuotaResetCycle != nil {
		norm, err := store.NormalizeQuotaResetCycle(*req.QuotaResetCycle)
		if err != nil {
			writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
			return
		}
		normResetCycle = norm
	}
	var normEgressMode string
	if req.EgressMode != nil {
		norm, err := store.NormalizeEgressMode(*req.EgressMode)
		if err != nil {
			writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
			return
		}
		normEgressMode = norm
	}
	if req.ExpiryDays != nil && *req.ExpiryDays < 0 {
		writeError(w, http.StatusBadRequest, "expiry_days must be >= 0")
		return
	}

	ctx := r.Context()
	var (
		upd     store.UserUpdate
		changed []string
	)
	if req.Password != nil {
		hash, err := security.HashPasswordArgon2id(*req.Password)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid password")
			return
		}
		upd.PasswordHash = &hash
		changed = append(changed, "password")
	}
	if req.Protocols != nil {
		norm, err := store.NormalizeProtocols(*req.Protocols)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		upd.Protocols = &norm
		changed = append(changed, "protocols="+norm)
	}
	if req.AllowedInbounds != nil {
		normInb, err := s.validateAllowedInbounds(*req.AllowedInbounds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		upd.AllowedInbounds = &normInb
		tag := normInb
		if tag == "" {
			tag = "all"
		}
		changed = append(changed, "inbounds="+tag)
	}
	if req.EgressMode != nil {
		upd.EgressMode = &normEgressMode
		changed = append(changed, "egress="+normEgressMode)
	}
	if req.GroupName != nil {
		g := strings.TrimSpace(*req.GroupName)
		upd.GroupName = &g
		changed = append(changed, "group="+g)
	}
	if req.QuotaBytes != nil {
		upd.QuotaBytes = req.QuotaBytes
		changed = append(changed, fmt.Sprintf("quota=%d", *req.QuotaBytes))
	}
	if req.MaxSpeedMbps != nil {
		upd.MaxSpeedMbps = req.MaxSpeedMbps
		changed = append(changed, fmt.Sprintf("max_speed_mbps=%d", *req.MaxSpeedMbps))
	}
	if req.QuotaResetCycle != nil {
		upd.QuotaResetCycle = &normResetCycle
		changed = append(changed, "reset_cycle="+normResetCycle)
	}
	if req.MaxDevices != nil {
		upd.MaxDevices = req.MaxDevices
		changed = append(changed, fmt.Sprintf("max_devices=%d", *req.MaxDevices))
	}
	if req.StartAfterFirstUse != nil {
		upd.StartAfterFirstUse = req.StartAfterFirstUse
		changed = append(changed, fmt.Sprintf("start_after_first_use=%v", *req.StartAfterFirstUse))
	}
	if req.ExpiryDays != nil {
		upd.ExpiryDays = req.ExpiryDays
		changed = append(changed, fmt.Sprintf("expiry_days=%d", *req.ExpiryDays))
	}
	if req.ClearExpiry {
		upd.ClearExpiry = true
		changed = append(changed, "expiry=cleared")
	} else if req.ExpiresAt != nil {
		exp := req.ExpiresAt.UTC()
		upd.ExpiresAt = &exp
		changed = append(changed, "expiry")
	}
	if req.Locked != nil {
		upd.Locked = req.Locked
		changed = append(changed, fmt.Sprintf("locked=%v", *req.Locked))
	}
	if req.Note != nil {
		upd.Note = req.Note
		changed = append(changed, "note")
	}

	updated, err := s.opts.Store.UpdateUserAtomic(ctx, name, upd, "admin_user_update", auditClientIP(ctx), strings.Join(changed, ","))
	if err != nil {
		s.handleStoreError(w, "update user", err)
		return
	}
	if s.opts.Accounting != nil {
		s.opts.Accounting.SetUserSpeedLimit(name, updated.MaxSpeedMbps)
		s.opts.Accounting.SetUserEgressMode(name, updated.EgressMode)
		s.opts.Accounting.SyncUser(updated)
		if req.MaxDevices != nil && s.opts.Accounting.UserLiveMetrics(name).ActiveDevices > updated.MaxDevices {
			s.opts.Accounting.KickUser(name)
		} else if req.AllowedInbounds != nil || req.Protocols != nil {
			s.opts.Accounting.KickDisallowedInbounds(name, updated)
		}
	}
	writeJSON(w, http.StatusOK, s.toUserResponse(ctx, updated))
}
