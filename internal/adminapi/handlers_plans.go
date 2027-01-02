package adminapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// PlanResponse is the JSON representation of a saved user plan preset.
type PlanResponse struct {
	ID                 int64     `json:"id"`
	Name               string    `json:"name"`
	QuotaBytes         int64     `json:"quota_bytes"`
	QuotaResetCycle    string    `json:"quota_reset_cycle"`
	ExpiryDays         int       `json:"expiry_days"`
	StartAfterFirstUse bool      `json:"start_after_first_use"`
	MaxDevices         int       `json:"max_devices"`
	MaxSpeedMbps       int       `json:"max_speed_mbps"`
	Protocols          []string  `json:"protocols"`
	AllowedInbounds    []string  `json:"allowed_inbounds"`
	EgressMode         string    `json:"egress_mode"`
	GroupName          string    `json:"group_name,omitempty"`
	Note               string    `json:"note,omitempty"`
	CreatedAt          time.Time `json:"created_at"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// CreatePlanRequest defines the full payload for creating or replacing a plan.
type CreatePlanRequest struct {
	Name               string   `json:"name"`
	QuotaBytes         int64    `json:"quota_bytes"`
	QuotaResetCycle    string   `json:"quota_reset_cycle,omitempty"`
	ExpiryDays         int      `json:"expiry_days"`
	StartAfterFirstUse bool     `json:"start_after_first_use"`
	MaxDevices         int      `json:"max_devices"`
	MaxSpeedMbps       int      `json:"max_speed_mbps,omitempty"`
	Protocols          []string `json:"protocols"`
	AllowedInbounds    []string `json:"allowed_inbounds,omitempty"`
	EgressMode         string   `json:"egress_mode,omitempty"`
	GroupName          string   `json:"group_name"`
	Note               string   `json:"note"`
}

// PatchPlanRequest defines the partial-update payload for PATCH /v1/plans/{id}.
type PatchPlanRequest struct {
	Name               *string   `json:"name"`
	QuotaBytes         *int64    `json:"quota_bytes"`
	QuotaResetCycle    *string   `json:"quota_reset_cycle"`
	ExpiryDays         *int      `json:"expiry_days"`
	StartAfterFirstUse *bool     `json:"start_after_first_use"`
	MaxDevices         *int      `json:"max_devices"`
	MaxSpeedMbps       *int      `json:"max_speed_mbps"`
	Protocols          *[]string `json:"protocols"`
	AllowedInbounds    *[]string `json:"allowed_inbounds"`
	EgressMode         *string   `json:"egress_mode"`
	GroupName          *string   `json:"group_name"`
	Note               *string   `json:"note"`
}

func toPlanResponse(p *store.UserPlan) PlanResponse {
	protos := store.SplitProtocols(p.Protocols)
	if len(protos) == 0 {
		protos = []string{store.ProtoSSH}
	}
	allowedInbounds := store.SplitInbounds(p.AllowedInbounds)
	if allowedInbounds == nil {
		allowedInbounds = []string{}
	}
	resetCycle := p.QuotaResetCycle
	if resetCycle == "" {
		resetCycle = store.QuotaResetNone
	}
	egressMode := p.EgressMode
	if egressMode == "" {
		egressMode = store.EgressModeInherit
	}
	return PlanResponse{
		ID:                 p.ID,
		Name:               p.Name,
		QuotaBytes:         p.QuotaBytes,
		QuotaResetCycle:    resetCycle,
		ExpiryDays:         p.ExpiryDays,
		StartAfterFirstUse: p.StartAfterFirstUse,
		MaxDevices:         p.MaxDevices,
		MaxSpeedMbps:       p.MaxSpeedMbps,
		Protocols:          protos,
		AllowedInbounds:    allowedInbounds,
		EgressMode:         egressMode,
		GroupName:          p.GroupName,
		Note:               p.Note,
		CreatedAt:          p.CreatedAt,
		UpdatedAt:          p.UpdatedAt,
	}
}

func parsePlanIDParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid plan id")
		return 0, false
	}
	return id, true
}

func (s *Server) planFromCreateRequest(req CreatePlanRequest) (store.UserPlan, error) {
	normProtos, err := store.NormalizeProtocols(req.Protocols)
	if err != nil {
		return store.UserPlan{}, err
	}
	normInbounds, err := s.validateAllowedInbounds(req.AllowedInbounds)
	if err != nil {
		return store.UserPlan{}, err
	}
	return store.ValidateAndNormalizePlan(store.UserPlan{
		Name:               req.Name,
		QuotaBytes:         req.QuotaBytes,
		QuotaResetCycle:    req.QuotaResetCycle,
		ExpiryDays:         req.ExpiryDays,
		StartAfterFirstUse: req.StartAfterFirstUse,
		MaxDevices:         req.MaxDevices,
		MaxSpeedMbps:       req.MaxSpeedMbps,
		Protocols:          normProtos,
		AllowedInbounds:    normInbounds,
		EgressMode:         req.EgressMode,
		GroupName:          req.GroupName,
		Note:               req.Note,
	})
}

func (s *Server) handleListPlans(w http.ResponseWriter, r *http.Request) {
	plans, err := s.opts.Store.ListPlans(r.Context())
	if err != nil {
		s.handleStoreError(w, "list plans", err)
		return
	}
	out := make([]PlanResponse, 0, len(plans))
	for i := range plans {
		out = append(out, toPlanResponse(&plans[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"plans": out})
}

func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request) {
	var req CreatePlanRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	planInput, err := s.planFromCreateRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
		return
	}
	created, err := s.opts.Store.CreatePlan(r.Context(), planInput)
	if err != nil {
		s.handleStoreError(w, "create plan", err)
		return
	}
	detail := fmt.Sprintf("id=%d name=%s quota=%d days=%d max_devices=%d protocols=%s",
		created.ID, created.Name, created.QuotaBytes, created.ExpiryDays, created.MaxDevices, created.Protocols)
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_plan_create", "", auditClientIP(r.Context()), detail)
	writeJSON(w, http.StatusCreated, toPlanResponse(created))
}

func (s *Server) handleReplacePlan(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePlanIDParam(w, r)
	if !ok {
		return
	}
	var req CreatePlanRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	planInput, err := s.planFromCreateRequest(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
		return
	}
	updated, err := s.opts.Store.UpdatePlan(r.Context(), id, planInput)
	if err != nil {
		s.handleStoreError(w, "replace plan", err)
		return
	}
	detail := fmt.Sprintf("id=%d name=%s quota=%d days=%d max_devices=%d protocols=%s",
		updated.ID, updated.Name, updated.QuotaBytes, updated.ExpiryDays, updated.MaxDevices, updated.Protocols)
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_plan_update", "", auditClientIP(r.Context()), detail)
	writeJSON(w, http.StatusOK, toPlanResponse(updated))
}

func (s *Server) handlePatchPlan(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePlanIDParam(w, r)
	if !ok {
		return
	}
	var req PatchPlanRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Name == nil && req.QuotaBytes == nil && req.QuotaResetCycle == nil && req.ExpiryDays == nil &&
		req.StartAfterFirstUse == nil && req.MaxDevices == nil && req.MaxSpeedMbps == nil &&
		req.Protocols == nil && req.AllowedInbounds == nil && req.EgressMode == nil &&
		req.GroupName == nil && req.Note == nil {
		writeError(w, http.StatusBadRequest, "no updatable fields provided")
		return
	}

	existing, err := s.opts.Store.GetPlan(r.Context(), id)
	if err != nil {
		s.handleStoreError(w, "load plan for patch", err)
		return
	}
	merged := *existing
	if req.Name != nil {
		merged.Name = *req.Name
	}
	if req.QuotaBytes != nil {
		merged.QuotaBytes = *req.QuotaBytes
	}
	if req.QuotaResetCycle != nil {
		merged.QuotaResetCycle = *req.QuotaResetCycle
	}
	if req.ExpiryDays != nil {
		merged.ExpiryDays = *req.ExpiryDays
	}
	if req.StartAfterFirstUse != nil {
		merged.StartAfterFirstUse = *req.StartAfterFirstUse
	}
	if req.MaxDevices != nil {
		merged.MaxDevices = *req.MaxDevices
	}
	if req.MaxSpeedMbps != nil {
		merged.MaxSpeedMbps = *req.MaxSpeedMbps
	}
	if req.Protocols != nil {
		normProtos, err := store.NormalizeProtocols(*req.Protocols)
		if err != nil {
			writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
			return
		}
		merged.Protocols = normProtos
	}
	if req.AllowedInbounds != nil {
		normInbounds, err := s.validateAllowedInbounds(*req.AllowedInbounds)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		merged.AllowedInbounds = normInbounds
	}
	if req.EgressMode != nil {
		merged.EgressMode = *req.EgressMode
	}
	if req.GroupName != nil {
		merged.GroupName = *req.GroupName
	}
	if req.Note != nil {
		merged.Note = *req.Note
	}

	validated, err := store.ValidateAndNormalizePlan(merged)
	if err != nil {
		writeError(w, http.StatusBadRequest, trimStoreInputErr(err))
		return
	}
	updated, err := s.opts.Store.UpdatePlan(r.Context(), id, validated)
	if err != nil {
		s.handleStoreError(w, "patch plan", err)
		return
	}
	detail := fmt.Sprintf("id=%d name=%s quota=%d days=%d max_devices=%d protocols=%s",
		updated.ID, updated.Name, updated.QuotaBytes, updated.ExpiryDays, updated.MaxDevices, updated.Protocols)
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_plan_update", "", auditClientIP(r.Context()), detail)
	writeJSON(w, http.StatusOK, toPlanResponse(updated))
}

func (s *Server) handleDeletePlan(w http.ResponseWriter, r *http.Request) {
	id, ok := parsePlanIDParam(w, r)
	if !ok {
		return
	}
	deleted, err := s.opts.Store.DeletePlan(r.Context(), id)
	if err != nil {
		s.handleStoreError(w, "delete plan", err)
		return
	}
	detail := fmt.Sprintf("id=%d name=%s", deleted.ID, deleted.Name)
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_plan_delete", "", auditClientIP(r.Context()), detail)
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "deleted",
		"id":     deleted.ID,
		"name":   deleted.Name,
	})
}

func trimStoreInputErr(err error) string {
	if err == nil {
		return "invalid input"
	}
	if errors.Is(err, store.ErrInvalidInput) {
		msg := strings.TrimPrefix(err.Error(), store.ErrInvalidInput.Error())
		msg = strings.TrimPrefix(msg, ": ")
		if msg != "" {
			return msg
		}
	}
	if msg := strings.TrimSpace(err.Error()); strings.HasPrefix(msg, "unknown inbound id ") {
		return msg
	}
	return "invalid input"
}
