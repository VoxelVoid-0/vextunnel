package adminapi

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func (s *Server) handleWARPStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildWARPStatus(r.Context()))
}

func (s *Server) handleWARPRegister(w http.ResponseWriter, r *http.Request) {
	var req WARPRegisterRequest
	if !decodeOptionalJSONBody(w, r, &req) {
		return
	}
	s.warpMu.Lock()
	defer s.warpMu.Unlock()
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	prev := mgr.Config()
	cfg, err := s.warpCFClient().Register(r.Context())
	if err != nil {
		s.logger.Warn("warp registration failed", "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	cfg.Enabled = req.Enable == nil || *req.Enable
	if mode, mErr := warp.NormalizeRoutingMode(string(prev.RoutingMode)); mErr == nil {
		cfg.RoutingMode = mode
	}
	cfg.CustomDomains = cloneStringSlice(prev.CustomDomains)
	cfg.ExcludeDomains = cloneStringSlice(prev.ExcludeDomains)
	cfg.UpdatedAt = s.now().UTC().Format(time.RFC3339)

	detail := fmt.Sprintf("enabled=%v mode=%s account=%s", cfg.Enabled, cfg.RoutingMode, cfg.AccountType)
	if s.persistAndApplyWARP(w, r, mgr, cfg, "admin_warp_register", detail) {
		writeJSON(w, http.StatusOK, s.buildWARPStatus(r.Context()))
	}
}

func (s *Server) handleWARPLicense(w http.ResponseWriter, r *http.Request) {
	var req WARPLicenseRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	key := strings.TrimSpace(req.LicenseKey)
	if key == "" {
		writeError(w, http.StatusBadRequest, "license_key is required")
		return
	}
	s.warpMu.Lock()
	defer s.warpMu.Unlock()
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	cur := mgr.Config()
	if !cur.HasCredentials() || cur.Source != warp.SourceManaged || cur.DeviceID == "" || cur.AccessToken == "" {
		writeError(w, http.StatusBadRequest, "managed Cloudflare WARP registration is required before applying a license")
		return
	}
	updated, err := s.warpCFClient().ApplyLicense(r.Context(), cur, key)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, warp.ErrInvalidConfig) || errors.Is(err, warp.ErrNotConfigured) {
			status = http.StatusBadRequest
		} else {
			s.logger.Warn("warp license apply failed", "err", err)
		}
		writeError(w, status, err.Error())
		return
	}
	updated.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	detail := fmt.Sprintf("warp_plus=%s license=%s", strconv.FormatBool(updated.WARPPlus), warp.MaskLicenseKey(key))
	if s.persistAndApplyWARP(w, r, mgr, updated, "admin_warp_license", detail) {
		writeJSON(w, http.StatusOK, s.buildWARPStatus(r.Context()))
	}
}

func (s *Server) handleWARPRotate(w http.ResponseWriter, r *http.Request) {
	var empty struct{}
	if !decodeOptionalJSONBody(w, r, &empty) {
		return
	}
	s.warpMu.Lock()
	defer s.warpMu.Unlock()
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	cur := mgr.Config()
	if !cur.HasCredentials() {
		writeError(w, http.StatusBadRequest, "warp account is not configured")
		return
	}
	fresh, warning, err := s.warpCFClient().Rotate(r.Context(), cur)
	if err != nil {
		s.logger.Warn("warp rotate failed", "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if len(fresh.CustomDomains) == 0 && len(cur.CustomDomains) > 0 {
		fresh.CustomDomains = cloneStringSlice(cur.CustomDomains)
	}
	if len(fresh.ExcludeDomains) == 0 && len(cur.ExcludeDomains) > 0 {
		fresh.ExcludeDomains = cloneStringSlice(cur.ExcludeDomains)
	}
	fresh.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	detail := fmt.Sprintf("enabled=%v warp_plus=%v", fresh.Enabled, fresh.WARPPlus)
	if s.persistAndApplyWARP(w, r, mgr, fresh, "admin_warp_rotate", detail) {
		writeJSON(w, http.StatusOK, WARPRotateResponse{Status: s.buildWARPStatus(r.Context()), Warning: warning})
	}
}

func (s *Server) handleWARPManual(w http.ResponseWriter, r *http.Request) {
	var req warp.ManualImportRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	reserved, err := parseManualReserved(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.warpMu.Lock()
	defer s.warpMu.Unlock()
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	prev := mgr.Config()
	cfg := warp.Config{
		Enabled:        req.Enable == nil || *req.Enable,
		RoutingMode:    prev.RoutingMode,
		CustomDomains:  cloneStringSlice(prev.CustomDomains),
		ExcludeDomains: cloneStringSlice(prev.ExcludeDomains),
		Source:         warp.SourceManual,
		PrivateKey:     strings.TrimSpace(req.PrivateKey),
		PeerPublicKey:  strings.TrimSpace(req.PeerPublicKey),
		Endpoint:       strings.TrimSpace(req.Endpoint),
		IPv4:           strings.TrimSpace(req.IPv4),
		Reserved:       reserved,
		MTU:            req.MTU,
		UpdatedAt:      s.now().UTC().Format(time.RFC3339),
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	detail := fmt.Sprintf("enabled=%v endpoint=%s ipv4=%s", cfg.Enabled, cfg.Endpoint, cfg.IPv4)
	if s.persistAndApplyWARP(w, r, mgr, cfg, "admin_warp_manual", detail) {
		writeJSON(w, http.StatusOK, s.buildWARPStatus(r.Context()))
	}
}

func (s *Server) handleWARPConfig(w http.ResponseWriter, r *http.Request) {
	var req WARPConfigPatchRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Enabled == nil && req.RoutingMode == nil && req.CustomDomains == nil &&
		req.ExcludeDomains == nil && req.Endpoint == nil && req.MTU == nil {
		writeError(w, http.StatusBadRequest, "at least one config field is required")
		return
	}
	s.warpMu.Lock()
	defer s.warpMu.Unlock()
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	cfg := mgr.Config()
	if req.RoutingMode != nil {
		mode, err := warp.NormalizeRoutingMode(*req.RoutingMode)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.RoutingMode = mode
	}
	if req.CustomDomains != nil {
		normCustom, err := warp.ValidateAndNormalizeDomainList("custom_domains", *req.CustomDomains)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.CustomDomains = normCustom
	}
	if req.ExcludeDomains != nil {
		normExclude, err := warp.ValidateAndNormalizeDomainList("exclude_domains", *req.ExcludeDomains)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		cfg.ExcludeDomains = normExclude
	}
	if req.Endpoint != nil {
		if ep := strings.TrimSpace(*req.Endpoint); ep != "" {
			cfg.Endpoint = ep
		} else {
			cfg.Endpoint = warp.DefaultEndpoint
		}
	}
	if req.MTU != nil {
		cfg.MTU = *req.MTU
	}
	if req.Enabled != nil {
		if *req.Enabled && !cfg.HasCredentials() {
			writeError(w, http.StatusBadRequest, "cannot enable warp without credentials")
			return
		}
		cfg.Enabled = *req.Enabled
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	detail := fmt.Sprintf("enabled=%v mode=%s custom=%d exclude=%d endpoint=%s",
		cfg.Enabled, cfg.RoutingMode, len(cfg.CustomDomains), len(cfg.ExcludeDomains), cfg.Endpoint)
	if s.persistAndApplyWARP(w, r, mgr, cfg, "admin_warp_config", detail) {
		writeJSON(w, http.StatusOK, s.buildWARPStatus(r.Context()))
	}
}

func (s *Server) handleWARPDelete(w http.ResponseWriter, r *http.Request) {
	s.warpMu.Lock()
	defer s.warpMu.Unlock()
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	if err := mgr.DeleteFromStore(r.Context(), s.opts.Store); err != nil {
		s.handleStoreError(w, "delete warp config", err)
		return
	}
	st := s.buildWARPStatus(r.Context())
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_warp_delete", "", auditClientIP(r.Context()),
		fmt.Sprintf("affected_inbounds=%d affected_users=%d", len(st.WARPInbounds), st.WARPUsersCount))
	writeJSON(w, http.StatusOK, WARPDeleteResponse{
		Deleted:              true,
		WARPInboundsAffected: st.WARPInbounds,
		WARPUsersAffected:    st.WARPUsersCount,
		Status:               st,
	})
}

func (s *Server) handleWARPTest(w http.ResponseWriter, r *http.Request) {
	mgr := s.requireWARP(w)
	if mgr == nil {
		return
	}
	var res warp.DualTraceResult
	if s.warpTraceFn != nil {
		res = s.warpTraceFn(r.Context())
		mgr.SetLastTest(res)
	} else {
		res = mgr.RunDualTrace(r.Context())
	}
	writeJSON(w, http.StatusOK, res)
}
