package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type warpCFAPI interface {
	Register(ctx context.Context) (warp.Config, error)
	ApplyLicense(ctx context.Context, cfg warp.Config, licenseKey string) (warp.Config, error)
	Rotate(ctx context.Context, current warp.Config) (warp.Config, string, error)
}

func (s *Server) warpCFClient() warpCFAPI {
	if s.warpCF != nil {
		return s.warpCF
	}
	return warp.NewCFClient(nil)
}

func (s *Server) requireWARP(w http.ResponseWriter) *warp.Manager {
	if s.opts.WARP == nil {
		writeError(w, http.StatusServiceUnavailable, "warp manager unavailable")
		return nil
	}
	return s.opts.WARP
}

func (s *Server) warpInboundIDs() []string {
	cfg := s.inboundConfigSnapshot()
	resolvedIDs, _ := cfg.ResolveInboundIDs()
	var ids []string
	for i, ln := range s.opts.Listeners {
		if ln.EffectiveEgress() != config.EgressWARP {
			continue
		}
		if id := resolvedInboundID(ln, resolvedIDs, i); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (s *Server) handleWARPStatus(w http.ResponseWriter, _ *http.Request) {
	inbounds := s.warpInboundIDs()
	if s.opts.WARP == nil {
		writeJSON(w, http.StatusOK, (warp.Config{RoutingMode: warp.RoutingModeInbounds}).ToStatus(warp.StateNotConfigured, "", "", nil, inbounds))
		return
	}
	writeJSON(w, http.StatusOK, s.opts.WARP.Status(inbounds))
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
	cfg.UpdatedAt = s.now().UTC().Format(time.RFC3339)

	detail := fmt.Sprintf("enabled=%v mode=%s account=%s", cfg.Enabled, cfg.RoutingMode, cfg.AccountType)
	if s.persistAndApplyWARP(w, r, mgr, cfg, "admin_warp_register", detail) {
		writeJSON(w, http.StatusOK, mgr.Status(s.warpInboundIDs()))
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
		writeJSON(w, http.StatusOK, mgr.Status(s.warpInboundIDs()))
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
	fresh.UpdatedAt = s.now().UTC().Format(time.RFC3339)
	detail := fmt.Sprintf("enabled=%v warp_plus=%v", fresh.Enabled, fresh.WARPPlus)
	if s.persistAndApplyWARP(w, r, mgr, fresh, "admin_warp_rotate", detail) {
		writeJSON(w, http.StatusOK, WARPRotateResponse{Status: mgr.Status(s.warpInboundIDs()), Warning: warning})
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
	cfg := warp.Config{
		Enabled:       req.Enable == nil || *req.Enable,
		RoutingMode:   mgr.Config().RoutingMode,
		Source:        warp.SourceManual,
		PrivateKey:    strings.TrimSpace(req.PrivateKey),
		PeerPublicKey: strings.TrimSpace(req.PeerPublicKey),
		Endpoint:      strings.TrimSpace(req.Endpoint),
		IPv4:          strings.TrimSpace(req.IPv4),
		Reserved:      reserved,
		MTU:           req.MTU,
		UpdatedAt:     s.now().UTC().Format(time.RFC3339),
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	detail := fmt.Sprintf("enabled=%v endpoint=%s ipv4=%s", cfg.Enabled, cfg.Endpoint, cfg.IPv4)
	if s.persistAndApplyWARP(w, r, mgr, cfg, "admin_warp_manual", detail) {
		writeJSON(w, http.StatusOK, mgr.Status(s.warpInboundIDs()))
	}
}

func (s *Server) handleWARPConfig(w http.ResponseWriter, r *http.Request) {
	var req WARPConfigPatchRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Enabled == nil && req.RoutingMode == nil && req.Endpoint == nil && req.MTU == nil {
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
	detail := fmt.Sprintf("enabled=%v mode=%s endpoint=%s", cfg.Enabled, cfg.RoutingMode, cfg.Endpoint)
	if s.persistAndApplyWARP(w, r, mgr, cfg, "admin_warp_config", detail) {
		writeJSON(w, http.StatusOK, mgr.Status(s.warpInboundIDs()))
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
	affected := s.warpInboundIDs()
	_ = s.opts.Store.RecordAudit(r.Context(), "admin_warp_delete", "", auditClientIP(r.Context()),
		fmt.Sprintf("affected_inbounds=%d", len(affected)))
	writeJSON(w, http.StatusOK, WARPDeleteResponse{
		Deleted: true, WARPInboundsAffected: affected, Status: mgr.Status(affected),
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

func (s *Server) persistAndApplyWARP(w http.ResponseWriter, r *http.Request, mgr *warp.Manager, cfg warp.Config, auditEvent, auditDetail string) bool {
	if err := mgr.SaveToStore(r.Context(), s.opts.Store, cfg); err != nil {
		if errors.Is(err, warp.ErrInvalidConfig) {
			writeError(w, http.StatusBadRequest, err.Error())
		} else {
			s.handleStoreError(w, auditEvent, err)
		}
		return false
	}
	applyErr := mgr.ApplyConfig(r.Context(), cfg)
	_ = s.opts.Store.RecordAudit(r.Context(), auditEvent, "", auditClientIP(r.Context()), auditDetail)
	if applyErr != nil {
		s.logger.Warn("warp apply config failed", "event", auditEvent, "config", cfg, "err", applyErr)
		writeError(w, http.StatusBadGateway, applyErr.Error())
		return false
	}
	return true
}

func parseManualReserved(req warp.ManualImportRequest) ([3]uint8, error) {
	var out [3]uint8
	switch {
	case len(req.Reserved) > 0:
		if len(req.Reserved) != 3 {
			return out, fmt.Errorf("reserved must contain exactly 3 bytes, got %d", len(req.Reserved))
		}
		copy(out[:], req.Reserved)
		return out, nil
	case strings.TrimSpace(req.ClientID) != "":
		return warp.DecodeReserved(req.ClientID)
	case strings.TrimSpace(req.ReservedRaw) != "":
		return warp.DecodeReserved(req.ReservedRaw)
	default:
		return out, nil
	}
}

func decodeOptionalJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	if r.Body == nil || r.ContentLength == 0 {
		return true
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return true
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body must contain a single JSON object")
		return false
	}
	return true
}
